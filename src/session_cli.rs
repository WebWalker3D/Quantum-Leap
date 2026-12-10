// SPDX-License-Identifier: CPAL-1.0
//
// The contents of this file are subject to the Common Public Attribution License Version 1.0
// (the “License”); you may not use this file except in compliance with the License. You may
// obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
// based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
// cover use of software over a computer network and provide for limited attribution for the
// Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
// B.
// Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
// OF ANY KIND, either express or implied. See the License for the specific language governing
// rights and limitations under the License.
// The Original Code is Quantum Leap.
// The Original Developer is the Initial Developer.
// The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
// written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Contributor: none designated in this notice.

#![forbid(unsafe_code)]

//! Bounded request/receipt examples over QLS6. No remote command execution.
use clap::{Args, Subcommand, ValueEnum};
use quantum_leap::{
    carrier::{Carrier, deadline},
    crypto,
    files::{read_regular, write_new},
    session::{self, Connection, Event, Priority},
    shard, transport,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::{Duration, Instant},
};

const SERVICE: &str = "quantum-leap/echo/v6";
const PREFIX: usize = 53;
const HEADER: usize = 101;
const DIRECT_MAX: usize = 1000 - PREFIX;
const BUFFER_LIMIT: usize = 80 * 1024 * 1024;

#[derive(Clone, Copy, ValueEnum)]
pub enum Mode {
    Direct,
    Stream,
    Shard,
}
impl Mode {
    fn code(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::Stream => 1,
            Self::Shard => 2,
        }
    }
}

#[derive(Args)]
pub struct Options {
    #[command(flatten)]
    common: super::Common,
    #[arg(long, default_value = SERVICE)]
    service: String,
    #[arg(long)]
    basis: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Verify multiplexed direct, stream and Shard requests on one connection.
    Demo {
        #[command(flatten)]
        medium: super::Medium,
        #[arg(long)]
        ipv6: bool,
        #[arg(long, default_value_t = 60.0, value_parser=super::timeout_seconds)]
        timeout: f64,
    },
    /// Accept and hash requests; performs no commands or file writes.
    Serve {
        #[command(flatten)]
        options: Options,
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        #[arg(long, default_value_t = 1024, value_parser=clap::value_parser!(u16).range(1..=1024))]
        max_requests: u16,
    },
    /// Verify repeated arbitrary-byte requests over one persistent connection.
    Request {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        host: IpAddr,
        #[arg(long)]
        local_ip: Option<IpAddr>,
        #[arg(long, value_enum, default_value = "direct")]
        mode: Mode,
        #[arg(long, required_unless_present = "input", conflicts_with = "input")]
        text: Option<String>,
        #[arg(long, required_unless_present = "text", conflicts_with = "text")]
        input: Option<PathBuf>,
        #[arg(long, default_value_t=1, value_parser=clap::value_parser!(u16).range(1..=1024))]
        repeat: u16,
        #[arg(long)]
        literal: bool,
        #[arg(long)]
        compress: bool,
    },
    /// Encode arbitrary bytes as a deterministic QSH6 pack.
    ShardEncode {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        basis: Option<PathBuf>,
        #[arg(long, value_parser=context_hex)]
        context: [u8; 32],
        #[arg(long, value_parser=super::operation_id)]
        operation_id: Option<[u8; 16]>,
        #[arg(long)]
        literal: bool,
        #[arg(long)]
        compress: bool,
    },
    /// Verify and decode QSH6 into a new output file.
    ShardDecode {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        basis: Option<PathBuf>,
        #[arg(long, value_parser=context_hex)]
        context: [u8; 32],
    },
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn context_hex(value: &str) -> Result<[u8; 32], &'static str> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("context must be exactly 64 hexadecimal digits");
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| "invalid context")?;
    }
    Ok(out)
}
fn context_for(service: &str) -> io::Result<[u8; 32]> {
    crypto::service_id(service)?;
    let mut hash = Sha256::new();
    hash.update(b"QLE6/application\0");
    hash.update(service.as_bytes());
    Ok(hash.finalize().into())
}
fn shard_context(context: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QLE6/shard\0");
    h.update(context);
    h.finalize().into()
}
fn prefix(kind: u8, context: &[u8; 32], op: &[u8; 16]) -> Vec<u8> {
    let mut v = b"QLE6".to_vec();
    v.push(kind);
    v.extend_from_slice(context);
    v.extend_from_slice(op);
    v
}
fn check_prefix(data: &[u8], context: &[u8; 32]) -> io::Result<(u8, [u8; 16])> {
    if data.len() < PREFIX || &data[..4] != b"QLE6" || &data[5..37] != context {
        return Err(invalid("request application context or envelope mismatch"));
    }
    Ok((data[4], data[37..53].try_into().unwrap()))
}
fn receipt(context: &[u8; 32], op: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut v = prefix(3, context, op);
    v.extend_from_slice(&(data.len() as u64).to_be_bytes());
    v.extend_from_slice(&Sha256::digest(data));
    v
}
fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap())
}
fn check_time(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "session application deadline expired",
        ))
    } else {
        Ok(())
    }
}
fn tick(connection: &mut Connection<'_>, end: Instant) -> io::Result<Option<Event>> {
    if Instant::now() >= end {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "session application deadline expired",
        ));
    }
    connection.poll(end.min(Instant::now() + Duration::from_millis(10)))
}
fn drain(connection: &mut Connection<'_>, end: Instant) -> io::Result<()> {
    while !connection.is_idle() {
        if matches!(tick(connection, end)?, Some(Event::Closed { .. })) {
            break;
        }
    }
    Ok(())
}
fn linger(connection: &mut Connection<'_>, end: Instant) {
    let until = end.min(Instant::now() + Duration::from_millis(500));
    while Instant::now() < until {
        if connection.poll(until).is_err() {
            break;
        }
    }
}
fn basis_file(path: &Option<PathBuf>) -> io::Result<Option<Vec<u8>>> {
    path.as_ref()
        .map(|p| read_regular(p, shard::MAX_BASIS, false))
        .transpose()
}
fn random_id() -> io::Result<[u8; 16]> {
    let mut op = [0; 16];
    getrandom::fill(&mut op).map_err(io::Error::other)?;
    Ok(op)
}

struct Accepted {
    entries: BTreeMap<[u8; 16], (u8, Vec<u8>)>,
    logical: usize,
    maximum: usize,
}
impl Accepted {
    fn add(
        &mut self,
        connection: &mut Connection<'_>,
        context: &[u8; 32],
        op: [u8; 16],
        mode: u8,
        data: &[u8],
    ) -> io::Result<()> {
        let reply = receipt(context, &op, data);
        if let Some(old) = self.entries.get(&op) {
            if old.0 != mode || old.1 != reply {
                return Err(invalid("conflicting operation ID"));
            }
        } else {
            if self.entries.len() >= self.maximum {
                return Err(invalid("request lifetime limit reached"));
            }
            self.entries.insert(op, (mode, reply.clone()));
            self.logical += data.len();
        }
        connection.queue_direct(&reply, Priority::Interactive)?;
        Ok(())
    }
}

fn serve(
    connection: &mut Connection<'_>,
    context: &[u8; 32],
    basis: Option<&[u8]>,
    end: Instant,
    maximum: usize,
) -> io::Result<(usize, usize)> {
    if !(1..=1024).contains(&maximum) {
        return Err(invalid("max-requests must be between 1 and 1024"));
    }
    let mut buffers: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut buffered = 0usize;
    let mut accepted = Accepted {
        entries: BTreeMap::new(),
        logical: 0,
        maximum,
    };
    loop {
        let Some(event) = tick(connection, end)? else {
            continue;
        };
        match event {
            Event::Closed { .. } => {
                if !buffers.is_empty() {
                    return Err(invalid("peer closed with incomplete requests"));
                }
                break;
            }
            Event::Direct { data, .. } => {
                let (mode, op) = check_prefix(&data, context)?;
                if mode != 0 {
                    return Err(invalid("unexpected direct request kind"));
                }
                check_time(end)?;
                accepted.add(connection, context, op, mode, &data[PREFIX..])?;
            }
            Event::StreamOpened { stream, .. } => {
                if buffers.contains_key(&stream) || buffers.len() >= 128 {
                    return Err(invalid("invalid request stream"));
                }
                buffers.insert(stream, Vec::new());
            }
            Event::StreamData {
                stream,
                offset,
                data,
            } => {
                let buf = buffers
                    .get_mut(&stream)
                    .ok_or_else(|| invalid("unknown request stream"))?;
                if offset != buf.len() as u64 {
                    return Err(invalid("unexpected request stream offset"));
                }
                if buf.len() + data.len() > HEADER + shard::MAX_PACK
                    || buffered + data.len() > BUFFER_LIMIT
                {
                    return Err(invalid("request buffering limit reached"));
                }
                buf.extend_from_slice(&data);
                buffered += data.len();
                if buf.len() >= HEADER {
                    let (mode, _) = check_prefix(buf, context)?;
                    let wire_len = read_u64(buf, PREFIX);
                    let logical_len = read_u64(buf, PREFIX + 8);
                    if !matches!(mode, 1 | 2)
                        || wire_len > shard::MAX_PACK as u64
                        || logical_len > shard::MAX_OBJECT as u64
                    {
                        return Err(invalid("invalid request stream declaration"));
                    }
                    if mode == 1 && wire_len != logical_len {
                        return Err(invalid("raw stream length mismatch"));
                    }
                    if buf.len() > HEADER + wire_len as usize {
                        return Err(invalid("request exceeds declared length"));
                    }
                }
            }
            Event::StreamFinished { stream } => {
                let buf = buffers
                    .remove(&stream)
                    .ok_or_else(|| invalid("unknown finished request"))?;
                if buf.len() < HEADER {
                    return Err(invalid("truncated request stream"));
                }
                buffered -= buf.len();
                let (mode, op) = check_prefix(&buf, context)?;
                let wire_len = read_u64(&buf, PREFIX);
                let logical_len = read_u64(&buf, PREFIX + 8);
                if buf.len() != HEADER + wire_len as usize {
                    return Err(invalid("truncated request body"));
                }
                let packed = &buf[HEADER..];
                let data = if mode == 1 {
                    packed.to_vec()
                } else {
                    shard::decode(packed, &shard_context(context), basis)?
                };
                if mode == 2 && packed[40..56] != op {
                    return Err(invalid("shard operation ID mismatch"));
                }
                if data.len() as u64 != logical_len || Sha256::digest(&data)[..] != buf[69..101] {
                    return Err(invalid("request logical digest mismatch"));
                }
                check_time(end)?;
                accepted.add(connection, context, op, mode, &data)?;
                connection.finish_stream(stream)?;
            }
            Event::StreamReset { stream, .. } => {
                if let Some(buf) = buffers.remove(&stream) {
                    buffered -= buf.len();
                }
            }
        }
    }
    Ok((accepted.entries.len(), accepted.logical))
}

struct Outgoing {
    stream: u64,
    body: Vec<u8>,
    offset: usize,
}
fn request_batch(
    connection: &mut Connection<'_>,
    context: &[u8; 32],
    requests: &[(Mode, &[u8])],
    basis: Option<&[u8]>,
    end: Instant,
    literal: bool,
    compress: bool,
) -> io::Result<(usize, usize)> {
    check_time(end)?;
    if requests.is_empty() || requests.len() > 1024 {
        return Err(invalid(
            "request batch must contain between 1 and 1024 requests",
        ));
    }
    let mut stream_count = 0;
    let mut batch_bound = 0;
    for &(mode, data) in requests {
        if data.len() > shard::MAX_OBJECT || matches!(mode, Mode::Direct) && data.len() > DIRECT_MAX
        {
            return Err(invalid("request exceeds mode limit"));
        }
        stream_count += usize::from(!matches!(mode, Mode::Direct));
        batch_bound += data.len() + HEADER + 144 + data.len().div_ceil(4096) * 41;
        if stream_count > 128 || batch_bound > BUFFER_LIMIT {
            return Err(invalid(
                "request batch stream or aggregate preparation limit reached",
            ));
        }
    }
    let mut started = false;
    let result = (|| {
        let mut pending = BTreeMap::new();
        let mut streams = Vec::new();
        let mut encoded = 0;
        for &(mode, data) in requests {
            if data.len() > shard::MAX_OBJECT {
                return Err(invalid("request exceeds 64 MiB"));
            }
            check_time(end)?;
            let op = random_id()?;
            if pending.contains_key(&op) {
                return Err(invalid("duplicate operation ID from randomness provider"));
            }
            pending.insert(op, receipt(context, &op, data));
            match mode {
                Mode::Direct => {
                    if data.len() > DIRECT_MAX {
                        return Err(invalid("direct request exceeds 947 bytes"));
                    }
                    let mut body = prefix(0, context, &op);
                    body.extend_from_slice(data);
                    connection.queue_direct(&body, Priority::Interactive)?;
                    encoded += data.len();
                }
                _ => {
                    let body = match mode {
                        Mode::Shard => shard::encode(
                            data,
                            &shard_context(context),
                            &op,
                            basis,
                            literal,
                            compress,
                        )?,
                        _ => data.to_vec(),
                    };
                    let mut header = prefix(mode.code(), context, &op);
                    header.extend_from_slice(&(body.len() as u64).to_be_bytes());
                    header.extend_from_slice(&(data.len() as u64).to_be_bytes());
                    header.extend_from_slice(&Sha256::digest(data));
                    encoded += body.len();
                    header.extend_from_slice(&body);
                    check_time(end)?;
                    let stream = connection.open_stream(if matches!(mode, Mode::Stream) {
                        Priority::Normal
                    } else {
                        Priority::Bulk
                    })?;
                    streams.push(Outgoing {
                        stream,
                        body: header,
                        offset: 0,
                    });
                }
            }
            started = true;
        }
        let total = pending.len();
        while !pending.is_empty() {
            for item in &mut streams {
                if item.offset < item.body.len() {
                    let next = (item.offset + 32000).min(item.body.len());
                    match connection.write_stream(item.stream, &item.body[item.offset..next]) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e),
                    }
                    item.offset = next;
                    if next == item.body.len() {
                        connection.finish_stream(item.stream)?;
                    }
                }
            }
            let Some(event) = tick(connection, end)? else {
                continue;
            };
            match event {
                Event::Direct { data, .. } => {
                    let (mode, op) = check_prefix(&data, context)?;
                    if mode != 3 || pending.remove(&op).as_ref() != Some(&data) {
                        return Err(invalid("unexpected or incorrect application receipt"));
                    }
                }
                Event::StreamFinished { .. } => {}
                Event::Closed { .. } | Event::StreamReset { .. } => {
                    return Err(invalid(
                        "peer closed or reset before every verified receipt",
                    ));
                }
                _ => return Err(invalid("unexpected response event")),
            }
        }
        Ok((total, encoded))
    })();
    result.map_err(|e| {
        if started {
            let mut err = transport::SendError::from(e);
            err.outcome = transport::SendOutcome::Unconfirmed;
            io::Error::from(err)
        } else {
            e
        }
    })
}

fn stats_json(connection: &Connection<'_>) -> String {
    let s = connection.stats();
    format!(
        "{{\"suite\":{},\"handshakes\":{},\"sent_records\":{},\"received_records\":{},\"sent_bytes\":{},\"received_bytes\":{},\"retransmissions\":{}}}",
        connection.suite() as u8,
        s.handshakes,
        s.sent_records,
        s.received_records,
        s.sent_bytes,
        s.received_bytes,
        s.retransmissions
    )
}
fn print_json(text: &str) {
    let _ = writeln!(io::stdout().lock(), "{text}");
}
fn demo(medium: super::Medium, ipv6: bool, timeout: f64) -> io::Result<()> {
    let protocol = medium.protocol();
    let host: IpAddr = if ipv6 {
        Ipv6Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let local: IpAddr = if protocol.is_some() && !ipv6 {
        Ipv4Addr::new(127, 0, 0, 2).into()
    } else {
        host
    };
    let left = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let right = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let left_pin = crypto::pin(&crypto::public_key(&left))?;
    let right_pin = crypto::pin(&crypto::public_key(&right))?;
    let context = context_for(SERVICE)?;
    let mut basis = vec![0; 262144];
    getrandom::fill(&mut basis).map_err(io::Error::other)?;
    let mut changed = b"new state prefix".to_vec();
    changed.extend_from_slice(&basis);
    let other = b"duplex channels\0".repeat(4096);
    let mut rx = Carrier::bind_with_suite(SocketAddr::new(host, 0), protocol, medium.suite())?;
    let mut tx = Carrier::bind_with_suite(SocketAddr::new(local, 0), protocol, medium.suite())?;
    let destination = rx.local_addr()?;
    let end = deadline(timeout)?;
    std::thread::scope(|scope| -> io::Result<()> {
        let server = scope.spawn(|| {
            let mut c = session::accept(&mut rx, &right, &left_pin, end)?;
            let result = serve(&mut c, &context, Some(&basis), end, 1024)?;
            linger(&mut c, end);
            Ok::<_, io::Error>(result)
        });
        let mut connection = session::connect(&mut tx, destination, &left, &right_pin, end)?;
        let requests = [
            (Mode::Stream, basis.as_slice()),
            (Mode::Shard, changed.as_slice()),
            (Mode::Direct, b"status:ready".as_slice()),
            (Mode::Stream, other.as_slice()),
            (Mode::Direct, b"ping".as_slice()),
        ];
        let (verified, encoded) = request_batch(
            &mut connection,
            &context,
            &requests,
            Some(&basis),
            end,
            false,
            true,
        )?;
        connection.close(0)?;
        drain(&mut connection, end)?;
        let (accepted, logical) = server
            .join()
            .map_err(|_| io::Error::other("session server panicked"))??;
        print_json(&format!(
            "{{\"verified\":{verified},\"accepted\":{accepted},\"logical_bytes\":{logical},\"encoded_bytes\":{encoded},\"modes\":[\"direct\",\"stream\",\"shard\"],\"stats\":{}}}",
            stats_json(&connection)
        ));
        Ok(())
    })
}

pub fn run(command: Command) -> io::Result<()> {
    match command {
        Command::Demo {
            medium,
            ipv6,
            timeout,
        } => demo(medium, ipv6, timeout),
        Command::ShardEncode {
            input,
            output,
            basis,
            context,
            operation_id,
            literal,
            compress,
        } => {
            quantum_leap::files::preflight_output(&output)?;
            let basis = basis_file(&basis)?;
            let data = read_regular(&input, shard::MAX_OBJECT, false)?;
            let op = operation_id.map(Ok).unwrap_or_else(random_id)?;
            let pack = shard::encode(&data, &context, &op, basis.as_deref(), literal, compress)?;
            write_new(&output, &pack, 0o600)?;
            print_json(&format!(
                "{{\"bytes\":{},\"sha256\":\"{}\"}}",
                pack.len(),
                super::hex(&Sha256::digest(&pack))
            ));
            Ok(())
        }
        Command::ShardDecode {
            input,
            output,
            basis,
            context,
        } => {
            quantum_leap::files::preflight_output(&output)?;
            let basis = basis_file(&basis)?;
            let pack = read_regular(&input, shard::MAX_PACK, false)?;
            let data = shard::decode(&pack, &context, basis.as_deref())?;
            write_new(&output, &data, 0o600)?;
            print_json(&format!(
                "{{\"bytes\":{},\"sha256\":\"{}\"}}",
                data.len(),
                super::hex(&Sha256::digest(&data))
            ));
            Ok(())
        }
        Command::Serve {
            options,
            bind,
            max_requests,
        } => {
            let context = context_for(&options.service)?;
            let basis = basis_file(&options.basis)?;
            let (address, protocol) = options.common.endpoint(bind, false);
            let (me, peer) = options.common.keys()?;
            let end = deadline(options.common.timeout)?;
            let mut sock =
                Carrier::bind_with_suite(address, protocol, options.common.medium.suite())?;
            writeln!(io::stdout().lock(), "Listening on {}", sock.local_addr()?)?;
            io::stdout().flush()?;
            let mut connection = session::accept(&mut sock, &me, &peer, end)?;
            let (accepted, logical) = serve(
                &mut connection,
                &context,
                basis.as_deref(),
                end,
                max_requests as usize,
            )?;
            linger(&mut connection, end);
            print_json(&format!(
                "{{\"accepted\":{accepted},\"logical_bytes\":{logical},\"stats\":{}}}",
                stats_json(&connection)
            ));
            Ok(())
        }
        Command::Request {
            options,
            host,
            local_ip,
            mode,
            text,
            input,
            repeat,
            literal,
            compress,
        } => {
            if !matches!(mode, Mode::Direct) && repeat > 128 {
                return Err(invalid("repeat exceeds stream lifetime limit"));
            }
            if !matches!(mode, Mode::Shard) && (options.basis.is_some() || literal || compress) {
                return Err(invalid(
                    "basis, literal and compression options require Shard mode",
                ));
            }
            let context = context_for(&options.service)?;
            let basis = basis_file(&options.basis)?;
            let data = if let Some(text) = text {
                text.into_bytes()
            } else {
                read_regular(
                    &input.ok_or_else(|| invalid("input required"))?,
                    shard::MAX_OBJECT,
                    false,
                )?
            };
            if data.len() > shard::MAX_OBJECT
                || matches!(mode, Mode::Direct) && data.len() > DIRECT_MAX
            {
                return Err(invalid("request input exceeds mode limit"));
            }
            let (destination, protocol) = options.common.endpoint(host, true);
            let local = local_ip.unwrap_or_else(|| {
                if host.is_ipv6() {
                    Ipv6Addr::UNSPECIFIED.into()
                } else {
                    Ipv4Addr::UNSPECIFIED.into()
                }
            });
            if local.is_ipv6() != host.is_ipv6() || !super::usable_ip(local, true) {
                return Err(invalid("local address must match peer family"));
            }
            let (me, peer) = options.common.keys()?;
            let end = deadline(options.common.timeout)?;
            let mut sock = Carrier::bind_with_suite(
                SocketAddr::new(local, 0),
                protocol,
                options.common.medium.suite(),
            )?;
            let mut connection = session::connect(&mut sock, destination, &me, &peer, end)?;
            let mut verified = 0;
            let mut encoded = 0;
            for _ in 0..repeat {
                let (v, e) = request_batch(
                    &mut connection,
                    &context,
                    &[(mode, &data)],
                    basis.as_deref(),
                    end,
                    literal,
                    compress,
                )?;
                verified += v;
                encoded += e;
            }
            let close_confirmed = connection
                .close(0)
                .and_then(|()| drain(&mut connection, end))
                .is_ok();
            let mode_name = match mode {
                Mode::Direct => "direct",
                Mode::Stream => "stream",
                Mode::Shard => "shard",
            };
            print_json(&format!(
                "{{\"verified\":{verified},\"logical_bytes\":{},\"encoded_bytes\":{encoded},\"mode\":\"{mode_name}\",\"close_confirmed\":{close_confirmed},\"stats\":{}}}",
                data.len() * repeat as usize,
                stats_json(&connection)
            ));
            Ok(())
        }
    }
}
