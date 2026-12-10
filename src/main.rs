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

mod session_cli;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use quantum_leap::{
    carrier::{Carrier, deadline, usable_ip},
    crypto, file_transfer, file_v6, file_v7,
    files::{read_pin, read_regular, validate_output_path, write_new},
    message::MAX_MESSAGE,
    object, transport,
};
use std::{
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Experimental post-quantum communication, persistent streams and resumable file transfer"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// V6 persistent communication, streams and content-defined Shard modes.
    Session {
        #[command(subcommand)]
        command: session_cli::Command,
    },
    Keygen {
        #[arg(long)]
        private: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    ExportPublic {
        #[arg(long, visible_alias = "identity")]
        private: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    Fingerprint {
        #[arg(long)]
        public: PathBuf,
    },
    Demo {
        #[command(flatten)]
        medium: Medium,
        #[arg(long)]
        ipv6: bool,
        #[arg(long, default_value = crypto::DEFAULT_SERVICE, value_parser = service_label)]
        service: String,
    },
    Send {
        #[command(flatten)]
        args: Sender,
        #[arg(long, default_value = crypto::DEFAULT_SERVICE, value_parser = service_label)]
        service: String,
    },
    Receive {
        #[command(flatten)]
        args: Receiver,
        #[arg(long, default_value = crypto::DEFAULT_SERVICE, value_parser = service_label)]
        service: String,
    },
    SendObject {
        #[command(flatten)]
        args: Sender,
        #[arg(long)]
        basis: Option<PathBuf>,
        #[arg(long)]
        literal: bool,
        #[arg(long, value_parser = operation_id)]
        operation_id: Option<[u8; 16]>,
    },
    ReceiveObject {
        #[command(flatten)]
        args: Receiver,
        #[arg(long)]
        basis: Option<PathBuf>,
    },
    SendFile {
        #[command(flatten)]
        args: Sender,
        #[arg(long)]
        basis: Option<PathBuf>,
        #[arg(long)]
        literal: bool,
        #[arg(long, value_parser = operation_id)]
        operation_id: Option<[u8; 16]>,
        #[arg(long, value_parser = timeout_seconds)]
        transfer_timeout: Option<f64>,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u8).range(5..=7))]
        protocol: u8,
        /// Serve a progressive reader; permit explicit partial closure (QLF7 only).
        #[arg(long)]
        reader: bool,
    },
    ReceiveFile {
        #[command(flatten)]
        args: Receiver,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        basis: Option<PathBuf>,
        #[arg(long, default_value_t = file_transfer::DEFAULT_MAX_FILE_SIZE,
              value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        max_file_size: u64,
        #[arg(long, value_parser = timeout_seconds)]
        transfer_timeout: Option<f64>,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u8).range(5..=7))]
        protocol: u8,
    },
    /// Read authenticated QLF7 ranges without publishing the whole-object target.
    ReadFile(RangeReceiver),
}

#[derive(Args)]
struct RangeReceiver {
    #[command(flatten)]
    args: Receiver,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    offset: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(..=file_v7::MAX_READ as u64))]
    length: u64,
    #[arg(long)]
    range_output: Option<PathBuf>,
    /// Verify the complete object without publishing its reserved output path.
    #[arg(long)]
    complete: bool,
    #[arg(long, default_value_t = file_v7::DEFAULT_MAX_FILE_SIZE,
          value_parser = clap::value_parser!(u64).range(..=file_v7::MAX_FILE_SIZE))]
    max_file_size: u64,
    #[arg(long, value_parser = timeout_seconds)]
    transfer_timeout: Option<f64>,
}

#[derive(Args)]
struct Sender {
    #[command(flatten)]
    common: Common,
    #[arg(long)]
    host: IpAddr,
    #[arg(long)]
    local_ip: Option<IpAddr>,
    #[arg(long)]
    input: PathBuf,
}

#[derive(Args)]
struct Receiver {
    #[command(flatten)]
    common: Common,
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 2048, value_parser = clap::value_parser!(u16).range(1..=2048))]
    credit: u16,
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Udp,
    RawIp,
}
#[derive(Args)]
struct Medium {
    /// Exact QLP5 suite: 1 = ML-KEM, 2 = X25519 + ML-KEM. Never falls back.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=2))]
    suite: u8,
    #[arg(long, value_enum, default_value = "udp")]
    carrier: Kind,
    #[arg(long)]
    ip_protocol: Option<u8>,
}
#[derive(Args)]
struct Common {
    #[command(flatten)]
    medium: Medium,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    identity: PathBuf,
    #[arg(long)]
    peer: PathBuf,
    #[arg(long, default_value_t = 600.0, value_parser = timeout_seconds)]
    timeout: f64,
}

fn error(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

// Only command-line grammar and value constraints use clap's usage exit.
fn usage(message: &'static str) -> ! {
    Cli::command()
        .error(clap::error::ErrorKind::ValueValidation, message)
        .exit()
}

fn service_label(value: &str) -> io::Result<String> {
    if value == crypto::OBJECT_SERVICE
        || value == crypto::FILE_SERVICE
        || value == crypto::SESSION_SERVICE
    {
        return Err(error("reserved object, large-file or session service"));
    }
    crypto::service_id(value)?;
    Ok(value.to_owned())
}

fn timeout_seconds(value: &str) -> Result<f64, &'static str> {
    let seconds: f64 = value.parse().map_err(|_| "invalid timeout")?;
    if !(1e-9..=9_223_372_036.0).contains(&seconds) {
        return Err("timeout must be between 1 ns and 9223372036 seconds");
    }
    Ok(seconds)
}

fn operation_id(value: &str) -> Result<[u8; 16], &'static str> {
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("operation ID must be exactly 32 hexadecimal digits");
    }
    let mut id = [0; 16];
    for (i, out) in id.iter_mut().enumerate() {
        *out = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap();
    }
    Ok(id)
}

impl Medium {
    fn suite(&self) -> quantum_leap::wire::Suite {
        quantum_leap::wire::Suite::try_from(self.suite).expect("clap validated suite")
    }
    fn protocol(&self) -> Option<u8> {
        match (self.carrier, self.ip_protocol) {
            (Kind::Udp, None) => None,
            (Kind::RawIp, p @ Some(253 | 254)) => p,
            (Kind::Udp, Some(_)) => usage("--ip-protocol requires --carrier raw-ip"),
            _ => usage("--carrier raw-ip requires --ip-protocol 253 or 254"),
        }
    }
}

impl Common {
    fn endpoint(&self, addr: IpAddr, sender: bool) -> (SocketAddr, Option<u8>) {
        if !usable_ip(addr, false) {
            usage("expected a usable IP address");
        }
        let protocol = self.medium.protocol();
        let port = match (protocol, self.port) {
            (Some(_), None) => 0,
            (None, Some(p)) if !sender || p > 0 => p,
            (Some(_), Some(_)) => usage("--port cannot be used with --carrier raw-ip"),
            _ => usage("UDP requires --port, positive for a destination"),
        };
        (SocketAddr::new(addr, port), protocol)
    }
    fn keys(&self) -> io::Result<(crypto::Identity, crypto::Pin)> {
        let seed = Zeroizing::new(read_regular(&self.identity, 32, true)?);
        let me = crypto::identity(&seed)?;
        let peer = crypto::pin(&read_pin(&self.peer, 1952)?)?;
        crypto::distinct(&me, &peer)?;
        Ok((me, peer))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn demo(medium: Medium, service: &str, ipv6: bool) -> io::Result<()> {
    let protocol = medium.protocol();
    let client = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let server = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let client_pin = crypto::pin(&crypto::public_key(&client))?;
    let server_pin = crypto::pin(&crypto::public_key(&server))?;
    let local = if ipv6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let mut rx = Carrier::bind_with_suite(SocketAddr::new(local, 0), protocol, medium.suite())?;
    let sender_ip = if protocol.is_some() && !ipv6 {
        Ipv4Addr::new(127, 0, 0, 2).into()
    } else {
        local
    };
    let mut tx = Carrier::bind_with_suite(SocketAddr::new(sender_ip, 0), protocol, medium.suite())?;
    let dest = rx.local_addr()?;
    let end = deadline(10.)?;
    let mut message = vec![0; 4097];
    getrandom::fill(&mut message).map_err(io::Error::other)?;
    std::thread::scope(|scope| -> io::Result<()> {
        let listening = scope.spawn(|| {
            transport::receive_for_service(
                &mut rx,
                &server,
                &client_pin,
                |bytes| {
                    if bytes == message {
                        Ok(())
                    } else {
                        Err(error("loopback payload mismatch"))
                    }
                },
                service,
                end,
            )
        });
        let receipt = transport::send_for_service(
            &mut tx,
            dest,
            &client,
            &server_pin,
            &message,
            service,
            end,
        )?;
        let received = listening
            .join()
            .map_err(|_| io::Error::other("receiver thread failed"))??;
        if received != receipt {
            return Err(error("receipt digest mismatch"));
        }
        let _ = writeln!(
            io::stdout().lock(),
            "Verified {} bytes over {} loopback. SHA-256 {}",
            message.len(),
            if ipv6 { "IPv6" } else { "IPv4" },
            hex(&receipt)
        );
        Ok(())
    })
}

enum SendMode {
    Message(String),
    Object {
        basis: Option<PathBuf>,
        literal: bool,
        id: [u8; 16],
    },
}

fn snapshot(basis: &Option<PathBuf>) -> io::Result<Option<Vec<u8>>> {
    basis
        .as_ref()
        .map(|path| read_regular(path, object::MAX_OBJECT, false))
        .transpose()
}

fn send_file(args: Sender, mode: SendMode) -> io::Result<()> {
    let (dest, protocol) = args.common.endpoint(args.host, true);
    let local = if let Some(ip) = args.local_ip {
        if protocol.is_none() {
            usage("--local-ip requires raw-ip");
        }
        if ip.is_ipv6() != dest.is_ipv6() || !usable_ip(ip, true) {
            usage("expected a usable local IP in the destination family");
        }
        ip
    } else if dest.is_ipv6() {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let (me, peer) = args.common.keys()?;
    let maximum = match mode {
        SendMode::Message(_) => MAX_MESSAGE,
        SendMode::Object { .. } => object::MAX_OBJECT,
    };
    let data = read_regular(&args.input, maximum, false)?;
    let mut socket = Carrier::bind_with_suite(
        SocketAddr::new(local, 0),
        protocol,
        args.common.medium.suite(),
    )?;
    match mode {
        SendMode::Message(service) => {
            let receipt = transport::send_for_service(
                &mut socket,
                dest,
                &me,
                &peer,
                &data,
                &service,
                deadline(args.common.timeout)?,
            )?;
            let _ = writeln!(
                io::stdout().lock(),
                "Received authenticated receipt. SHA-256 {}",
                hex(&receipt)
            );
        }
        SendMode::Object { basis, literal, id } => {
            let basis = snapshot(&basis)?;
            let receipt = object::send_object_with_receipt(
                &mut socket,
                dest,
                &me,
                &peer,
                &data,
                object::ObjectOptions {
                    basis: basis.as_deref(),
                    literal_only: literal,
                    operation_id: id,
                },
                deadline(args.common.timeout)?,
            )?;
            let _ = writeln!(
                io::stdout().lock(),
                "Received authenticated receipt. Operation ID {}. Logical bytes {}. Encoded bytes {}. SHA-256 {}",
                hex(&receipt.operation_id),
                data.len(),
                receipt.encoded_size,
                hex(&receipt.digest)
            );
        }
    }
    Ok(())
}

enum ReceiveMode {
    Message(String),
    Object(Option<PathBuf>),
}

fn receive_file(args: Receiver, mode: ReceiveMode) -> io::Result<()> {
    let (address, protocol) = args.common.endpoint(args.bind, false);
    let (me, peer) = args.common.keys()?;
    crypto::distinct(&me, &peer)?;
    let output = args.output;
    quantum_leap::files::preflight_output(&output)?;
    match fs::symlink_metadata(&output) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output exists",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let basis = match &mode {
        ReceiveMode::Object(path) => snapshot(path)?,
        _ => None,
    };
    let mut socket = Carrier::bind_with_suite(address, protocol, args.common.medium.suite())?;
    let end = deadline(args.common.timeout)?;
    let version = if address.is_ipv6() { "IPv6" } else { "IPv4" };
    let endpoint = match protocol {
        Some(p) => format!("{} (raw {version} protocol {p})", args.bind),
        None => socket.local_addr()?.to_string(),
    };
    writeln!(io::stdout().lock(), "Listening on {endpoint}")?;
    io::stdout().flush()?;
    let publish = |data: &[u8]| {
        write_new(&output, data, 0o600).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    e.kind(),
                    format!("output publication conflict: {}: {e}", output.display()),
                )
            } else {
                e
            }
        })
    };
    let credit = usize::from(args.credit);
    match mode {
        ReceiveMode::Message(service) => {
            let digest = transport::receive_for_service_with_credit(
                &mut socket,
                &me,
                &peer,
                publish,
                &service,
                credit,
                end,
            )?;
            let _ = writeln!(
                io::stdout().lock(),
                "Accepted message. SHA-256 {}",
                hex(&digest)
            );
        }
        ReceiveMode::Object(_) => {
            let mut details = None;
            let digest = object::receive_object(
                &mut socket,
                &me,
                &peer,
                basis.as_deref(),
                |obj| {
                    publish(&obj.data)?;
                    details = Some((obj.operation_id, obj.data.len(), obj.encoded_size));
                    Ok(())
                },
                credit,
                end,
            )?;
            let (id, length, encoded) =
                details.ok_or_else(|| error("missing publication metadata"))?;
            let _ = writeln!(
                io::stdout().lock(),
                "Accepted object. Operation ID {}. Logical bytes {}. Encoded bytes {}. SHA-256 {}",
                hex(&id),
                length,
                encoded,
                hex(&digest)
            );
        }
    }
    Ok(())
}

fn send_large_file(
    args: Sender,
    basis: Option<PathBuf>,
    literal: bool,
    operation_id: Option<[u8; 16]>,
    transfer_timeout: Option<f64>,
    file_profile: u8,
    reader: bool,
) -> io::Result<()> {
    if reader && file_profile != 7 {
        return Err(error("--reader requires --protocol 7"));
    }
    let (dest, protocol) = args.common.endpoint(args.host, true);
    let local = if let Some(ip) = args.local_ip {
        if protocol.is_none() {
            usage("--local-ip requires raw-ip");
        }
        if ip.is_ipv6() != dest.is_ipv6() || !usable_ip(ip, true) {
            usage("expected a usable local IP in the destination family");
        }
        ip
    } else if dest.is_ipv6() {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let (me, peer) = args.common.keys()?;
    if file_profile == 7 {
        let mut prepared = file_v7::prepare_source(
            &args.input,
            &me,
            &peer,
            file_v7::SendOptions {
                basis: basis.as_deref(),
                operation_id,
                literal_only: literal,
                timeout: Duration::from_secs_f64(args.common.timeout),
                transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
            },
        )?;
        let mut socket = Carrier::bind_with_suite(
            SocketAddr::new(local, 0),
            protocol,
            args.common.medium.suite(),
        )?;
        if reader {
            match file_v7::serve_reader_on(&mut socket, dest, &me, &peer, &mut prepared)? {
                file_v7::ServeOutcome::Complete(receipt) => {
                    report_v7_receipt("Received authenticated file receipt", &receipt)
                }
                file_v7::ServeOutcome::Partial {
                    operation_id,
                    verified_blocks,
                    verified_prefix,
                } => {
                    writeln!(
                        io::stdout().lock(),
                        "Reader closed without publication. Operation ID {}. Profile QLF7. Verified shards {}. Durable prefix {}",
                        hex(&operation_id),
                        verified_blocks,
                        verified_prefix
                    )?;
                }
            }
        } else {
            let receipt = file_v7::send_file_on(&mut socket, dest, &me, &peer, &mut prepared)?;
            report_v7_receipt("Received authenticated file receipt", &receipt);
        }
        return Ok(());
    }
    if file_profile == 6 {
        if basis.is_some() {
            return Err(error(
                "QLF6 does not accept an external basis; use --protocol 5 for explicit basis reuse",
            ));
        }
        let mut prepared = file_v6::prepare_source(
            &args.input,
            &me,
            &peer,
            file_v6::SendOptions {
                basis: None,
                operation_id,
                literal_only: literal,
                timeout: Duration::from_secs_f64(args.common.timeout),
                transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
            },
        )?;
        let mut socket = Carrier::bind_with_suite(
            SocketAddr::new(local, 0),
            protocol,
            args.common.medium.suite(),
        )?;
        let receipt = file_v6::send_file_on(&mut socket, dest, &me, &peer, &mut prepared)?;
        report_v6_receipt("Received authenticated file receipt", &receipt);
        return Ok(());
    }
    let mut prepared = file_transfer::prepare_source(
        &args.input,
        &me,
        &peer,
        file_transfer::SendOptions {
            basis: basis.as_deref(),
            operation_id,
            literal_only: literal,
            timeout: Duration::from_secs_f64(args.common.timeout),
            transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
        },
    )?;
    let mut socket = Carrier::bind_with_suite(
        SocketAddr::new(local, 0),
        protocol,
        args.common.medium.suite(),
    )?;
    let receipt = file_transfer::send_file_on(&mut socket, dest, &me, &peer, &mut prepared)?;
    let _ = writeln!(
        io::stdout().lock(),
        "Received authenticated file receipt. Operation ID {}. Logical bytes {}. Durable bytes {}. Resumed from {}. Encoded bytes {}. SHA-256 {}",
        hex(&receipt.operation_id),
        receipt.size,
        receipt.size,
        receipt.resumed_from,
        receipt.encoded_size,
        hex(&receipt.digest)
    );
    Ok(())
}

fn receive_large_file(
    args: Receiver,
    state_dir: PathBuf,
    basis: Option<PathBuf>,
    max_file_size: u64,
    transfer_timeout: Option<f64>,
    file_profile: u8,
) -> io::Result<()> {
    let (address, protocol) = args.common.endpoint(args.bind, false);
    let (me, peer) = args.common.keys()?;
    if file_profile == 7 {
        if args.credit != 2048 {
            return Err(error("QLF7 uses fixed QLS6 credits"));
        }
        let mut store = file_v7::Store::open(
            &args.output,
            &state_dir,
            &me,
            &peer,
            file_v7::StoreOptions {
                basis: basis.as_deref(),
                max_file_size,
                timeout: Duration::from_secs_f64(args.common.timeout),
                transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
            },
        )?;
        let mut socket = Carrier::bind_with_suite(address, protocol, args.common.medium.suite())?;
        writeln!(io::stdout().lock(), "Listening on {}", socket.local_addr()?)?;
        io::stdout().flush()?;
        let receipt = file_v7::receive_file_on(&mut socket, &me, &peer, &mut store, args.credit)?;
        report_v7_receipt("Accepted file", &receipt);
        return Ok(());
    }
    if file_profile == 6 {
        if basis.is_some() || args.credit != 2048 {
            return Err(error(
                "QLF6 uses fixed QLS6 credits and no external basis; --basis and custom --credit require --protocol 5",
            ));
        }
        let mut store = file_v6::Store::open(
            &args.output,
            &state_dir,
            &me,
            &peer,
            file_v6::StoreOptions {
                basis: None,
                max_file_size,
                timeout: Duration::from_secs_f64(args.common.timeout),
                transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
            },
        )?;
        let mut socket = Carrier::bind_with_suite(address, protocol, args.common.medium.suite())?;
        let version = if address.is_ipv6() { "IPv6" } else { "IPv4" };
        let endpoint = match protocol {
            Some(p) => format!("{} (raw {version} protocol {p})", args.bind),
            None => socket.local_addr()?.to_string(),
        };
        writeln!(io::stdout().lock(), "Listening on {endpoint}")?;
        io::stdout().flush()?;
        let receipt = file_v6::receive_file_on(&mut socket, &me, &peer, &mut store, args.credit)?;
        report_v6_receipt("Accepted file", &receipt);
        return Ok(());
    }
    let mut store = file_transfer::Store::open(
        &args.output,
        &state_dir,
        &me,
        &peer,
        file_transfer::StoreOptions {
            basis: basis.as_deref(),
            max_file_size,
            timeout: Duration::from_secs_f64(args.common.timeout),
            transfer_timeout: transfer_timeout.map(Duration::from_secs_f64),
        },
    )?;
    let mut socket = Carrier::bind_with_suite(address, protocol, args.common.medium.suite())?;
    let version = if address.is_ipv6() { "IPv6" } else { "IPv4" };
    let endpoint = match protocol {
        Some(p) => format!("{} (raw {version} protocol {p})", args.bind),
        None => socket.local_addr()?.to_string(),
    };
    writeln!(io::stdout().lock(), "Listening on {endpoint}")?;
    io::stdout().flush()?;
    let receipt = file_transfer::receive_file_on(&mut socket, &me, &peer, &mut store, args.credit)?;
    let _ = writeln!(
        io::stdout().lock(),
        "Accepted file. Operation ID {}. Logical bytes {}. Durable bytes {}. Resumed from {}. Encoded bytes {}. SHA-256 {}",
        hex(&receipt.operation_id),
        receipt.size,
        receipt.size,
        receipt.resumed_from,
        receipt.encoded_size,
        hex(&receipt.digest)
    );
    Ok(())
}

fn report_v7_receipt(status: &str, receipt: &file_v7::FileReceipt) {
    let _ = writeln!(
        io::stdout().lock(),
        "{status}. Operation ID {}. Logical bytes {}. Durable bytes {}. Resumed from {}. Encoded bytes {}. SHA-256 {}. Profile QLF7. Merkle {}. Verified shards {}. Reused verified bytes {}",
        hex(&receipt.operation_id),
        receipt.size,
        receipt.offset,
        receipt.resumed_from,
        receipt.encoded_size,
        hex(&receipt.digest),
        hex(&receipt.merkle_root),
        receipt.verified_shards,
        receipt.resumed_bytes
    );
}

fn read_range_file(options: RangeReceiver) -> io::Result<()> {
    use sha2::{Digest, Sha256};
    let args = options.args;
    if args.credit != 2048 {
        return Err(error("QLF7 uses fixed QLS6 credits"));
    }
    if let Some(range_output) = &options.range_output {
        validate_output_path(range_output)?;
        let parent = |path: &std::path::Path| {
            fs::canonicalize(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(std::path::Path::new(".")),
            )
        };
        if range_output.file_name() == args.output.file_name()
            && parent(range_output)? == parent(&args.output)?
        {
            return Err(error(
                "range output must differ from the reserved whole-object output",
            ));
        }
    }
    let (address, protocol) = args.common.endpoint(args.bind, false);
    let (me, peer) = args.common.keys()?;
    let mut store = file_v7::Store::open(
        &args.output,
        &options.state_dir,
        &me,
        &peer,
        file_v7::StoreOptions {
            basis: None,
            max_file_size: options.max_file_size,
            timeout: Duration::from_secs_f64(args.common.timeout),
            transfer_timeout: options.transfer_timeout.map(Duration::from_secs_f64),
        },
    )?;
    let mut socket = Carrier::bind_with_suite(address, protocol, args.common.medium.suite())?;
    writeln!(io::stdout().lock(), "Listening on {}", socket.local_addr()?)?;
    io::stdout().flush()?;
    let mut reader = file_v7::VerifiedReader::accept(&mut socket, &me, &peer, &mut store)?;
    let bytes = reader.read_at(options.offset, options.length as usize)?;
    if options.complete {
        reader.complete()?;
    }
    reader.close()?;
    if let Some(path) = &options.range_output {
        write_new(path, &bytes, 0o600)?;
    }
    writeln!(
        io::stdout().lock(),
        "Read offset {}. Read bytes {}. Range SHA-256 {}. Profile QLF7. Complete {}.",
        options.offset,
        bytes.len(),
        hex(&Sha256::digest(&bytes)),
        if options.complete { "yes" } else { "no" }
    )?;
    Ok(())
}

fn report_v6_receipt(status: &str, receipt: &file_v6::FileReceipt) {
    let _ = writeln!(
        io::stdout().lock(),
        "{status}. Operation ID {}. Logical bytes {}. Durable bytes {}. Resumed from {}. Encoded bytes {}. SHA-256 {}. Profile QLF6. Merkle {}. Verified shards {}. Reassigned shards {}. Recovered lanes {}. Reused verified bytes {}",
        hex(&receipt.operation_id),
        receipt.size,
        receipt.size,
        receipt.resumed_from,
        receipt.encoded_size,
        hex(&receipt.digest),
        hex(&receipt.merkle_root),
        receipt.verified_shards,
        receipt.reassigned_shards,
        receipt.recovered_lanes,
        receipt.resumed_bytes
    );
}

fn run(command: Command) -> io::Result<()> {
    match command {
        Command::Session { command } => return session_cli::run(command),
        Command::Keygen { private, public } => {
            validate_output_path(&private)?;
            validate_output_path(&public)?;
            let seed = crypto::generate_seed()?;
            let bytes = crypto::public_key(&crypto::identity(seed.as_ref())?);
            write_new(&private, seed.as_ref(), 0o600)?;
            if let Err(e) = write_new(&public, &bytes, 0o644) {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "private seed published to {} but public pin publication failed: {e}. Recover with export-public --private <seed> --public <new-pin>",
                        private.display()
                    ),
                ));
            }
        }
        Command::ExportPublic { private, public } => {
            validate_output_path(&public)?;
            let seed = Zeroizing::new(read_regular(&private, 32, true)?);
            write_new(
                &public,
                &crypto::public_key(&crypto::identity(&seed)?),
                0o644,
            )?;
        }
        Command::Fingerprint { public } => {
            use sha2::{Digest, Sha256};
            let bytes = read_pin(&public, 1952)?;
            crypto::pin(&bytes)?;
            let _ = writeln!(
                io::stdout().lock(),
                "SHA-256 {}",
                hex(&Sha256::digest(bytes))
            );
        }
        Command::Demo {
            medium,
            service,
            ipv6,
        } => return demo(medium, &service, ipv6),
        Command::Send { args, service } => return send_file(args, SendMode::Message(service)),
        Command::Receive { args, service } => {
            return receive_file(args, ReceiveMode::Message(service));
        }
        Command::ReceiveObject { args, basis } => {
            return receive_file(args, ReceiveMode::Object(basis));
        }
        Command::SendObject {
            args,
            basis,
            literal,
            operation_id,
        } => {
            let id = match operation_id {
                Some(id) => id,
                None => {
                    let mut id = [0; 16];
                    getrandom::fill(&mut id).map_err(io::Error::other)?;
                    id
                }
            };
            let result = send_file(args, SendMode::Object { basis, literal, id });
            if result.is_err() {
                let _ = writeln!(io::stderr().lock(), "Operation ID {}", hex(&id));
            }
            return result;
        }
        Command::SendFile {
            args,
            basis,
            literal,
            operation_id,
            transfer_timeout,
            protocol,
            reader,
        } => {
            return send_large_file(
                args,
                basis,
                literal,
                operation_id,
                transfer_timeout,
                protocol,
                reader,
            );
        }
        Command::ReadFile(args) => return read_range_file(args),
        Command::ReceiveFile {
            args,
            state_dir,
            basis,
            max_file_size,
            transfer_timeout,
            protocol,
        } => {
            return receive_large_file(
                args,
                state_dir,
                basis,
                max_file_size,
                transfer_timeout,
                protocol,
            );
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr().lock(), "quantum-leap: {e}");
            if e.get_ref()
                .and_then(|e| e.downcast_ref::<transport::SendError>())
                .is_some_and(|e| e.outcome == transport::SendOutcome::Unconfirmed)
                || e.get_ref()
                    .and_then(|e| e.downcast_ref::<file_transfer::FileTransferError>())
                    .is_some_and(|e| e.outcome == transport::SendOutcome::Unconfirmed)
            {
                std::process::ExitCode::from(3)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}
