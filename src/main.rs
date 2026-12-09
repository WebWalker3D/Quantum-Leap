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

use clap::{Args, Parser, Subcommand, ValueEnum};
use quantum_leap::{
    carrier::{Carrier, deadline},
    crypto,
    files::{read_regular, write_new},
    message::MAX_MESSAGE,
    transport,
};
use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Experimental mutually authenticated IPv4 file transfer"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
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
    Demo {
        #[command(flatten)]
        medium: Medium,
    },
    Send {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        host: Ipv4Addr,
        #[arg(long)]
        local_ip: Option<Ipv4Addr>,
        #[arg(long)]
        input: PathBuf,
    },
    Receive {
        #[command(flatten)]
        common: Common,
        #[arg(long, default_value = "127.0.0.1")]
        bind: Ipv4Addr,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Udp,
    RawIp,
}
#[derive(Args)]
struct Medium {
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
    #[arg(long, default_value_t = 600.0)]
    timeout: f64,
}

fn error(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl Medium {
    fn protocol(&self) -> io::Result<Option<u8>> {
        match (self.carrier, self.ip_protocol) {
            (Kind::Udp, None) => Ok(None),
            (Kind::RawIp, p @ Some(253 | 254)) => Ok(p),
            (Kind::Udp, Some(_)) => Err(error("--ip-protocol requires --carrier raw-ip")),
            _ => Err(error("--carrier raw-ip requires --ip-protocol 253 or 254")),
        }
    }
}

impl Common {
    fn endpoint(&self, addr: Ipv4Addr, sender: bool) -> io::Result<(SocketAddrV4, Option<u8>)> {
        let protocol = self.medium.protocol()?;
        let port = match (protocol, self.port) {
            (Some(_), None) => 0,
            (None, Some(p)) if !sender || p > 0 => p,
            (Some(_), Some(_)) => return Err(error("--port cannot be used with --carrier raw-ip")),
            _ => return Err(error("UDP requires --port, positive for a destination")),
        };
        Ok((SocketAddrV4::new(addr, port), protocol))
    }
    fn keys(&self) -> io::Result<(crypto::Identity, crypto::Pin)> {
        let seed = Zeroizing::new(read_regular(&self.identity, 32, true)?);
        Ok((
            crypto::identity(&seed)?,
            crypto::pin(&read_regular(&self.peer, 1952, false)?)?,
        ))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn demo(medium: Medium) -> io::Result<()> {
    let protocol = medium.protocol()?;
    let client = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let server = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let client_pin = crypto::pin(&crypto::public_key(&client))?;
    let server_pin = crypto::pin(&crypto::public_key(&server))?;
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let rx = Carrier::bind(local, protocol)?;
    let sender_ip = if protocol.is_some() {
        Ipv4Addr::new(127, 0, 0, 2)
    } else {
        Ipv4Addr::LOCALHOST
    };
    let tx = Carrier::bind(SocketAddrV4::new(sender_ip, 0), protocol)?;
    let dest = rx.local_addr()?;
    let end = deadline(10.)?;
    let mut message = vec![0; 4097];
    getrandom::fill(&mut message).map_err(|_| io::Error::other("OS entropy unavailable"))?;
    std::thread::scope(|scope| -> io::Result<()> {
        let listening = scope.spawn(|| {
            transport::receive(
                &rx,
                &server,
                &client_pin,
                |bytes| {
                    if bytes == message {
                        Ok(())
                    } else {
                        Err(error("loopback payload mismatch"))
                    }
                },
                end,
            )
        });
        let receipt = transport::send(&tx, dest, &client, &server_pin, &message, end)?;
        let received = listening
            .join()
            .map_err(|_| io::Error::other("receiver thread failed"))??;
        if received != receipt {
            return Err(error("receipt digest mismatch"));
        }
        let _ = writeln!(
            io::stdout().lock(),
            "Verified {} bytes over IPv4 loopback. SHA-256 {}",
            message.len(),
            hex(&receipt)
        );
        Ok(())
    })
}

fn run(command: Command) -> io::Result<()> {
    match command {
        Command::Keygen { private, public } => {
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
            let seed = Zeroizing::new(read_regular(&private, 32, true)?);
            write_new(
                &public,
                &crypto::public_key(&crypto::identity(&seed)?),
                0o644,
            )?;
        }
        Command::Demo { medium } => return demo(medium),
        Command::Send {
            common,
            host,
            local_ip,
            input,
        } => {
            let (dest, protocol) = common.endpoint(host, true)?;
            if protocol.is_none() && local_ip.is_some() {
                return Err(error("--local-ip requires raw-ip"));
            }
            let (me, peer) = common.keys()?;
            let data = read_regular(&input, MAX_MESSAGE, false)?;
            let socket = Carrier::bind(
                SocketAddrV4::new(local_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0),
                protocol,
            )?;
            let receipt =
                transport::send(&socket, dest, &me, &peer, &data, deadline(common.timeout)?)?;
            let _ = writeln!(
                io::stdout().lock(),
                "Received authenticated receipt. SHA-256 {}",
                hex(&receipt)
            );
        }
        Command::Receive {
            common,
            bind,
            output,
        } => {
            let (address, protocol) = common.endpoint(bind, false)?;
            if bind.is_unspecified() {
                return Err(error("receiver requires a concrete IPv4 bind address"));
            }
            let (me, peer) = common.keys()?;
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
            let socket = Carrier::bind(address, protocol)?;
            let end = deadline(common.timeout)?;
            let endpoint = match protocol {
                Some(p) => format!("{bind} (raw IPv4 protocol {p})"),
                None => socket.local_addr()?.to_string(),
            };
            writeln!(io::stdout().lock(), "Listening on {endpoint}")?;
            io::stdout().flush()?;
            let receipt = transport::receive(
                &socket,
                &me,
                &peer,
                |data| write_new(&output, data, 0o600),
                end,
            )?;
            let _ = writeln!(
                io::stdout().lock(),
                "Accepted message. SHA-256 {}",
                hex(&receipt)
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
            std::process::ExitCode::FAILURE
        }
    }
}
