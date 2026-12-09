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

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use quantum_leap::{
    carrier::{Carrier, deadline},
    crypto,
    files::{read_pin, read_regular, validate_output_path, write_new},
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
        #[arg(long, default_value = crypto::DEFAULT_SERVICE, value_parser = service_label)]
        service: String,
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
    #[arg(long, default_value_t = 600.0, value_parser = timeout_seconds)]
    timeout: f64,
    #[arg(long, default_value = crypto::DEFAULT_SERVICE, value_parser = service_label)]
    service: String,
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

fn check_ip(address: Ipv4Addr, allow_unspecified: bool) {
    if !(1..224).contains(&address.octets()[0]) && !(allow_unspecified && address.is_unspecified())
    {
        usage("expected a usable IPv4 address");
    }
}

impl Medium {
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
    fn endpoint(&self, addr: Ipv4Addr, sender: bool) -> (SocketAddrV4, Option<u8>) {
        check_ip(addr, false);
        let protocol = self.medium.protocol();
        let port = match (protocol, self.port) {
            (Some(_), None) => 0,
            (None, Some(p)) if !sender || p > 0 => p,
            (Some(_), Some(_)) => usage("--port cannot be used with --carrier raw-ip"),
            _ => usage("UDP requires --port, positive for a destination"),
        };
        (SocketAddrV4::new(addr, port), protocol)
    }
    fn keys(&self) -> io::Result<(crypto::Identity, crypto::Pin)> {
        let seed = Zeroizing::new(read_regular(&self.identity, 32, true)?);
        Ok((
            crypto::identity(&seed)?,
            crypto::pin(&read_pin(&self.peer, 1952)?)?,
        ))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn demo(medium: Medium, service: &str) -> io::Result<()> {
    let protocol = medium.protocol();
    let client = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let server = crypto::identity(crypto::generate_seed()?.as_ref())?;
    let client_pin = crypto::pin(&crypto::public_key(&client))?;
    let server_pin = crypto::pin(&crypto::public_key(&server))?;
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let mut rx = Carrier::bind(local, protocol)?;
    let sender_ip = if protocol.is_some() {
        Ipv4Addr::new(127, 0, 0, 2)
    } else {
        Ipv4Addr::LOCALHOST
    };
    let mut tx = Carrier::bind(SocketAddrV4::new(sender_ip, 0), protocol)?;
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
        Command::Demo { medium, service } => return demo(medium, &service),
        Command::Send {
            common,
            host,
            local_ip,
            input,
        } => {
            let (dest, protocol) = common.endpoint(host, true);
            if let Some(local) = local_ip {
                if protocol.is_none() {
                    usage("--local-ip requires raw-ip");
                }
                check_ip(local, true);
            }
            let (me, peer) = common.keys()?;
            let data = read_regular(&input, MAX_MESSAGE, false)?;
            let mut socket = Carrier::bind(
                SocketAddrV4::new(local_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0),
                protocol,
            )?;
            let receipt = transport::send_for_service(
                &mut socket,
                dest,
                &me,
                &peer,
                &data,
                &common.service,
                deadline(common.timeout)?,
            )?;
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
            let (address, protocol) = common.endpoint(bind, false);
            let (me, peer) = common.keys()?;
            validate_output_path(&output)?;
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
            let mut socket = Carrier::bind(address, protocol)?;
            let end = deadline(common.timeout)?;
            let endpoint = match protocol {
                Some(p) => format!("{bind} (raw IPv4 protocol {p})"),
                None => socket.local_addr()?.to_string(),
            };
            writeln!(io::stdout().lock(), "Listening on {endpoint}")?;
            io::stdout().flush()?;
            let receipt = transport::receive_for_service(
                &mut socket,
                &me,
                &peer,
                |data| {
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
                },
                &common.service,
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
            if e.get_ref()
                .and_then(|e| e.downcast_ref::<transport::SendError>())
                .is_some_and(|e| e.outcome == transport::SendOutcome::Unconfirmed)
            {
                std::process::ExitCode::from(3)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}
