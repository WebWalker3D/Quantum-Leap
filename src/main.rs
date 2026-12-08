#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand, ValueEnum};
use quantum_leap::{
    carrier::{Carrier, deadline},
    crypto,
    message::MAX_MESSAGE,
    transport,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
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
    #[arg(long, default_value_t = 60.0)]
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
        let seed = Zeroizing::new(read_limit(&self.identity, 32)?);
        Ok((
            crypto::identity(&seed)?,
            crypto::pin(&read_limit(&self.peer, 1952)?)?,
        ))
    }
}

fn read_limit(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(error("file exceeds size limit"));
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8], _mode: u32) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(_mode);
    }
    let mut file = options.open(path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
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
    let tx = Carrier::bind(local, protocol)?;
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
        println!(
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
                let _ = fs::remove_file(&private);
                return Err(e);
            }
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
            let data = read_limit(&input, MAX_MESSAGE)?;
            let socket = Carrier::bind(
                SocketAddrV4::new(local_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0),
                protocol,
            )?;
            let receipt =
                transport::send(&socket, dest, &me, &peer, &data, deadline(common.timeout)?)?;
            println!("Received authenticated receipt. SHA-256 {}", hex(&receipt));
        }
        Command::Receive {
            common,
            bind,
            output,
        } => {
            let (address, protocol) = common.endpoint(bind, false)?;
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
            println!("Listening on {endpoint}");
            io::stdout().flush()?;
            let receipt = transport::receive(
                &socket,
                &me,
                &peer,
                |data| write_new(&output, data, 0o600),
                end,
            )?;
            println!("Accepted message. SHA-256 {}", hex(&receipt));
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("quantum-leap: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
