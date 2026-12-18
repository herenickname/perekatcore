#[cfg(any(target_os = "linux", test))]
mod arq;
mod binding;
#[cfg(any(test, target_os = "linux"))]
mod bittorrent;
#[cfg(any(test, target_os = "linux"))]
mod compact;
mod config;
#[cfg(target_os = "linux")]
mod dashboard;
#[cfg(any(target_os = "linux", test))]
mod destination_mtu;
mod diagnostics;
#[cfg(any(target_os = "linux", test))]
mod ecmp;
#[cfg(any(target_os = "linux", test))]
mod edge6;
#[cfg(any(target_os = "linux", test))]
mod fec;
#[cfg(any(target_os = "linux", test))]
mod fec_budget;
#[cfg(any(target_os = "linux", test))]
mod fec_gate;
#[cfg(any(target_os = "linux", test))]
mod fq;
#[cfg(target_os = "linux")]
mod gateway_repair;
#[cfg(any(target_os = "linux", test))]
mod health_send;
#[cfg(any(target_os = "linux", test))]
mod hedge;
#[cfg(any(test, target_os = "linux"))]
mod migration;
mod packet;
#[cfg(any(target_os = "linux", test))]
mod pressure;
#[cfg(any(target_os = "linux", test))]
mod probe_repair;
#[cfg(target_os = "linux")]
mod proxy;
mod qos;
#[cfg(target_os = "linux")]
mod quic_path;
#[cfg(any(target_os = "linux", test))]
mod quic_ecmp;
#[cfg(target_os = "linux")]
mod quic_queue;
#[cfg(target_os = "linux")]
mod quic_sni;
#[cfg(target_os = "linux")]
mod reachability;
mod receipt;
mod routing;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(any(test, target_os = "linux"))]
mod scheduler;
mod setup;
#[cfg(target_os = "linux")]
mod split_tcp;
#[cfg(target_os = "linux")]
mod split_tcp_nft;
#[cfg(target_os = "linux")]
mod stats_writer;
mod status;
#[cfg(any(target_os = "linux", test))]
mod stream_cc;
#[cfg(any(target_os = "linux", test))]
mod stream_wire;
#[cfg(target_os = "linux")]
mod tls_path;

use config::Config;
use perekat_secure_link::Identity;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read_private_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() != 32 {
        return Err(
            "expected a private 32-byte regular key file with owner-only permissions".into(),
        );
    }
    let mut key = Zeroizing::new([0u8; 32]);
    f.read_exact(key.as_mut_slice())?;
    Ok(key)
}

fn identity(path: &Path) -> Result<Identity> {
    Ok(Identity::from_secret(*read_private_key(path)?)?)
}

fn keygen(path: &Path) -> Result<()> {
    let id = Identity::generate()?;
    let secret = Zeroizing::new(id.secret_bytes());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(e) = file
        .write_all(secret.as_slice())
        .and_then(|_| file.sync_all())
    {
        if let (Ok(owned), Ok(named)) = (file.metadata(), fs::symlink_metadata(path)) {
            if owned.dev() == named.dev() && owned.ino() == named.ino() {
                let _ = fs::remove_file(path);
            }
        }
        return Err(e.into());
    }
    println!("{}", hex::encode(id.public_key()));
    Ok(())
}

fn validate_runtime(config: &mut Config) -> Result<Identity> {
    #[cfg(target_os = "linux")]
    config.resolve_path_interfaces()?;
    for dns in config
        .dns
        .iter()
        .chain(config.routing.iter().filter_map(|r| r.direct_dns.as_ref()))
    {
        dns.check_upstream()?;
    }
    let own = config.local_identity()?;
    check_profile(config, &own)?;
    if let Some(b) = &config.failover {
        let (backup, _) = b.credentials(config, &own)?;
        config.swap_profile();
        let checked = check_profile(config, &backup);
        config.swap_profile();
        checked?;
    }
    Ok(own)
}

fn check_profile(config: &Config, own: &Identity) -> Result<()> {
    #[cfg(target_os = "linux")]
    for path in &config.paths {
        match path.transport {
            config::Transport::Tls => {
                let settings = tls_path::settings(path, config.role, config.overhead())?;
                if let Some(id) = config.embedded_tls() {
                    settings.validate_with_identity(id)?;
                } else {
                    settings.validate()?;
                }
            }
            config::Transport::Quic => {
                quic_path::validate(path, config.role, config.embedded_tls())?
            }
            _ => {}
        }
    }
    for path in config
        .paths
        .iter()
        .filter(|p| p.transport == config::Transport::Gre)
    {
        config.gre_secret(path, own)?;
    }
    Ok(())
}

fn command() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice() == ["--help"] || args.as_slice() == ["-h"] {
        println!("perekatd --config FILE\n{}\n{}\nperekatd keygen --out FILE\nperekatd public-key --private FILE\nperekatd check-config --config FILE\nperekatd reload --config FILE\nperekatd run --config FILE\n{}", setup::USAGE, status::USAGE,diagnostics::USAGE);
        return Ok(());
    }
    if args.as_slice() == ["--version"] {
        println!("perekatd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "init") {
        return setup::init(&args[1..]);
    }
    if args.first().is_some_and(|s| s == "health") {
        return status::health(&args[1..]);
    }
    if args.first().is_some_and(|s| s == "explain") {
        return diagnostics::command(&args[1..]);
    }
    let (cmd, flag, path) = match args.as_slice() {
        [flag, path] if flag == "--config" => ("run", flag.as_str(), path),
        [cmd, flag, path] => (cmd.as_str(), flag.as_str(), path),
        _ => return Err("use perekatd --help for available commands".into()),
    };
    match (cmd, flag) {
        ("install", "--config") => setup::install(Path::new(path)),
        ("status", "--config") => status::show(Path::new(path)),
        ("keygen", "--out") => keygen(Path::new(path)),
        ("public-key", "--private") => {
            println!("{}", hex::encode(identity(Path::new(path))?.public_key()));
            Ok(())
        }
        ("check-config", "--config") => {
            let mut config = Config::load(Path::new(path))?;
            validate_runtime(&mut config)?;
            println!("configuration valid");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        ("reload", "--config") => runtime::reload::request(Path::new(path)),
        ("run", "--config") => {
            let cfg = Config::load(Path::new(path))?;
            let own = cfg.local_identity()?;
            #[cfg(target_os = "linux")]
            {
                runtime::run(cfg, own)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "the tunnel runtime requires Linux",
                )
                .into())
            }
        }
        _ => Err("unknown command or argument".into()),
    }
}

fn main() {
    if let Err(e) = command() {
        eprintln!("perekatd: {e}");
        std::process::exit(1)
    }
}
