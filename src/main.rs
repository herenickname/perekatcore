#[cfg(any(target_os = "linux", test))]
mod arq;
mod binding;
#[cfg(any(test, target_os = "linux"))]
mod compact;
mod config;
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
#[cfg(any(target_os = "linux", test))]
mod health_send;
#[cfg(any(test, target_os = "linux"))]
mod migration;
mod packet;
#[cfg(any(target_os = "linux", test))]
mod pressure;
#[cfg(any(target_os = "linux", test))]
mod probe_repair;
mod receipt;
mod routing;
mod setup;
#[cfg(target_os = "linux")]
mod proxy;
#[cfg(target_os = "linux")]
mod quic_queue;
#[cfg(target_os = "linux")]
mod quic_sni;
#[cfg(any(test, target_os = "linux"))]
mod scheduler;
#[cfg(any(target_os = "linux", test))]
mod stream_cc;
#[cfg(any(target_os = "linux", test))]
mod stream_wire;
#[cfg(target_os = "linux")]
mod quic_path;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(target_os = "linux")]
mod split_tcp;
#[cfg(target_os = "linux")]
mod split_tcp_nft;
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

fn gre_key(path: &Path, identity: &Identity) -> Result<Zeroizing<[u8; 32]>> {
    let key = read_private_key(path)?;
    if *key == [0; 32] || *key == *Zeroizing::new(identity.secret_bytes()) {
        return Err("expected a distinct random GRE key".into());
    }
    Ok(key)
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

fn command() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice() == ["--help"] || args.as_slice() == ["-h"] {
        println!("{}\nperekatd keygen --out FILE\nperekatd public-key --private FILE\nperekatd check-config --config FILE\nperekatd run --config FILE", setup::USAGE);
        return Ok(());
    }
    if args.as_slice() == ["--version"] {
        println!("perekatd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "init") {
        return setup::init(&args[1..]);
    }
    let [cmd, flag, path] = args.as_slice() else {
        return Err("use perekatd --help for available commands".into());
    };
    match (cmd.as_str(), flag.as_str()) {
        ("install", "--config") => setup::install(Path::new(path)),
        ("status", "--config") => setup::status(Path::new(path)),
        ("keygen", "--out") => keygen(Path::new(path)),
        ("public-key", "--private") => {
            println!("{}", hex::encode(identity(Path::new(path))?.public_key()));
            Ok(())
        }
        ("check-config", "--config") => {
            let config = Config::load(Path::new(path))?;
            for dns in config.dns.iter().chain(config.routing.iter().filter_map(|r| r.direct_dns.as_ref())) {
                dns.check_upstream()?;
            }
            let own = identity(&config.private_key_file)?;
            if own.public_key() == config.key()? {
                return Err("peer key equals the local identity".into());
            }
            #[cfg(target_os = "linux")]
            for path in &config.paths {
                match path.transport {
                    config::Transport::Tls => {
                        tls_path::settings(path, config.role, config.overhead())?.validate()?;
                    }
                    config::Transport::Quic => quic_path::validate(path, config.role)?,
                    _ => {}
                }
            }
            for key_file in config.paths.iter().filter_map(|path| path.gre_key_file.as_ref()) {
                gre_key(key_file, &own)?;
            }
            println!("configuration valid");
            Ok(())
        }
        ("run", "--config") => {
            let cfg = Config::load(Path::new(path))?;
            let own = identity(&cfg.private_key_file)?;
            if own.public_key() == cfg.key()? {
                return Err("peer key equals the local identity".into());
            }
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
