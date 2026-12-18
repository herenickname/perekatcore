use super::{Config, Identity, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub const USAGE: &str = concat!(
    "perekatd init --out DIR (--client-ip IP | --client-interface IFACE) --server-ip IP ",
    "--lan-interface IFACE --lan-cidr CIDR --server-interface IFACE ",
    "[--bittorrent-interface IFACE] [--egress-ip IP] [--server-endpoint IP] ",
    "[--sni DOMAIN] [--dns IP:PORT] [--direct-dns IP:PORT] ",
    "[--ipv6-lan CIDR --ipv6-client IP --ipv6-server IP --ipv6-egress IP]\n",
    "perekatd install --config FILE"
);

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

pub fn init(args: &[String]) -> Result<()> {
    let mut opts = BTreeMap::new();
    for pair in args.chunks(2) {
        let option = match pair[0].as_str() {
            "--warp-interface" => "--bittorrent-interface",
            option => option,
        };
        if pair.len() != 2
            || !matches!(
                option,
                "--out"
                    | "--client-ip"
                    | "--client-interface"
                    | "--server-ip"
                    | "--server-endpoint"
                    | "--lan-interface"
                    | "--lan-cidr"
                    | "--server-interface"
                    | "--bittorrent-interface"
                    | "--egress-ip"
                    | "--sni"
                    | "--dns"
                    | "--direct-dns"
                    | "--ipv6-lan"
                    | "--ipv6-client"
                    | "--ipv6-server"
                    | "--ipv6-egress"
            )
            || opts.insert(option, pair[1].as_str()).is_some()
        {
            return Err(USAGE.into());
        }
    }
    let arg = |key: &str| {
        opts.get(key)
            .copied()
            .ok_or_else(|| format!("missing {key}\n{USAGE}"))
    };
    let ipv6 = if opts.keys().any(|key| key.starts_with("--ipv6-")) {
        Some((
            [arg("--ipv6-client")?, arg("--ipv6-server")?],
            arg("--ipv6-lan")?,
            arg("--ipv6-egress")?,
        ))
    } else {
        None
    };
    let out = Path::new(arg("--out")?);
    let (client_ip, client_interface) = match (
        opts.get("--client-ip"),
        opts.get("--client-interface").copied(),
    ) {
        (Some(ip), None) => (ip.parse()?, None),
        (None, Some(iface)) => {
            // The config can be generated away from the target gateway.
            if iface.is_empty()
                || iface.len() >= libc::IFNAMSIZ
                || matches!(iface, "lo" | "pk0")
                || !iface.as_bytes()[0].is_ascii_alphanumeric()
                || !iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            {
                return Err("invalid --client-interface name".into());
            }
            (Ipv4Addr::UNSPECIFIED, Some(iface))
        }
        _ => return Err("provide exactly one of --client-ip or --client-interface".into()),
    };
    let server_ip: Ipv4Addr = arg("--server-ip")?.parse()?;
    let peer: Ipv4Addr = opts
        .get("--server-endpoint")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(server_ip);
    let lan = arg("--lan-interface")?;
    let cidr: ipnet::Ipv4Net = arg("--lan-cidr")?.parse()?;
    let wan = arg("--server-interface")?;
    let exit_ip: Ipv4Addr = opts
        .get("--egress-ip")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(server_ip);
    let dns_upstream: Option<std::net::SocketAddr> =
        opts.get("--dns").map(|s| s.parse()).transpose()?;
    let direct_dns_upstream: Option<std::net::SocketAddr> =
        opts.get("--direct-dns").map(|s| s.parse()).transpose()?;
    if direct_dns_upstream.is_some() && dns_upstream.is_none() {
        return Err("--direct-dns requires --dns".into());
    }
    let server_sni = opts.get("--sni").copied().unwrap_or("perekat.internal");
    if server_sni.is_empty()
        || server_sni.len() > 253
        || !server_sni.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("invalid --sni hostname".into());
    }
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Perekat deployment CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate()?;
    let ca = ca_params.self_signed(&ca_key)?;
    let leaf = |server| -> Result<_> {
        let name = if server {
            server_sni
        } else {
            "client.perekat.internal"
        };
        let mut params = CertificateParams::new(vec![name.to_string()])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        let key = KeyPair::generate()?;
        Ok((
            params.signed_by(&key, &ca, &ca_key)?.pem(),
            zeroize::Zeroizing::new(key.serialize_pem()),
        ))
    };
    let leaves = [leaf(false)?, leaf(true)?];
    let identities = [Identity::generate()?, Identity::generate()?];
    let mut gre = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(gre.as_mut_slice()).map_err(|_| "GRE entropy unavailable")?;
    fs::DirBuilder::new().mode(0o700).create(out)?;
    // Keep the editable network settings first and the long PEM values together at the end.
    #[derive(serde::Serialize)]
    struct GeneratedNode<'a> {
        role: &'a str,
        tun: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        floor_outer_mtu: Option<u16>,
        paths: [Value; 3],
        gateway: Value,
        enable_ip_forward: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        routing: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        socks: Option<Value>,
        traffic: Value,
        split_tcp: Value,
        stats_file: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        dashboard_listen: Option<&'a str>,
        identity: crate::config::NodeIdentity,
    }
    let result = (|| -> Result<()> {
        for (i, role) in ["client", "server"].into_iter().enumerate() {
            let client = i == 0;
            let local = if client { client_ip } else { server_ip };
            let port = if client { 0 } else { 443 };
            let mut quic = json!({"name":"quic443","transport":"quic","local":format!("{local}:{port}"),"quic":{"congestion_control":"bbr"}});
            let mut tls = json!({"name":"tls443","transport":"tls","local":format!("{local}:{port}"),"tls":{"connections":2,"record_mtu":1440}});
            let mut gre_path = json!({"name":"gre","transport":"gre","local":format!("{local}:0")});
            if client {
                if let Some(iface) = client_interface {
                    for path in [&mut quic, &mut tls, &mut gre_path] {
                        path["interface"] = iface.into();
                    }
                }
                quic["peer"] = format!("{peer}:443").into();
                tls["peer"] = format!("{peer}:443").into();
                quic["quic"]["server_name"] = server_sni.into();
                tls["tls"]["server_name"] = server_sni.into();
                gre_path["peer"] = format!("{peer}:0").into();
            } else {
                gre_path["gre_autopeer"] = true.into();
            }
            let tun_ips = ["10.77.0.1", "10.77.0.2"];
            let mut tun = json!({"name":"pk0","local":tun_ips[i],"peer":tun_ips[1-i]});
            if let Some((ips, lan, egress)) = ipv6 {
                tun["ipv6"] = json!({"local":ips[i],"peer":ips[1-i],"lan":lan});
                if !client {
                    tun["ipv6"]["egress"] = egress.into();
                }
            }
            let cfg = GeneratedNode {
                role,
                tun,
                floor_outer_mtu: ipv6.map(|_| 1400),
                paths: [quic, tls, gre_path],
                gateway: if client {
                    json!({"mode":"client","lan_interface":lan,"source_cidr":cidr,"table_id":48060,"rule_priority":18060})
                } else {
                    let mut gateway =
                        json!({"mode":"server","egress_interface":wan,"egress_source_ip":exit_ip});
                    if let Some(iface) = opts.get("--bittorrent-interface") {
                        gateway["bittorrent"] = json!({"interface": iface});
                    }
                    gateway
                },
                enable_ip_forward: true,
                dns: client.then_some(dns_upstream).flatten().map(|up| {
                    json!({
                        "upstream": up,
                        "trusted_clients": ["127.0.0.0/8", "::1/128", cidr.to_string()]
                    })
                }),
                routing: client.then(|| {
                    let mut r = json!({});
                    if let Some(up) = direct_dns_upstream {
                        r["direct_dns"] = json!({"upstream": up});
                    }
                    r
                }),
                socks: client.then(|| json!({"direct":"127.0.0.1:1081","tunnel":"127.0.0.1:1082"})),
                traffic: json!({"multipath_tcp":true}),
                split_tcp: json!({"enabled":true}),
                stats_file: format!("{role}-status.json"),
                dashboard_listen: client.then_some("127.0.0.1:8787"),
                identity: crate::config::NodeIdentity {
                    private_key: hex::encode(identities[i].secret_bytes()),
                    peer_public_key: hex::encode(identities[1 - i].public_key()),
                    gre_key: Some(hex::encode(gre.as_slice())),
                    tls: Some(perekat_peer_tls::EmbeddedIdentity {
                        ca: ca.pem(),
                        certificate: leaves[i].0.clone(),
                        private_key: leaves[i].1.to_string(),
                        peer_certificate: leaves[1 - i].0.clone(),
                    }),
                },
            };
            let path = out.join(format!("{role}.json"));
            let mut bytes = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&cfg)?);
            bytes.push(b'\n');
            write_new(&path, &bytes)?;
            Config::load(&path)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(out);
    }
    result?;
    println!(
        "Created {} and {}",
        out.join("client.json").display(),
        out.join("server.json").display()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_assets(
    value: &mut Value,
    base: &Path,
    dest: &Path,
    files: &mut BTreeMap<std::path::PathBuf, String>,
) -> Result<()> {
    fn copy(
        v: &mut Value,
        base: &Path,
        dest: &Path,
        files: &mut BTreeMap<std::path::PathBuf, String>,
    ) -> Result<()> {
        let Some(name) = v.as_str() else {
            return Ok(());
        };
        let path = base.join(name).canonicalize()?;
        let n = files.len();
        let name = match files.entry(path) {
            std::collections::btree_map::Entry::Occupied(e) => e.get().clone(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let label = e
                    .key()
                    .file_name()
                    .and_then(|f| f.to_str())
                    .ok_or("invalid credential filename")?;
                let name = format!("{n}-{label}");
                write_new(&dest.join(&name), &fs::read(e.key())?)?;
                e.insert(name.clone());
                name
            }
        };
        *v = name.into();
        Ok(())
    }
    if let Some(o) = value.as_object_mut() {
        for (key, v) in o {
            match key.as_str() {
                "private_key_file" | "gre_key_file" | "ca_file" | "cert_file" | "key_file"
                | "peer_cert_file" => copy(v, base, dest, files)?,
                "direct_cidr_files" => {
                    if let Some(paths) = v.as_array_mut() {
                        for path in paths {
                            copy(path, base, dest, files)?;
                        }
                    }
                }
                _ => copy_assets(v, base, dest, files)?,
            }
        }
    } else if let Some(a) = value.as_array_mut() {
        for v in a {
            copy_assets(v, base, dest, files)?;
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn check_install_outputs(
    outputs: &[&Path],
    copied_names: &[&str],
    staging: &Path,
    live: &Path,
) -> io::Result<()> {
    // Check both staging and live bundle locations against the binary, config,
    // all copied assets, the systemd unit, and sibling output paths before
    // publishing the bundle directory.
    let mut protected = Vec::new();
    let mut push_bundle = |name: &str| {
        for base in [staging, live] {
            let p = base.join(name);
            if let Ok(resolved) = crate::config::resolve_future_path(&p) {
                if resolved != p {
                    protected.push(resolved);
                }
            }
            protected.push(p);
        }
    };
    push_bundle("perekatd");
    push_bundle("node.json");
    for &name in copied_names {
        push_bundle(name);
    }
    let unit = Path::new("/etc/systemd/system/perekat.service");
    protected.push(unit.to_path_buf());
    if let Ok(resolved) = crate::config::resolve_future_path(unit) {
        if resolved != unit {
            protected.push(resolved);
        }
    }
    for (idx, output) in outputs.iter().enumerate() {
        let mut peers = protected.clone();
        for (other_idx, other) in outputs.iter().enumerate() {
            if other_idx == idx {
                continue;
            }
            for base in [staging, live] {
                let p = base.join(other);
                if let Ok(resolved) = crate::config::resolve_future_path(&p) {
                    if resolved != p {
                        peers.push(resolved);
                    }
                }
                peers.push(p);
            }
        }
        for base in [staging, live] {
            let target = base.join(output);
            if let Err(e) = crate::config::check_stats_target(&target, &peers) {
                // A temporarily missing or inaccessible stats mount remains
                // the writer's responsibility, just as in Config::load.
                if e.kind() == io::ErrorKind::InvalidInput {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", test))]
fn check_install_stats(stats: &Path, staging: &Path, live: &Path) -> io::Result<()> {
    check_install_outputs(&[stats], &[], staging, live)
}

#[cfg(target_os = "linux")]
pub fn install(path: &Path) -> Result<()> {
    use std::{
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            io::AsRawFd,
        },
        process::Command,
    };
    if unsafe { libc::geteuid() } != 0 {
        return Err("service installation needs root".into());
    }
    let path = path.canonicalize()?;
    let exe = std::env::current_exe()?;
    let check = |config: &Path| -> Result<()> {
        if !Command::new(&exe)
            .arg("check-config")
            .arg("--config")
            .arg(config)
            .status()?
            .success()
        {
            return Err("configuration validation failed".into());
        }
        Ok(())
    };
    check(&path)?;
    let cfg = Config::load(&path)?;
    let forwarding = if cfg.tun.ipv6.is_some() {
        "ExecStartPre=/usr/sbin/sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1\n"
    } else if cfg.gateway.is_some() {
        "ExecStartPre=/usr/sbin/sysctl -qw net.ipv4.ip_forward=1\n"
    } else {
        ""
    };
    let unit = format!(
        "[Unit]
Description=Perekat gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
RuntimeDirectory=perekat perekat-gateway
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ExecStartPre=/etc/perekat/installed/perekatd check-config --config /etc/perekat/installed/node.json
{forwarding}ExecStart=/etc/perekat/installed/perekatd --config /etc/perekat/installed/node.json
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"
    );
    let target = Path::new("/etc/systemd/system/perekat.service");
    if target.try_exists()? {
        let existing = fs::read(target)?;
        let legacy = unit.replace(
            "ExecStart=/etc/perekat/installed/perekatd --config",
            "ExecStart=/etc/perekat/installed/perekatd run --config",
        );
        if existing != unit.as_bytes() && existing != legacy.as_bytes() {
            return Err("existing perekat.service has different contents".into());
        }
    }
    let root = Path::new("/etc/perekat");
    if !root.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    let meta = root.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("unsafe /etc/perekat permissions".into());
    }
    let lock = fs::File::open(root)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let live = root.join("installed");
    let tmp = root.join(format!(".install-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    let result = (|| -> Result<()> {
        let input = zeroize::Zeroizing::new(fs::read(&path)?);
        let mut json: Value = serde_json::from_slice(&input)?;
        let mut copied = BTreeMap::new();
        copy_assets(&mut json, path.parent().unwrap(), &tmp, &mut copied)?;
        let outputs: Vec<&Path> = ["stats_file", "dashboard_history_file"]
            .into_iter()
            .filter_map(|name| json.get(name).and_then(Value::as_str).map(Path::new))
            .collect();
        let copied_names: Vec<&str> = copied.values().map(String::as_str).collect();
        check_install_outputs(&outputs, &copied_names, &tmp, &live)?;
        if cfg.identity.is_some() && copied.is_empty() {
            write_new(&tmp.join("node.json"), &input)?;
        } else {
            if cfg.identity.is_none() {
                json["bundle_paths"] = true.into();
            }
            write_new(
                &tmp.join("node.json"),
                &zeroize::Zeroizing::new(serde_json::to_vec_pretty(&json)?),
            )?;
        }
        let binary = tmp.join("perekatd");
        fs::copy(&exe, &binary)?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        check(&tmp.join("node.json"))?;
        if live.try_exists()? {
            // Keep edits to the installed configuration and credentials across retries.
            if path != live.join("node.json") {
                for f in fs::read_dir(&tmp)? {
                    let f = f?;
                    if f.file_name() != "perekatd"
                        && fs::read(live.join(f.file_name())).ok().as_deref()
                            != Some(fs::read(f.path())?.as_slice())
                    {
                        return Err("installed settings differ; edit /etc/perekat/installed/node.json and install that file".into());
                    }
                }
            }
            if exe != live.join("perekatd") {
                fs::rename(binary, live.join("perekatd"))?;
            }
        } else {
            fs::rename(&tmp, &live)?;
        }
        Ok(())
    })();
    if tmp.exists() {
        fs::remove_dir_all(tmp)?;
    }
    result?;
    if !target.try_exists()? {
        let temp = target.with_extension(format!("service.{}.tmp", std::process::id()));
        write_new(&temp, unit.as_bytes())?;
        let result = (|| {
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o644))?;
            fs::hard_link(&temp, target)
        })();
        fs::remove_file(temp)?;
        result?;
    }
    for args in [
        &["daemon-reload"][..],
        &["enable", "perekat.service"],
        &["restart", "perekat.service"],
        &["is-active", "--quiet", "perekat.service"],
    ] {
        if !Command::new("systemctl").args(args).status()?.success() {
            return Err(format!("systemctl {} failed", args.join(" ")).into());
        }
    }
    println!(
        "Installed perekat.service using {}",
        live.join("node.json").display()
    );
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub fn install(_: &Path) -> Result<()> {
    Err("install requires Linux systemd".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn stats_cannot_target_staged_or_installed_binary_before_copy() {
        let mut nonce = [0; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!("perekat-install-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let tmp = root.join(".install");
        let live = root.join("installed");
        fs::create_dir(&tmp).unwrap();
        for target in [
            Path::new("perekatd"),
            Path::new("../installed/perekatd"),
            &tmp.join("perekatd"),
            &live.join("perekatd"),
        ] {
            let err = check_install_stats(target, &tmp, &live).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(!live.exists());
        assert!(!tmp.join("perekatd").exists());
        check_install_stats(Path::new("client-status.json"), &tmp, &live).unwrap();
        check_install_stats(Path::new("server-status.json"), &tmp, &live).unwrap();
        // The name alone is not reserved outside the bundle.
        let other = root.join("perekatd");
        write_new(&other, b"{}").unwrap();
        check_install_stats(&other, &tmp, &live).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn first_install_rejects_output_conflicts_with_config_assets_and_sibling_outputs() {
        let mut nonce = [0; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!("perekat-install-full-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let tmp = root.join(".install");
        let live = root.join("installed");
        fs::create_dir(&tmp).unwrap();

        let assets = ["0-private.key", "1-ca.pem"];
        for target in [
            Path::new("node.json"),
            Path::new("../installed/node.json"),
            Path::new("../installed/./sub/../node.json"),
            Path::new("0-private.key"),
            Path::new("../installed/0-private.key"),
            Path::new("../installed/1-ca.pem"),
            &live.join("node.json"),
            &live.join("1-ca.pem"),
        ] {
            let err = check_install_outputs(&[target], &assets, &tmp, &live).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for {}",
                target.display()
            );
        }
        // Output-vs-output collision across staging relative path and live absolute path.
        let panel_live = live.join("panel.json");
        let err = check_install_outputs(
            &[Path::new("../installed/panel.json"), &panel_live],
            &assets,
            &tmp,
            &live,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!live.exists());

        // Distinct non-conflicting outputs pass cleanly.
        check_install_outputs(
            &[Path::new("client-status.json"), &panel_live],
            &assets,
            &tmp,
            &live,
        )
        .unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn init_supports_optional_dns_upstreams_for_socks_and_lan() {
        let base = std::env::temp_dir().join(format!(
            "perekat_setup_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let common = |out: &Path, extra: &[&str]| -> Vec<String> {
            let mut v = vec![
                "--out".to_string(),
                out.to_str().unwrap().to_string(),
                "--client-ip".to_string(),
                "192.0.2.10".to_string(),
                "--server-ip".to_string(),
                "198.51.100.20".to_string(),
                "--lan-interface".to_string(),
                "eth1".to_string(),
                "--lan-cidr".to_string(),
                "192.168.50.0/24".to_string(),
                "--server-interface".to_string(),
                "eth0".to_string(),
            ];
            v.extend(extra.iter().map(|s| (*s).to_string()));
            v
        };

        // --direct-dns without --dns must be rejected cleanly.
        let bad_dir = base.join("bad");
        assert!(init(&common(&bad_dir, &["--direct-dns", "192.0.2.53:53"])).is_err());

        // With --dns and --direct-dns, client.json embeds validated DNS settings.
        let ok_dir = base.join("with_dns");
        init(&common(
            &ok_dir,
            &["--dns", "10.77.0.2:5300", "--direct-dns", "192.0.2.53:53"],
        ))
        .unwrap();
        let client_cfg = Config::load(&ok_dir.join("client.json")).unwrap();
        assert_eq!(
            client_cfg.dns.as_ref().unwrap().upstream,
            "10.77.0.2:5300".parse().unwrap()
        );
        assert_eq!(
            client_cfg
                .routing
                .as_ref()
                .unwrap()
                .direct_dns
                .as_ref()
                .unwrap()
                .upstream,
            "192.0.2.53:53".parse().unwrap()
        );
        let server_cfg = Config::load(&ok_dir.join("server.json")).unwrap();
        assert!(server_cfg.dns.is_none());
        let _ = fs::remove_dir_all(&base);
    }
}
