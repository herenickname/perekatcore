use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let mut suffix = [0; 8];
        getrandom::getrandom(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(format!("perekat-init-{}", hex::encode(suffix)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn init(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_perekatd"))
            .args(["init", "--out"])
            .arg(self.0.join("nodes"))
            .args([
                "--server-ip",
                "192.0.2.10",
                "--server-endpoint",
                "203.0.113.20",
                "--egress-ip",
                "192.0.2.11",
                "--lan-interface",
                "lan0",
                "--lan-cidr",
                "192.168.10.0/24",
                "--server-interface",
                "eth0",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    fn read(&self, role: &str) -> Value {
        let file = self.0.join("nodes").join(format!("{role}.json"));
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn init_selects_a_static_ip_or_an_interface_without_resolving_it() {
    for (option, value, local, interface) in [
        ("--client-ip", "198.51.100.3", "198.51.100.3:0", None),
        (
            "--client-interface",
            "test-wan.17",
            "0.0.0.0:0",
            Some("test-wan.17"),
        ),
    ] {
        let work = Workspace::new();
        let result = work.init(&[option, value]);
        assert!(result.status.success(), "{result:?}");
        let client = work.read("client");
        let server = work.read("server");
        assert_eq!(client["gateway"]["lan_interface"], "lan0");
        assert_eq!(server["gateway"]["egress_interface"], "eth0");
        assert_eq!(server["gateway"]["egress_source_ip"], "192.0.2.11");
        for (i, transport) in ["quic", "tls", "gre"].iter().enumerate() {
            let path = &client["paths"][i];
            assert_eq!(path["transport"], *transport);
            assert_eq!(path["local"], local);
            assert_eq!(path.get("interface"), interface.map(Value::from).as_ref());
            let port = if *transport == "gre" { 0 } else { 443 };
            assert_eq!(path["peer"], format!("203.0.113.20:{port}"));
            let path = &server["paths"][i];
            assert_eq!(path["local"], format!("192.0.2.10:{port}"));
            assert!(path.get("interface").is_none());
            assert!(path.get("peer").is_none());
        }
        assert_eq!(server["paths"][2]["gre_autopeer"], true);
    }
}

#[test]
fn init_rejects_ambiguous_or_invalid_wan_before_writing_files() {
    let work = Workspace::new();
    let reject = |args: &[&str]| {
        let result = work.init(args);
        assert!(!result.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("--client-interface"));
        assert!(!work.0.join("nodes").exists());
    };
    reject(&[]);
    reject(&["--client-ip", "198.51.100.3", "--client-interface", "wan0"]);
    reject(&["--client-interface", "wan0", "--client-interface", "wan1"]);
    for invalid in [
        "",
        ".",
        "..",
        "wan/0",
        "wan name",
        "a:b",
        "lo",
        "pk0",
        "0123456789abcdef",
    ] {
        reject(&["--client-interface", invalid]);
    }
}

#[test]
fn init_dual_stack_requires_complete_pair() {
    let dir = Workspace::new();
    let mut args = vec!["--client-interface", "wan0", "--ipv6-lan", "fd10::/64"];
    assert!(!dir.init(&args).status.success());
    args.extend([
        "--ipv6-client",
        "fd77::1",
        "--ipv6-server",
        "fd77::2",
        "--ipv6-egress",
        "2001:db8:3::1",
    ]);
    let output = dir.init(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let client = dir.read("client");
    let server = dir.read("server");
    assert_eq!(client["floor_outer_mtu"], 1400);
    assert_eq!(
        client["tun"]["ipv6"]["peer"],
        server["tun"]["ipv6"]["local"]
    );
    assert!(client["tun"]["ipv6"].get("egress").is_none());
    assert_eq!(server["tun"]["ipv6"]["egress"], "2001:db8:3::1");
}
