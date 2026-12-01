use super::{invalid, ClientPolicy, GatewayConfig, DIRECT, TUNNEL};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const PROTOCOL: u64 = 222;
const STATE_ROOT: &str = "/run/perekat-gateway";

fn conflict(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, s.into())
}
fn bad(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.into())
}
fn command(program: &str, args: &[&str], input: Option<&str>) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(text) = input {
        if let Err(e) = child
            .stdin
            .take()
            .ok_or_else(|| bad("missing subprocess stdin"))?
            .write_all(text.as_bytes())
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}
fn json(program: &str, args: &[&str]) -> io::Result<Value> {
    serde_json::from_slice(&command(program, args, None)?).map_err(io::Error::other)
}
fn ip(args: &[&str]) -> io::Result<()> {
    command("ip", args, None).map(|_| ())
}
fn numeric(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}
fn list(v: &Value) -> io::Result<&[Value]> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| bad("expected kernel JSON array"))
}
fn netns() -> io::Result<(u64, u64)> {
    let m = fs::metadata("/proc/thread-self/ns/net")?;
    Ok((m.dev(), m.ino()))
}
fn current_index(name: &str, tun: bool) -> io::Result<u32> {
    let value = json("ip", &["-d", "-j", "link", "show", "dev", name])?;
    let ls = list(&value)?;
    if ls.len() != 1
        || ls[0]["ifname"] != name
        || tun
            && (ls[0]["linkinfo"]["info_kind"] != "tun"
                || ls[0]["linkinfo"]["info_data"]["type"] != "tun")
    {
        return Err(invalid("gateway interface kind or name changed"));
    }
    numeric(&ls[0]["ifindex"])
        .and_then(|v| u32::try_from(v).ok())
        .filter(|i| *i > 0)
        .ok_or_else(|| bad("missing interface index"))
}
fn require_address(iface: &str, want: Ipv4Addr) -> io::Result<()> {
    let v = json("ip", &["-4", "-j", "addr", "show", "dev", iface])?;
    if list(&v)?
        .iter()
        .filter_map(|obj| obj["addr_info"].as_array())
        .flatten()
        .any(|x| x["local"] == want.to_string())
    {
        Ok(())
    } else {
        Err(invalid(
            "required IPv4 address is not assigned to the bound interface",
        ))
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Spec {
    tun: String,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    cfg: GatewayConfig,
    #[serde(default)]
    policy: Option<ClientPolicy>,
}
#[derive(Serialize, Deserialize)]
struct Lease {
    version: u32,
    namespace: (u64, u64),
    spec: Spec,
    token: String,
    metric: u32,
    tun_index: u32,
    physical_index: u32,
    // A complete structural readback detects changes inside our table. During
    // initial creation / atomic rebind, member comments identify the transaction.
    nft_snapshot: Option<Vec<Value>>,
    #[serde(default)]
    arp_before: Option<[u8; 2]>,
}
struct Store {
    state: PathBuf,
    lock: PathBuf,
    file: File,
}
impl Store {
    fn acquire(ns: (u64, u64), tun: &str) -> io::Result<Self> {
        let dir = Path::new(STATE_ROOT);
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let check = fs::symlink_metadata(dir)?;
        if !check.is_dir() || check.uid() != unsafe { libc::geteuid() } || check.mode() & 0o077 != 0
        {
            return Err(bad("unsafe gateway state directory"));
        }
        let base = format!("ns-{}-{}-{}", ns.0, ns.1, tun);
        let lock = dir.join(format!("{base}.lock"));
        let state = dir.join(format!("{base}.json"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock)?;
        let md = file.metadata()?;
        if !md.is_file() || md.uid() != check.uid() || md.mode() & 0o077 != 0 || md.nlink() != 1 {
            return Err(bad("unsafe gateway lock"));
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if md.ino() != fs::symlink_metadata(&lock)?.ino() {
            return Err(conflict("gateway lock replaced"));
        }
        Ok(Self { state, lock, file })
    }
    fn load(&self) -> io::Result<Option<Lease>> {
        match fs::symlink_metadata(&self.state) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(m) => {
                if !m.is_file()
                    || m.len() > 16 * 1024 * 1024
                    || m.mode() & 0o077 != 0
                    || m.uid() != unsafe { libc::geteuid() }
                    || m.nlink() != 1
                {
                    return Err(bad("unsafe gateway lease"));
                }
                serde_json::from_slice(&fs::read(&self.state)?)
                    .map(Some)
                    .map_err(io::Error::other)
            }
        }
    }
    fn save(&self, data: &Lease) -> io::Result<()> {
        // The persistent lock serializes writers; rename commits a complete document.
        let tmp = self.state.with_extension("tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        serde_json::to_writer(&mut f, data).map_err(io::Error::other)?;
        f.flush()?;
        f.sync_all()?;
        fs::rename(tmp, &self.state)
    }
    fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.state) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if fs::symlink_metadata(&self.lock)?.ino() != self.file.metadata()?.ino() {
            return Err(conflict("gateway lock replaced"));
        }
        fs::remove_file(&self.lock)
    }
}

fn tagged_hex(prefix: &str, bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut value = String::with_capacity(prefix.len() + 2 * bytes.len());
    value.push_str(prefix);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("writing to a String is infallible");
    }
    value
}
fn table_name(s: &str) -> String {
    super::policy_table(s)
}
fn alias_name(tun: &str) -> String {
    let hash = tun.bytes().fold(2166136261u32, |n, b| {
        (n ^ u32::from(b)).wrapping_mul(16777619)
    });
    format!("pkd{hash:08x}")
}
struct Rules {
    chains: Vec<(&'static str, &'static str)>,
    rules: Vec<(&'static str, String)>,
}
impl Lease {
    fn rules(&self) -> Rules {
        let i = self.tun_index;
        let p = self.physical_index;
        let mut rules = Vec::new();
        let mut chains = vec![
            (
                "ingress",
                "type filter hook prerouting priority -85; policy accept;",
            ),
            (
                "forward_guard",
                "type filter hook forward priority -10; policy accept;",
            ),
            (
                "egress_nat",
                "type nat hook postrouting priority 100; policy accept;",
            ),
        ];
        match &self.spec.cfg {
            GatewayConfig::Client { source_cidr, .. } => {
                if let Some(policy) = &self.spec.policy {
                    chains.extend([
                        (
                            "classify",
                            "type filter hook prerouting priority -155; policy accept;",
                        ),
                        (
                            "commit_mark",
                            "type filter hook prerouting priority -150; policy accept;",
                        ),
                    ]);
                    let lan = format!("meta iif {p} ip saddr {source_cidr}");
                    rules.push((
                        "forward_guard",
                        format!("meta iif {p} meta nfproto ipv6 drop"),
                    ));
                    rules.push((
                        "classify",
                        format!("{lan} fib daddr type {{ local, broadcast, multicast }} return"),
                    ));
                    if !policy.peers.is_empty() {
                        rules.push((
                            "classify",
                            format!("{lan} ip daddr @peers meta mark set {DIRECT} return"),
                        ));
                    }
                    rules.push(("classify", format!("{lan} ip daddr 198.18.0.0/15 drop")));
                    rules.push(("classify",format!("{lan} ct direction original ct mark {{ {DIRECT}, {TUNNEL} }} meta mark set ct mark return")));
                    rules.push(("classify", format!("{lan} meta mark set {TUNNEL}")));
                    rules.push((
                        "classify",
                        format!("{lan} ip saddr . ip daddr @dns_tunnel return"),
                    ));
                    rules.push((
                        "classify",
                        format!(
                            "{lan} ip saddr . ip daddr @dns_direct meta mark set {DIRECT} return"
                        ),
                    ));
                    rules.push((
                        "classify",
                        format!("{lan} ip daddr @direct4 meta mark set {DIRECT} return"),
                    ));
                    if let Some(port) = policy.split_port {
                        chains.push((
                            "split_tcp",
                            "type nat hook prerouting priority dstnat; policy accept;",
                        ));
                        rules.push(("split_tcp", "fib daddr type local return".into()));
                        rules.push(("split_tcp", format!("ip daddr {source_cidr} return")));
                        rules.push((
                            "split_tcp",
                            format!(
                                "ip daddr {{ {}, {} }} return",
                                self.spec.local, self.spec.peer
                            ),
                        ));
                        rules.push(("split_tcp","ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } return".into()));
                        rules.push(("split_tcp",format!("{lan} meta mark {TUNNEL} ip protocol @intercept tcp dport != 0 redirect to :{port}")));
                    }
                    if let Some(queue) = policy.quic_queue {
                        rules.push(("classify", format!("{lan} udp dport 443 queue num {queue}")));
                    }
                    rules.push((
                        "commit_mark",
                        format!(
                            "{lan} meta mark {{ {DIRECT}, {TUNNEL} }} ct direction original ct mark set meta mark"
                        ),
                    ));
                    rules.push((
                        "forward_guard",
                        format!("{lan} meta mark {DIRECT} meta oif != {i} accept"),
                    ));
                    rules.push((
                        "egress_nat",
                        format!("{lan} meta mark {DIRECT} meta oif != {i} masquerade"),
                    ));
                    if policy.direct_gateway.is_some() {
                        let alias = alias_name(&self.spec.tun);
                        rules.push((
                            "forward_guard",
                            format!("iifname \"{alias}\" meta nfproto ipv6 drop"),
                        ));
                        rules.push((
                            "forward_guard",
                            format!("iifname \"{alias}\" ip daddr 198.18.0.0/15 drop"),
                        ));
                        rules.push((
                            "forward_guard",
                            format!("iifname \"{alias}\" ip saddr != {source_cidr} drop"),
                        ));
                        rules.push((
                            "egress_nat",
                            format!("iifname \"{alias}\" ip saddr {source_cidr} masquerade"),
                        ));
                    }
                }
                rules.push((
                    "forward_guard",
                    format!("meta iif {p} ip saddr {source_cidr} meta oif != {i} drop"),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta iif {i} meta oif != {p} drop"),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta iif {i} ip daddr != {source_cidr} drop"),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta iif {i} ct state != {{ established, related }} drop"),
                ));
                rules.push((
                    "egress_nat",
                    format!(
                        "meta iif {p} meta oif {i} ip saddr {source_cidr} snat to {}",
                        self.spec.local
                    ),
                ));
            }
            GatewayConfig::Server {
                egress_source_ip, ..
            } => {
                rules.push((
                    "ingress",
                    format!("meta iif {i} ip saddr != {} drop", self.spec.peer),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta iif {i} meta oif != {p} drop"),
                ));
                // Reverse SNAT has already restored the peer destination. If
                // unregistering the TUN removed its /32, refuse a WAN default.
                rules.push((
                    "forward_guard",
                    format!(
                        "meta iif {p} ip daddr {} meta oif != {i} drop",
                        self.spec.peer
                    ),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta oif {i} meta iif != {p} drop"),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta oif {i} ip daddr != {} drop", self.spec.peer),
                ));
                rules.push((
                    "forward_guard",
                    format!("meta oif {i} ct state != {{ established, related }} drop"),
                ));
                rules.push((
                    "egress_nat",
                    format!(
                        "meta iif {i} meta oif {p} ip saddr {} snat to {egress_source_ip}",
                        self.spec.peer
                    ),
                ));
            }
        }
        Rules { chains, rules }
    }
    fn family(&self) -> &'static str {
        if self.spec.policy.is_some() {
            "inet"
        } else {
            "ip"
        }
    }
    fn nft_program(&self, old: Option<u64>) -> String {
        let t = table_name(&self.spec.tun);
        let family = self.family();
        let owner = &self.token;
        let mut s = String::new();
        let plan = self.rules();
        if old.is_some() && self.spec.policy.is_some() {
            // The previous lease has been verified. Rebind rules to the new TUN
            // without resetting DNS decisions or extending their kernel TTLs.
            for (name, _) in &plan.chains {
                s += &format!("flush chain {family} {t} {name}\n");
            }
            if self
                .spec
                .policy
                .as_ref()
                .is_some_and(|p| p.split_port.is_some())
            {
                s += &format!("flush set {family} {t} intercept\n");
            }
        } else {
            if let Some(h) = old {
                s += &format!("delete table {family} handle {h}\n")
            }
            s += &format!("create table {family} {t} {{ comment \"{owner}\"; }}\n");
            if let Some(policy) = &self.spec.policy {
                if policy.split_port.is_some() {
                    s+=&format!("add set {family} {t} intercept {{ type inet_proto; comment \"{owner}.intercept\"; }}\n");
                }
                for set in ["dns_direct", "dns_tunnel"] {
                    s += &format!("add set {family} {t} {set} {{ type ipv4_addr . ipv4_addr; flags timeout; size 65536; comment \"{owner}.{set}\"; }}\n");
                }
                for (set, values) in [
                    (
                        "direct4",
                        policy
                            .direct
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                    ),
                    (
                        "peers",
                        policy.peers.iter().map(ToString::to_string).collect(),
                    ),
                ] {
                    s += &format!("add set {family} {t} {set} {{ type ipv4_addr; flags interval; auto-merge; comment \"{owner}.{set}\"; }}\n");
                    if !values.is_empty() {
                        s += &format!(
                            "add element {family} {t} {set} {{ {} }}\n",
                            values.join(", ")
                        );
                    }
                }
            }
            for (name, spec) in &plan.chains {
                s += &format!(
                    "add chain {family} {t} {name} {{ {spec} comment \"{owner}.{name}\"; }}\n"
                )
            }
        }
        for (k, (chain, expr)) in plan.rules.iter().enumerate() {
            s += &format!("add rule {family} {t} {chain} {expr} comment \"{owner}.r{k}\"\n")
        }
        s
    }
    fn nft_table(&self) -> io::Result<Option<(u64, Vec<Value>)>> {
        let t = table_name(&self.spec.tun);
        let family = self.family();
        let all = json("nft", &["-n", "-a", "-j", "list", "tables"])?;
        if !list(&all["nftables"])?
            .iter()
            .any(|a| a["table"]["family"] == family && a["table"]["name"] == t)
        {
            return Ok(None);
        }
        let current = json("nft", &["-n", "-a", "-j", "list", "table", family, &t])?;
        let mut rows: Vec<_> = list(&current["nftables"])?
            .iter()
            .filter(|v| v.get("metainfo").is_none())
            .cloned()
            .collect();
        // nft JSON resolves ifindex operands into names when that index is
        // live. Canonicalize the *current* kernel identity, not a cached name.
        // A disappeared TUN is rendered as the original numeric index.
        for row in &mut rows {
            if let Some(set) = row.get_mut("set").and_then(Value::as_object_mut) {
                if matches!(
                    set["name"].as_str(),
                    Some("dns_direct" | "dns_tunnel" | "intercept")
                ) {
                    set.remove("elem");
                }
            }
            if let Some(expr) = row.pointer_mut("/rule/expr").and_then(Value::as_array_mut) {
                for term in expr {
                    if matches!(
                        term.pointer("/match/left/meta/key").and_then(Value::as_str),
                        Some("iif" | "oif")
                    ) {
                        let r = term
                            .pointer_mut("/match/right")
                            .ok_or_else(|| bad("missing nft interface operand"))?;
                        let n = if let Some(n) = numeric(r) {
                            n
                        } else {
                            let name = std::ffi::CString::new(
                                r.as_str()
                                    .ok_or_else(|| bad("unexpected nft interface operand"))?,
                            )
                            .map_err(io::Error::other)?;
                            let i = unsafe { libc::if_nametoindex(name.as_ptr()) };
                            if i == 0 {
                                return Err(conflict("nft interface identity is unresolved"));
                            }
                            u64::from(i)
                        };
                        *r = Value::from(n);
                    }
                }
            }
        }
        if let Some(saved) = &self.nft_snapshot {
            // A saved snapshot includes handles, interface indices and every
            // rule/expression. It can also describe a prior software version.
            if *saved != rows {
                return Err(conflict("owned nft table changed; preserving it"));
            }
            let h = rows
                .iter()
                .filter_map(|v| v.get("table"))
                .find(|v| v["name"] == t && v["family"] == family && v["comment"] == self.token)
                .and_then(|v| numeric(&v["handle"]))
                .ok_or_else(|| bad("missing saved nft owner"))?;
            return Ok(Some((h, rows)));
        }
        let plan = self.rules();
        let mut want = std::collections::HashSet::new();
        want.insert(self.token.clone());
        if let Some(p) = &self.spec.policy {
            if p.split_port.is_some() {
                want.insert(format!("{}.intercept", self.token));
            }
            for name in ["dns_direct", "dns_tunnel", "direct4", "peers"] {
                want.insert(format!("{}.{name}", self.token));
            }
        }
        for (chain, _) in &plan.chains {
            want.insert(format!("{}.{}", self.token, chain));
        }
        for k in 0..plan.rules.len() {
            want.insert(format!("{}.r{k}", self.token));
        }
        let mut handle = None;
        for row in &rows {
            let (kind, obj) = row
                .as_object()
                .and_then(|o| o.iter().next())
                .ok_or_else(|| bad("invalid nft object"))?;
            if !matches!(kind.as_str(), "table" | "chain" | "rule" | "set")
                || obj["family"] != family
                || !want.remove(obj["comment"].as_str().unwrap_or(""))
            {
                return Err(conflict("foreign or modified nft table member"));
            }
            if kind == "table" {
                if obj["name"] != t {
                    return Err(conflict("nft table differs"));
                }
                handle = numeric(&obj["handle"]);
            } else if obj["table"] != t {
                return Err(conflict("nft table differs"));
            }
        }
        if !want.is_empty() {
            return Err(conflict("owned nft table changed; preserving it"));
        }
        Ok(Some((
            handle.ok_or_else(|| bad("nft table handle unavailable"))?,
            rows,
        )))
    }
}

#[derive(Default, Debug)]
struct Routing {
    black: bool,
    tun: bool,
    rule: bool,
}
impl Lease {
    fn inspect_routing(&self) -> io::Result<Routing> {
        let mut state = Routing::default();
        let GatewayConfig::Client {
            source_cidr,
            table_id,
            rule_priority,
            ref lan_interface,
        } = self.spec.cfg
        else {
            return Ok(state);
        };
        let routes = json("ip", &["-4", "-j", "-N", "route", "show", "table", "all"])?;
        for r in list(&routes)?
            .iter()
            .filter(|r| numeric(&r["table"]) == Some(u64::from(table_id)))
        {
            let keys = [
                "dst", "type", "dev", "table", "scope", "protocol", "metric", "flags",
            ];
            if !r
                .as_object()
                .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str())))
                || r.get("flags").is_some_and(|f| {
                    !f.as_array()
                        .is_some_and(|v| v.iter().all(|flag| flag == "linkdown"))
                })
            {
                return Err(conflict(format!(
                    "modified route attributes in owned gateway table: {r}"
                )));
            }
            if r["dst"] != "default"
                || numeric(&r["protocol"]) != Some(PROTOCOL)
                || r.get("gateway").is_some()
                || r.get("nexthops").is_some()
            {
                return Err(conflict(format!(
                    "foreign route in configured gateway table: {r}"
                )));
            }
            if (r["type"] == "blackhole" || numeric(&r["type"]) == Some(6))
                && numeric(&r["metric"]) == Some(u64::from(self.metric) + 1)
                && !state.black
            {
                state.black = true;
            } else if (r.get("type").is_none()
                || r["type"] == "unicast"
                || numeric(&r["type"]) == Some(1))
                && r["dev"] == self.spec.tun
                && numeric(&r["metric"]) == Some(u64::from(self.metric))
                && !state.tun
            {
                if current_index(&self.spec.tun, true)? != self.tun_index {
                    return Err(conflict("route points to a replaced tunnel"));
                }
                state.tun = true;
            } else {
                return Err(conflict(format!(
                    "unexpected route in owned gateway table: {r}"
                )));
            }
        }
        let entries = json("ip", &["-4", "-j", "-N", "rule", "show"])?;
        for r in list(&entries)? {
            if numeric(&r["priority"]) != Some(u64::from(rule_priority))
                && numeric(&r["table"]) != Some(u64::from(table_id))
            {
                continue;
            }
            let src = r["src"].as_str().unwrap_or("");
            let cidr_ok = src == source_cidr.to_string()
                || (src == source_cidr.network().to_string()
                    && numeric(&r["srclen"]).unwrap_or(32) == u64::from(source_cidr.prefix_len()));
            let allowed = [
                "priority", "src", "srclen", "table", "iif", "protocol", "action", "flags",
                "family", "fwmark",
            ];
            let managed = self.spec.policy.is_some();
            let selector_ok = if managed {
                let mark = r["fwmark"]
                    .as_str()
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .or_else(|| numeric(&r["fwmark"]));
                src == "all"
                    && mark == Some(u64::from(TUNNEL))
                    && r.get("iif").is_none()
                    && r.get("fwmask").is_none()
            } else {
                cidr_ok && r["iif"] == lan_interface.as_str() && r.get("fwmark").is_none()
            };
            if state.rule
                || !selector_ok
                || numeric(&r["protocol"]) != Some(PROTOCOL)
                || numeric(&r["priority"]) != Some(u64::from(rule_priority))
                || numeric(&r["table"]) != Some(u64::from(table_id))
                || !r
                    .as_object()
                    .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
            {
                return Err(conflict(
                    "foreign rule uses the gateway priority or routing table",
                ));
            }
            state.rule = true;
        }
        Ok(state)
    }
    fn route(&self, add: bool, black: bool) -> io::Result<()> {
        let GatewayConfig::Client { table_id, .. } = self.spec.cfg else {
            return Ok(());
        };
        let table = table_id.to_string();
        let metric = (self.metric + u32::from(black)).to_string();
        let mut args = vec!["-4", "route", if add { "add" } else { "del" }];
        if black {
            args.extend(["blackhole", "default"])
        } else {
            args.extend(["default", "dev", &self.spec.tun])
        }
        args.extend(["table", &table, "proto", "222", "metric", &metric]);
        ip(&args)
    }
    fn rule(&self, add: bool) -> io::Result<()> {
        let GatewayConfig::Client {
            table_id,
            rule_priority,
            ref lan_interface,
            source_cidr,
        } = self.spec.cfg
        else {
            return Ok(());
        };
        let priority = rule_priority.to_string();
        let source = source_cidr.to_string();
        let table = table_id.to_string();
        let mark = TUNNEL.to_string();
        let mut args = vec![
            "-4",
            "rule",
            if add { "add" } else { "del" },
            "priority",
            &priority,
        ];
        if self.spec.policy.is_some() {
            args.extend(["fwmark", &mark]);
        } else {
            args.extend(["from", &source, "iif", lan_interface]);
        }
        args.extend(["lookup", &table, "protocol", "222"]);
        ip(&args)
    }
}

pub struct Gateway {
    // Keep the namespace alive so its inode cannot be recycled while a guard exists.
    namespace_fd: File,
    store: Store,
    lease: Lease,
    active: bool,
}
impl Gateway {
    pub fn apply(
        cfg: &GatewayConfig,
        tun: &str,
        local: Ipv4Addr,
        peer: Ipv4Addr,
    ) -> io::Result<Self> {
        cfg.validate(tun, local, peer)?;
        Self::apply_on_link(cfg, tun, current_index(tun, true)?, local, peer)
    }
    pub fn apply_on_link(
        cfg: &GatewayConfig,
        tun: &str,
        expected_ifindex: u32,
        local: Ipv4Addr,
        peer: Ipv4Addr,
    ) -> io::Result<Self> {
        Self::apply_policy(cfg, tun, expected_ifindex, local, peer, None)
    }
    pub fn apply_policy(
        cfg: &GatewayConfig,
        tun: &str,
        expected_ifindex: u32,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        policy: Option<ClientPolicy>,
    ) -> io::Result<Self> {
        cfg.validate(tun, local, peer)?;
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() != "1" {
            return Err(invalid(
                "gateway requires net.ipv4.ip_forward=1 in this network namespace",
            ));
        }
        let namespace_fd = File::open("/proc/thread-self/ns/net")?;
        let ns_identity = namespace_fd.metadata()?;
        let namespace = (ns_identity.dev(), ns_identity.ino());
        let index = current_index(tun, true)?;
        if index != expected_ifindex {
            return Err(conflict("gateway TUN ifindex changed"));
        }
        require_address(tun, local)?;
        let physical = current_index(cfg.physical(), false)?;
        if let GatewayConfig::Server {
            egress_interface,
            egress_source_ip,
        } = cfg
        {
            require_address(egress_interface, *egress_source_ip)?;
        }
        let spec = Spec {
            tun: tun.to_owned(),
            local,
            peer,
            cfg: cfg.clone(),
            policy,
        };
        let store = Store::acquire(namespace, tun)?;
        let saved = store.load()?;
        if let Some(state) = &saved {
            if !state
                .token
                .strip_prefix("pkgw.")
                .is_some_and(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                || !(1000..1_000_001_000).contains(&state.metric)
                || state.tun_index == 0
                || state.physical_index == 0
            {
                return Err(bad("invalid gateway lease fields"));
            }
        }
        let recovering = saved.is_some();
        let lease = match saved {
            Some(s) if s.version == 1 && s.namespace == namespace && s.spec == spec => s,
            Some(_) => {
                return Err(conflict(
                    "gateway lease does not match requested configuration",
                ))
            }
            None => {
                let mut entropy = [0u8; 16];
                getrandom::getrandom(&mut entropy)
                    .map_err(|_| io::Error::other("gateway ownership entropy unavailable"))?;
                let token = tagged_hex("pkgw.", &entropy);
                let metric =
                    1000 + (u32::from_be_bytes(entropy[..4].try_into().unwrap()) % 1_000_000_000);
                Lease {
                    version: 1,
                    namespace,
                    spec,
                    metric,
                    token,
                    tun_index: index,
                    physical_index: physical,
                    nft_snapshot: None,
                    arp_before: None,
                }
            }
        };
        let mut gateway = Self {
            namespace_fd,
            store,
            lease,
            active: false,
        };
        let routing = gateway.lease.inspect_routing()?;
        let previous = gateway.lease.nft_table()?;
        if !recovering && (routing.rule || routing.black || routing.tun || previous.is_some()) {
            return Err(conflict("gateway resources are already in use"));
        }
        // Retain surviving blackhole and rule across a crashed daemon's TUN rebind.
        // Replacing only our nft table in a single transaction keeps its guard continuous.
        gateway.lease.tun_index = index;
        gateway.lease.physical_index = physical;
        gateway.lease.nft_snapshot = None;
        gateway.store.save(&gateway.lease)?;
        if let Err(e) = gateway.install(previous.map(|(h, _)| h), routing) {
            if !recovering {
                gateway.active = true;
                if let Err(cleanup) = gateway.close() {
                    return Err(io::Error::other(format!(
                        "{e}; gateway rollback: {cleanup}"
                    )));
                }
            }
            return Err(e);
        }
        gateway.active = true;
        Ok(gateway)
    }
    fn install(&mut self, previous: Option<u64>, state: Routing) -> io::Result<()> {
        self.check_namespace()?;
        if current_index(&self.lease.spec.tun, true)? != self.lease.tun_index
            || current_index(self.lease.spec.cfg.physical(), false)? != self.lease.physical_index
        {
            return Err(conflict("gateway interface identity changed during setup"));
        }
        command("nft", &["-f", "-"], Some(&self.lease.nft_program(previous)))?;
        let (_, snapshot) = self
            .lease
            .nft_table()?
            .ok_or_else(|| bad("nft installation missing"))?;
        self.lease.nft_snapshot = Some(snapshot);
        self.store.save(&self.lease)?;
        self.setup_alias()?;
        if matches!(self.lease.spec.cfg, GatewayConfig::Client { .. }) {
            if !state.black {
                self.lease.route(true, true)?
            }
            if !state.rule {
                self.lease.rule(true)?
            }
            if !state.tun {
                self.lease.route(true, false)?
            }
            let got = self.lease.inspect_routing()?;
            if !got.black || !got.rule || !got.tun {
                return Err(bad("incomplete gateway route installation"));
            }
        }
        Ok(())
    }
    fn alias_ip(&self) -> Option<Ipv4Addr> {
        self.lease.spec.policy.as_ref()?.direct_gateway
    }
    fn alias_mac(&self) -> String {
        let hex = self
            .lease
            .token
            .strip_prefix("pkgw.")
            .expect("validated ownership token");
        format!(
            "02:{}:{}:{}:{}:{}",
            &hex[..2],
            &hex[2..4],
            &hex[4..6],
            &hex[6..8],
            &hex[8..10]
        )
    }
    fn owned_alias(&self, name: &str) -> io::Result<bool> {
        let links = json("ip", &["-j", "-d", "link", "show"])?;
        let Some(link) = list(&links)?.iter().find(|l| l["ifname"] == name) else {
            return Ok(false);
        };
        if link["address"] != self.alias_mac()
            || link["linkinfo"]["info_kind"] != "macvlan"
            || link["link"] != self.lease.spec.cfg.physical()
        {
            return Err(conflict(
                "direct gateway interface belongs to another owner",
            ));
        }
        Ok(true)
    }
    fn setup_alias(&mut self) -> io::Result<()> {
        let Some(ipv4) = self.alias_ip() else {
            return Ok(());
        };
        let name = alias_name(&self.lease.spec.tun);
        let parent = self.lease.spec.cfg.physical();
        let exists = self.owned_alias(&name)?;
        if self.lease.arp_before.is_none() {
            let mut original = [0; 2];
            for (i, key) in ["arp_ignore", "arp_announce"].iter().enumerate() {
                original[i] =
                    fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{parent}/{key}"))?
                        .trim()
                        .parse()
                        .map_err(|_| bad("invalid ARP sysctl"))?;
            }
            let addr = json("ip", &["-4", "-j", "addr", "show"])?;
            if list(&addr)?
                .iter()
                .filter_map(|l| l["addr_info"].as_array())
                .flatten()
                .any(|a| a["local"] == ipv4.to_string())
            {
                return Err(conflict("direct_gateway is already assigned"));
            }
            self.lease.arp_before = Some(original);
            self.store.save(&self.lease)?;
        }
        if !exists {
            ip(&[
                "link",
                "add",
                "link",
                parent,
                "name",
                &name,
                "address",
                &self.alias_mac(),
                "type",
                "macvlan",
                "mode",
                "bridge",
            ])?;
        }
        for iface in [parent, name.as_str()] {
            for (key, val) in [("arp_ignore", "1"), ("arp_announce", "2")] {
                fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/{key}"), val)?;
            }
        }
        // The /32 macvlan alias shares its LAN subnet route with `parent`;
        // loose RPF (2) overrides strict rp_filter=1 without disabling RPF.
        fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "2")?;
        if require_address(&name, ipv4).is_err() {
            ip(&["addr", "add", &format!("{ipv4}/32"), "dev", &name])?;
        }
        ip(&["link", "set", "dev", &name, "up"])
    }
    fn remove_alias(&self) -> io::Result<()> {
        let Some(before) = self.lease.arp_before else {
            return Ok(());
        };
        let name = alias_name(&self.lease.spec.tun);
        if self.owned_alias(&name)? {
            ip(&["link", "del", "dev", &name])?;
        }
        let parent = self.lease.spec.cfg.physical();
        if current_index(parent, false)? != self.lease.physical_index {
            return Err(conflict("direct gateway parent replaced"));
        }
        for (idx, (key, managed)) in [("arp_ignore", "1"), ("arp_announce", "2")]
            .iter()
            .enumerate()
        {
            let path = format!("/proc/sys/net/ipv4/conf/{parent}/{key}");
            if fs::read_to_string(&path)?.trim() == *managed {
                fs::write(path, before[idx].to_string())?;
            }
        }
        Ok(())
    }
    fn check_namespace(&self) -> io::Result<()> {
        let pinned = self.namespace_fd.metadata()?;
        if netns()? != (pinned.dev(), pinned.ino())
            || self.lease.namespace != (pinned.dev(), pinned.ino())
        {
            return Err(conflict("gateway network namespace changed"));
        }
        Ok(())
    }
    pub fn close(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.check_namespace()?;
        let table = self.lease.nft_table()?;
        let routing = self.lease.inspect_routing()?;
        self.remove_alias()?;
        if routing.rule {
            self.lease.rule(false)?
        }
        if routing.tun {
            self.lease.route(false, false)?
        }
        if routing.black {
            self.lease.route(false, true)?
        }
        if let Some((handle, _)) = table {
            command(
                "nft",
                &[
                    "delete",
                    "table",
                    self.lease.family(),
                    "handle",
                    &handle.to_string(),
                ],
                None,
            )?;
        }
        self.store.clear()?;
        self.active = false;
        Ok(())
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            eprintln!("perekat gateway cleanup: {e}")
        }
    }
}
