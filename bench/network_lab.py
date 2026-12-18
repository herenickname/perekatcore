"""Dual stack extension of test_failover.py, called only after namespace checks."""
import http.client
import json
import subprocess as sp


def client_network(ip):
    sp.run(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"], check=True)
    ip("-6", "addr", "add", "fd10::1/64", "dev", "lan0", "nodad")
    ip("-n", "lan", "-6", "addr", "add", "fd10::2/64", "dev", "pc", "nodad")
    ip("-n", "lan", "-6", "route", "add", "default", "via", "fd10::1")
    ip("-6", "addr", "add", "fd20::1/64", "dev", "wan", "nodad")
    ip("-6", "route", "add", "default", "via", "fd20::2")
    ip("route", "add", "default", "via", "192.0.2.2")
    sp.run(["nft", "-f", "-"], input=b"""
table inet leak {
 chain guard {
  type filter hook forward priority 100; policy accept;
  iifname "lan0" oifname "wan" counter drop
 }
}
""", check=True)


def server_network(ip, ns, origin, file, repair=False):
    ip("netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
    ip("-n", ns, "-6", "addr", "add", "2001:db8:3::1/64", "dev", "exit0", "nodad")
    ip("-n", origin, "-6", "addr", "add", "2001:db8:3::2/64", "dev", "app", "nodad")
    ip("-n", origin, "-6", "addr", "add", f"2001:db8:3::{ns}/64", "dev", "app", "nodad")
    config = json.loads(file.read_text())
    if repair:
        config["gateway_repair"] = True
    config["floor_outer_mtu"] = 1400
    config["tun"]["ipv6"] = dict(local="fd77::2", peer="fd77::1", lan="fd10::/64",
                                  egress="2001:db8:3::1")
    file.write_text(json.dumps(config))


def profile(c, d):
    c.update(floor_outer_mtu=1400, dashboard_lan=True, dashboard_history_file=str(d/"archive"))
    c["tun"]["ipv6"] = dict(local="fd77::1", peer="fd77::2", lan="fd10::/64")


def request(path):
    conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=2)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        assert response.status == 200
        body = response.read()
        assert all(x not in body for x in (b"192.0.2.", b"192.168.10.", b"fd10:", b"private_key"))
        return body.decode() if path == "/metrics" else json.loads(body)
    finally:
        conn.close()


def ping(host):
    return sp.run(["ip", "netns", "exec", "lan", "ping", "-6", "-c1", "-W1",
                   "2001:db8:3::" + host], stdout=sp.DEVNULL).returncode == 0


def live():
    return request("/api/live")["latest"]["failover"]


def check_peers():
    rules = json.loads(sp.check_output(["nft", "-j", "list", "ruleset"]))["nftables"]
    peers = next(r["set"] for r in rules if r.get("set", {}).get("name") == "peers")
    for address in ("192.0.2.2", "192.0.2.3"):
        sp.run(["nft", "get", "element", peers["family"], peers["table"], "peers",
                "{", address, "}"], check=True, stdout=sp.DEVNULL)
    assert b"counter packets 0 " in sp.check_output(["nft", "list", "table", "inet", "leak"])


def check(wait, backup):
    check_peers()
    wait("IPv6 through selected VPS", lambda: ping("b" if backup else "a"))
    wait("panel selection", lambda: live()["backup_active"] == backup)
    wait("IPv4 LAN meter", lambda: any(row[2] and row[3] for row in
                                       request("/api/live")["devices"]["rows"].values()))


def outage(ip, wait, connected, daemon, restart):
    check(wait, False)
    before = live()["timeouts"]
    for link in ("va", "vb"):
        ip("link", "set", link, "down")
    wait("both VPS unavailable", lambda: live()["timeouts"] > before and live()["unavailable"])
    assert not ping("2") and not connected("a")
    assert sp.run(["ip", "netns", "exec", "lan", "ping", "-c1", "-W1", "11.0.0.2"],
                  stdout=sp.DEVNULL).returncode != 0
    check_peers()
    assert "perekat_failover_unavailable 1" in request("/metrics")
    assert live()["switches"] == 2

    def totals():
        buckets = request("/api/hour")[1]
        return [sum(b[k] for b in buckets) for k in ("server_switches", "unavailable_ms")]

    wait("outage archived", lambda: totals()[1] > 0)
    ip("link", "set", "vb", "up")
    wait("backup recovered", lambda: connected("b") and live()["switches"] == 3)
    check(wait, True)
    wait("switches archived", lambda: totals()[0] == 3)
    recorded = totals()
    daemon.terminate()
    assert daemon.wait(timeout=10) == 0
    ip("link", "set", "va", "up")
    process = restart()

    # SIGTERM removes policy. Send no LAN traffic until the new gateway
    # has installed its rules and started publishing its own snapshots.
    def ready():
        assert process.poll() is None
        try:
            return request("/api/live")["latest"] is not None
        except OSError:
            return False

    wait("new gateway installed", ready)
    wait("restarted client", lambda: connected("a"))
    check(wait, False)
    assert totals() == recorded
    print("history restored after daemon restart")


def repair_and_reload(ip, wait, binary, file, c, state):
    c["routing"]["devices"][0]["direct_domains"] = ["direct.invalid"]
    file.write_text(json.dumps(c))
    sp.run([binary, "reload", "--config", file], check=True)
    for target, reason in [("192.0.2.3", "peer"), ("direct.invalid", "direct")]:
        conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=2)
        conn.request("GET", "/api/explain", headers={
            "X-Perekat-Client": "192.168.10.2", "X-Perekat-Target": target})
        response = conn.getresponse()
        assert response.status == 200
        data = json.loads(response.read())
        assert reason in data.values(), data
        conn.close()
    before = state()["gateway_repair"]["repairs"]
    ip("-6", "rule", "del", "priority", str(c["gateway"]["rule_priority"]))
    ip("-6", "route", "flush", "table", str(c["gateway"]["table_id"]))
    check_peers()
    def restored():
        rules = json.loads(sp.check_output(["ip", "-6", "-j", "rule"]))
        routes = json.loads(sp.check_output(["ip", "-6", "-j", "route", "show",
                                             "table", str(c["gateway"]["table_id"])]))
        return (any(r["priority"] == c["gateway"]["rule_priority"] for r in rules)
                and any(r.get("type") == "blackhole" for r in routes)
                and any(r.get("dev") == c["tun"]["name"] for r in routes)
                and state()["gateway_repair"]["repairs"] > before and ping("b"))

    wait("dual-stack repair", restored)
    wait("gateway metrics", lambda: "perekat_gateway_repairs_total" in request("/metrics"))
    metrics = request("/metrics")
    for marker in ("perekat_path_qos_rate_kbps", "perekat_destination_mtu_entries",
                   "perekat_path_tls_target"):
        assert marker in metrics, marker
    wait("repair archived", lambda: any(b["repairs"] for b in request("/api/hour")[1]))
    ip("netns", "exec", "b", "nft", "delete", "table", "inet", "pkgw_706b30")
    wait("server firewall restored", lambda: ping("b"))
    check_peers()
