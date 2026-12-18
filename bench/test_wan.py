#!/usr/bin/env python3
"""Private dual-WAN lab, including asymmetric delay and lease replacement."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import honest_bench as lab
from test_syn_hedge import require_private_lab


def trial(binary, work, procs, combined=False):
    def spawn(node, *args):
        p = subprocess.Popen(lab.ns(node, *args), stdout=subprocess.DEVNULL)
        procs.append(p)
        return p

    def link(state):
        lab.run("ip", "-n", lab.CLIENT, "link", "set", "cw", state)

    lab.run("ip", "link", "add", "lte", "netns", lab.CLIENT, "type", "veth",
            "peer", "name", "cell", "netns", lab.SERVER)
    for node, dev, addr in [(lab.CLIENT, "lte", "10.74.0.2"), (lab.SERVER, "cell", "10.74.0.1")]:
        if node == lab.SERVER:
            lab.run("ip", "-n", node, "addr", "add", addr + "/24", "dev", dev)
        lab.run("ip", "-n", node, "link", "set", dev, "mtu", "1400", "up")
    # Count both directions before any potential cleartext can escape.
    for node, wired, cell, port in [(lab.CLIENT, "cw", "lte", "dport"),
                                    (lab.SERVER, "sw", "cell", "sport")]:
        lab.nft(node, f'''table ip guard {{
 chain post {{ type filter hook postrouting priority 110; policy accept;
  oifname "{wired}" udp {port} 443 counter accept comment "wire"
  oifname "{cell}" udp {port} 444 counter accept comment "lte"
  oifname {{ "{wired}", "{cell}" }} counter drop comment "leak"
 }}
}}''')

    def counters(node):
        items = json.loads(lab.run(*lab.ns(node, "nft", "-j", "list", "table", "ip", "guard")).stdout)
        return {r["comment"]: next(x["counter"]["bytes"] for x in r["expr"] if "counter" in x)
                for item in items["nftables"] if (r := item.get("rule"))}

    roles = {"server": lab.SERVER, "client": lab.CLIENT}
    pub = {role: lab.run(binary, "keygen", "--out", work / role).stdout.strip() for role in roles}
    procs.append(lab.start_udp_echo_server(None))
    for role, node in roles.items():
        client = role == "client"
        paths = []
        for name, dev, addr, port, cost in [
            ("wire", "cw" if client else "sw", lab.PEER, 443, 0),
            ("lte", "lte" if client else "cell", "10.74.0.1", 444, 35),
        ]:
            path = dict(name=name, transport="udp", interface=dev, wan_cost_ms=cost,
                        local=f"0.0.0.0:{0 if client else port}", outer_mtu=1500 if not cost else 1400)
            if client:
                path["peer"] = f"{addr}:{port}"
            paths.append(path)
        gateway = (dict(mode=role, lan_interface="lan0", source_cidr="192.0.2.0/24",
                        table_id=47109, rule_priority=17811) if client else
                   dict(mode=role, egress_interface="egress0", egress_source_ip=lab.PEER_OUT))
        cfg = dict(role=role, private_key_file=str(work / role),
                   peer_public_key=pub["server" if client else "client"], paths=paths,
                   tun=dict(name="rt0", local=lab.TUN_CLIENT if client else lab.TUN_SERVER,
                            peer=lab.TUN_SERVER if client else lab.TUN_CLIENT),
                   stats_file=str(work / (role + ".stats")), gateway=gateway,
                   traffic=dict(realtime_udp_ports=[lab.ECHO_PORT], realtime_tcp_ports=[5202]),
                   split_tcp=dict(enabled=True))
        if combined:
            cfg["traffic"].update(destination_mtu=True,
                                  qos=dict(initial_kbps=2500, max_kbps=3000))
        if client and "--standby" in sys.argv:
            cfg["failover"] = dict(
                private_key_file=str(work / "standby"),
                peer_public_key=lab.run(binary, "keygen", "--out", work / "reserve").stdout.strip(),
                peers=["203.0.113.201:443", "203.0.113.202:444"])
            lab.run(binary, "keygen", "--out", work / "standby")
        file = work / (role + ".json")
        file.write_text(json.dumps(cfg))
        lab.run(*lab.ns(node, binary, "check-config", "--config", file))
        spawn(node, binary, "--config", file)

    def wait(bulk, rt, renewed=False):
        deadline = time.monotonic() + 30
        actual = {}
        while time.monotonic() < deadline:
            assert all(p.poll() is None for p in procs), "process exited"
            for role in roles:
                file = work / (role + ".stats")
                if file.exists():
                    snap = json.loads(file.read_text())
                    actual[role] = (snap["bulk_path"], snap["realtime_path"])
                    if role == "client" and renewed and snap["paths"][1]["rebinds"] < 2:
                        actual.pop(role)
            if list(actual.values()) == [(bulk, rt)] * 2:
                return json.loads((work / "client.stats").read_text())["paths"]
            time.sleep(.2)
        raise TimeoutError(actual)

    def echo():
        assert lab.run_udp_probe(.6)["received"] > 0

    cold = wait(0, 0)
    assert cold[1]["link_down"] and cold[1]["bound_ifindex"] is None
    if "--standby" in sys.argv:
        lab.run(*lab.ns(lab.CLIENT, binary, "reload", "--config", work / "client.json"))
    echo()
    lab.run("ip", "-n", lab.CLIENT, "addr", "add", "10.74.0.2/24", "dev", "lte")
    lab.run(*lab.ns(lab.ISP, "tc", "qdisc", "replace", "dev", "priv0", "root",
                    "netem", "delay", "95ms"))
    before = wait(0, 1)
    for path, dev in zip(before, ["cw", "lte"]):
        index = json.loads(lab.run("ip", "-n", lab.CLIENT, "-j", "link", "show", dev).stdout)[0]["ifindex"]
        assert path["bound_ifindex"] == index and path["transport_ready"]
    start = {node: counters(node) for node in roles.values()}
    # A second echo port has no realtime rule. Verify both L3 directions
    # without any concurrent TCP streams or reliance on probe counters.
    game_port = lab.ECHO_PORT
    try:
        for path_id in (0, 1):
            lab.ECHO_PORT = game_port + 1 - path_id
            if path_id == 0:
                procs.append(lab.start_udp_echo_server(None))
                time.sleep(.2)
            echo()
            time.sleep(.8)
            after = wait(0, 1)
            for field in ("inner_tx_bytes", "inner_rx_bytes"):
                delta = [a[field] - b[field] for a, b in zip(after, before)]
                assert delta[path_id] > 0 and delta[1 - path_id] == 0, (field, delta)
            before = after
    finally:
        lab.ECHO_PORT = game_port
    print("PASS L3 UDP bulk and realtime, both directions", flush=True)
    for port in (5201, 5202):
        server = spawn(lab.ORIGIN, "iperf3", "-s", "-1", "-p", port)
        time.sleep(.3)
        if combined:
            initial = json.loads((work / "server.stats").read_text())["paths"]
        load = spawn(lab.LAN, "iperf3", "-c", lab.ORIGIN_IP, "-p", port, "-t", 3, "-b", "2M", "-R")
        echo()
        assert load.wait(timeout=20) == server.wait(timeout=10) == 0
        procs.remove(load)
        procs.remove(server)
        time.sleep(.7)
        after = wait(0, 1)
        delta = [a["split_rx_bytes"] - b["split_rx_bytes"] for a, b in zip(after, before)]
        assert delta[port-5201] > 100000 and delta[port-5201] > max(0, delta[5202-port])*3, delta
        assert after[1]["inner_rx_bytes"] > before[1]["inner_rx_bytes"]
        if combined and port == 5202:
            final = json.loads((work / "server.stats").read_text())["paths"]
            assert final[1]["qos"]["split_deferrals"] == initial[1]["qos"]["split_deferrals"]
        print("PASS TCP", port, "split_rx delta", delta, flush=True)
        before = after
    for node in roles.values():
        end = counters(node)
        assert all(end[k] > start[node][k] for k in ("wire", "lte")), end
    if combined:
        from transport_load import exercise
        exercise(lab, spawn, procs, work, link, wait)
    else:
        link("down")
        wait(1, 1)
        echo()
    lab.run(*lab.ns(lab.ISP, "tc", "qdisc", "del", "dev", "priv0", "root"))
    link("up")
    lab.run("ip", "-n", lab.CLIENT, "route", "replace", lab.PEER + "/32", "via", lab.ISP_PRIV)
    wait(0, 0)
    lab.run("ip", "-n", lab.CLIENT, "addr", "del", "10.74.0.2/24", "dev", "lte")
    lab.run("ip", "-n", lab.CLIENT, "addr", "add", "10.74.0.3/24", "dev", "lte")
    wait(0, 0, True)
    link("down")
    paths = wait(1, 1, True)
    assert paths[1]["carrier_local"].startswith("10.74.0.3:")
    echo()
    for node in roles.values():
        assert counters(node)["leak"] == 0
    assert all(lab.wire_counters()[key]["packets"] == 0 for key in ("clear-up", "clear-down"))
    print("PASS failover, recovery, lease change, no leaks")


def main():
    require_private_lab()
    created, procs = [], []
    try:
        lab.setup_topology(created, 100, 10)
        with tempfile.TemporaryDirectory(prefix="wan-", dir="/run") as work:
            try:
                trial(Path(sys.argv[1]).resolve(strict=True), Path(work), procs,
                      combined="--combined" in sys.argv)
            finally:
                for proc in reversed(procs):
                    lab.stop_proc(proc)
    finally:
        lab.teardown_topology(created)


if __name__ == "__main__":
    main()
