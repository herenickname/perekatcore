"""Run only inside the private lab namespaces (docs/perekat/failover.md)."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

if (not __debug__ or any(os.readlink(f"/proc/self/ns/{ns}") == os.readlink(f"/proc/1/ns/{ns}")
                         for ns in ("net", "mnt"))
        or sp.check_output(["findmnt", "-n", "-o", "FSTYPE", "/run"]).splitlines()[-1:] != [b"tmpfs"]):
    raise SystemExit("requires private net/mount namespaces, tmpfs /run and Python assertions")

binary = sys.argv[1]
children = []
service = """
import socketserver, sys
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(16) == b'ping':
            self.request.sendall(sys.argv[1].encode())
socketserver.ThreadingTCPServer(('0.0.0.0', 9080), Handler).serve_forever()
"""


def ip(*args):
    sp.run(["ip", *args], check=True)


def start(ns, *args):
    p = sp.Popen(["ip", "netns", "exec", ns, *args] if ns else args)
    children.append(p)
    return p


def echo():
    try:
        with socket.create_connection(("10.77.0.2", 9080), timeout=.6) as s:
            s.sendall(b"ping")
            return s.recv(16).decode()
    except OSError:
        return None


def wait(label, predicate, timeout=35):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            print(label, flush=True)
            return
        time.sleep(.2)
    raise AssertionError(label)


def managed(d):
    ip("link", "set", "lo", "up")
    ip("netns", "add", "lan")
    ip("link", "add", "lan0", "type", "veth", "peer", "name", "pc", "netns", "lan")
    ip("addr", "add", "192.168.10.1/24", "dev", "lan0")
    ip("link", "set", "lan0", "up")
    ip("-n", "lan", "addr", "add", "192.168.10.2/24", "dev", "pc")
    ip("-n", "lan", "link", "set", "pc", "up")
    ip("-n", "lan", "route", "add", "default", "via", "192.168.10.1")
    dual = "--dual" in sys.argv
    if dual:
        import network_lab as lab
        lab.client_network(ip)
    clients = []
    for i, ns in enumerate(["a", "b"], 2):
        origin = "exit" + ns
        ip("netns", "add", origin)
        ip("-n", ns, "link", "set", "lo", "up")
        ip("-n", ns, "link", "add", "exit0", "type", "veth", "peer", "name", "app", "netns", origin)
        ip("-n", ns, "addr", "add", "11.0.0.1/24", "dev", "exit0")
        ip("-n", ns, "link", "set", "exit0", "up")
        ip("-n", origin, "addr", "add", "11.0.0.2/24", "dev", "app")
        ip("-n", origin, "link", "set", "app", "up")
        start(origin, sys.executable, "-c", service, ns)
        sp.run([binary, "init", "--out", d/ns, "--server-ip", f"192.0.2.{i}",
                "--client-interface", "wan", "--lan-interface", "lan0",
                "--lan-cidr", "192.168.10.0/24", "--server-interface", "exit0",
                "--egress-ip", "11.0.0.1"], check=True)
        clients.append(json.loads((d/ns/"client.json").read_text()))
        if dual:
            lab.server_network(ip, ns, origin, d/ns/"server.json", "--combined" in sys.argv)
        start(ns, binary, "--config", d/ns/"server.json")
    c, backup = clients
    c["failover"] = dict(identity=backup["identity"], peers=[p["peer"] for p in backup["paths"]])
    if "--only" in sys.argv:
        index = ["quic", "tls"].index(sys.argv[sys.argv.index("--only")+1])
        c["paths"] = [c["paths"][index]]
        c["failover"]["peers"] = [c["failover"]["peers"][index]]
    if dual:
        lab.profile(c, d)
        if "--combined" in sys.argv:
            c["gateway_repair"] = True
            for path in c["paths"]:
                if "tls" in path:
                    path["tls"]["min_connections"] = 1
            c.setdefault("traffic", {}).update(qos={}, destination_mtu=True)
            c["routing"]["devices"] = [dict(client="192.168.10.2", tunnel_domains=["test.invalid"])]
    file = d/"a"/"client.json"
    file.write_text(json.dumps(c))
    sp.run([binary, "check-config", "--config", file], check=True)
    daemon = start(None, binary, "--config", file)

    def state():
        file = d/"a"/"client-status.json"
        return json.loads(file.read_text()) if file.exists() else {}

    def connected(which):
        body = """import socket, sys
try:
    with socket.create_connection(('11.0.0.2', 9080), timeout=1) as s:
        s.sendall(b'ping')
        sys.exit(s.recv(16).decode() != sys.argv[1])
except OSError:
    sys.exit(1)
"""
        return sp.run(["ip", "netns", "exec", "lan", sys.executable, "-c", body, which]).returncode == 0

    wait("init paths ready", lambda: sum(p["outer_mtu"] is not None or p["inner_mtu"] is not None
                                        for p in state().get("paths", [])) == len(c["paths"]))
    def intercept():
        return "--combined" not in sys.argv or any(
            row.get("set", {}).get("name") == "intercept" and row["set"].get("elem")
            for row in json.loads(sp.check_output(["nft", "-j", "list", "ruleset"]))["nftables"])

    wait("TCP intercept ready", intercept)
    wait("LAN to primary", lambda: connected("a"))
    if dual:
        lab.check(wait, False)
    wait("Split-TCP primary", lambda: state()["split_tcp"]["bytes_rx"] >= 1)
    stream = start("lan", sys.executable, "-c", """import socket, sys, pathlib
with socket.create_connection(('11.0.0.2', 9080), timeout=3) as s:
    s.sendall(b'ping')
    assert s.recv(16) == b'a'
    pathlib.Path(sys.argv[1]).touch()
    s.settimeout(30)
    try:
        assert not s.recv(16)
    except ConnectionResetError:
        pass
""", d/"connected")
    wait("persistent stream open", lambda: (d/"connected").exists())
    wait("stream accounted", lambda: state()["split_tcp"]["bytes_rx"] >= 2)
    assert stream.poll() is None
    ip("link", "set", "va", "down")
    wait("LAN to backup", lambda: state()["failover"]["backup_active"] and intercept() and connected("b"))
    assert stream.wait(timeout=5) == 0
    if dual:
        lab.check(wait, True)
        if "--combined" in sys.argv:
            lab.repair_and_reload(ip, wait, binary, file, c, state)
            lab.check(wait, True)
    wait("Split-TCP backup", lambda: state()["split_tcp"]["bytes_rx"] >= 3)
    ip("link", "set", "va", "up")
    wait("LAN to primary again", lambda: state()["failover"]["switches"] == 2 and intercept() and connected("a"))
    wait("Split-TCP restored", lambda: state()["split_tcp"]["bytes_rx"] >= 4)
    if dual:
        lab.outage(ip, wait, connected, daemon, lambda: start(None, binary, "--config", file))


def run(d):
    ip("link", "add", "wan", "type", "bridge")
    ip("addr", "add", "192.0.2.1/24", "dev", "wan")
    ip("addr", "add", "192.0.2.11/24", "dev", "wan")
    ip("link", "set", "wan", "up")
    for i, ns in enumerate(["a", "b"], 2):
        ip("netns", "add", ns)
        ip("link", "add", "name", "v"+ns, "type", "veth", "peer", "name", "eth0", "netns", ns)
        ip("link", "set", "v"+ns, "master", "wan")
        ip("link", "set", "v"+ns, "up")
        ip("-n", ns, "addr", "add", f"192.0.2.{i}/24", "dev", "eth0")
        ip("-n", ns, "addr", "add", f"192.0.2.{i+10}/24", "dev", "eth0")
        ip("-n", ns, "link", "set", "eth0", "up")
        if "--managed" not in sys.argv:
            start(ns, sys.executable, "-c", service, ns)

    if "--managed" in sys.argv:
        return managed(d)

    keys = {k: sp.check_output([binary, "keygen", "--out", d/k], text=True).strip()
            for k in ("a", "b", "ca", "cb", "wrong")}

    def node(ns, key, peer, local, **extra):
        client = ns is None
        a, b = ("1", "2") if client else ("2", "1")
        second = "192.0.2.11:0" if client else f"192.0.2.{12 if ns == 'a' else 13}:7000"
        cfg = dict(role="client" if client else "server",
                   private_key_file=str(d/key), peer_public_key=keys[peer],
                   tun=dict(name="pk0", local="10.77.0."+a, peer="10.77.0."+b),
                   paths=[dict(name="wan", local=local, peer="192.0.2.2:7000" if client else None),
                          dict(name="wan2", local=second, peer="192.0.2.12:7000" if client else None)],
                   **extra)
        file = d/(key+".json")
        file.write_text(json.dumps(cfg))
        return start(ns, binary, "--config", file)

    def stats():
        return json.loads((d/"stats").read_text())["failover"]

    def paths():
        return [p["transport_ready"] for p in json.loads((d/"stats").read_text())["paths"]]

    node("a", "a", "ca", "192.0.2.2:7000")
    wrong = node("b", "wrong", "cb", "192.0.2.3:7000")
    node(None, "ca", "a", "192.0.2.1:0", stats_file=str(d/"stats"),
         failover=dict(private_key_file=str(d/"cb"), peer_public_key=keys["b"],
                       peers=["192.0.2.3:7000", "192.0.2.13:7000"]))
    wait("primary TCP", lambda: echo() == "a")
    wait("two usable paths", lambda: paths() == [True, True])
    ip("-n", "a", "addr", "del", "192.0.2.12/24", "dev", "eth0")
    wait("second path expired", lambda: paths() == [True, False])
    time.sleep(3)
    assert echo() == "a" and stats()["attempts"] == 0
    print("single path loss OK")
    ip("link", "set", "va", "down")
    wait("invalid server key timed out", lambda: stats()["timeouts"] >= 1)
    assert not stats()["backup_active"] and echo() is None and wrong.poll() is None
    wrong.terminate()
    wrong.wait(timeout=5)
    node("b", "b", "cb", "192.0.2.3:7000")
    wait("backup TCP", lambda: stats()["backup_active"] and echo() == "b")
    ip("link", "set", "va", "up")
    time.sleep(2)
    assert echo() == "b"
    wait("primary restored TCP", lambda: stats()["switches"] == 2 and echo() == "a")
    previous = stats()["timeouts"]
    ip("link", "set", "va", "down")
    ip("link", "set", "vb", "down")
    wait("both unavailable", lambda: stats()["timeouts"] > previous)
    assert stats()["switches"] == 2 and echo() is None
    assert b"dev pk0" in sp.check_output(["ip", "route", "get", "10.77.0.2"])
    ip("link", "set", "vb", "up")
    wait("backup after total outage", lambda: stats()["switches"] == 3 and echo() == "b")


with tempfile.TemporaryDirectory(prefix="failover-", dir="/run") as temp:
    try:
        run(Path(temp))
    finally:
        for child in children:
            child.terminate()
        for child in children:
            child.wait(timeout=5)
