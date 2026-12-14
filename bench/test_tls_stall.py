#!/usr/bin/env python3
"""Cut one established TLS socket in one direction in the private managed lab.

Use test_managed.py's unshare wrapper with an empty tmpfs on /run. The default
limit is 700 ms between reads. Set --max-gap-ms 0 for an older baseline binary
without per-socket telemetry. Use --no-cut --idle-seconds 10 to check a clean
pool across an idle period followed by uninterrupted traffic.
"""

import argparse
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab


HOST = "203.0.114.91"
ROLES = {"server": lab.SERVER, "client": lab.CLIENT}

# One accept and one connect. A disconnect cannot be hidden by reconnecting.
STREAM = r"""
import hashlib, json, socket, sys, time
side, sender, host, count, block_kib = sys.argv[1:]
if side == "server":
    listener = socket.socket()
    listener.bind(("", 34916))
    listener.listen(1)
    stream, peer = listener.accept()
    listener.close()
    stream.settimeout(35)
    assert stream.recv(1) == b"X"
else:
    stream = socket.create_connection((host, 34916), timeout=8)
    stream.settimeout(35)
    stream.sendall(b"X")
digest = hashlib.sha256()
total = 0
gap = gap_start = 0
first = previous = None
if side == sender:
    for i in range(int(count)):
        data = i.to_bytes(4, "big") * (256 * int(block_kib))
        stream.sendall(data)
        digest.update(data)
        total += len(data)
        time.sleep(.05)
    stream.shutdown(socket.SHUT_WR)
else:
    while data := stream.recv(65536):
        now = time.monotonic_ns()
        if previous is not None:
            if now - previous > gap:
                gap = now - previous
                gap_start = previous
        else:
            first = now
        previous = now
        digest.update(data)
        total += len(data)
stream.close()
print(json.dumps(dict(sha256=digest.hexdigest(), bytes=total, max_gap_ms=gap/1e6,
                      first_ns=first, last_ns=previous, gap_start_ns=gap_start)))
"""


def run(node, *args):
    return lab.run(*lab.ns(node, *args)).stdout


def socket_bytes(direction):
    # Use the client-side tuple before NAT, even for the download case.
    field = "bytes_received" if direction == "download" else "bytes_sent"
    lines = run(lab.CLIENT, "ss", "-Htin", "state", "established", "dst", lab.PEER + ":443")
    ports = {}
    rows = lines.splitlines()
    for i, row in enumerate(rows):
        if lab.GW_WAN in row:
            port = int(row.split(lab.GW_WAN)[1].split()[0].split(":")[-1])
            match = re.search(rf"\b{field}:(\d+)", rows[i + 1])
            ports[port] = int(match[1]) if match else 0
    return ports


def dashboard():
    response = run(lab.CLIENT, "python3", "-c", """
import http.client
conn = http.client.HTTPConnection('127.0.0.1', 8787, timeout=3)
conn.request('GET', '/api/live')
r = conn.getresponse()
assert r.status == 200
print(r.read().decode())
""")
    return json.loads(response)


def generations(pool):
    return {s["id"]: s["generation"] for s in pool.get("sockets", [])}


def assert_unchanged(initial, current):
    for role, pool in current.items():
        old = initial[role]
        assert pool["online"] and pool["generation"] == old["generation"], pool
        assert pool["connect_attempts"] == old["connect_attempts"], pool
        assert generations(pool) == generations(old), pool
        for s in pool.get("sockets", []):
            assert s["online"] and not s["stalls"] and not s["stalled"], s


def check_dashboard(before, slots, no_cut):
    reply = dashboard()
    public = reply["latest"]["paths"][0]["tls"]["sockets"]
    for key in ("id", "online", "generation", "stalls", "last_recovery_ms"):
        assert [s[key] for s in public] == [s[key] for s in slots], public
    events = [e for p in reply["history"] for e in p.get("socket_events", [])
              if e["path"] == 0]
    if no_cut:
        assert not events, events
    else:
        old = generations(before)
        for s in slots:
            if s["generation"] > old[s["id"]]:
                assert any(e["id"] == s["id"] and (e["recovered"] or e.get("reconnect"))
                           for e in events), (s, events)


def trial(args, nodes, procs):
    def spawn(node, *cmd):
        p = subprocess.Popen(lab.ns(node, *cmd), stdout=subprocess.PIPE, text=True)
        procs.append(p)
        return p

    def snapshot(role):
        return json.loads((nodes / f"{role}-status.json").read_text())

    def pools():
        return {role: snapshot(role)["paths"][0]["tls"] for role in ROLES}

    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    run(lab.ORIGIN, "ip", "addr", "add", HOST + "/32", "dev", "lo")
    run(lab.SERVER, "ip", "route", "add", HOST + "/32", "via", lab.ORIGIN_IP)
    run(lab.CLIENT, "ip", "route", "add", HOST + "/32", "via", lab.ISP_PRIV)
    for role, node in ROLES.items():
        path = nodes / f"{role}.json"
        cfg = json.loads(path.read_text())
        cfg["paths"] = [p for p in cfg["paths"] if p["transport"] == "tls"]
        cfg["paths"][0]["tls"]["connections"] = args.connections
        cfg["paths"][0]["tls"]["record_mtu"] = args.record_mtu
        path.write_text(json.dumps(cfg))
        spawn(node, args.binary, "--config", path)

    end = time.monotonic() + 12
    while time.monotonic() < end:
        if any(p.poll() is not None for p in procs):
            raise RuntimeError("daemon exited before the test")
        if all((nodes / f"{role}-status.json").exists() and snapshot(role)["bulk_path"] == 0
               for role in ROLES):
            initial = pools()
            ready = all(
                pool["online"] and (
                    (not args.max_gap_ms and "sockets" not in pool)
                    or (len(pool.get("sockets", [])) == args.connections
                        and all(s["online"] and not s["stalled"] for s in pool["sockets"]))
                ) for pool in initial.values()
            )
            if ready and len(socket_bytes(args.direction)) == args.connections:
                break
        time.sleep(.1)
    else:
        raise TimeoutError("TLS pool did not become ready")

    if args.idle_seconds:
        time.sleep(args.idle_seconds)
        assert_unchanged(initial, pools())
    sender = "server" if args.direction == "download" else "client"
    count = (args.seconds + 5) * 20
    stream = {}
    for role, node in (("server", lab.ORIGIN), ("client", lab.LAN)):
        stream[role] = spawn(node, "python3", "-c", STREAM, role, sender, HOST, count, args.block_kib)
        if role == "server":
            end = time.monotonic() + 3
            while not run(node, "ss", "-Hln", "sport", "=", ":34916"):
                if time.monotonic() >= end:
                    raise TimeoutError("origin did not start")
                time.sleep(.02)

    time.sleep(2)
    assert all(p.poll() is None for p in procs)
    before = pools()
    assert_unchanged(initial, before)
    for role in ROLES:
        assert snapshot(role)["split_tcp"]["active_streams"] == 1
    ports = socket_bytes(args.direction)
    assert len(ports) == args.connections and sum(ports.values()) > 24000, ports
    victim, drops = None, 0
    cut_start = time.monotonic_ns()
    if not args.no_cut:
        victim = max(ports, key=ports.get)
        if args.direction == "download":
            hook, match = "input", f"ip saddr {lab.PEER} tcp sport 443 tcp dport {victim}"
        else:
            hook, match = "output", f"ip daddr {lab.PEER} tcp dport 443 tcp sport {victim}"
        lab.nft(lab.CLIENT, f"""table ip labcut {{
            chain cut {{ type filter hook {hook} priority -50; policy accept;
                {match} counter drop
            }}
        }}
        """)
    time.sleep(args.seconds)
    if not args.no_cut:
        rules = run(lab.CLIENT, "nft", "list", "table", "ip", "labcut")
        run(lab.CLIENT, "nft", "delete", "table", "ip", "labcut")
        drops = int(re.search(r"counter packets (\d+)", rules)[1])
        assert drops > 0, rules
    cut_end = time.monotonic_ns()

    results = {}
    for role, p in stream.items():
        output, _ = p.communicate(timeout=40)
        assert p.returncode == 0, (role, p.returncode)
        results[role] = json.loads(output)
    after = pools()
    slots = {role: pool.get("sockets", []) for role, pool in after.items()}
    receiver = results["client" if sender == "server" else "server"]
    gap = receiver["max_gap_ms"]
    match = results["server"]["sha256"] == results["client"]["sha256"]
    report = dict(direction=args.direction, cut_seconds=0 if args.no_cut else args.seconds,
                  rtt_ms=args.rtt_ms, connections=args.connections, idle_seconds=args.idle_seconds,
                  block_kib=args.block_kib, record_mtu=args.record_mtu,
                  sender=sender, victim_port=victim, bytes_by_port=ports, dropped_packets=drops,
                  sha_verified=match, payload_bytes=results[sender]["bytes"], max_gap_ms=gap,
                  gap_start_ms=(receiver["gap_start_ns"] - cut_start) / 1e6,
                  retransmits=snapshot(sender)["split_tcp"]["retransmits"], sockets=slots)
    print(json.dumps(report), flush=True)
    assert match and all(r["bytes"] == count * args.block_kib * 1024 for r in results.values())
    assert receiver["first_ns"] < cut_start and receiver["last_ns"] > cut_end, receiver
    for role in ROLES:
        assert snapshot(role)["split_tcp"]["total_streams"] == 1
    if args.no_cut:
        assert_unchanged(initial, after)
    elif args.max_gap_ms:
        # Either peer can detect the loss first and close the transport before
        # the opposite worker reaches its own threshold.
        assert any(s["stalls"] and s["last_stall_ms"] and s["last_recovery_ms"] is not None
                   for sockets in slots.values() for s in sockets), slots
        for role, pool in after.items():
            assert pool["generation"] == before[role]["generation"], pool
            assert all(s["online"] and not s["stalled"] for s in slots[role]), pool
    if args.max_gap_ms:
        check_dashboard(before["client"], slots["client"], args.no_cut)
        assert gap <= args.max_gap_ms, (gap, args.max_gap_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--direction", choices=["download", "upload"], default="download")
    parser.add_argument("--seconds", type=int, default=20)
    parser.add_argument("--rtt-ms", type=int, default=30)
    parser.add_argument("--max-gap-ms", type=int, default=700)
    parser.add_argument("--connections", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--record-mtu", type=int, default=1440, help="TLS record MTU on both peers")
    parser.add_argument("--idle-seconds", type=int, default=0)
    parser.add_argument("--block-kib", type=int, default=1, help="payload per 50 ms write, 1..512 KiB")
    parser.add_argument("--no-cut", action="store_true", help="measure clean traffic without a drop")
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.seconds < 1 or min(args.rtt_ms, args.max_gap_ms, args.idle_seconds) < 0:
        parser.error("expected positive duration and nonnegative RTT, gap and idle time")
    if not args.no_cut and args.connections < 2:
        parser.error("a cut requires at least two sockets")
    if not 1 <= args.block_kib <= 512:
        parser.error("--block-kib must be in 1..512")
    # The generated lab has a 1200-byte probe floor and 24 bytes of IPv4/TLS overhead.
    if not 1176 <= args.record_mtu <= 9216:
        parser.error("--record-mtu must be in 1176..9216")
    require_private_lab()
    created, procs = [], []
    try:
        lab.setup_topology(created, 100, args.rtt_ms)
        with tempfile.TemporaryDirectory() as work:
            try:
                trial(args, Path(work) / "nodes", procs)
            finally:
                for p in reversed(procs):
                    lab.stop_proc(p)
    finally:
        lab.teardown_topology(created)


if __name__ == "__main__":
    main()
