#!/usr/bin/env python3
"""Black out the entire WAN under one established LAN ↔ origin TCP stream.

Run inside test_managed.py's private unshare wrapper with an empty tmpfs on
/run. Optionally restore a single transport first and hold the others down
through both FINs. --max-resume-ms 0 disables only the performance assertion.
"""

import argparse
import json
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_path_stall import PROTOCOLS, bulk, ready
from test_syn_hedge import require_private_lab
from test_telemetry import expect
from test_tls_stall import ROLES, dashboard


ENDPOINT = """
import hashlib, json, socket, sys, time
side, sender, host, exit_ip, count, kib = sys.argv[1:]
if side == "server":
    listener = socket.socket()
    listener.bind(("", 34919))
    listener.listen(1)
    print("ready", flush=True)
    conn, peer = listener.accept()
    listener.close()
    assert peer[0] == exit_ip
else:
    conn = socket.create_connection((host, 34919), timeout=5)

conn.settimeout(35 + int(count) * .05)
h = hashlib.sha256()
total = 0
reads = []
if side == sender:
    for i in range(int(count)):
        data = i.to_bytes(4, "big") * (int(kib) * 256)
        conn.sendall(data)
        h.update(data)
        total += len(data)
        time.sleep(.05)
    conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == b"K" and conn.recv(1) == b""
else:
    while data := conn.recv(65536):
        reads.append(time.monotonic_ns())
        h.update(data)
        total += len(data)
    assert total == int(count) * int(kib) * 1024
    conn.sendall(b"K")
    conn.shutdown(socket.SHUT_WR)
conn.close()
print(json.dumps(dict(sha256=h.hexdigest(), bytes=total, reads=reads)))
"""


def block(restore=None):
    rules = ["flush chain ip edge asym_cut"]
    if restore != "all":
        match = "" if not restore else f"ip protocol != {PROTOCOLS[restore]}"
        for side, field in (("up", "daddr"), ("down", "saddr")):
            rules.append(f"add rule ip edge asym_cut ip {field} {lab.PEER} {match} "
                         f'counter drop comment "cut-{side}"')
    lab.nft(lab.ISP, "\n".join(rules) + "\n")


def max_gap(reads):
    return max((b - a for a, b in zip(reads, reads[1:])), default=0) / 1e6


def trial(args, nodes, cleanup):
    def spawn(node, *cmd):
        p = subprocess.Popen(lab.ns(node, *cmd), stdout=subprocess.PIPE, text=True)
        cleanup.callback(lab.stop_proc, p)
        return p

    def snapshot(role):
        return json.loads((nodes / f"{role}-status.json").read_text())

    sender = "server" if args.direction == "download" else "client"
    receiver = "client" if sender == "server" else "server"
    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    daemons = []
    for role, node in ROLES.items():
        file = nodes / f"{role}.json"
        if args.transport != "all":
            cfg = json.loads(file.read_text())
            cfg["paths"] = [p for p in cfg["paths"] if p["transport"] == args.transport]
            file.write_text(json.dumps(cfg))
        daemons.append(spawn(node, args.binary, "--config", file))
    end = time.monotonic() + 15
    while not all((nodes / f"{role}-status.json").exists() and ready(snapshot(role))
                  and bulk(snapshot(role)) for role in ROLES):
        assert time.monotonic() < end and all(p.poll() is None for p in daemons)
        time.sleep(.1)

    count = (args.cut_ms + 49) // 50 + 120
    peers = {}
    for role, node in (("server", lab.ORIGIN), ("client", lab.LAN)):
        peers[role] = spawn(node, "python3", "-c", ENDPOINT, role, sender,
                            lab.ORIGIN_IP, lab.PEER_OUT, count, args.block_kib)
        if role == "server":
            expect(peers[role], "ready")
    time.sleep(2)
    before = snapshot(sender)
    assert snapshot(receiver)["split_tcp"]["bytes_rx"] >= 10 * args.block_kib * 1024
    for role in ROLES:
        initial = snapshot(role)
        assert ready(initial) and initial["split_tcp"]["active_streams"] == 1
    initial_health = snapshot("client").get("reachability")
    check_health = args.cut_ms > 3000 and initial_health is not None
    if check_health:
        assert initial_health["state"] == "online", initial_health
        cursor = dashboard()["history"][-1]["t"]

    block()
    cut = time.monotonic_ns()
    first = lab.wire_counters()
    until = cut + args.cut_ms * 1_000_000
    time.sleep(max(0, (until - time.monotonic_ns()) / 1e9))
    assert all(p.poll() is None for p in [*daemons, *peers.values()])
    during = snapshot(sender)
    if check_health:
        lost = snapshot("client")["reachability"]
    last = lab.wire_counters()
    restoring = time.monotonic_ns()
    block(args.restore)
    restored = time.monotonic_ns()
    drops = {d: last["cut-" + d]["packets"] for d in ("up", "down")}
    assert all(drops.values()), drops
    for proto in PROTOCOLS:
        for side in ("up", "down"):
            key = f"{proto}-{side}"
            assert last[key] == first[key], (key, first[key], last[key])

    # Read the receiver's timestamps after the transfer. No polling of a
    # dashboard or waiting for the next snapshot enters the measured gap.
    results = {}
    deadline = time.monotonic() + 45 + args.cut_ms * args.block_kib / 200_000
    for role in (receiver, sender):
        out, _ = peers[role].communicate(timeout=max(.1, deadline - time.monotonic()))
        assert peers[role].returncode == 0, (role, peers[role].returncode)
        results[role] = json.loads(out)
    wire = lab.wire_counters()
    assert not any(wire[key]["packets"] for key in ("clear-up", "clear-down")), wire
    if args.restore != "all":
        for proto in PROTOCOLS:
            for side in ("up", "down"):
                key = f"{proto}-{side}"
                assert (wire[key]["packets"] > last[key]["packets"]) == (proto == args.restore), key
    # A slow TCP carrier can deliver the entire backlog between consecutive
    # status snapshots. Wait outside the measurement for fresh route evidence.
    deadline = time.monotonic() + 4
    while True:
        assert all(p.poll() is None for p in daemons)
        final = {role: snapshot(role) for role in ROLES}
        assert all(row["split_tcp"]["total_streams"] == 1 for row in final.values())
        if all(row["authenticated"] and bulk(row) for row in final.values()):
            if not check_health or final["client"]["reachability"]["state"] == "online":
                break
        assert time.monotonic() < deadline, "no route after stream completion"
        time.sleep(.1)
    after = final[sender]
    assert all(r["bytes"] == count * args.block_kib * 1024 for r in results.values())
    assert results[sender]["sha256"] == results[receiver]["sha256"]
    reads = results[receiver]["reads"]
    pre = [t for t in reads if t < cut]
    post = [t for t in reads if t >= restoring]
    assert len(pre) > 1 and len(post) > 1
    # Frames already past the ISP can still be queued by netem and the TCP
    # receiver. Require a silent interval after they have drained.
    drain = min(args.cut_ms // 2, max(250, 2 * args.rtt_ms))
    assert not any(cut + drain * 1_000_000 <= t < restoring for t in reads)
    resumed = max(0, post[0] - restored) / 1e6
    upper = (post[0] - restoring) / 1e6
    report = dict(transport=args.transport, restore=args.restore, direction=args.direction,
                  rtt_ms=args.rtt_ms, block_kib=args.block_kib, cut_ms=args.cut_ms,
                  actual_cut_ms=(restoring - cut) / 1e6, drops=drops, resumed_ms=resumed,
                  resume_upper_ms=upper, max_gap_ms=max_gap(reads),
                  before_gap_ms=max_gap(pre), after_gap_ms=max_gap(post),
                  bulk=[bulk(s) for s in (before, during, after)],
                  retransmits=after["split_tcp"]["retransmits"],
                  payload_bytes=results[sender]["bytes"], sha_verified=True,
                  sha256=results[sender]["sha256"])
    if check_health:
        recovered = final["client"]["reachability"]
        report["reachability"] = recovered
        assert lost["state"] == "unconfirmed" and lost["current_gap_ms"] > 0, lost
        assert recovered["current_gap_ms"] is None and recovered["last_gap_ms"] > 0
        assert recovered["interruptions"] > initial_health["interruptions"]
        deadline = time.monotonic() + 3
        while True:
            live = dashboard()
            health = live["latest"]["reachability"]
            gaps = [p["probe_gap_ms"] for p in live["history"]
                    if p["t"] > cursor and (p.get("probe_gap_ms") or 0) > 0]
            if (health["state"] == "online" and gaps
                    and health["interruptions"] >= recovered["interruptions"]):
                report["probe_gaps_ms"] = gaps
                break
            assert time.monotonic() < deadline, (health, gaps)
            time.sleep(.1)
    print(json.dumps(report), flush=True)
    if args.max_resume_ms:
        # A first read on an old connection must not hide a second stall
        # while the replacement handshake and route selection converge.
        assert resumed <= args.max_resume_ms, (resumed, args.max_resume_ms)
        assert report["after_gap_ms"] <= args.max_resume_ms, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--direction", choices=["upload", "download"], default="download")
    parser.add_argument("--transport", choices=["all", "quic", "tls"], default="all")
    parser.add_argument("--restore", choices=["all", *PROTOCOLS], default="all")
    parser.add_argument("--cut-ms", type=int, default=5000)
    parser.add_argument("--rtt-ms", type=int, default=30)
    parser.add_argument("--block-kib", type=int, default=1)
    parser.add_argument("--max-resume-ms", type=int, default=700)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.transport != "all" and args.restore not in ("all", args.transport):
        parser.error("--restore must select a configured transport")
    if (args.cut_ms < 100 or min(args.rtt_ms, args.max_resume_ms) < 0
            or not 1 <= args.block_kib <= 512):
        parser.error("expected a cut >=100 ms, nonnegative RTT/gap and 1..512 KiB per block")
    require_private_lab()
    with ExitStack() as cleanup:
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, args.rtt_ms)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        trial(args, Path(work) / "nodes", cleanup)


if __name__ == "__main__":
    main()
