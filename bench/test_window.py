#!/usr/bin/env python3
"""Lose the window update of a backpressured Split-TCP stream in the private lab.

Run inside the unshare wrapper documented for test_managed.py. The app reads
only after the last byte in flight has arrived and the return path is cut.
"""

import argparse
import json
import select
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab
from test_telemetry import expect
from test_tls_stall import dashboard


ENDPOINT = """
import hashlib, socket, sys, time
role, sender, ip, exit_ip = sys.argv[1:]
sock = socket.socket()
if role != sender:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
if role == "server":
    sock.bind(("", 34918))
    sock.listen(1)
    print("ready", flush=True)
    conn, peer = sock.accept()
    assert peer[0] == exit_ip
    sock.close()
    if role == sender:
        print("accepted", flush=True)
else:
    sock.connect((ip, 34918))
    conn = sock
conn.settimeout(15)
h = hashlib.sha256()
if role == sender:
    for i in range(128):
        data = i.to_bytes(4, "big") * 16384
        h.update(data)
        conn.sendall(data)
    conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == b"K"
else:
    print("waiting", flush=True)
    before = int(input())
    total = 0
    while data := conn.recv(65536):
        total += len(data)
        h.update(data)
        if total > before:
            print(time.monotonic_ns(), flush=True)
            before = 1 << 60
    assert total == 8 * 1024 * 1024
    conn.sendall(b"K")
conn.close()
print(h.hexdigest(), flush=True)
"""


def trial(args, nodes, cleanup):
    def spawn(node, *cmd):
        proc = subprocess.Popen(lab.ns(node, *cmd), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        cleanup.callback(lab.stop_proc, proc)
        return proc

    def status(role):
        file = nodes / f"{role}-status.json"
        return json.loads(file.read_text()) if file.exists() else {}

    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    daemons = []
    for role, node in (("server", lab.SERVER), ("client", lab.CLIENT)):
        file = nodes / f"{role}.json"
        cfg = json.loads(file.read_text())
        cfg["paths"] = [p for p in cfg["paths"] if p["transport"] == "quic"]
        cfg["split_tcp"].update(socket_buffer_bytes=65536, max_stream_window_bytes=262144)
        file.write_text(json.dumps(cfg))
        daemons.append(spawn(node, args.binary, "--config", file))
    end = time.monotonic() + 12
    while any(status(role).get("bulk_path") != 0 for role in ("client", "server")):
        assert time.monotonic() < end and all(p.poll() is None for p in daemons)
        time.sleep(.1)

    sender, receiver, ingress = ("client", "server", "pub0") if args.direction == "upload" else (
        "server", "client", "priv0")
    peers = {}
    open_gap = None
    for role, node in (("server", lab.ORIGIN), ("client", lab.LAN)):
        if role == "client" and args.open_cut_ms:
            lab.nft(lab.ISP, 'add rule ip edge asym_cut iifname "priv0" counter drop comment "opens"\n')
        peers[role] = spawn(node, "python3", "-c", ENDPOINT, role, sender,
                            lab.ORIGIN_IP, lab.PEER_OUT)
        if role == "server":
            expect(peers[role], "ready")
        elif args.open_cut_ms:
            time.sleep(args.open_cut_ms / 1000)
            assert status("client")["split_tcp"]["active_streams"] == 1
            assert status("server")["split_tcp"]["total_streams"] == 0
            assert lab.wire_counters()["opens"]["packets"] > 0
            lab.nft(lab.ISP, "flush chain ip edge asym_cut\n")
            restored = time.monotonic_ns()
    reader = peers[receiver]
    expect(reader, "waiting")
    if receiver != "server":
        expect(peers["server"], "accepted")
    if args.open_cut_ms:
        # A local connect on LAN succeeds before the server dials the origin.
        # Measure actual accept at the origin, regardless of data direction.
        open_gap = (time.monotonic_ns() - restored) / 1e6
    # Require two fresh snapshots with matching, stable byte counts. A sender
    # with a missing data ACK could recover via an ordinary retransmission.
    before = 0
    for _ in range(12):
        time.sleep(.6)
        tx = status(sender)["split_tcp"]
        rx = status(receiver)["split_tcp"]
        if before == tx["bytes_tx"] == rx["bytes_rx"] and before >= 262144:
            break
        before = tx["bytes_tx"]
    else:
        raise TimeoutError("the receiver did not fill its window")
    assert before < 8 * 1024 * 1024
    if "blocked_streams" in tx:
        assert tx["blocked_streams"] == 1, tx
    lab.nft(lab.ISP, f'add rule ip edge asym_cut iifname "{ingress}" counter drop comment "lost"\n')
    reader.stdin.write(str(before) + "\n")
    reader.stdin.flush()
    time.sleep(args.cut_ms / 1000)
    dropped = lab.wire_counters()["lost"]["packets"]
    assert dropped > 0
    lab.nft(lab.ISP, "flush chain ip edge asym_cut\n")
    restored = time.monotonic_ns()
    if not select.select([reader.stdout], [], [], 4)[0]:
        raise TimeoutError(f"no new data 4 s after link recovery, stuck at {before} bytes")
    delay = (int(reader.stdout.readline()) - restored) / 1e6
    hashes = []
    for proc in peers.values():
        out, _ = proc.communicate(timeout=10)
        assert proc.returncode == 0
        hashes.append(out.strip())
    assert hashes[0] == hashes[1] and len(hashes[0]) == 64
    time.sleep(.75)
    stats = status(sender)["split_tcp"]
    assert stats["total_streams"] == status(receiver)["split_tcp"]["total_streams"] == 1
    assert stats["bytes_tx"] == status(receiver)["split_tcp"]["bytes_rx"] == 8 * 1024 * 1024
    wire = lab.wire_counters()
    assert all(wire[name]["packets"] == 0 for name in ("clear-up", "clear-down"))
    print(json.dumps(dict(direction=args.direction, cut_ms=args.cut_ms, dropped=dropped,
                          open_cut_ms=args.open_cut_ms, open_gap_ms=open_gap,
                          at_byte=before, resumed_ms=delay, sha256=hashes[0], sha_verified=True,
                          window_probes=stats.get("window_probes"))), flush=True)
    assert 0 <= delay <= args.max_gap_ms
    assert open_gap is None or 0 <= open_gap <= args.max_gap_ms
    assert stats["window_probes"] > 0 and stats["window_resumes"] > 0
    assert stats["blocked_streams"] == 0
    reply = dashboard()
    path = reply["latest"]["paths"][0]
    split = reply["history"][-1]["split"][0]
    assert split == [path["split_rx_bytes"], path["split_tx_bytes"]]
    assert all(0 < part <= path[key] for part, key in zip(split, ("inner_rx_bytes", "inner_tx_bytes")))
    assert split[int(sender == "client")] > 8 * 1024 * 1024
    if sender == "client":
        assert reply["latest"]["split_tcp"]["window_probes"] == stats["window_probes"]
        assert sum(p.get("window_resumes", 0) for p in reply["history"]) == stats["window_resumes"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--direction", choices=["upload", "download"], default="upload")
    parser.add_argument("--cut-ms", type=int, default=600)
    parser.add_argument("--open-cut-ms", type=int, default=0,
                        help="also drop the initial stream open requests for at least 1 s")
    parser.add_argument("--max-gap-ms", type=int, default=700)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.cut_ms < 1 or args.max_gap_ms < 1 or (args.open_cut_ms and args.open_cut_ms < 1000):
        parser.error("expected positive durations and --open-cut-ms 0 or >=1000")
    require_private_lab()
    created = []
    try:
        lab.setup_topology(created, 100, 30)
        with tempfile.TemporaryDirectory() as work, ExitStack() as cleanup:
            trial(args, Path(work) / "nodes", cleanup)
    finally:
        lab.teardown_topology(created)


if __name__ == "__main__":
    main()
