#!/usr/bin/env python3
"""Lose a Split-TCP FIN or the final ACK after draining one LAN connection.

Run inside test_managed.py's private unshare + tmpfs /run wrapper. A single
GRE carrier makes loss deterministic: no outer stream can redeliver the FIN.
The recipient returns the SHA-256 digest only after observing EOF.
"""

import argparse
import hashlib
import json
import select
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_dns_burst import sockets
from test_syn_hedge import require_private_lab


NODES = {"client": lab.CLIENT, "server": lab.SERVER}
PAYLOAD = bytes(range(256)) * 256


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        assert block, f"early EOF at byte {len(data)} of {size}"
        data.extend(block)
    return bytes(data)


def trial(args, nodes, cleanup):
    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    daemons = []
    for role, node in NODES.items():
        file = nodes / f"{role}.json"
        cfg = json.loads(file.read_text())
        gre = next(p for p in cfg["paths"] if p["transport"] == "gre")
        if role == "server":
            gre.pop("gre_autopeer")
            gre["peer"] = lab.ISP_PUB + ":0"
        cfg["paths"] = [gre]
        file.write_text(json.dumps(cfg))
        p = subprocess.Popen(lab.ns(node, args.binary, "--config", file),
                             stdout=subprocess.DEVNULL)
        cleanup.callback(lab.stop_proc, p)
        daemons.append(p)

    def snapshots():
        assert all(p.poll() is None for p in daemons), "daemon exited"
        return {r: json.loads((nodes / f"{r}-status.json").read_text()) for r in NODES}

    def wait_for(check, reason, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            assert all(p.poll() is None for p in daemons), "daemon exited"
            if all((nodes / f"{r}-status.json").exists() for r in NODES):
                current = snapshots()
                if check(current):
                    return current
            time.sleep(.04)
        raise TimeoutError(reason)

    def online(stats):
        return all(s["authenticated"] and s["bulk_path"] == 0 for s in stats.values())

    def drained(receipt_bytes):
        def check(stats):
            return all(s["split_tcp"]["active_streams"] == 1
                       and s["split_tcp"]["total_streams"] == 1
                       and s["split_tcp"]["buffered_bytes"] == 0
                       and s["split_tcp"]["bytes_tx"] == (len(PAYLOAD) if r == sender else receipt_bytes)
                       for r, s in stats.items())
        return wait_for(check, "prefix or return data still unacknowledged")

    wait_for(online, "GRE not ready", 12)
    listener, = sockets(cleanup, lab.ORIGIN, [lab.ORIGIN_IP], 34919, stream=True)
    listener.settimeout(5)
    listener.listen(1)
    client, = sockets(cleanup, lab.LAN, [lab.LAN_IP], 0, stream=True)
    client.settimeout(5)
    client.connect(listener.getsockname())
    server, peer = listener.accept()
    cleanup.callback(server.close)
    listener.close()
    server.settimeout(5)
    assert peer[0] == lab.PEER_OUT
    sender, receiver = ("client", "server") if args.direction == "upload" else ("server", "client")
    tx, rx = (client, server) if sender == "client" else (server, client)
    tx.sendall(PAYLOAD)
    prefix = read_exact(rx, len(PAYLOAD))
    assert prefix == PAYLOAD
    rx.sendall(b"K")
    assert read_exact(tx, 1) == b"K"
    before = drained(1)

    def return_hash():
        assert rx.recv(1) == b"", "expected EOF immediately after the prefix"
        observed = time.monotonic_ns()
        rx.sendall(hashlib.sha256(prefix).digest())
        assert read_exact(tx, 32) == hashlib.sha256(PAYLOAD).digest()
        return observed

    if args.loss == "ack":
        # Leave only the reverse FIN to send. Its recipient already has
        # confirmation of its own FIN and can retire the stream immediately.
        tx.shutdown(socket.SHUT_WR)
        return_hash()
        before = drained(33)

    forward = "priv0" if sender == "client" else "pub0"
    interfaces = [forward] if args.loss == "ack" else ["priv0", "pub0"]
    lab.nft(lab.ISP, "".join(
        f'add rule ip edge asym_cut iifname "{dev}" counter drop comment "cut-{dev}"\n'
        for dev in interfaces))
    try:
        started = time.monotonic()
        if args.loss == "ack":
            rx.shutdown(socket.SHUT_WR)
            assert tx.recv(1) == b"", "reverse FIN did not reach the sender"
        else:
            tx.shutdown(socket.SHUT_WR)
        time.sleep(max(0, args.cut_ms / 1000 - (time.monotonic() - started)))
        during = snapshots()
        counts = lab.wire_counters()
        drops = {dev: counts[f"cut-{dev}"]["packets"] for dev in interfaces}
        assert all(drops.values()), drops
        if args.loss == "fin":
            assert not select.select([rx], [], [], 0)[0], "EOF arrived during complete outage"
    finally:
        lab.nft(lab.ISP, "flush chain ip edge asym_cut\n")
    restored = time.monotonic_ns()
    active = {r: s["split_tcp"]["active_streams"] for r, s in during.items()}
    report = dict(direction=args.direction, loss=args.loss, cut_ms=args.cut_ms,
                  dropped=drops, active_during_cut=active, prefix_bytes=len(PAYLOAD),
                  sha256=hashlib.sha256(PAYLOAD).hexdigest(),
                  sha_verified=args.loss == "ack", eof_after_restore_ms=None)
    if args.loss == "fin":
        if not select.select([rx], [], [], 4)[0]:
            report["route_recovered"] = online(snapshots())
            print(json.dumps(report), flush=True)
            raise TimeoutError("no EOF 4 s after network restoration")
        report["eof_after_restore_ms"] = (return_hash() - restored) / 1e6
        report["sha_verified"] = True
        rx.shutdown(socket.SHUT_WR)
        assert tx.recv(1) == b"", "missing reverse FIN"

    final = wait_for(lambda stats: online(stats) and all(
        s["split_tcp"]["active_streams"] == 0 for s in stats.values()),
        "the stream survived past the final ACK or the path did not recover")
    report["closed_observed_ms"] = (time.monotonic_ns() - restored) / 1e6
    report["route_recovered"] = True
    print(json.dumps(report), flush=True)
    for r, s in final.items():
        tcp = s["split_tcp"]
        assert tcp["total_streams"] == 1 and tcp["buffered_bytes"] == 0, tcp
        assert tcp["bytes_tx"] == (len(PAYLOAD) if r == sender else 33)
        assert tcp["bytes_rx"] == (33 if r == sender else len(PAYLOAD))
        assert tcp["retransmits"] == before[r]["split_tcp"]["retransmits"]
    wire = lab.wire_counters()
    assert all(wire[k]["packets"] == 0 for k in ("clear-up", "clear-down"))
    if args.loss == "fin":
        assert 0 <= report["eof_after_restore_ms"] <= args.max_resume_ms, report
    else:
        assert active[receiver] == 1, "FIN sender retired before the final ACK could arrive"
        assert active[sender] == 0, "test missed the already-closed peer"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--direction", choices=["upload", "download"], default="upload")
    parser.add_argument("--loss", choices=["fin", "ack"], default="fin")
    parser.add_argument("--cut-ms", type=int, default=5000)
    parser.add_argument("--max-resume-ms", type=int, default=700)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if not 3000 <= args.cut_ms <= 20000 or args.max_resume_ms <= 0:
        parser.error("expected a 3000..20000 ms cut and a positive resume limit")
    require_private_lab()
    with ExitStack() as cleanup:
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, 30)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        trial(args, Path(work) / "nodes", cleanup)


if __name__ == "__main__":
    main()
