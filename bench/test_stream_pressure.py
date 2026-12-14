#!/usr/bin/env python3
"""Pause bulk readers and time an independent echo on the same tunnel.

Run in the private unshare wrapper from test_managed.py. Each bulk connection
is opened once. Release all readers after probing, even if the echo timed out,
so a scheduling failure can be distinguished from corruption or a deadlock.
In mixed mode alternate uploads and downloads within the same tunnel.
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
from test_telemetry import LAN, ORIGIN, expect
from test_tls_stall import dashboard


LIMIT = 1024 * 1024
WINDOW = 256 * 1024
SIZE = 2 * 1024 * 1024
PROBES = 10
BUFFER_FIELDS = {"buffered_bytes", "peak_buffered_bytes", "buffer_limit_bytes", "buffer_pressure_events"}
ROLES = {"server": lab.SERVER, "client": lab.CLIENT}
ENDPOINT = """
import hashlib, json, socket, sys
role, sender, ip, exit_ip, index, size = sys.argv[1:]
port = 34920 + int(index)
sock = socket.socket()
if role != sender:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
sock.settimeout(35)
if role == "server":
    sock.bind(("", port))
    sock.listen(1)
    print("ready", flush=True)
    conn, peer = sock.accept()
    assert peer[0] == exit_ip
    sock.close()
else:
    sock.connect((ip, port))
    conn = sock
conn.settimeout(35)
print("connected", flush=True)
assert input() == "go"
h = hashlib.sha256()
total = 0
if role == sender:
    for seq in range(int(size) // 65536):
        data = (int(index) * 65536 + seq).to_bytes(4, "big") * 16384
        h.update(data)
        total += len(data)
        conn.sendall(data)
    conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == b"K" and conn.recv(1) == b""
else:
    while data := conn.recv(65536):
        total += len(data)
        h.update(data)
    assert total == int(size)
    conn.sendall(b"K")
    conn.shutdown(socket.SHUT_WR)
conn.close()
print(json.dumps(dict(size=total, sha256=h.hexdigest())))
"""


def check_dashboard(initial, *, drained=False):
    # Compare each reply with its own history. File export and HTTP snapshots
    # do not necessarily describe the same instantaneous buffer occupancy.
    cursor = initial["history"][-1]["t"]
    before = initial["latest"]["split_tcp"]
    end = time.monotonic() + 3
    while True:
        reply = dashboard()
        assert reply["started_ms"] == initial["started_ms"] and reply["age_ms"] < 3000
        tcp = reply["latest"]["split_tcp"]
        assert BUFFER_FIELDS.issubset(tcp), tcp
        if not drained or tcp["active_streams"] == 0:
            break
        if time.monotonic() > end:
            raise TimeoutError(f"dashboard still reports active streams: {tcp}")
        time.sleep(.1)
    assert tcp["buffer_limit_bytes"] == LIMIT
    assert 0 <= tcp["buffered_bytes"] <= tcp["peak_buffered_bytes"] <= LIMIT
    assert tcp["peak_buffered_bytes"] >= before["peak_buffered_bytes"]
    assert (tcp["buffered_bytes"] == 0) == drained, tcp
    deltas = [point["buffer_pressure_events"] for point in reply["history"]
              if point["t"] > cursor and "buffer_pressure_events" in point]
    assert all(n > 0 for n in deltas)
    assert sum(deltas) == tcp["buffer_pressure_events"] - before["buffer_pressure_events"]
    return sum(deltas)


def trial(args, nodes, cleanup):
    def spawn(node, *cmd):
        proc = subprocess.Popen(lab.ns(node, *cmd), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        cleanup.callback(lab.stop_proc, proc)
        return proc

    def stats(role):
        file = nodes / f"{role}-status.json"
        return json.loads(file.read_text()) if file.exists() else {}

    def write(proc, line):
        proc.stdin.write(line + "\n")
        proc.stdin.flush()

    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    daemons = []
    for role, node in ROLES.items():
        file = nodes / f"{role}.json"
        cfg = json.loads(file.read_text())
        if args.transport != "all":
            cfg["paths"] = [p for p in cfg["paths"] if p["transport"] == args.transport]
        cfg["split_tcp"].update(socket_buffer_bytes=65536, max_stream_window_bytes=WINDOW,
                                max_total_memory_bytes=LIMIT)
        file.write_text(json.dumps(cfg))
        daemons.append(spawn(node, args.binary, "--config", file))
    def ready(role):
        state = stats(role)
        return (state.get("bulk_path") is not None and state["authenticated"]
                and len(state["paths"]) == (3 if args.transport == "all" else 1)
                and all(p["transport_ready"] and p["inner_mtu"] is not None
                        and not p["link_down"] for p in state["paths"]))

    end = time.monotonic() + 12
    while not all(ready(role) for role in ROLES):
        assert time.monotonic() < end and all(p.poll() is None for p in daemons)
        time.sleep(.1)

    origin = spawn(lab.ORIGIN, "python3", "-c", ORIGIN, lab.PEER_OUT)
    expect(origin, "ready")
    warm_bytes = 0
    if not args.cold_echo:
        echo = spawn(lab.LAN, "python3", "-c", LAN, lab.ORIGIN_IP)
        write(echo, "warm")
        expect(echo, "warm")
        warm_bytes = len(b"warm\n")
    incoming = {role: 0 for role in ROLES}
    streams = []
    for i in range(args.streams):
        upload = args.direction == "upload" or (args.direction == "mixed" and i % 2 == 0)
        sender, receiver = ("client", "server") if upload else ("server", "client")
        incoming[receiver] += 1
        peers = {}
        for role, node in (("server", lab.ORIGIN), ("client", lab.LAN)):
            peers[role] = spawn(node, "python3", "-c", ENDPOINT, role, sender,
                                lab.ORIGIN_IP, lab.PEER_OUT, i, SIZE)
            if role == "server":
                expect(peers[role], "ready")
        for proc in peers.values():
            expect(proc, "connected")
        streams.append((peers[sender], peers[receiver]))
    initial = dashboard() if BUFFER_FIELDS.intersection(stats("client")["split_tcp"]) else None
    for writer, _ in streams:
        write(writer, "go")

    # Wait for the same nonzero delivered prefix across fresh status updates.
    # No bulk receiver has been allowed to drain a single byte yet.
    previous = None
    for _ in range(12):
        time.sleep(.65)
        assert all(proc.poll() is None for pair in streams for proc in pair)
        assert all(p.poll() is None for p in daemons)
        paused = {role: stats(role)["split_tcp"] for role in ROLES}
        prefix = {role: paused[role]["bytes_rx"] - warm_bytes
                  for role, count in incoming.items() if count}
        if prefix == previous and sum(prefix.values()) >= WINDOW and min(prefix.values()) > 0 and all(
                s["active_streams"] == args.streams + int(not args.cold_echo) for s in paused.values()):
            break
        previous = prefix
    else:
        raise TimeoutError(f"bulk streams did not reach backpressure: {paused}")
    assert all(value < SIZE * incoming[role] for role, value in prefix.items())
    if initial is not None:
        check_dashboard(initial)

    times = []
    echo_bytes = warm_bytes + len(b"done\n")
    pending = None
    for i in range(PROBES):
        request = f"probe-{i}"
        echo_bytes += len(request.encode()) + 1
        start = time.monotonic_ns()
        if args.cold_echo and i == 0:
            # Include startup of the LAN client and the first origin dial.
            echo = spawn(lab.LAN, "python3", "-c", LAN, lab.ORIGIN_IP)
        write(echo, request)
        if not select.select([echo.stdout], [], [], 2)[0]:
            pending = request
            break
        expect(echo, request)
        times.append((time.monotonic_ns() - start) / 1e6)
        time.sleep(.02)

    for _, reader in streams:
        write(reader, "go")
    if pending is not None:
        expect(echo, pending)
        times.append((time.monotonic_ns() - start) / 1e6)

    hashes = []
    end = time.monotonic() + 30
    for peers in streams:
        results = []
        for proc in peers:
            out, _ = proc.communicate(timeout=max(.1, end - time.monotonic()))
            assert proc.returncode == 0, (proc.pid, out)
            results.append(json.loads(out))
        assert results[0] == results[1] and results[0]["size"] == SIZE
        hashes.append(results[0]["sha256"])
    assert len(set(hashes)) == args.streams
    write(echo, "done")
    expect(echo, "done")
    echo.stdin.close()
    assert echo.wait(timeout=5) == origin.wait(timeout=5) == 0
    end = time.monotonic() + 6
    while True:
        final = {role: stats(role)["split_tcp"] for role in ROLES}
        if not any(row["active_streams"] for row in final.values()):
            break
        if time.monotonic() > end:
            raise TimeoutError(f"streams did not close: {final}")
        time.sleep(.1)
    assert all(row["total_streams"] == args.streams + 1 for row in final.values())
    # Each bulk receiver sends a one-byte completion receipt in reverse.
    # Account for that byte and each echo line in both directions.
    for role, count in incoming.items():
        expected = count * SIZE + (args.streams - count) + echo_bytes
        peer = "client" if role == "server" else "server"
        assert final[role]["bytes_rx"] == final[peer]["bytes_tx"] == expected, (role, expected, final)
    assert all(p.poll() is None for p in daemons)
    wire = lab.wire_counters()
    assert all(wire[k]["packets"] == 0 for k in ("clear-up", "clear-down"))
    report = dict(direction=args.direction, streams=args.streams, bytes_per_stream=SIZE,
                  cold_echo=args.cold_echo, transport=args.transport,
                  sha_verified=True, sha256=hashes, paused_rx_bytes=sum(prefix.values()),
                  paused_rx_by_role=prefix, rx_bytes={k: v["bytes_rx"] for k, v in final.items()},
                  dashboard_pressure_events=check_dashboard(initial, drained=True) if initial else None,
                  echo_before_release=len(times) - int(pending is not None), echo_target=PROBES,
                  echo_ms=times, max_echo_ms=max(times), limit_ms=args.max_echo_ms,
                  buffer_limit_bytes=LIMIT,
                  paused_buffered_bytes={k: v.get("buffered_bytes") for k, v in paused.items()},
                  peak_buffered_bytes={k: v.get("peak_buffered_bytes") for k, v in final.items()},
                  final_buffered_bytes={k: v.get("buffered_bytes") for k, v in final.items()},
                  buffer_pressure_events={k: v.get("buffer_pressure_events") for k, v in final.items()})
    print(json.dumps(report), flush=True)
    if any(BUFFER_FIELDS.intersection(row) for row in final.values()):
        for role, row in final.items():
            assert BUFFER_FIELDS.issubset(row), row
            assert row["buffer_limit_bytes"] == LIMIT and row["buffered_bytes"] == 0, row
            assert 0 <= paused[role]["buffered_bytes"] <= row["peak_buffered_bytes"] <= LIMIT, row
            assert row["peak_buffered_bytes"] > 0, row
        assert all(paused[role]["buffered_bytes"] > 0 for role in prefix)
        assert sum(report["buffer_pressure_events"].values()) > 0, report
    assert pending is None and max(times) <= args.max_echo_ms, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--direction", choices=["upload", "download", "mixed"], default="download")
    parser.add_argument("--transport", choices=["quic", "tls", "all"], default="quic",
                        help="use one carrier or the standard QUIC, TLS and GRE configuration")
    parser.add_argument("--streams", type=int, choices=range(5, 13), default=6)
    parser.add_argument("--max-echo-ms", type=int, default=700)
    parser.add_argument("--cold-echo", action="store_true",
                        help="open the interactive connection only after bulk readers have stalled")
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if not 0 < args.max_echo_ms <= 2000:
        parser.error("--max-echo-ms must be in 1..2000")
    if args.direction == "mixed" and args.streams % 2:
        parser.error("mixed mode requires an even number of streams")
    require_private_lab()
    with ExitStack() as cleanup:
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, 30)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        trial(args, Path(work) / "nodes", cleanup)


if __name__ == "__main__":
    main()
