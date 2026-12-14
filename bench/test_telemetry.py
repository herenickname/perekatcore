#!/usr/bin/env python3
"""Exercise monitoring failures on one Split-TCP stream in the private managed lab.

Use the unshare wrapper for test_managed.py with an empty tmpfs on /run.
"""

import errno
import json
import select
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab
from test_tls_stall import dashboard


HOLD_PORT = """
import socket, sys
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 8787))
    sock.listen()
    print("ready", flush=True)
    sys.stdin.read()
"""

# No reconnects. Only one connection is accepted, from the server egress IP.
ORIGIN = """
import socket, sys
with socket.socket() as listener:
    listener.bind(("", 34917))
    listener.listen(1)
    print("ready", flush=True)
    conn, peer = listener.accept()
    assert peer[0] == sys.argv[1]
    with conn:
        while data := conn.recv(4096):
            conn.sendall(data)
"""

LAN = """
import socket, sys
with socket.create_connection((sys.argv[1], 34917), timeout=5) as conn:
    with conn.makefile("rb") as reader:
        for line in sys.stdin.buffer:
            conn.sendall(line)
            assert reader.readline() == line
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
"""


def expect(proc, line):
    if not select.select([proc.stdout], [], [], 7)[0]:
        raise TimeoutError(f"timeout waiting for {line!r}")
    assert proc.stdout.readline() == line + "\n", (line, proc.poll())


def trial(binary, nodes, cleanup):
    def spawn(node, *args):
        p = subprocess.Popen(lab.ns(node, *args), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        cleanup.callback(lab.stop_proc, p)
        return p

    lab.run(binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    path = nodes / "client.json"
    cfg = json.loads(path.read_text())
    cfg["stats_file"] = "private-stats/client.json"
    path.write_text(json.dumps(cfg))
    stats = nodes / cfg["stats_file"]
    stats.parent.mkdir(mode=0o700)

    blocker = spawn(lab.CLIENT, "python3", "-c", HOLD_PORT)
    expect(blocker, "ready")
    server = spawn(lab.SERVER, binary, "--config", nodes / "server.json")
    client = spawn(lab.CLIENT, binary, "--config", path)

    def wait_for(description, check, timeout=10):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            assert client.poll() is None and server.poll() is None, "daemon exited"
            if result := check():
                return result
            time.sleep(.1)
        raise TimeoutError(description)

    def status():
        return json.loads(stats.read_text())

    def healthy():
        result = lab.run(*lab.ns(lab.CLIENT, binary, "health", "--config", path), check=False)
        return result.returncode == 0

    def live():
        reply = dashboard()
        assert reply["age_ms"] < 3000
        assert reply["latest"]["authenticated"] and reply["latest"]["running"]
        raw = json.dumps(reply)
        for private in (str(nodes), "private-stats", "carrier_peer", "peer_endpoint",
                        "tcp_affinities", "private_key", "identity", lab.PEER, lab.GW_WAN):
            assert private not in raw, private
        return reply

    wait_for("tunnel startup with dashboard port occupied", healthy, timeout=18)
    assert status()["dashboard_ready"] is False
    origin = spawn(lab.ORIGIN, "python3", "-c", ORIGIN, lab.PEER_OUT)
    expect(origin, "ready")
    stream = spawn(lab.LAN, "python3", "-c", LAN, lab.ORIGIN_IP)

    def echo(label):
        stream.stdin.write(label + "\n")
        stream.stdin.flush()
        expect(stream, label)

    echo("port occupied")
    time.sleep(1.1)
    assert healthy() and status()["dashboard_ready"] is False
    released_ms = time.time_ns() // 1_000_000
    blocker.stdin.close()
    assert blocker.wait(timeout=2) == 0
    wait_for("dashboard did not rebind", lambda: status()["dashboard_ready"])
    first = live()
    assert any(p["auth"] and first["started_ms"] + p["t"] < released_ms - 300
               for p in first["history"]), "missing samples from before bind"
    echo("port released")
    print("PASS occupied port, automatic bind and retained dashboard history", flush=True)

    hidden = stats.parent.rename(nodes / "hidden")
    old_mtime = (hidden / stats.name).stat().st_mtime_ns
    wait_for("failed export missing from dashboard",
             lambda: live()["latest"]["stats_export"]["state"] == "failed")
    failed = live()
    assert failed["latest"]["stats_export"]["failures"] > 0
    assert not healthy() and not stats.exists()
    echo("export unavailable")

    # A recreated mount may point the output back at the private node file.
    # A retry must leave it untouched, and status must never print its keys.
    original = path.read_bytes()
    stats.parent.symlink_to(nodes)
    wait_for("the writer did not retry after the directory changed",
             lambda: live()["latest"]["stats_export"]["failures"]
             > failed["latest"]["stats_export"]["failures"])
    assert path.read_bytes() == original
    result = lab.run(*lab.ns(lab.CLIENT, binary, "status", "--config", path), check=False)
    assert result.returncode == 1 and not result.stdout
    stats.parent.unlink()
    echo("alias rejected")
    hidden.rename(stats.parent)
    wait_for("file export did not recover", lambda: stats.stat().st_mtime_ns > old_mtime
             and live()["latest"]["stats_export"]["state"] == "ok" and healthy())
    assert stat.S_IMODE(stats.stat().st_mode) == 0o600
    recovered = live()
    events = [p["export_event"] for p in recovered["history"] if "export_event" in p]
    assert events[-2:] == ["failed", "ok"], events
    assert recovered["started_ms"] == first["started_ms"]
    assert recovered["history"][-1]["t"] > failed["history"][-1]["t"]
    echo("export restored")

    # Only the test's own 2 MiB tmpfs can fill up. Readers should see an
    # intact, increasingly old snapshot until the next successful replace.
    full = nodes / "ballast"
    try:
        with full.open("wb", buffering=0) as f:
            for _ in range(40):
                f.write(bytes(65536))
    except OSError as err:
        assert err.errno == errno.ENOSPC, err
    else:
        raise AssertionError("test tmpfs did not fill up")
    wait_for("full disk did not cause an export error",
             lambda: live()["latest"]["stats_export"]["state"] == "failed")
    wait_for("health accepted an old disk snapshot", lambda: not healthy())
    assert status()["running"] and live()["latest"]["stats_export"]["last_success_age_ms"] >= 2500
    echo("disk full")
    full.unlink()
    wait_for("export did not resume after freeing space",
             lambda: live()["latest"]["stats_export"]["state"] == "ok" and healthy())
    echo("space restored")
    print("PASS ENOSPC, stale health, live dashboard and recovery", flush=True)
    stream.stdin.close()
    assert stream.wait(timeout=5) == 0
    assert origin.wait(timeout=5) == 0
    assert status()["split_tcp"]["total_streams"] == 1
    counters = lab.wire_counters()
    assert counters["clear-up"]["packets"] == counters["clear-down"]["packets"] == 0
    print("PASS private stats recovery and one uninterrupted tunneled stream", flush=True)

    client.terminate()
    assert client.wait(timeout=10) == 0
    assert status()["running"] is False
    assert stat.S_IMODE(stats.stat().st_mode) == 0o600
    print("PASS final stopped snapshot on SIGTERM", flush=True)

    # A bad dashboard setting must never preempt the configured SOCKS listener.
    cfg["dashboard_listen"] = cfg["socks"]["direct"]
    path.write_text(json.dumps(cfg))
    client = spawn(lab.CLIENT, binary, "--config", path)
    wait_for("client failed to restart with shared port", healthy, timeout=18)
    assert status()["dashboard_ready"] is False
    lab.run(*lab.ns(lab.CLIENT, "python3", "-c", r"""
import socket
with socket.create_connection(('127.0.0.1',1081), timeout=3) as sock:
    sock.sendall(b'\x05\x01\x00')
    assert sock.recv(2, socket.MSG_WAITALL) == b'\x05\x00'
"""))
    client.terminate()
    assert client.wait(timeout=10) == 0
    print("PASS SOCKS takes priority over a conflicting dashboard port", flush=True)

    # Even a failed final export cannot skip the gateway teardown.
    server_file = nodes / "server-status.json"
    server_file.unlink()
    server_file.mkdir()
    time.sleep(1)
    assert server.poll() is None
    server.terminate()
    assert server.wait(timeout=10) == 0
    for node in (lab.CLIENT, lab.SERVER):
        assert "pkgw_" not in lab.run(*lab.ns(node, "nft", "list", "tables")).stdout
    print("PASS shutdown and rule cleanup with a broken stats destination", flush=True)


if __name__ == "__main__":
    require_private_lab()
    with tempfile.TemporaryDirectory() as work, ExitStack() as cleanup:
        lab.run("mount", "-t", "tmpfs", "-o", "size=2m,mode=0700", "tmpfs", work)
        cleanup.callback(lab.run, "umount", work)
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, 10)
        trial(Path(sys.argv[1]).resolve(strict=True), Path(work) / "nodes", cleanup)
