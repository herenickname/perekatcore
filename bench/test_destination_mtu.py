"""Run only in the private unshare wrapper in docs/perekat/mtu.md."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import honest_bench as lab
from test_syn_hedge import require_private_lab


def ping(addr, size, mode="probe"):
    return lab.run(*lab.ns(lab.LAN, "ping", "-n", "-c1", "-W1", "-M", mode,
                           "-s", str(size - 28), addr), check=False)


def tcp(addr, mtu):
    # The route lock keeps Linux PMTU exceptions from masking an absent MSS clamp.
    listener = """
import socket
with socket.create_server(('', 29310)) as server:
    print('ready', flush=True)
    server.settimeout(5)
    conn, _ = server.accept()
    with conn:
        conn.settimeout(5)
        assert conn.makefile("rb").read(65536) == b'x' * 65536
        conn.sendall(b'ok')
"""
    sender = """
import socket, sys
with socket.create_connection((sys.argv[1], 29310), timeout=5) as conn:
    mss = conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    assert int(sys.argv[2]) - 80 <= mss <= int(sys.argv[2]) - 40, mss
    conn.sendall(b'x' * 65536)
    assert conn.makefile("rb").read(2) == b'ok'
"""
    proc = subprocess.Popen(lab.ns(lab.ORIGIN, "python3", "-c", listener),
                            stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        lab.run(*lab.ns(lab.LAN, "python3", "-c", sender, addr, str(mtu)))
        assert proc.wait(timeout=6) == 0
    finally:
        lab.stop_proc(proc)


def main(binary):
    require_private_lab()
    created = []
    workers = {}
    with tempfile.TemporaryDirectory(dir="/run", prefix="mtu-") as tmp:
        work = Path(tmp)
        try:
            lab.setup_topology(created, 100, 10)
            other = "203.0.113.81"
            lab.run("ip", "-n", lab.ORIGIN, "addr", "add", other + "/32", "dev", "eth0")
            targets = [(lab.ORIGIN_IP, 1100), (other, 1250)]
            for addr, mtu in targets:
                lab.run("ip", "-n", lab.SERVER, "route", "add", addr + "/32",
                        "dev", "egress0", "mtu", str(mtu))
            cfgs = lab.build_configs(binary, work, "gre")
            for path in cfgs.values():
                cfg = json.loads(path.read_text())
                cfg["traffic"]["destination_mtu"] = True
                if sys.argv[2:] == ["--qos"]:
                    cfg["traffic"]["qos"] = {}
                path.write_text(json.dumps(cfg))
            workers = lab.start_workers(binary, cfgs, sys.stderr)
            for addr, mtu in targets:
                for _ in range(2):
                    reply = ping(addr, 1350)
                    assert reply.returncode and str(mtu) in reply.stdout, reply.stdout
                assert ping(addr, mtu).returncode == 0
                lab.run("ip", "-n", lab.LAN, "route", "replace", addr + "/32", "via", lab.GW_LAN, "mtu", "lock", "1500")
                assert ping(addr, 1350, "dont").returncode == 0
                tcp(addr, mtu)
            deadline = time.monotonic() + 4
            while True:
                stats = json.loads((work / "client.stats").read_text())
                cache = stats["destination_mtu"]
                counters = stats["counters"]
                if (cache["entries"] == 2 and counters["pmtu_feedback_sent"] >= 2
                        and counters["pmtu_fragmented"] >= 2):
                    break
                assert time.monotonic() < deadline, (cache, counters["pmtu_feedback_sent"],
                                                     counters["pmtu_fragmented"])
                time.sleep(0.1)
            assert all(lab.wire_counters()[k]["packets"] == 0 for k in ("clear-up", "clear-down"))
            print("PASS destination MTU, DF feedback, reassembly and TCP MSS")
        finally:
            for proc in workers.values():
                lab.stop_proc(proc)
            lab.teardown_topology(created)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
