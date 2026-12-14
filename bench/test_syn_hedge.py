#!/usr/bin/env python3
"""TLS dial A/B. Use the private unshare + tmpfs /run wrapper from test_managed.py."""

import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import honest_bench as lab


def require_private_lab():
    if not __debug__ or os.geteuid() != 0:
        raise RuntimeError("run as root with Python assertions enabled")
    for kind in ("net", "mnt"):
        if os.path.samefile(f"/proc/self/ns/{kind}", f"/proc/1/ns/{kind}"):
            raise RuntimeError("expected private network and mount namespaces")
    mount = lab.run("findmnt", "-nro", "TARGET,FSTYPE,PROPAGATION", "-fT", "/run").stdout
    if mount.split() != ["/run", "tmpfs", "private"] or os.path.samefile("/run", "/proc/1/root/run"):
        raise RuntimeError("mount a private tmpfs on /run before running this test")


def prepare(binary, nodes):
    lab.run(binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0")
    for role in ("server", "client"):
        path = nodes / f"{role}.json"
        cfg = json.loads(path.read_text())
        tls = next(p for p in cfg["paths"] if p["transport"] == "tls")
        tls["tls"]["connections"] = 1
        cfg["paths"] = [tls]
        for key in ("gateway", "enable_ip_forward", "routing", "socks", "split_tcp",
                    "dashboard_listen", "dns", "traffic"):
            cfg.pop(key, None)
        path.write_text(json.dumps(cfg))


@contextmanager
def daemon(binary, nodes, role, ns):
    stats = nodes / f"{role}-status.json"
    stats.unlink(missing_ok=True)
    proc = subprocess.Popen(lab.ns(ns, binary, "--config", nodes / f"{role}.json"))
    try:
        yield proc, stats
    finally:
        lab.stop_proc(proc)


def wait_tls(proc, stats, ready, timeout=6):
    end = time.monotonic() + timeout
    tls = None
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"daemon exited with code {proc.returncode}")
        if stats.exists():
            tls = json.loads(stats.read_text())["paths"][0]["tls"]
            if ready(tls):
                return tls
        time.sleep(0.01)
    raise TimeoutError(f"unexpected TLS state: {tls}")


def trial(binary, nodes, loss, hedge):
    path = nodes / "client.json"
    cfg = json.loads(path.read_text())
    cfg["paths"][0]["tls"]["syn_hedge"] = hedge
    path.write_text(json.dumps(cfg))
    # Match the original client port before SNAT. Rebuilding the rule resets
    # numgen so only the first SYN seeds the set, including in the baseline.
    syn = f'iifname "priv0" ip daddr {lab.PEER} tcp dport 443 tcp flags & (syn | ack) == syn'
    add = f"add rule ip edge asym_cut {syn}"
    rules = ["flush chain ip edge asym_cut", "flush set ip edge lost_ports"]
    if loss == "first":
        rules.append(f"{add} numgen inc mod 65536 == 0 add @lost_ports {{ tcp sport }}")
    if loss == "backup":
        # Delay only the forward leg. The backup gets a reset before the
        # primary SYN reaches the server. The first socket must stay alive.
        lab.run(*lab.ns(lab.ISP, "tc", "qdisc", "replace", "dev", "pub0",
                        "root", "netem", "delay", "350ms"))
        rules.append(f'{add} numgen inc mod 65536 == 1 counter reject with tcp reset comment "reset"')
    elif loss != "none":
        match = "tcp sport @lost_ports" if loss == "first" else ""
        rules.append(f'{add} {match} counter drop comment "lost"')
    rules.append(f'{add} counter comment "passed"')
    lab.nft(lab.ISP, "\n".join(rules) + "\n")

    start = time.monotonic()
    with daemon(binary, nodes, "client", lab.CLIENT) as (proc, stats):
        offline = loss == "all"
        tls = wait_tls(proc, stats, lambda t: t["connect_timeouts"] if offline else t["online"])
        elapsed = time.monotonic() - start
        if offline:
            assert 2.95 <= elapsed < 4 and not tls["online"], (elapsed, tls)
            # Stop with both sockets pending in the second round.
            tls = wait_tls(proc, stats, lambda t: t["syn_hedges"] >= 2, timeout=2)
            assert tls["connect_attempts"] == tls["syn_hedges"] == 2, tls
            assert tls["connect_timeouts"] == 1 and not tls["syn_hedge_wins"], tls
            stop = time.monotonic()
            proc.terminate()
            assert proc.wait(timeout=1) == 0
            print(f"PASS all SYNs lost, timeout observed {elapsed:.3f}s, stop {time.monotonic()-stop:.3f}s")
            return
        counts = lab.wire_counters()
        assert counts["passed"]["packets"] == 1, counts
        assert tls["slow_connects"] == int(loss != "none"), tls
        assert tls["syn_hedges"] == int(hedge and loss != "none"), tls
        assert tls["syn_hedge_wins"] == int(hedge and loss == "first"), tls
        assert tls["connect_timeouts"] == int(not hedge and loss == "first"), tls
        assert tls["connect_attempts"] == 1 + tls["connect_timeouts"], tls
        if loss == "first":
            drops = counts["lost"]["packets"]
            assert drops == 1 if hedge else drops >= 2, counts
        if loss == "backup":
            assert counts["reset"]["packets"] == 1, counts
        else:
            assert elapsed < 1.5 if hedge else elapsed >= 2.95, (elapsed, tls)
        print(f"PASS {loss=} {hedge=} TLS online observed {elapsed:.3f}s", flush=True)


def main(binary):
    require_private_lab()
    created = []
    try:
        lab.setup_topology(created, 100, 30)
        lab.nft(lab.ISP, "add set ip edge lost_ports { type inet_service; flags dynamic; size 8; }\n")
        with tempfile.TemporaryDirectory() as work:
            nodes = Path(work) / "nodes"
            prepare(binary, nodes)
            with daemon(binary, nodes, "server", lab.SERVER) as server:
                wait_tls(*server, lambda _: True)
                trial(binary, nodes, "none", True)
                trial(binary, nodes, "first", False)
                trial(binary, nodes, "first", True)
                trial(binary, nodes, "all", True)
                trial(binary, nodes, "backup", True)
    finally:
        lab.teardown_topology(created)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
