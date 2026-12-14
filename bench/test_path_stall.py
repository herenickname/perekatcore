#!/usr/bin/env python3
"""Drop a complete transport while one LAN ↔ origin Split-TCP stream is live.

Use the private unshare + tmpfs /run wrapper from test_managed.py. Delay the
two standby paths so both bulk selection and actual Split-TCP traffic have a
reproducible primary. Drop traffic in the data direction, or pass --both for a
bidirectional outage. --max-gap-ms 0 skips just the pause limit.
"""

import argparse
import json
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab
from test_tls_stall import ROLES, STREAM, run


PROTOCOLS = {"quic": 17, "tls": 6, "gre": 47}
STANDBY_DELAY_MS = 25


def delay_standbys(primary):
    # Keep the ISP's shared rate limit and RTT intact. All traffic except
    # the selected protocol sees one extra delay on each WAN egress.
    for node, device in ((lab.CLIENT, "cw"), (lab.SERVER, "sw")):
        run(node, "tc", "qdisc", "add", "dev", device, "root", "handle", "1:",
            "prio", "bands", "2", "priomap", *(["1"] * 16))
        run(node, "tc", "qdisc", "add", "dev", device, "parent", "1:2",
            "netem", "delay", f"{STANDBY_DELAY_MS}ms")
        run(node, "tc", "filter", "add", "dev", device, "parent", "1:", "protocol", "ip",
            "prio", "1", "u32", "match", "ip", "protocol", PROTOCOLS[primary], "0xff",
            "flowid", "1:1")


def bulk(status):
    idx = status["bulk_path"]
    return status["paths"][idx]["transport"] if idx is not None else None


def ready(status):
    return status["authenticated"] and all(
        p["transport_ready"] and not p["link_down"] and p["inner_mtu"] is not None
        for p in status["paths"]
    )


def traffic(start, end):
    # Older builds only recorded the Split-TCP scheduler's requests, which
    # can differ from the final transport when the runtime reroutes frames.
    if "split_tx_bytes" in start["paths"][0]:
        return {p["transport"]: p["split_tx_bytes"] - start["paths"][p["id"]]["split_tx_bytes"]
                for p in end["paths"]}
    a = start["split_tcp"]["per_path_tx_bytes"]
    b = end["split_tcp"]["per_path_tx_bytes"]
    return {p["transport"]: b[p["id"]] - a[p["id"]] for p in end["paths"]}


def trial(args, nodes, cleanup):
    def spawn(node, *cmd):
        p = subprocess.Popen(lab.ns(node, *cmd), stdout=subprocess.PIPE, text=True)
        cleanup.callback(lab.stop_proc, p)
        return p

    sender = "server" if args.direction == "download" else "client"
    receiver = "client" if sender == "server" else "server"
    stats = {role: nodes / f"{role}-status.json" for role in ROLES}

    def snapshot(role):
        return json.loads(stats[role].read_text())

    delay_standbys(args.primary)
    lab.run(args.binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    daemons = [spawn(node, args.binary, "--config", nodes / f"{role}.json")
               for role, node in ROLES.items()]
    end = time.monotonic() + 15
    ready_since = None
    while time.monotonic() < end:
        assert all(p.poll() is None for p in daemons), "daemon exited"
        if (all(path.exists() and ready(snapshot(role)) for role, path in stats.items())
                and bulk(snapshot(sender)) == args.primary):
            # Do not let a transient startup election pin the stream to a
            # standby before RTT and jitter samples settle on all carriers.
            if ready_since is None:
                ready_since = time.monotonic()
            if time.monotonic() - ready_since >= 1:
                break
        else:
            ready_since = None
        time.sleep(.1)
    else:
        raise TimeoutError(f"all paths ready with {args.primary} primary")

    count = (args.seconds + 8) * 20
    streams = {}
    for role, node in (("server", lab.ORIGIN), ("client", lab.LAN)):
        streams[role] = spawn(node, "python3", "-c", STREAM, role, sender,
                              lab.ORIGIN_IP, count, args.block_kib)
        if role == "server":
            end = time.monotonic() + 3
            while not run(node, "ss", "-Hln", "sport", "=", ":34916"):
                if time.monotonic() >= end:
                    raise TimeoutError("origin did not start")
                time.sleep(.02)

    time.sleep(1)
    warm = snapshot(sender)
    time.sleep(1)
    # Split-TCP and bulk_path can choose different paths. Allow a short
    # warmup extension before the fault only. Never discard an observed gap,
    # and keep the original requirement on the amount of primary traffic.
    for _ in range(4):
        before = snapshot(sender)
        tx = traffic(warm, before)
        if bulk(before) == args.primary and tx[args.primary] > sum(tx.values()) / 5:
            break
        warm = before
        time.sleep(1)
    else:
        raise AssertionError(f"primary did not carry the test stream: {bulk(before)}, {tx}")
    for role in ROLES:
        initial = snapshot(role)
        assert ready(initial) and initial["split_tcp"]["active_streams"] == 1
    # Lose every port and every socket on this path, including any reconnects.
    forward = "down" if sender == "server" else "up"
    directions = ("down", "up") if args.both else (forward,)
    rules = []
    for direction in directions:
        addr = "saddr" if direction == "down" else "daddr"
        rules.append(f"add rule ip edge asym_cut ip {addr} {lab.PEER} ip protocol "
                     f'{PROTOCOLS[args.primary]} counter drop comment "cut-{direction}"\n')
    cut_start = time.monotonic_ns()
    lab.nft(lab.ISP, "".join(rules))
    wire_start = lab.wire_counters()
    # Compare consecutive snapshots within the cut. This excludes the last
    # pre-cut data in flight and avoids mistaking a control packet for failover.
    time.sleep(1)
    lost = snapshot(sender)
    rx = snapshot(receiver)["split_tcp"]["bytes_rx"]
    time.sleep(args.seconds - 1)
    during = snapshot(sender)
    received = snapshot(receiver)["split_tcp"]["bytes_rx"] - rx
    wire_end = lab.wire_counters()
    lab.nft(lab.ISP, "flush chain ip edge asym_cut\n")
    cut_end = time.monotonic_ns()
    wire = lab.delta_wire(wire_start, wire_end)
    drops = {d: wire_end[f"cut-{d}"]["packets"] for d in directions}
    for direction in directions:
        assert drops[direction] and not wire[f"{args.primary}-{direction}"]["packets"], wire
    assert not any(wire_end[key]["packets"] for key in ("clear-up", "clear-down")), wire_end

    # Probe hysteresis and TCP backoff can delay the return of the original
    # transport. This is separate from the application's inter-read pause.
    returned_ms = None
    restored = during
    while time.monotonic_ns() - cut_end < 20_000_000_000:
        assert all(p.poll() is None for p in daemons), "daemon exited"
        restored = snapshot(sender)
        if bulk(restored) == args.primary and ready(restored) and ready(snapshot(receiver)):
            returned_ms = (time.monotonic_ns() - cut_end) // 1_000_000
            break
        time.sleep(.1)

    results = {}
    for role, p in streams.items():
        output, _ = p.communicate(timeout=40)
        assert p.returncode == 0, (role, p.returncode)
        results[role] = json.loads(output)
    after = snapshot(sender)
    gap = results[receiver]["max_gap_ms"]
    match = results[sender]["sha256"] == results[receiver]["sha256"]
    route = [bulk(s) for s in (before, during, restored)]
    delta = traffic(lost, during)
    report = dict(direction=args.direction, cut_seconds=args.seconds,
                  rtt_ms=args.rtt_ms, standby_rtt_ms=args.rtt_ms + 2 * STANDBY_DELAY_MS,
                  primary=args.primary, block_kib=args.block_kib, dropped_packets=sum(drops.values()),
                  drops=drops, received_during_cut=received,
                  sha_verified=match, payload_bytes=results[sender]["bytes"], max_gap_ms=gap,
                  gap_start_ms=(results[receiver]["gap_start_ns"] - cut_start) / 1e6,
                  bulk=route, bulk_return_observed_ms=returned_ms,
                  tx_source="split_tx_bytes" if "split_tx_bytes" in before["paths"][0]
                  else "per_path_tx_bytes",
                  tx_before=tx, tx_during=delta, tx_after=traffic(during, after),
                  retransmits=after["split_tcp"]["retransmits"],
                  backup_acks=snapshot(receiver)["split_tcp"].get("backup_acks"),
                  path_migrations=after["split_tcp"]["path_migrations"])
    print(json.dumps(report), flush=True)
    assert match and all(r["bytes"] == count * args.block_kib * 1024 for r in results.values())
    assert results[receiver]["first_ns"] < cut_start and results[receiver]["last_ns"] > cut_end
    assert all(p.poll() is None for p in daemons), "daemon exited"
    for role in ROLES:
        final = snapshot(role)
        assert final["split_tcp"]["total_streams"] == 1 and ready(final), role
    # The stream's congestion controller may choose a different healthy
    # standby from bulk_path. Verify both transitions independently.
    assert route[1] and route[1] != args.primary and returned_ms is not None, route
    assert received > 0 and any(v > 0 for k, v in delta.items() if k != args.primary), delta
    if args.max_gap_ms:
        assert gap <= args.max_gap_ms, (gap, args.max_gap_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--primary", choices=PROTOCOLS, default="quic")
    parser.add_argument("--direction", choices=["download", "upload"], default="download")
    parser.add_argument("--both", action="store_true", help="drop both directions on the primary")
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--rtt-ms", type=int, default=30)
    parser.add_argument("--max-gap-ms", type=int, default=700)
    parser.add_argument("--block-kib", type=int, default=1)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.seconds < 2 or min(args.rtt_ms, args.max_gap_ms) < 0 or not 1 <= args.block_kib <= 512:
        parser.error("expected at least 2 seconds, nonnegative RTT/gap and 1..512 KiB per block")
    require_private_lab()
    with ExitStack() as cleanup:
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, args.rtt_ms)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        trial(args, Path(work) / "nodes", cleanup)


if __name__ == "__main__":
    main()
