#!/usr/bin/env python3
"""Exercise a cold DNS burst and a silent upstream in the private managed lab.

Run inside test_managed.py's unshare + private tmpfs /run wrapper. The origin
and LAN use sockets in independent namespaces. No external DNS server is used.
Use --multi-client to verify per-client nft policy at DNS reply egress.
"""

import argparse
import json
import select
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab
from test_tls_stall import dashboard


COUNT = 12
TIMEOUT_MS = 900
GATEWAY = (lab.GW_LAN, 5353)
NAMES = ("held.burst.test", "first.burst.test", "lost.burst.test", "next.burst.test")

# Return sockets to the controller, retaining each socket's network namespace.
# A single event loop can then timestamp both the requests and their replies.
BIND = """
import socket, sys
control, port, kind, *ips = sys.argv[1:]
items = [socket.socket(type=int(kind)) for _ in ips]
for item, ip in zip(items, ips):
    item.bind((ip, int(port)))
socket.send_fds(socket.socket(fileno=int(control)), [b"ok"], [s.fileno() for s in items])
"""


def sockets(cleanup, node, ips, port, stream=False):
    kind = socket.SOCK_STREAM if stream else socket.SOCK_DGRAM
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with a, b:
        subprocess.run(lab.ns(node, "python3", "-c", BIND, b.fileno(), port, int(kind), *ips),
                       pass_fds=(b.fileno(),), check=True, timeout=4)
        a.settimeout(2)
        data, fds, _, _ = socket.recv_fds(a, 2, len(ips))
        items = [cleanup.enter_context(socket.socket(fileno=fd)) for fd in fds]
        assert data == b"ok" and len(items) == len(ips)
        return items


def question(name, txid):
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + qname + b"\0\0\1\0\1"


def address(name, check_policy):
    if check_policy:
        # This lets nft compare the actual client . answer pair at the output
        # hook using the packet's destination and source IPv4 addresses.
        return socket.inet_aton(lab.GW_LAN)
    return socket.inet_aton(f"203.0.114.{90 + NAMES.index(name)}")


def answer(origin, name, request, peer, check_policy):
    rr = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + address(name, check_policy)
    origin.sendto(request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + request[12:] + rr, peer)


def exchange(origin, clients, name, first_id, *, independent=None, silent=False, check_policy=False):
    """Hold only the burst name. The independent query must win before release."""
    burst = independent is not None
    pending = {}
    sent = {}
    hits = {name: 0}
    delayed = []
    received = []
    fast_ms = None
    fast_before_release = False

    def send(client, key, txid):
        req = question(key, txid)
        pending[client] = (key, req)
        sent[client] = time.monotonic()
        client.sendto(req, GATEWAY)

    start = time.monotonic()
    for i in range(COUNT if burst else 1):
        send(clients[i], name, first_id + i)
    # Keep the first exchange open long enough to route all duplicates. In
    # the timeout phase there is deliberately no response to the burst name.
    send_fast = start + .06 if burst else None
    release = start + .4 if burst and not silent else None
    deadline = start + TIMEOUT_MS / 1000 + .35
    if burst:
        hits[independent] = 0
    while (pending or send_fast is not None) and time.monotonic() < deadline:
        now = time.monotonic()
        if send_fast is not None and now >= send_fast:
            send(clients[-1], independent, first_id + COUNT)
            send_fast = None
        if release is not None and now >= release:
            for packet, peer in delayed:
                answer(origin, name, packet, peer, check_policy)
            release = None
        wake = min(t for t in (send_fast, release, deadline) if t is not None)
        readable = select.select([origin, *clients], [], [], max(0, wake - now))[0]
        for sock in readable:
            packet, peer = sock.recvfrom(65535)
            if sock is origin:
                assert peer[0] == lab.PEER_OUT, peer
                key = next(k for k in hits if packet[2:] == question(k, 0)[2:])
                hits[key] += 1
                if key == name and silent:
                    continue
                if key == name and release is not None:
                    delayed.append((packet, peer))
                else:
                    answer(origin, key, packet, peer, check_policy)
                continue
            assert peer == GATEWAY and sock in pending, (peer, packet)
            key, req = pending.pop(sock)
            elapsed = (time.monotonic() - sent[sock]) * 1000
            assert packet[:2] == req[:2] and packet[12:len(req)] == req[12:], packet
            assert packet[2] & 0x80 and not packet[2] & 0x02, packet
            if key == name and silent:
                assert packet[3] & 15 == 2 and packet[6:8] == b"\0\0", packet
            else:
                assert packet[3] & 15 == 0 and packet[6:8] == b"\0\1", packet
                assert packet[-4:] == address(key, check_policy), packet
            if key == name:
                received.append(elapsed)
            else:
                fast_ms = elapsed
                fast_before_release = bool(delayed and release is not None) or (
                    silent and hits[name] > 0 and not received)
    return dict(replies=len(received), upstream=hits[name], fast_upstream=hits.get(independent),
                fast_before_release=fast_before_release, fast_ms=fast_ms,
                first_ms=min(received, default=None), last_ms=max(received, default=None))


def check_cold_policy(origin, clients, independent_ip):
    # Observe the daemon's own sets without changing their membership or
    # verdicts. Remove the private observation chain before daemon shutdown.
    chain = "inet pkgw_706b30 burst_probe"
    rule = f"add rule {chain} udp sport {GATEWAY[1]} ip saddr {lab.GW_LAN}"
    lab.nft(lab.CLIENT, f"""add chain {chain} {{ type filter hook output priority filter; policy accept; }}
{rule} counter comment "total"
{rule} ip daddr != {independent_ip} ip daddr . ip saddr @dns_direct counter comment "direct"
{rule} ip daddr {independent_ip} ip daddr . ip saddr @dns_tunnel counter comment "tunnel"
{rule} ip daddr . ip saddr @dns_direct ip daddr . ip saddr @dns_tunnel counter comment "both"
""")
    try:
        cold = exchange(origin, clients, NAMES[0], 100, independent=NAMES[1], check_policy=True)
        result = lab.run(*lab.ns(lab.CLIENT, "nft", "-j", "list", "chain", *chain.split()))
        counts = {}
        for item in json.loads(result.stdout)["nftables"]:
            if "rule" in item:
                rule = item["rule"]
                counts[rule["comment"]] = next(e["counter"]["packets"]
                                                for e in rule["expr"] if "counter" in e)
        return cold, counts
    finally:
        lab.nft(lab.CLIENT, f"flush chain {chain}\ndelete chain {chain}\n")


def stalled_doh(daemon, upstream, clients):
    # Accept a real TLS ClientHello, then deliberately send no ServerHello.
    # A shutdown must interrupt the resolver without waiting five seconds.
    for i, client in enumerate(clients[:COUNT]):
        client.sendto(question(NAMES[0], 500 + i), GATEWAY)
    upstream.settimeout(4)
    conn, peer = upstream.accept()
    with conn:
        conn.settimeout(3)
        assert peer[0] == lab.PEER_OUT
        assert conn.recv(1) == b"\x16"
        time.sleep(.65)
        counters = dashboard()["latest"]["dns"]["primary"]
        start = time.monotonic()
        daemon.terminate()
        assert daemon.wait(timeout=7) == 0
        elapsed = (time.monotonic() - start) * 1000
    print(json.dumps(dict(doh_stop_ms=elapsed, timeout_ms=5000, counters=counters)), flush=True)
    assert elapsed < 800, elapsed
    assert counters["upstream_queries"] == 1 and counters["coalesced"] == COUNT - 1


def overload(origin, clients, stream, initial):
    # Fill all workers with *different* jobs. Duplicates must still be able
    # to join. Another new UDP question and TCP client must hit the limit.
    origin.settimeout(2)
    held = []
    sent = []
    for i, name in enumerate(NAMES):
        req = question(name, 600 + i)
        clients[i].sendto(req, GATEWAY)
        sent.append(req)
        packet, peer = origin.recvfrom(65535)
        assert packet[2:] == req[2:] and peer[0] == lab.PEER_OUT
        held.append((name, packet, peer))
    for i in range(len(NAMES), COUNT):
        req = question(NAMES[0], 600 + i)
        clients[i].sendto(req, GATEWAY)
        sent.append(req)
    extra = question("extra.burst.test", 700)
    clients[-1].sendto(extra, GATEWAY)
    stream.settimeout(1)
    stream.connect(GATEWAY)
    try:
        assert stream.recv(1) == b""
    except ConnectionResetError:
        pass
    end = time.monotonic() + 2
    while True:
        live = dashboard()
        dns = live["latest"]["dns"]
        if dns["udp_overflow"] and dns["tcp_overflow"]:
            break
        assert time.monotonic() < end, dns
        time.sleep(.025)
    assert dns["udp_overflow"] == dns["tcp_overflow"] == 1, dns
    assert dns["primary"]["coalesced"] == COUNT - len(NAMES), dns
    assert dns["primary"]["queries"] == COUNT
    assert dns["primary"]["upstream_queries"] == len(NAMES)
    cursor = initial["history"][-1]["t"]
    for field in ("dns_udp_overflow", "dns_tcp_overflow"):
        assert sum(p.get(field, 0) for p in live["history"] if p["t"] > cursor) == 1
    assert not select.select([origin, clients[-1]], [], [], 0)[0]
    for name, packet, peer in held:
        answer(origin, name, packet, peer, False)
    for i, req in enumerate(sent):
        client = clients[i]
        client.settimeout(1)
        reply, peer = client.recvfrom(65535)
        assert peer == GATEWAY and reply[:2] == req[:2]
        assert reply[-4:] == address(NAMES[i] if i < len(NAMES) else NAMES[0], False)
    # Verify a rejected request never leaves an orphaned in-flight entry.
    clients[-1].settimeout(1)
    clients[-1].sendto(extra, GATEWAY)
    packet, peer = origin.recvfrom(65535)
    assert packet[2:] == extra[2:]
    answer(origin, NAMES[0], packet, peer, False)
    reply, _ = clients[-1].recvfrom(65535)
    assert reply[:2] == extra[:2] and reply[-4:] == address(NAMES[0], False)
    print(json.dumps(dict(received=len(sent), recovered=True, before_release=dns)), flush=True)


def trial(binary, nodes, cleanup, multi_client, doh_stall, check_limit):
    lab.run(binary, "init", "--out", nodes, "--client-ip", lab.GW_WAN,
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    path = nodes / "client.json"
    cfg = json.loads(path.read_text())
    cfg["dns"] = dict(listen=f"{GATEWAY[0]}:{GATEWAY[1]}", upstream=lab.ORIGIN_IP + ":5354",
                      trusted_clients=["192.0.2.0/24"], timeout_ms=TIMEOUT_MS,
                      max_in_flight=4, cache_ttl_secs=60)
    if doh_stall:
        cfg["dns"].update(timeout_ms=5000, doh=dict(hostname="perekat.internal",
                                                  ca_pem=cfg["identity"]["tls"]["ca"]))
    if check_limit:
        cfg["dns"]["timeout_ms"] = 4000
    ips = [lab.LAN_IP] * (COUNT + 1)
    if multi_client:
        cfg["routing"].update(direct_domains=[NAMES[0]], tunnel_domains=[NAMES[1]])
        ips[1:] = [f"192.0.2.{i}" for i in range(11, 11 + COUNT)]
        for ip in ips[1:]:
            lab.run("ip", "-n", lab.LAN, "addr", "add", ip + "/32", "dev", "eth0")
    path.write_text(json.dumps(cfg))
    origin, = sockets(cleanup, lab.ORIGIN, [lab.ORIGIN_IP], 5354, stream=doh_stall)
    if doh_stall:
        origin.listen(8)
    clients = sockets(cleanup, lab.LAN, ips, 0)
    daemons = []
    for role, node in (("server", lab.SERVER), ("client", lab.CLIENT)):
        proc = subprocess.Popen(lab.ns(node, binary, "--config", nodes / f"{role}.json"),
                                stdout=subprocess.DEVNULL)
        cleanup.callback(lab.stop_proc, proc)
        daemons.append(proc)
    status = nodes / "client-status.json"
    end = time.monotonic() + 15
    while time.monotonic() < end:
        assert all(p.poll() is None for p in daemons)
        if status.exists():
            state = json.loads(status.read_text())
            if state["dashboard_ready"] and state["authenticated"] and state["bulk_path"] is not None:
                break
        time.sleep(.1)
    else:
        raise TimeoutError("gateway did not start")
    initial = dashboard()
    if doh_stall:
        return stalled_doh(daemons[1], origin, clients)
    if check_limit:
        stream, = sockets(cleanup, lab.LAN, [lab.LAN_IP], 0, stream=True)
        return overload(origin, clients, stream, initial)
    policy = None
    if multi_client:
        cold, policy = check_cold_policy(origin, clients, ips[-1])
    else:
        cold = exchange(origin, clients, NAMES[0], 100, independent=NAMES[1])
    cache = exchange(origin, clients, NAMES[0], 200, check_policy=multi_client)
    lost = exchange(origin, clients, NAMES[2], 300, independent=NAMES[3], silent=True)
    recovery = exchange(origin, clients, NAMES[2], 400)
    # Wait for a snapshot sampled after the last reply, including on an older
    # binary that dropped excess duplicates before admission.
    time.sleep(.75)
    live = dashboard()
    assert live["started_ms"] == initial["started_ms"] and live["age_ms"] < 3000
    assert all(p.poll() is None for p in daemons)
    assert live["latest"]["authenticated"] and live["latest"]["running"]
    assert live["history"][-1]["t"] > initial["history"][-1]["t"]
    raw = json.dumps(live)
    assert all(private not in raw for private in (*NAMES, *ips, lab.ORIGIN_IP, lab.GW_WAN))
    counters = live["latest"]["dns"]["primary"]
    assert live["latest"]["dns"].get("udp_overflow", 0) == 0
    wire = lab.wire_counters()
    assert all(wire[k]["packets"] == 0 for k in ("clear-up", "clear-down"))
    print(json.dumps(dict(max_in_flight=4, count=COUNT, timeout_ms=TIMEOUT_MS, cold=cold,
                          lan_clients=len(set(ips)), policy_at_egress=policy,
                          cache=cache, timeout=lost, recovery=recovery, counters=counters)), flush=True)
    for result in (cold, lost):
        assert result["upstream"] == result["fast_upstream"] == 1, result
        assert result["fast_before_release"] and result["replies"] == COUNT, result
    assert cold["first_ms"] >= 390 and lost["first_ms"] >= TIMEOUT_MS - 50
    assert cache["replies"] == recovery["replies"] == 1
    assert cache["upstream"] == 0 and recovery["upstream"] == 1
    if multi_client:
        assert policy == dict(total=COUNT + 1, direct=COUNT, tunnel=1, both=0), policy
    expected = dict(queries=2 * COUNT + 4, upstream_queries=5, coalesced=2 * (COUNT - 1),
                    upstream_errors=1, cache_hits=1, stale_replies=0, tcp_retries=0)
    assert all(counters[k] == value for k, value in expected.items()), counters


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--multi-client", action="store_true")
    group.add_argument("--doh-stall", action="store_true")
    group.add_argument("--overflow", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    require_private_lab()
    with ExitStack() as cleanup:
        created = []
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, 10)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        trial(binary, Path(work) / "nodes", cleanup, args.multi_client, args.doh_stall, args.overflow)


if __name__ == "__main__":
    main()
