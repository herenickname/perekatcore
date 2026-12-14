#!/usr/bin/env python3
"""Check LAN DNS, upstream interface binding and TCP fallback on a private TUN.

Run inside the private unshare + tmpfs /run wrapper used by bench/test_managed.py.
The output directory must be new. Only JSON receipts are retained there.
"""

import argparse
import hashlib
import json
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "bench"))
import honest_bench as lab
from test_syn_hedge import prepare, require_private_lab


LISTEN = (lab.GW_LAN, 49531)
UP = (lab.TUN_SERVER, 49530)
DENIED = "192.0.2.11"
DEV = "pk0"
NODES = {"server": lab.SERVER, "client": lab.CLIENT}
SIZES = {"small": 8, "large": 9000, "medium": 760}
EXPECTED = [("udp", "small"), ("udp", "large"), ("tcp", "large"),
            ("tcp", "large"), ("udp", "medium"), ("tcp", "medium")]

# Keep both protocol endpoints in the selected lab namespace without moving
# the controller or its resolver thread into a different namespace.
BIND = """
import socket, sys
control, ip, port = sys.argv[1:]
udp = socket.socket(type=socket.SOCK_DGRAM)
tcp = socket.socket()
udp.bind((ip, int(port)))
tcp.bind((ip, int(port)))
socket.send_fds(socket.socket(fileno=int(control)), [b"ok"], [udp.fileno(), tcp.fileno()])
"""


def endpoints(cleanup, node, ip, port=0):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with a, b:
        subprocess.run(lab.ns(node, sys.executable, "-B", "-c", BIND, b.fileno(), ip, port),
                       pass_fds=(b.fileno(),), check=True, timeout=4)
        a.settimeout(2)
        data, fds, _, _ = socket.recv_fds(a, 2, 2)
        items = [cleanup.enter_context(socket.socket(fileno=fd)) for fd in fds]
        assert data == b"ok" and len(items) == 2
        return items


def question(txid, name):
    label = name.encode()
    edns = name == "medium"
    msg = struct.pack("!6H", txid, 0x0100, 1, 0, 0, int(edns))
    msg += bytes([len(label)]) + label + b"\x04test\0" + struct.pack("!HH", 16, 1)
    if edns:
        msg += b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return msg


def reply(request, name, truncated):
    # The answer echoes only the question, excluding the request's EDNS OPT.
    end = len(request) - (11 if name == "medium" else 0)
    msg = request[:2] + struct.pack("!5H", 0x8380 if truncated else 0x8180,
                                    1, int(not truncated), 0, 0) + request[12:end]
    if not truncated:
        value = bytearray()
        remaining = SIZES[name]
        while remaining:
            n = min(180, remaining)
            value.append(n)
            value.extend(bytes([65 + len(name)]) * n)
            remaining -= n
        msg += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 30, len(value)) + value
    return msg


def readn(sock, count):
    data = bytearray()
    while len(data) < count:
        more = sock.recv(count - len(data))
        if not more:
            raise EOFError("private DNS stream ended early")
        data.extend(more)
    return bytes(data)


def recv_frame(sock):
    return readn(sock, struct.unpack("!H", readn(sock, 2))[0])


def send_frame(sock, data):
    sock.sendall(struct.pack("!H", len(data)) + data)


def resolver(udp, tcp):
    rows = []
    for expected, name in EXPECTED:
        ready, _, _ = select.select([udp, tcp], [], [], 5)
        assert ready, f"missing upstream {expected} query for {name}.test"
        proto = "udp" if ready[0] is udp else "tcp"
        assert proto == expected, (proto, expected, name)
        truncated = proto == "udp" and name != "small"
        with ExitStack() as cleanup:
            if proto == "udp":
                packet, peer = udp.recvfrom(65535)
            else:
                conn, peer = tcp.accept()
                cleanup.enter_context(conn)
                conn.settimeout(2)
                packet = recv_frame(conn)
            assert peer[0] == lab.TUN_CLIENT, peer
            assert packet[2:] == question(0, name)[2:], (proto, name, packet)
            response = reply(packet, name, truncated)
            if proto == "udp":
                udp.sendto(response, peer)
            else:
                send_frame(conn, response)
            rows.append(dict(proto=proto, name=name, peer=peer, truncated=truncated,
                             reply_bytes=len(response)))
    assert not select.select([udp, tcp], [], [], .2)[0], "unexpected extra upstream request"
    return rows


def requester(cleanup):
    denied_udp, denied_tcp = endpoints(cleanup, lab.LAN, DENIED)
    udp, tcp = endpoints(cleanup, lab.LAN, lab.LAN_IP)
    for sock in (udp, tcp, denied_udp, denied_tcp):
        sock.settimeout(3)
    # Check denial while the upstream is listening on both protocols.
    denied_udp.connect(LISTEN)
    denied_udp.send(question(0x7644, "denied"))
    assert not select.select([denied_udp], [], [], .3)[0], "untrusted UDP client got a reply"
    denied_tcp.connect(LISTEN)
    try:
        send_frame(denied_tcp, question(0x7645, "denied"))
        assert not denied_tcp.recv(1), "untrusted TCP client got a reply"
    except ConnectionResetError:
        pass
    receipts = dict(denied_udp_no_reply=True, denied_tcp_closed=True)
    udp.connect(LISTEN)
    for txid, name in enumerate(SIZES, 0x7641):
        packet = question(txid, name)
        udp.send(packet)
        response = udp.recv(65535)
        if name == "large":
            assert response == reply(packet, name, True) and len(response) <= 512
            receipts["truncated_udp_bytes"] = len(response)
            tcp.connect(LISTEN)
            send_frame(tcp, packet)
            response = recv_frame(tcp)
        if name == "medium":
            assert 512 < len(response) <= 1232, "EDNS UDP payload limit ignored"
        assert response == reply(packet, name, False), name
        receipts[name] = dict(bytes=len(response), sha256=hashlib.sha256(response).hexdigest(),
                              id=txid)
    return receipts


def tun_bytes():
    result = {}
    for role, node in NODES.items():
        link = json.loads(lab.run("ip", "-n", node, "-j", "-s", "link", "show", "dev", DEV).stdout)[0]
        counters = link.get("stats64") or link["stats"]
        result[role] = {key: counters[key]["bytes"] for key in ("tx", "rx")}
    return result


def trial(binary, nodes, cleanup):
    # A single mutually authenticated TLS carrier and point-to-point IP TUN.
    # No gateway routing policy can override the explicitly selected DNS device.
    prepare(binary, nodes)
    lab.run("ip", "-n", lab.LAN, "addr", "add", DENIED + "/32", "dev", "eth0")
    lab.nft(lab.ISP, f'add rule ip edge asym_cut ip daddr {{ {lab.TUN_CLIENT}, {lab.TUN_SERVER} }} '
            'counter drop comment "clear-dns"\n')
    daemons = {}
    for role, node in NODES.items():
        path = nodes / f"{role}.json"
        cfg = json.loads(path.read_text())
        local, peer = ((lab.TUN_CLIENT, lab.TUN_SERVER) if role == "client" else
                       (lab.TUN_SERVER, lab.TUN_CLIENT))
        cfg["tun"] = dict(name=DEV, local=local, peer=peer)
        if role == "client":
            cfg["dns"] = dict(listen=f"{LISTEN[0]}:{LISTEN[1]}", upstream=f"{UP[0]}:{UP[1]}",
                              trusted_clients=[lab.LAN_IP + "/32"], source_ip=local, interface=DEV,
                              max_in_flight=4, timeout_ms=1500, max_udp_payload=1232,
                              cache_ttl_secs=0)
        path.write_text(json.dumps(cfg))
        proc = subprocess.Popen(lab.ns(node, binary, "--config", path), stdout=subprocess.DEVNULL)
        cleanup.callback(lab.stop_proc, proc)
        daemons[role] = proc

    def ready(role):
        path = nodes / f"{role}-status.json"
        if not path.exists():
            return False
        state = json.loads(path.read_text())
        return state["running"] and state["authenticated"] and state["bulk_path"] == 0

    deadline = time.monotonic() + 15
    while not all(ready(role) for role in NODES):
        assert all(p.poll() is None for p in daemons.values()), "daemon exited before DNS tests"
        if time.monotonic() > deadline:
            raise TimeoutError("authenticated tunnel did not become ready")
        time.sleep(.1)
    route = json.loads(lab.run("ip", "-n", lab.CLIENT, "-j", "route", "get", UP[0],
                               "from", lab.TUN_CLIENT).stdout)[0]
    assert route["dev"] == DEV, route
    udp, tcp = endpoints(cleanup, lab.SERVER, *UP)
    tcp.listen(4)
    before = tun_bytes()
    wire = lab.wire_counters()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(resolver, udp, tcp)
        receipts = requester(cleanup)
        rows = future.result(timeout=5)
    after = tun_bytes()
    delta = {role: {k: after[role][k] - v for k, v in counts.items()}
             for role, counts in before.items()}
    assert all(v > 0 for counts in delta.values() for v in counts.values()), delta
    traffic = lab.delta_wire(wire, lab.wire_counters())
    assert all(traffic[f"tls-{side}"]["packets"] > 0 for side in ("up", "down")), traffic
    assert traffic["clear-dns"]["packets"] == 0, traffic

    for p in daemons.values():
        assert p.poll() is None
        p.terminate()
    for role, p in daemons.items():
        assert p.wait(timeout=5) == 0, role
        state = json.loads((nodes / f"{role}-status.json").read_text())
        assert not state["running"]
        links = json.loads(lab.run("ip", "-n", NODES[role], "-j", "link", "show").stdout)
        assert all(link["ifname"] != DEV for link in links), role
        if role == "client":
            counters = state["dns"]["primary"]
            expected = dict(queries=4, cache_hits=0, tcp_retries=2, upstream_errors=0)
            assert all(counters[k] == v for k, v in expected.items()), counters
    return dict(dns_upstream_route=route, tun_byte_delta=delta, dns=receipts,
                upstream_queries=rows, dns_counters=counters, wire=traffic, clean_shutdown=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require_private_lab()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if args.sha256 is not None and digest != args.sha256.lower():
        parser.error("binary SHA-256 mismatch")
    if args.out.exists():
        parser.error("--out must be a new directory")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    created = []
    with ExitStack() as cleanup:
        cleanup.callback(lab.teardown_topology, created)
        lab.setup_topology(created, 100, 10)
        work = cleanup.enter_context(tempfile.TemporaryDirectory())
        result = trial(binary, Path(work) / "nodes", cleanup)
    assert not lab.run("ip", "netns", "list").stdout.strip(), "lab namespace leaked"
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest, "binary changed during test"
    result.update(binary_sha256=digest, dns_lan_namespace_removed=True)
    result["pass"] = True
    reports = {"dns-resolver-ready": {"upstream": UP}, "dns-upstream": result["upstream_queries"],
               "dns-client": result["dns"], "result": result}
    for name, value in reports.items():
        with (args.out / f"{name}.json").open("x") as f:
            json.dump(value, f, indent=2)
            f.write("\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
