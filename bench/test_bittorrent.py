#!/usr/bin/env python3
"""Linux namespace regression. Run under the private net+mount wrapper used by run_lab.sh."""

import json
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

import honest_bench as lab

PORT = 32976
SOCKS = 1082
BT_ORIGIN = "bench-bittorrent"
DEST = (lab.ORIGIN_IP, PORT)
PEER = b"\x13BitTorrent protocol" + bytes(8) + bytes(range(40))
DHT = b"d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:xb1:y1:qe"
TRACKER = struct.pack("!QII", 0x41727101980, 0, 0xA1B2C3D4)
UTP = struct.pack("!BBHIIIHH", 0x41, 0, 42, 1234567, 0, 0, 1234, 0)
HTTP = b"GET /tracker?info_hash=01234567890123456789&peer_id=-UT3000-012345678901 HTTP/1.1\r\n\r\n"


def origin(label):
    tag = label.encode() + b"\n"

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(tag)  # also exercises servers that speak first
            while data := self.request.recv(65536):
                self.request.sendall(data)

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            sock.sendto(tag + data, self.client_address)

    with (
        socketserver.ThreadingTCPServer(DEST, TCP) as tcp,
        socketserver.UDPServer(DEST, UDP) as udp,
    ):
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        udp.serve_forever()


def tcp_probe(path, kind, expected):
    target = ("127.0.0.1", SOCKS) if path == "raw" else DEST
    with (
        socket.create_connection(target, timeout=4) as sock,
        sock.makefile("rb") as reply,
    ):
        if path == "raw":
            sock.sendall(b"\x05\x01\x00")
            assert reply.read(2) == b"\x05\x00"
            sock.sendall(
                b"\x05\x01\x00\x01"
                + socket.inet_aton(DEST[0])
                + struct.pack("!H", PORT)
            )
            assert reply.read(10)[:2] == b"\x05\x00"
        data = {
            "peer": PEER,
            "http": HTTP,
            "ordinary": b"SSH-2.0-test\r\n",
            "banner": b"",
        }[kind]
        if data:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(data[:3])
            time.sleep(0.018)
            sock.sendall(data[3:] + bytes(range(256)) * 33)
        if expected == "closed":
            try:
                assert reply.read(1) == b"", "origin replied after the BitTorrent interface went down"
            except (TimeoutError, ConnectionResetError):
                pass
        else:
            assert reply.readline() == expected.encode() + b"\n", (path, kind, expected)
            if data:
                sent = data + bytes(range(256)) * 33
                assert reply.read(len(sent)) == sent, "proxy changed or lost bytes"


def udp_probe(kind, expected, source_port):
    first = {
        "dht": DHT,
        "tracker": TRACKER,
        "utp": UTP,
        "ordinary": b"hello",
        "near-miss": b"d1:t2:xy1:y1:qe",
        "burst": TRACKER,
        "opaque": b"opaque payload",
    }[kind]
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.5)
        sock.bind(("", int(source_port)))
        sock.connect(DEST)
        if kind == "burst":
            packets = [first, b"opaque second", b"opaque third"]
            for packet in packets:
                sock.send(packet)
            received = [sock.recv(65535) for _ in packets]
            assert sorted(received) == sorted(b"torrent\n" + p for p in packets), received
            return
        if expected == "closed":
            packets = [first, b"opaque retry"] if kind == "tracker" else [first]
            for idx, data in enumerate(packets):
                if idx:
                    # The first tracker datagram could not confirm a NAT mapping.
                    # Retry after the short cache for concurrently queued packets.
                    time.sleep(1.25)
                sock.send(data)
                try:
                    response = sock.recv(65535)
                except (TimeoutError, ConnectionRefusedError):
                    continue
                raise AssertionError(
                    f"UDP arrived on an origin after the BitTorrent interface went down: {response!r}"
                )
            return
        # The second datagram alone would choose the opposite route.
        for data in [first, b"opaque payload" if expected != "wan" else TRACKER]:
            sock.send(data)
            assert sock.recv(65535) == expected.encode() + b"\n" + data, (
                kind,
                expected,
            )


def run_test(binary, work):
    created = []
    script = str(Path(__file__).resolve())

    def cmd(node, *args):
        return lab.run(*lab.ns(node, *args)).stdout

    def counters():
        rows = json.loads(cmd(lab.ORIGIN, "nft", "-j", "list", "table", "ip", "leaks"))[
            "nftables"
        ]
        return {
            r["counter"]["name"]: r["counter"]["packets"]
            for r in rows
            if "counter" in r
        }

    def tcp(path, kind, expected):
        cmd(
            lab.CLIENT if path == "raw" else lab.LAN,
            sys.executable,
            "-B",
            script,
            "tcp",
            path,
            kind,
            expected,
        )

    def udp(kind, expected, port):
        cmd(lab.LAN, sys.executable, "-B", script, "udp", kind, expected, port)

    with ExitStack() as cleanup:
        cleanup.callback(lab.teardown_topology, created)
        log = cleanup.enter_context((work / "processes.log").open("w+"))

        def spawn(node, *args):
            proc = subprocess.Popen(lab.ns(node, *args), stdout=log, stderr=log)
            cleanup.callback(lab.stop_proc, proc)
            return proc

        try:
            lab.setup_topology(created, 100, 2)
            lab.run("ip", "netns", "add", BT_ORIGIN)
            created.append(BT_ORIGIN)
            lab.run(
                "ip",
                "link",
                "add",
                "bt0",
                "netns",
                lab.SERVER,
                "type",
                "veth",
                "peer",
                "name",
                "btpeer",
                "netns",
                BT_ORIGIN,
            )
            cmd(lab.SERVER, "ip", "addr", "add", "100.64.99.1/24", "dev", "bt0")
            cmd(lab.SERVER, "ip", "link", "set", "bt0", "up")
            cmd(lab.SERVER, "sysctl", "-qw", "net.ipv4.conf.bt0.rp_filter=0")
            cmd(BT_ORIGIN, "ip", "link", "set", "lo", "up")
            cmd(BT_ORIGIN, "ip", "addr", "add", "100.64.99.2/24", "dev", "btpeer")
            cmd(BT_ORIGIN, "ip", "addr", "add", lab.ORIGIN_IP + "/32", "dev", "btpeer")
            cmd(BT_ORIGIN, "ip", "link", "set", "btpeer", "up")
            # Both origins own the same address. Count packets before a source
            # check or unreachable return path could hide a leaked SYN/datagram.
            lab.nft(
                lab.ORIGIN,
                f"""table ip leaks {{
                counter syn {{ }}
                counter udp_packets {{ }}
                chain pre {{ type filter hook prerouting priority raw; policy accept;
                    ip daddr {lab.ORIGIN_IP} tcp dport {PORT} tcp flags & (syn | ack) == syn counter name syn
                    ip daddr {lab.ORIGIN_IP} udp dport {PORT} counter name udp_packets
                }}
            }}""",
            )
            for node, tag in [(lab.ORIGIN, "wan"), (BT_ORIGIN, "torrent")]:
                spawn(node, sys.executable, "-B", script, "origin", tag)
            cfg = lab.build_configs(binary, work, "quic", split_tcp=True)
            daemons = []
            for role, node in [("server", lab.SERVER), ("client", lab.CLIENT)]:
                data = json.loads(cfg[role].read_text())
                if role == "server":
                    data["gateway"]["bittorrent"] = {"interface": "bt0"}
                else:
                    data.update(routing={}, socks={"tunnel": f"127.0.0.1:{SOCKS}"})
                cfg[role].write_text(json.dumps(data))
                cmd(node, binary, "check-config", "--config", cfg[role])
                daemons.append(spawn(node, binary, "run", "--config", cfg[role]))
            end = time.monotonic() + 18
            while time.monotonic() < end:
                assert all(d.poll() is None for d in daemons), "daemon exited early"
                rules = cmd(lab.CLIENT, "nft", "list", "ruleset")
                if "elements = { tcp }" in rules:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("client split TCP interception did not activate")
            for path in ["split", "raw"]:
                for kind, route in [
                    ("ordinary", "wan"),
                    ("banner", "wan"),
                    ("peer", "torrent"),
                    ("http", "torrent"),
                ]:
                    tcp(path, kind, route)
            print(
                "PASS  TCP egress and byte fidelity over split TCP and SOCKS tunnel",
                flush=True,
            )
            for idx, (kind, route) in enumerate(
                [
                    ("ordinary", "wan"),
                    ("near-miss", "wan"),
                    ("dht", "torrent"),
                    ("tracker", "torrent"),
                    ("utp", "torrent"),
                    ("burst", "torrent"),
                ]
            ):
                udp(kind, route, 43100 + idx)
            print(
                "PASS  UDP tracker, DHT, uTP SYN and pinned UDP follow-ups", flush=True
            )
            cmd(lab.SERVER, "ip", "link", "set", "bt0", "down")
            tcp("split", "ordinary", "wan")
            tcp("raw", "ordinary", "wan")
            udp("ordinary", "wan", 43110)
            before = counters()
            assert before["syn"] > 0 and before["udp_packets"] > 0, before
            tcp("split", "peer", "closed")
            tcp("raw", "peer", "closed")
            udp("tracker", "closed", 43111)
            udp(
                "opaque", "closed", 43104
            )  # established uTP tuple while its conntrack is alive
            assert before == counters(), (
                "recognized traffic reached WAN when the BitTorrent interface was down"
            )
            print(
                "PASS  interface outage preserves ordinary WAN egress and sends zero torrent SYNs/datagrams to WAN",
                flush=True,
            )
            cmd(lab.SERVER, "ip", "link", "set", "bt0", "up")
            end = time.monotonic() + 10
            while time.monotonic() < end:
                route = lab.run(
                    *lab.ns(
                        lab.SERVER, "ip", "-4", "-j", "route", "get", DEST[0],
                        "mark", "0x504b03",
                    ),
                    check=False,
                )
                if route.returncode == 0 and any(
                    row.get("dev") == "bt0" for row in json.loads(route.stdout)
                ):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError(
                    f"BitTorrent route failed to recover: {route.stdout} {route.stderr}"
                )
            tcp("split", "peer", "torrent")
            tcp("raw", "peer", "torrent")
            udp("tracker", "torrent", 43112)
            assert before == counters(), "recovered BitTorrent traffic reached WAN"
            print(
                "PASS  restored interface carries BitTorrent over split TCP, SOCKS and UDP",
                flush=True,
            )
            for daemon in reversed(daemons):
                daemon.terminate()
                assert daemon.wait(timeout=10) == 0
            stats = json.loads((work / "server.stats").read_text())
            split = stats["split_tcp"]
            assert split["bittorrent_streams"] == 3, split
            bt = stats["bittorrent"]
            assert bt["raw_tcp_connected"] == 3 and bt["udp_matched"] >= 6, bt
            assert "pkgw_" not in cmd(lab.SERVER, "nft", "list", "tables")
            assert "48061" not in cmd(lab.SERVER, "ip", "rule", "show")
            assert "table 48061" not in cmd(
                lab.SERVER, "ip", "route", "show", "table", "all"
            )
            print(
                "PASS  server removed owned nft table, rule and BitTorrent routes", flush=True
            )
        except BaseException:
            log.seek(0)
            print(log.read()[-6000:], file=sys.stderr)
            raise


if __name__ == "__main__":
    if sys.argv[1] == "origin":
        origin(*sys.argv[2:])
    elif sys.argv[1] == "tcp":
        tcp_probe(*sys.argv[2:])
    elif sys.argv[1] == "udp":
        udp_probe(*sys.argv[2:])
    else:
        with tempfile.TemporaryDirectory() as tmp:
            run_test(str(Path(sys.argv[1]).resolve()), Path(tmp))
