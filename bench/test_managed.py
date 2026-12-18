#!/usr/bin/env python3
"""Run as root in a private net+mount namespace with an empty /run (as run_lab.sh does)."""

import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import honest_bench as lab

# Both destinations exist at the ISP and behind the tunnel. Their TCP/UDP
# servers return the name of the side that actually received the packet.
HOST = "203.0.114.80"
STATIC = "203.0.114.81"
SNI = "203.0.114.82"
ALIAS = "192.0.2.254"
service = r"""
import socket,struct,threading,sys
label=sys.argv[1].encode()
def tcp(port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('',port));s.listen()
        while True:
            c,_=s.accept()
            with c:
                c.settimeout(2)
                try:
                    # The generated ClientHello can span several TCP segments.
                    # Closing with unread bytes can reset the connection before
                    # the gateway forwards the origin label to its client.
                    if port == 5060:
                        c.settimeout(30)
                        while c.recv(4096):
                            c.sendall(label + b" SIP/2.0 200 OK\r\n")
                        continue
                    if port == 443:
                        with c.makefile("rb") as f:
                            header = f.read(5)
                            if len(header) != 5 or header[0] != 22:
                                continue
                            size = int.from_bytes(header[3:5], "big")
                            if len(f.read(size)) != size:
                                continue
                    else:
                        c.recv(65535)
                    c.sendall(label)
                except OSError:pass
def udp(addr):
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.bind((addr,443))
        while True:
            b,a=s.recvfrom(65535);s.sendto(label,a)
def dns():
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.bind(('',5354))
        while True:
            b,a=s.recvfrom(65535);s.sendto(b[:2]+bytes.fromhex('81800001000100000000')+b[12:]+bytes.fromhex('c00c000100010000001e0004')+socket.inet_aton(sys.argv[2]),a)
for f,p in [(tcp,5060),(tcp,9000),(tcp,443),(udp,'203.0.114.83')]:threading.Thread(target=f,args=(p,),daemon=True).start()
dns()
"""


def main(binary, work):
    created = []
    procs = []
    logs = []
    run = lab.run

    def cmd(node, *args, **kwargs):
        return run(*lab.ns(node, *args), **kwargs)

    def spawn(node, name, *args):
        f = (work / (name + ".log")).open("w")
        logs.append(f)
        p = subprocess.Popen(lab.ns(node, *args), stdout=f, stderr=f)
        procs.append(p)
        return p

    def python(node, body, *args):
        return cmd(node, "python3", "-c", body, *args).stdout.strip()

    def equal(actual, expected):
        if actual != expected:
            raise AssertionError(f"got {actual!r}, expected {expected!r}")

    def check(name):
        print("PASS", name, flush=True)

    try:
        lab.setup_topology(created, 100, 2)
        for addr in [HOST, STATIC, SNI, "203.0.114.83"]:
            for node in [lab.ISP, lab.ORIGIN]:
                cmd(node, "ip", "addr", "add", addr + "/32", "dev", "lo")
            cmd(lab.CLIENT, "ip", "route", "add", addr + "/32", "via", lab.ISP_PRIV)
            cmd(lab.SERVER, "ip", "route", "add", addr + "/32", "via", lab.ORIGIN_IP)
        spawn(lab.ISP, "direct-origin", "python3", "-c", service, "direct", HOST)
        spawn(lab.ORIGIN, "tunnel-origin", "python3", "-c", service, "tunnel", SNI)
        out = work / "nodes"
        args = [
            "--out",
            out,
            "--client-ip",
            lab.GW_WAN,
            "--server-ip",
            lab.PEER,
            "--lan-interface",
            "lan0",
            "--lan-cidr",
            "192.0.2.0/24",
            "--server-interface",
            "egress0",
            "--egress-ip",
            lab.PEER_OUT,
        ]
        run(binary, "init", *args)
        assert run(binary, "init", *args, check=False).returncode != 0
        equal(sorted(f.name for f in out.iterdir()), ["client.json", "server.json"])
        paths = {}
        for node, role in [(lab.CLIENT, "client"), (lab.SERVER, "server")]:
            # Each host receives a single file and can choose its name and directory.
            node_dir = work / role
            node_dir.mkdir(mode=0o700)
            path = (out / (role + ".json")).rename(node_dir / "test.json")
            assert path.stat().st_mode & 0o077 == 0
            path.chmod(0o644)
            assert (
                cmd(
                    node, binary, "check-config", "--config", path, check=False
                ).returncode
                != 0
            )
            path.chmod(0o600)
            paths[node] = path
            data = json.loads(path.read_text())
            assert not Path(data["stats_file"]).is_absolute()
            equal(
                data.get("dashboard_listen"),
                "127.0.0.1:8787" if node == lab.CLIENT else None,
            )
            if node == lab.CLIENT:
                data["gateway_repair"] = True
                data["routing"].update(
                    direct_cidrs=[STATIC + "/32"],
                    direct_domains=["direct.test"],
                    tunnel_domains=["private.direct.test"],
                    direct_gateway=ALIAS,
                    quic_queue=51421,
                    direct_dns={"upstream": lab.ISP_PRIV + ":5354", "interface": "cw"},
                )
                data["dns"] = {
                    "listen": lab.GW_LAN + ":5353",
                    "upstream": lab.ORIGIN_IP + ":5354",
                    "trusted_clients": ["192.0.2.0/24"],
                }
            if node == lab.CLIENT:
                data["paths"][1]["tls"]["peer_cert_sha256"] = "11" * 32
                path.write_text(json.dumps(data))
                assert (
                    cmd(
                        node, binary, "check-config", "--config", path, check=False
                    ).returncode
                    != 0
                )
                del data["paths"][1]["tls"]["peer_cert_sha256"]
            path.write_text(json.dumps(data))
            cmd(node, binary, "check-config", "--config", path)
        out.rmdir()
        check(
            "two standalone role files, relocation, private permissions and check-config"
        )
        for node in paths:
            cmd(node, "sysctl", "-qw", "net.ipv4.ip_forward=0")
        daemons = []
        for node in [lab.SERVER, lab.CLIENT]:
            # The installer uses Type=notify. A unit must be able to start
            # independently, including when its peer is still offline.
            address = str(work / (node + ".notify"))
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.bind(address)
                notify.settimeout(10)
                daemons.append(spawn(
                    node, node, "env", "NOTIFY_SOCKET=" + address,
                    binary, "--config", paths[node],
                ))
                equal(notify.recv(1024), b"READY=1")
        check("both units signal READY=1, including server before client startup")

        def state(node):
            return json.loads(
                cmd(node, binary, "status", "--config", paths[node]).stdout
            )

        def wait_ready():
            end = time.monotonic() + 18
            while time.monotonic() < end:
                if any(p.poll() is not None for p in daemons):
                    raise RuntimeError("daemon exited")
                try:
                    if (
                        all(state(node)["authenticated"] for node in paths)
                        and "elements = { tcp }"
                        in cmd(
                            lab.CLIENT,
                            "nft",
                            "list",
                            "set",
                            "inet",
                            "pkgw_706b30",
                            "intercept",
                        ).stdout
                    ):
                        return
                except (RuntimeError, KeyError):
                    pass
                time.sleep(0.15)
            raise RuntimeError("session timeout")

        wait_ready()
        check("QUIC/TLS/Noise authenticated; interception active")
        client = r"""
import socket,ssl,sys
ip,port,name=sys.argv[1:];s=socket.create_connection((ip,int(port)),3);s.settimeout(5)
if name:
    ctx=ssl.create_default_context();b=ssl.MemoryBIO();c=ctx.wrap_bio(ssl.MemoryBIO(),b,server_hostname=name)
    try:c.do_handshake()
    except ssl.SSLWantReadError:pass
    s.sendall(b.read())
else:s.sendall(b'test')
print(s.recv(64).decode())"""

        def access(ip, port=9000, name=""):
            return python(lab.LAN, client, ip, str(port), name)

        equal(access(STATIC), "direct")
        equal(access(HOST), "tunnel")
        equal(access(SNI, 443, "app.direct.test"), "direct")
        equal(access(SNI, 443, "private.direct.test"), "tunnel")
        # Peer exception also works for a server inside the benchmark prefix.
        cmd(lab.LAN, "ping", "-c1", "-W1", lab.PEER)
        fake = "198.18.20.21"
        cmd(lab.ISP, "ip", "addr", "add", fake + "/32", "dev", "lo")
        cmd(lab.CLIENT, "ip", "route", "add", fake + "/32", "via", lab.ISP_PRIV)
        cmd(lab.CLIENT, "ping", "-c1", "-W1", fake)
        assert cmd(lab.LAN, "ping", "-c1", "-W1", fake, check=False).returncode != 0
        for node, interface, addr in [
            (lab.LAN, "eth0", "fd42:1::2"),
            (lab.CLIENT, "lan0", "fd42:1::1"),
            (lab.CLIENT, "cw", "fd42:2::1"),
            (lab.ISP, "priv0", "fd42:2::2"),
        ]:
            cmd(
                node, "ip", "-6", "addr", "add", addr + "/64", "dev", interface, "nodad"
            )
        cmd(lab.LAN, "ip", "-6", "route", "add", "default", "via", "fd42:1::1")
        cmd(lab.ISP, "ip", "-6", "route", "add", "fd42:1::/64", "via", "fd42:2::1")
        cmd(lab.CLIENT, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
        cmd(lab.CLIENT, "ping", "-6", "-c1", "-W2", "fd42:2::2")
        assert (
            cmd(
                lab.LAN, "ping", "-6", "-c1", "-W1", "fd42:2::2", check=False
            ).returncode
            != 0
        )
        check("peer bypass, fake-IP block and IPv6 forwarding guard")
        check("CIDR fast path, default tunnel, TLS SNI direct and tunnel override")

        def dashboard(target):
            return python(
                lab.CLIENT,
                r"""
import http.client, sys
conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=3)
conn.request("GET", sys.argv[1])
response = conn.getresponse()
assert response.status == 200, response.status
print(response.read().decode())
""",
                target,
            )

        cmd(lab.CLIENT, binary, "health", "--config", paths[lab.CLIENT])
        assert "app.js" in dashboard("/")
        assert dashboard("/app.js")
        initial = json.loads(dashboard("/api/live"))
        equal(initial["tun"], "pk0")
        since = initial["history"][-1]["t"]

        def dns(name, qtype, tcp=False):
            return python(
                lab.LAN,
                r"""
import socket,struct,sys
name,t,gw,tcp=sys.argv[1:];q=bytes.fromhex('123401000001000000000000')+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('!HH',int(t),1)
if tcp=='yes':
 s=socket.create_connection((gw,5353),2);s.sendall(struct.pack('!H',len(q))+q);f=s.makefile('rb');b=f.read(struct.unpack('!H',f.read(2))[0])
else:
 s=socket.socket(type=socket.SOCK_DGRAM);s.settimeout(3);s.sendto(q,(gw,5353));b=s.recv(65535)
assert b[:2]==q[:2] and b[3]&15==0,b
print(socket.inet_ntoa(b[-4:]) if b[6:8]!=b'\0\0' else 'NODATA')""",
                name,
                str(qtype),
                lab.GW_LAN,
                "yes" if tcp else "no",
            )

        equal(dns("app.direct.test", 1), HOST)
        equal(access(HOST), "direct")
        equal(dns("private.direct.test", 1), SNI)
        for t in (28, 64, 65):
            equal(dns("app.direct.test", t, True), "NODATA")
        check("split DNS, nft update before answer, TCP AAAA/SVCB/HTTPS suppression")
        equal(dns("app.direct.test", 1), HOST)  # Warm cache on the direct resolver.
        end = time.monotonic() + 5
        while time.monotonic() < end:
            raw = dashboard(f"/api/live?since={since}")
            live = json.loads(raw)
            counters = live["latest"]["dns"]
            if live["history"] and counters["secondary"]["cache_hits"]:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("dashboard did not publish the DNS cache hit")
        assert all(point["t"] > since for point in live["history"])
        assert live["latest"]["authenticated"] and live["latest"]["running"]
        assert counters["primary"]["queries"] >= 1
        assert counters["secondary"]["queries"] >= 2
        equal(counters, state(lab.CLIENT)["dns"])
        for private in (
            "carrier_peer",
            "peer_endpoint",
            "tcp_affinities",
            "private_key",
            "identity",
            "gre_key",
            lab.PEER,
            lab.GW_WAN,
        ):
            assert private not in raw, private
        check("client health, embedded dashboard, incremental history and DNS counters")

        from managed_reload import exercise
        exercise(binary, paths[lab.CLIENT], cmd, access, dns, HOST, STATIC, SNI)
        check("reload, rejection, live diagnostics, SIP over a pinned TCP stream")

        for port, result in [(1081, "direct"), (1082, "tunnel")]:
            actual = python(
                lab.CLIENT,
                r"""
import socket,sys
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),3);s.settimeout(6);s.sendall(b'\5\1\0');assert s.recv(2)==b'\5\0';s.sendall(b'\5\1\0\1'+socket.inet_aton(sys.argv[2])+bytes.fromhex('2328'));f=s.makefile('rb');assert f.read(10)[1]==0;s.sendall(b'test');print(f.read().decode())""",
                str(port),
                HOST,
            )
            equal(actual, result)
        check("SOCKS5 CONNECT through both egress paths")
        # A fresh UDP socket replays a locally generated OpenSSL QUIC first flight.
        quic = r"""
import socket,subprocess,sys
s=socket.socket(type=socket.SOCK_DGRAM);s.bind(('127.0.0.1',0));s.settimeout(3)
p=subprocess.Popen(['openssl','s_client','-quic','-alpn','h3','-groups','X25519','-connect','127.0.0.1:'+str(s.getsockname()[1]),'-servername',sys.argv[2]],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:b=s.recv(65535)
finally:p.terminate();p.wait()
c=socket.socket(type=socket.SOCK_DGRAM);c.settimeout(4);c.sendto(b,(sys.argv[1],443));print(c.recv(256).decode())"""
        # HOST/SNI have DNS hints; a separate destination exercises pure QUIC classification.
        dst = "203.0.114.83"
        for name, expected in [
            ("app.direct.test", "direct"),
            ("unknown.test", "tunnel"),
        ]:
            print("Checking UDP", name, flush=True)
            equal(python(lab.LAN, quic, dst, name), expected)
        check("QUIC Initial SNI on the first UDP flight")
        cmd(lab.LAN, "ip", "route", "replace", "default", "via", ALIAS)
        equal(access(SNI), "direct")
        neigh = cmd(lab.LAN, "ip", "-j", "neigh", "show", "to", ALIAS).stdout
        links = json.loads(cmd(lab.CLIENT, "ip", "-j", "link", "show").stdout)
        equal(
            json.loads(neigh)[0]["lladdr"],
            next(l["address"] for l in links if l["ifname"].startswith("pkd")),
        )
        cmd(lab.LAN, "ip", "route", "replace", "default", "via", lab.GW_LAN)
        check("direct_gateway alias and direct NAT")
        # The server learns the NAT address, never the private client address.
        equal(
            next(p for p in state(lab.SERVER)["paths"] if p["name"] == "gre")[
                "carrier_peer"
            ],
            lab.ISP_PUB + ":0",
        )
        check("GRE peer learned from authenticated carrier")
        # Kill the client: the TUN disappears while its blackhole, rule and
        # firewall survive. The same credentials must recover the owned lease.
        daemons[1].kill()
        daemons[1].wait(timeout=5)
        assert (
            "blackhole default"
            in cmd(lab.CLIENT, "ip", "route", "show", "table", "48060").stdout
        )
        equal(
            cmd(
                lab.LAN, "python3", "-c", client, SNI, "9000", "", check=False
            ).returncode,
            1,
        )
        equal(access(STATIC), "direct")
        check("crash keeps tunnel traffic fail-closed and authorized DIRECT working")
        # Reconnect the same client behind a different CGNAT public address.
        new_peer = "198.19.72.1"
        cmd(lab.ISP, "ip", "addr", "add", new_peer + "/32", "dev", "pub0")
        cmd(lab.SERVER, "ip", "route", "add", new_peer + "/32", "via", lab.ISP_PUB)
        lab.nft(
            lab.ISP,
            f'flush chain ip edge pre\nflush chain ip edge post\nadd rule ip edge post oifname "pub0" ip saddr {lab.GW_WAN} snat to {new_peer}\nadd rule ip edge pre iifname "pub0" ip daddr {new_peer} ip protocol gre dnat to {lab.GW_WAN}\n',
        )
        cmd(lab.ISP, "conntrack", "-F")
        daemons[1] = spawn(
            lab.CLIENT, "client-recovered", binary, "--config", paths[lab.CLIENT]
        )
        wait_ready()
        end = time.monotonic() + 15
        while time.monotonic() < end:
            g = next(p for p in state(lab.SERVER)["paths"] if p["name"] == "gre")
            if g["carrier_peer"] == new_peer + ":0" and g["transport_ready"]:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(
                f"GRE rebind failed: {g} client={state(lab.CLIENT)['paths'][2]}"
            )
        equal(access(HOST), "direct")  # DNS answer cached by LAN before the crash.
        check(
            "crash recovery, cached DNS policy and authenticated GRE rebind without server restart"
        )
        # Exercise both HTTP versions with pinned numeric upstreams.
        for node, alpn, answer in [
            (lab.ISP, "http/1.1", HOST),
            (lab.ORIGIN, "h2", SNI),
        ]:
            spawn(
                node,
                "doh-" + node,
                "python3",
                str(Path(__file__).with_name("managed_doh.py")),
                str(paths[lab.SERVER]),
                alpn,
                answer,
            )
        c = json.loads(paths[lab.CLIENT].read_text())
        for d, host in [
            (c["dns"], lab.ORIGIN_IP),
            (c["routing"]["direct_dns"], lab.ISP_PRIV),
        ]:
            d.update(
                upstream=host + ":8443",
                doh={
                    "hostname": "perekat.internal",
                    "ca_pem": c["identity"]["tls"]["ca"],
                },
            )
        paths[lab.CLIENT].write_text(json.dumps(c))
        cmd(lab.CLIENT, binary, "reload", "--config", paths[lab.CLIENT])
        wait_ready()
        equal(dns("app.direct.test", 1), HOST)
        equal(dns("private.direct.test", 1, True), SNI)
        check("DoH HTTP/1.1 direct and HTTP/2 tunneled with verified TLS")
        daemons[1].terminate()
        equal(daemons[1].wait(timeout=10), 0)
        stopped = cmd(
            lab.CLIENT, binary, "health", "--config", paths[lab.CLIENT], check=False
        )
        equal(stopped.returncode, 1)
        assert "daemon stopped" in stopped.stderr
        for p in daemons:
            p.terminate()
        for p in daemons:
            equal(p.wait(timeout=10), 0)
        for node in paths:
            assert "pkgw_" not in cmd(node, "nft", "list", "tables").stdout
        assert "48060" not in cmd(lab.CLIENT, "ip", "rule", "show").stdout
        assert ALIAS not in cmd(lab.CLIENT, "ip", "-brief", "addr").stdout
        check("SIGTERM removed nft tables, marks, routing rule and LAN alias")
    except BaseException:
        for f in logs:
            f.flush()
            print(Path(f.name).read_text()[-2500:], file=sys.stderr)
        raise
    finally:
        for p in reversed(procs):
            lab.stop_proc(p)
        for f in logs:
            f.close()
        lab.teardown_topology(created)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        main(str(Path(sys.argv[1]).resolve()), Path(d))
