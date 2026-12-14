#!/usr/bin/env python3
"""Change a live client's WAN lease in the private unshare lab used by test_managed.py."""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import honest_bench as lab
from test_syn_hedge import require_private_lab
from test_tls_stall import dashboard
from test_telemetry import LAN, ORIGIN, expect

NEW_WAN, NEW_GATEWAY = "100.64.72.2", "100.64.72.1"
TRANSPORTS = {"quic", "tls", "gre"}


def renew():
    # Stage a different /30 before removing the old lease. Public CGNAT IP stays fixed.
    lab.run("ip", "-n", lab.ISP, "addr", "add", NEW_GATEWAY + "/30", "dev", "priv0")
    lab.run("ip", "-n", lab.CLIENT, "addr", "add", NEW_WAN + "/30", "dev", "cw")
    lab.run("ip", "-n", lab.CLIENT, "route", "replace", lab.PEER + "/32",
            "via", NEW_GATEWAY, "dev", "cw", "src", NEW_WAN)
    lab.nft(lab.ISP, f"""flush chain ip edge pre
flush chain ip edge post
add rule ip edge pre iifname "pub0" ip saddr {lab.PEER} ip daddr {lab.ISP_PUB} ip protocol gre dnat to {NEW_WAN}
add rule ip edge post oifname "pub0" ip saddr {NEW_WAN} snat to {lab.ISP_PUB}
""")
    lab.run(*lab.ns(lab.ISP, "conntrack", "-F"))
    lab.run("ip", "-n", lab.CLIENT, "addr", "del", lab.GW_WAN + "/30", "dev", "cw")


def trial(binary, nodes, procs):
    def spawn(node, *args):
        proc = subprocess.Popen(lab.ns(node, *args), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        procs.append(proc)
        return proc

    def echo_tcp(stream, message):
        stream.stdin.write(message + "\n")
        stream.stdin.flush()
        expect(stream, message)

    # Generate off-device, with no cw in the outer namespace.
    lab.run(binary, "init", "--out", nodes, "--client-interface", "cw",
            "--server-ip", lab.PEER, "--lan-interface", "lan0",
            "--lan-cidr", "192.0.2.0/24", "--server-interface", "egress0",
            "--egress-ip", lab.PEER_OUT)
    client = nodes / "client.json"
    paths = json.loads(client.read_text())["paths"]
    assert {p["transport"] for p in paths} == TRANSPORTS
    assert all(p["interface"] == "cw" and p["local"] == "0.0.0.0:0" for p in paths)
    procs.append(lab.start_udp_echo_server(None))
    for role, node in (("server", lab.SERVER), ("client", lab.CLIENT)):
        config = nodes / f"{role}.json"
        lab.run(*lab.ns(node, binary, "check-config", "--config", config))
        client_proc = spawn(node, binary, "--config", config)

    for address in (lab.GW_WAN, NEW_WAN):
        started = time.monotonic()
        if address == NEW_WAN:
            renew()
            sent_at = time.monotonic()
            echo_tcp(stream, "first message after renewal")
            print(f"PASS same TCP connection, first echo after renewal "
                  f"{(time.monotonic() - sent_at) * 1000:.0f} ms", flush=True)
        observed = {}
        while time.monotonic() - started < 30:
            assert all(p.poll() is None for p in procs), "a lab process exited"
            if (nodes / "client-status.json").exists():
                result = lab.run(*lab.ns(lab.CLIENT, binary, "status", "--config", client))
                status = json.loads(result.stdout)
                observed = {
                    p["transport"]: (
                        p["carrier_local"].split(":")[0],
                        p["transport_ready"] and not p["link_down"] and p["inner_mtu"] is not None,
                    )
                    for p in status["paths"]
                }
                if (
                    status["running"] and status["authenticated"]
                    and status["bulk_path"] is not None and status["realtime_path"] is not None
                    and observed == {t: (address, True) for t in TRANSPORTS}
                ):
                    break
            time.sleep(.15)
        else:
            raise TimeoutError(f"expected all three paths on {address}, observed {observed}")
        lab.run(*lab.ns(lab.CLIENT, binary, "health", "--config", client))
        if address == NEW_WAN:
            assert all(p["rebinds"] >= 1 for p in status["paths"])
            for p in status["paths"]:
                assert p["inner_rx_bytes"] >= old_totals[p["name"]][0]
                assert p["inner_tx_bytes"] >= old_totals[p["name"]][1]
                assert p["split_rx_bytes"] >= old_totals[p["name"]][2]
                assert p["split_tx_bytes"] >= old_totals[p["name"]][3]
            reply = dashboard()
            assert all(p["rebinds"] >= 1 for p in reply["latest"]["paths"])
            assert {i for point in reply["history"] for i in point.get("rebound", [])} == {0, 1, 2}
            assert NEW_WAN not in json.dumps(reply) and lab.GW_WAN not in json.dumps(reply)
        # The origin only echoes datagrams that arrive via the server's egress IP.
        echo = lab.run_udp_probe(.5)
        assert echo["received"] > 0, echo
        if address == lab.GW_WAN:
            origin = spawn(lab.ORIGIN, "python3", "-c", ORIGIN, lab.PEER_OUT)
            expect(origin, "ready")
            stream = spawn(lab.LAN, "python3", "-c", LAN, lab.ORIGIN_IP)
            echo_tcp(stream, "before renewal")
            time.sleep(.65)
            before = json.loads((nodes / "client-status.json").read_text())
            old_totals = {p["name"]: (p["inner_rx_bytes"], p["inner_tx_bytes"],
                                      p["split_rx_bytes"], p["split_tx_bytes"])
                          for p in before["paths"]}
            assert all(sum(values) > 0 for values in zip(*old_totals.values())), old_totals
        counters = lab.wire_counters()
        assert all(counters[k]["packets"] == 0 for k in ("clear-up", "clear-down")), counters
        assert all(p.poll() is None for p in procs), "a lab process exited"
        print(f"PASS pid={client_proc.pid} cw={address} QUIC/TLS/GRE ready, "
              f"LAN echo {echo['received']}/{echo['sent']}", flush=True)
    echo_tcp(stream, "all paths ready")
    stream.stdin.close()
    assert stream.wait(timeout=5) == origin.wait(timeout=5) == 0


def main(binary):
    require_private_lab()
    created, procs = [], []
    try:
        lab.setup_topology(created, 100, 10)
        with tempfile.TemporaryDirectory() as work:
            try:
                trial(binary, Path(work) / "nodes", procs)
            finally:
                for proc in reversed(procs):
                    lab.stop_proc(proc)
    finally:
        lab.teardown_topology(created)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
