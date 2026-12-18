"""One reverse Split stream across WAN failure and recovery, with L3 probes."""
import json
import subprocess
import time


def exercise(lab, spawn, procs, work, link, wait):
    def stats(role):
        snap = json.loads((work / (role + ".stats")).read_text())
        assert snap["destination_mtu"] is not None
        return snap["paths"]

    def check_mtu(path):
        from test_destination_mtu import ping
        deadline = time.monotonic() + 4
        while True:
            mtu = stats("client")[path]["logical_inner_mtu"]
            if mtu and (mtu >= 1380) == (path == 0):
                break
            assert time.monotonic() < deadline, mtu
            time.sleep(.2)
        reply = ping(lab.ORIGIN_IP, 1380)
        if path == 1:
            assert reply.returncode and str(mtu) in reply.stdout, (mtu, reply.stdout)
            assert any(ping(lab.ORIGIN_IP, mtu).returncode == 0 for _ in range(3))
        else:
            assert reply.returncode == 0, reply.stdout
        print("PASS DF path", path, "logical MTU", mtu, flush=True)

    def sample(path):
        check_mtu(path)
        before = stats("server")
        probe = lab.run_udp_probe(2)
        after = stats("server")
        delta = [a["split_tx_bytes"] - b["split_tx_bytes"] for a, b in zip(after, before)]
        q = after[path]["qos"]
        assert probe["received"] and delta[path] > 50000, (probe, delta)
        assert q["base_us"] and 512 <= q["rate_kbps"] <= 3000, q
        assert q["split_deferrals"] > before[path]["qos"]["split_deferrals"], q
        assert load.poll() is None
        print(json.dumps(dict(path=path, split_bytes=delta, udp=probe, qos=q)), flush=True)

    lab.run(*lab.ns(lab.SERVER, "tc", "qdisc", "replace", "dev", "cell",
                    "root", "netem", "loss", "1%"))
    server = spawn(lab.ORIGIN, "iperf3", "-s", "-1")
    time.sleep(.3)
    load = subprocess.Popen(lab.ns(lab.LAN, "iperf3", "-c", lab.ORIGIN_IP, "-R",
                                   "-t", 20, "-b", "8M", "-J"), stdout=subprocess.PIPE)
    procs.append(load)
    time.sleep(1)
    sample(0)
    link("down")
    wait(1, 1)
    sample(1)
    link("up")
    lab.run("ip", "-n", lab.CLIENT, "route", "replace", lab.PEER + "/32", "via", lab.ISP_PRIV)
    wait(0, 1)
    sample(0)
    result = json.loads(load.communicate(timeout=35)[0])
    assert load.returncode == server.wait(timeout=10) == 0, result.get("error")
    print("PASS continuous Split Mbps", result["end"]["sum_received"]["bits_per_second"] / 1e6)
    procs.remove(load)
    procs.remove(server)
    lab.run(*lab.ns(lab.SERVER, "tc", "qdisc", "del", "dev", "cell", "root"))
    link("down")
    wait(1, 1)
