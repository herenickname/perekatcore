"""Called only by test_managed inside the disposable lab."""
import json
import subprocess
import time

import honest_bench as lab


def exercise(binary, path, cmd, access, dns, host, static, sni):
    original = path.read_text()
    cfg = json.loads(original)
    cidrs = path.with_name("direct.txt")
    cidrs.write_text(static + "/32\n")
    cfg["routing"].update(
        direct_cidrs=[], direct_cidr_files=[str(cidrs)],
        devices=[{"client": lab.LAN_IP, "tunnel_domains": ["direct.test"]}],
    )
    cfg.setdefault("traffic", {}).update(
        realtime_udp_ports=[5060], multipath_mode="balanced",
        flow_affinity_receipts=True, bulk_fec=False, bulk_fec_dual=False,
        bulk_arq=False, arq_fec=False,
    )
    cfg["split_tcp"]["scheduler"] = "stripe"
    cfg["stats_file"] = "alternate.json"

    def reload(ok=True):
        result = cmd(lab.CLIENT, binary, "reload", "--config", path, check=False)
        assert cfg["identity"]["private_key"] not in result.stdout + result.stderr
        assert (result.returncode == 0) == ok
        return result

    def explain(target):
        return cmd(lab.CLIENT, "python3", "-c", """
import http.client,json,sys
c=http.client.HTTPConnection("127.0.0.1",8787,timeout=3)
c.request("GET","/api/explain",headers={"X-Perekat-Client":sys.argv[1],"X-Perekat-Target":sys.argv[2]})
print(json.load(c.getresponse())["route"])
""", lab.LAN_IP, target).stdout.strip()

    with subprocess.Popen(lab.ns(lab.LAN, "python3", "-u", "-c", """
import socket,sys
streams=[socket.create_connection((ip,5060),8) for ip in sys.argv[1:]]
for line in sys.stdin:
  for s in streams:
    s.sendall(b"OPTIONS sip:lab SIP/2.0\\r\\n\\r\\n")
    print(s.recv(128).decode().strip())
""", host, sni), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as sip:
        def ping():
            sip.stdin.write("ping\n")
            sip.stdin.flush()
            assert sip.stdout.readline().strip() == "direct SIP/2.0 200 OK"
            assert sip.stdout.readline().strip() == "tunnel SIP/2.0 200 OK"

        ping()
        # Try to change both the trust anchor and the policy in one request.
        # Neither the existing flows nor new decisions may use the candidate.
        other = dict(cfg["identity"], peer_public_key="03" * 32)
        path.write_text(json.dumps(dict(cfg, identity=other)))
        assert "restart required" in reload(False).stderr
        assert explain("app.direct.test") == "direct"
        assert access(host) == "direct"
        ping()
        path.write_text(json.dumps(cfg))
        reload()
        ping()
        for client, ok in [(lab.LAN_IP, True), ("198.51.100.1", False)]:
            result = cmd(lab.CLIENT, binary, "explain", "app.direct.test",
                         "--config", path, "--client", client, "--json", check=False)
            assert cfg["identity"]["private_key"] not in result.stdout + result.stderr
            assert (result.returncode == 0) == ok
            if ok:
                forecast = json.loads(result.stdout)
                assert forecast["kind"] == "forecast"
                assert forecast["route"] == explain("app.direct.test") == "tunnel"
        stats = path.with_name("alternate.json")
        for _ in range(50):
            if stats.exists():
                break
            time.sleep(0.1)
        assert json.loads(stats.read_text())["fec"] is None
        assert explain("app.direct.test") == "tunnel"
        assert access(host) == "tunnel"
        assert dns("app.direct.test", 1) == sni
        assert access(static) == "direct"
        cidrs.write_text("invalid\n")
        reload(False)
        assert explain(static) == "direct" and access(static) == "direct"
        cidrs.write_text("")
        path.write_text(json.dumps(dict(cfg, rekey_seconds=333)))
        reload(False)
        assert explain(static) == "direct"
        cfg["routing"]["direct_dns"]["interface"] = "missing0"
        path.write_text(json.dumps(cfg))
        reload(False)
        assert explain(static) == "direct" and access(static) == "direct"
        cfg["routing"]["direct_dns"]["interface"] = "cw"
        path.write_text(json.dumps(cfg))
        # DNS generation is now ready. A foreign chain must abort the
        # kernel commit without adopting it or publishing the candidate.
        chain = ["chain", "inet", "pkgw_706b30", "foreign"]
        cmd(lab.CLIENT, "nft", "add", *chain)
        reload(False)
        assert explain(static) == "direct" and access(static) == "direct"
        assert dns("app.direct.test", 1) == sni
        cmd(lab.CLIENT, "nft", "delete", *chain)
        reload()
        assert explain(static) == "tunnel" and access(static) == "tunnel"
        ping()
        cmd(lab.CLIENT, "nft", "delete", "table", "inet", "pkgw_706b30")
        # No LAN packet may reach the ISP while repair reconstructs rules.
        probe = cmd(lab.LAN, "python3", "-c", """
import socket,sys
s=socket.create_connection((sys.argv[1],9000),1)
s.sendall(b"test")
print(s.recv(64).decode())
""", static, check=False)
        assert "direct" not in probe.stdout
        for _ in range(120):
            table = cmd(lab.CLIENT, "nft", "list", "table", "inet",
                        "pkgw_706b30", check=False).stdout
            if sni in table and "elements = { tcp }" in table:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("current policy and DNS holds were not restored")
        assert access(static) == "tunnel" and access(host) == "tunnel"
        ping()
        path.write_text(original)
        reload()
        assert explain("app.direct.test") == "direct"
        assert dns("app.direct.test", 1) == host
        assert access(host) == "direct"
        ping()
