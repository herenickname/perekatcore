#!/usr/bin/env python3
"""Honest, self-contained isolated benchmark harness for Perekat (5 netns in Linux VM).

Invariants enforced on every run:
1. Outer namespace contains only loopback; no routes to home gateway, LAN, or VPS IPs.
2. All veth offloads on WAN interfaces (tso, gso, gro, tx-udp-segmentation) are explicitly
   disabled and verified via `ethtool -k`.
3. NO artificial TBF/fq_codel shaper is injected; raw netem rate/delay/loss applies equally.
4. Zero direct cleartext traffic reaches bench-origin (`clear-up == 0` and `clear-down == 0`).
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import socket
from statistics import median
import subprocess
import sys
import tempfile
import threading
import time

LAN, CLIENT, ISP, SERVER, ORIGIN = (
    'bench-lan', 'bench-client', 'bench-isp', 'bench-server', 'bench-origin'
)
LAN_IP, GW_LAN = '192.0.2.10', '192.0.2.1'
GW_WAN, ISP_PRIV = '100.64.71.2', '100.64.71.1'
ISP_PUB, PEER = '198.19.71.1', '198.19.71.2'
PEER_OUT, ORIGIN_IP = '203.0.113.1', '203.0.113.80'
TUN_CLIENT, TUN_SERVER = '10.123.71.1', '10.123.71.2'
IPERF_PORT = 32971
DUPLEX_PORT = 32972
ECHO_PORT = 31453


def run(*args, check=True, timeout=20, input_text=None):
    proc = subprocess.run(
        [str(a) for a in args],
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f'{args[0]} exited {proc.returncode}: {proc.stderr.strip()[:800]}')
    return proc


def ns(name, *cmd):
    return ['ip', 'netns', 'exec', name, *map(str, cmd)]


def nft(name, rules):
    run(*ns(name, 'nft', '-f', '-'), input_text=rules)


def verify_isolation(node=None):
    prefix = ns(node) if node else []
    extra = [ip.strip() for ip in os.environ.get('PEREKAT_FORBIDDEN_IPS', '').split(',') if ip.strip()]
    forbidden = ('1.1.1.1', '8.8.8.8', *extra)
    for ip in forbidden:
        if run(*prefix, 'ip', 'route', 'get', ip, check=False).returncode != 2:
            raise RuntimeError(f'ISOLATION VIOLATION: route exists to {ip} in {node or "outer"}')
    if run(*prefix, 'ip', '-6', 'route', 'show', 'default').stdout.strip():
        raise RuntimeError(f'ISOLATION VIOLATION: IPv6 default route in {node or "outer"}')


def verify_offloads_disabled(node, dev):
    out = run(*ns(node, 'ethtool', '-k', dev)).stdout
    for feat in (
        'tcp-segmentation-offload',
        'generic-segmentation-offload',
        'generic-receive-offload',
        'tx-udp-segmentation',
    ):
        for line in out.splitlines():
            if line.startswith(feat + ':'):
                val = line.split(':', 1)[1].strip()
                if not val.startswith('off'):
                    raise RuntimeError(f'{node}/{dev} {feat} is {val}, expected off')


def setup_topology(created, rate_mbps, rtt_ms, loss_pct=0.0, wan_mtu=1500):
    outer_links = [l['ifname'] for l in json.loads(run('ip', '-j', 'link', 'show').stdout)]
    if outer_links != ['lo']:
        raise RuntimeError(f'outer netns must have only lo, got {outer_links}')
    verify_isolation()
    if run('ip', 'netns', 'list').stdout.strip():
        raise RuntimeError('expected clean empty netns registry')
    for name in (LAN, CLIENT, ISP, SERVER, ORIGIN):
        run('ip', 'netns', 'add', name)
        created.append(name)
        run('ip', '-n', name, 'link', 'set', 'lo', 'up')

    links = [
        (LAN, 'eth0', f'{LAN_IP}/24', CLIENT, 'lan0', f'{GW_LAN}/24', 1500),
        (CLIENT, 'cw', f'{GW_WAN}/30', ISP, 'priv0', f'{ISP_PRIV}/30', wan_mtu),
        (ISP, 'pub0', f'{ISP_PUB}/30', SERVER, 'sw', f'{PEER}/30', wan_mtu),
        (SERVER, 'egress0', f'{PEER_OUT}/24', ORIGIN, 'eth0', f'{ORIGIN_IP}/24', 1500),
    ]
    for left, ld, la, right, rd, ra, mtu in links:
        run('ip', 'link', 'add', ld, 'netns', left, 'type', 'veth', 'peer', 'name', rd, 'netns', right)
        for node, dev, addr in ((left, ld, la), (right, rd, ra)):
            run('ip', '-n', node, 'addr', 'add', addr, 'dev', dev)
            run('ip', '-n', node, 'link', 'set', dev, 'mtu', str(mtu), 'up')
            if dev in ('cw', 'sw', 'priv0', 'pub0'):
                run(*ns(node, 'ethtool', '-K', dev, 'tso', 'off', 'gso', 'off', 'gro', 'off', 'tx-udp-segmentation', 'off'))
                verify_offloads_disabled(node, dev)

    run('ip', '-n', LAN, 'route', 'add', 'default', 'via', GW_LAN)
    run('ip', '-n', CLIENT, 'route', 'add', f'{PEER}/32', 'via', ISP_PRIV)
    for node in (CLIENT, ISP, SERVER):
        run(*ns(node, 'sysctl', '-qw', 'net.ipv4.ip_forward=1',
                'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.all.send_redirects=0'))
        for dev in json.loads(run('ip', '-n', node, '-j', 'link', 'show').stdout):
            run(*ns(node, 'sysctl', '-qw', f'net.ipv4.conf.{dev["ifname"]}.rp_filter=0'))

    for dev in ('priv0', 'pub0'):
        cmd = [
            *ns(ISP, 'tc', 'qdisc', 'replace', 'dev', dev, 'root', 'netem',
                'limit', '8000', 'delay', f'{rtt_ms / 2:g}ms', 'rate', f'{rate_mbps}mbit')
        ]
        if loss_pct > 0.0:
            cmd += ['loss', 'random', f'{loss_pct:g}%']
        run(*cmd)

    nft(ISP, f'''table ip edge {{
 chain asym_cut {{ type filter hook forward priority -50; policy accept; }}
 chain pre {{ type nat hook prerouting priority dstnat; policy accept;
  iifname "pub0" ip saddr {PEER} ip daddr {ISP_PUB} ip protocol gre dnat to {GW_WAN}
 }}
 chain post {{ type nat hook postrouting priority srcnat; policy accept;
  oifname "pub0" ip saddr {GW_WAN} snat to {ISP_PUB}
 }}
 chain forward {{ type filter hook forward priority filter; policy accept;
  ip daddr {ORIGIN_IP} counter drop comment "clear-up"
  ip saddr {ORIGIN_IP} counter drop comment "clear-down"
  iifname "priv0" ip daddr {PEER} tcp dport 443 counter comment "tls-up"
  iifname "pub0" ip saddr {PEER} tcp sport 443 counter comment "tls-down"
  iifname "priv0" ip daddr {PEER} udp dport 443 counter comment "quic-up"
  iifname "pub0" ip saddr {PEER} udp sport 443 counter comment "quic-down"
  iifname "priv0" ip daddr {PEER} ip protocol gre counter comment "gre-up"
  iifname "pub0" ip saddr {PEER} ip protocol gre counter comment "gre-down"
 }}
}}
''')
    nft(ORIGIN, f'''table ip sourcecheck {{
 chain input {{ type filter hook input priority filter; policy accept;
  iifname "eth0" ip saddr != {PEER_OUT} counter drop
 }}
}}
''')
    for node in (CLIENT, ISP, SERVER, ORIGIN):
        verify_isolation(node)
    # LAN has a default route only via GW_LAN (bench-client); ensure no direct external link
    lan_routes = json.loads(run(*ns(LAN, 'ip', '-j', '-4', 'route', 'show')).stdout)
    for r in lan_routes:
        if r.get('dev') != 'eth0' or (r.get('dst') == 'default' and r.get('gateway') != GW_LAN):
            raise RuntimeError(f'ISOLATION VIOLATION in bench-lan: {r}')


def teardown_topology(created):
    for node in reversed(created):
        run('ip', 'netns', 'del', node, check=False)
    created.clear()


def wire_counters():
    blob = json.loads(run(*ns(ISP, 'nft', '-j', 'list', 'table', 'ip', 'edge')).stdout)
    out = {}
    for item in blob['nftables']:
        rule = item.get('rule', {})
        if comment := rule.get('comment'):
            out[comment] = next(e['counter'] for e in rule['expr'] if 'counter' in e)
    return out


def delta_wire(before, after):
    return {
        k: {'packets': after[k]['packets'] - before[k]['packets'],
            'bytes': after[k]['bytes'] - before[k]['bytes']}
        for k in after
    }


def generate_pki(where):
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_crt, ca_key = where / 'ca.crt', where / 'ca.key'
    run('openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-days', '1', '-sha256', '-subj', '/CN=Perekat-Lab-CA',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-keyout', ca_key, '-out', ca_crt)
    pki = {}
    for idx, role in enumerate(('server', 'client')):
        dns = 'perekat.test' if role == 'server' else 'client.perekat.test'
        eku = 'serverAuth' if role == 'server' else 'clientAuth'
        key, csr, crt, ext = [where / f'{role}{s}' for s in ('.key', '.csr', '.crt', '.ext')]
        run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-sha256', '-subj', f'/CN={dns}', '-keyout', key, '-out', csr)
        ext.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                       f'extendedKeyUsage={eku}\nsubjectAltName=DNS:{dns}\n')
        run('openssl', 'x509', '-req', '-in', csr, '-CA', ca_crt, '-CAkey', ca_key,
            '-set_serial', str(100 + idx), '-days', '1', '-sha256', '-extfile', ext, '-out', crt)
        der = subprocess.check_output(['openssl', 'x509', '-in', str(crt), '-outform', 'DER'])
        pki[role] = {
            'ca_file': str(ca_crt),
            'cert_file': str(crt),
            'key_file': str(key),
            'server_name': 'perekat.test',
            'sha256': hashlib.sha256(der).hexdigest(),
        }
    pki['client']['peer_cert_sha256'] = pki['server']['sha256']
    pki['client']['peer_cert_file'] = pki['server']['cert_file']
    pki['server']['peer_cert_sha256'] = pki['client']['sha256']
    pki['server']['peer_cert_file'] = pki['client']['cert_file']
    return pki


def build_configs(binary, work, mode, wan_mtu=1500, rekey_seconds=120,
                  quic_cc=None, tls_conns=None, multipath_mode=None,
                  multipath_rate_bias=False, split_tcp=False, split_scheduler='auto'):
    pub = {}
    for role in ('client', 'server'):
        pub[role] = run(binary, 'keygen', '--out', work / f'{role}.key').stdout.strip()
    gre_key = work / 'gre.key'
    with os.fdopen(os.open(gre_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as key:
        key.write(secrets.token_bytes(32))
    pki = generate_pki(work / 'pki')

    kinds = ('tls', 'quic', 'gre') if mode == 'tripath' else (mode,)
    locals_map = {'client': GW_WAN, 'server': PEER}
    peers_map = {'client': PEER, 'server': ISP_PUB}
    gateways = {
        'client': {'mode': 'client', 'lan_interface': 'lan0', 'source_cidr': '192.0.2.0/24',
                   'table_id': 47109, 'rule_priority': 17811},
        'server': {'mode': 'server', 'egress_interface': 'egress0', 'egress_source_ip': PEER_OUT},
    }
    tuns = {'client': (TUN_CLIENT, TUN_SERVER), 'server': (TUN_SERVER, TUN_CLIENT)}

    paths_by_role = {}
    for role in ('client', 'server'):
        other = 'server' if role == 'client' else 'client'
        plist = []
        for k in kinds:
            port = 0 if role == 'client' or k == 'gre' else 443
            entry = {
                'name': k,
                'transport': k,
                'outer_mtu': wan_mtu,
                'local': f'{locals_map[role]}:{port}',
            }
            if role == 'client' or k == 'gre':
                entry['peer'] = f'{peers_map[role]}:{0 if k == "gre" else 443}'
            if k == 'gre':
                entry['gre_key_file'] = str(gre_key)
            elif k == 'tls':
                tls_obj = {
                    'ca_file': pki[role]['ca_file'],
                    'cert_file': pki[role]['cert_file'],
                    'key_file': pki[role]['key_file'],
                    'peer_cert_sha256': pki[role]['peer_cert_sha256'],
                }
                if role == 'client':
                    tls_obj['server_name'] = pki[role]['server_name']
                if tls_conns is not None:
                    tls_obj['connections'] = tls_conns
                entry['tls'] = tls_obj
            elif k == 'quic':
                q_obj = {
                    'ca_file': pki[role]['ca_file'],
                    'cert_file': pki[role]['cert_file'],
                    'key_file': pki[role]['key_file'],
                    'peer_cert_file': pki[role]['peer_cert_file'],
                }
                if role == 'client':
                    q_obj['server_name'] = pki[role]['server_name']
                if quic_cc is not None:
                    q_obj['congestion_control'] = quic_cc
                entry['quic'] = q_obj
            plist.append(entry)

        traffic = {}
        if len(kinds) > 1:
            traffic['multipath_tcp'] = True
            traffic['flow_affinity_receipts'] = True
            if multipath_rate_bias:
                traffic['multipath_rate_bias'] = True
            if multipath_mode is not None:
                traffic['multipath_mode'] = multipath_mode
        cfg = {
            'role': role,
            'private_key_file': str(work / f'{role}.key'),
            'peer_public_key': pub[other],
            'tun': {'name': 'rt0', 'local': tuns[role][0], 'peer': tuns[role][1]},
            'rekey_seconds': rekey_seconds,
            'stats_file': str(work / f'{role}.stats'),
            'paths': plist,
            'gateway': gateways[role],
            'traffic': traffic,
        }
        if split_tcp:
            cfg['split_tcp'] = {
                'enabled': True,
                'scheduler': split_scheduler,
            }
        cfg_path = work / f'{role}.json'
        cfg_path.write_text(json.dumps(cfg, indent=2))
        node = CLIENT if role == 'client' else SERVER
        run(*ns(node, binary, 'check-config', '--config', cfg_path))
        paths_by_role[role] = cfg_path
    return paths_by_role


def stop_proc(p):
    if p is None:
        return
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def start_workers(binary, cfg_paths, log_fh, timeout=15):
    procs = {}
    for role, node in (('server', SERVER), ('client', CLIENT)):
        procs[role] = subprocess.Popen(
            ns(node, binary, 'run', '--config', cfg_paths[role]),
            stdout=log_fh,
            stderr=log_fh,
        )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for role, p in procs.items():
            if p.poll() is not None:
                raise RuntimeError(f'{role} perekatd exited early ({p.returncode})')
        try:
            snap = {}
            for role in ('client', 'server'):
                snap[role] = json.loads((cfg_paths[role].parent / f'{role}.stats').read_text())
            if all(
                all(p['transport_ready'] and p['srtt_us'] is not None for p in s['paths'])
                for s in snap.values()
            ):
                # Give PLPMTU probes time to converge past floor (100ms probe interval)
                time.sleep(0.8)
                return procs
        except (FileNotFoundError, json.JSONDecodeError, KeyError):
            pass
        time.sleep(0.1)
    raise RuntimeError('gateway readiness timeout')


def proc_ticks(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1].split()
    return int(fields[11]) + int(fields[12])


def proc_peak_rss_mib(pid):
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('VmHWM:'):
            return round(int(line.split()[1]) / 1024.0, 2)
    return None


def start_udp_echo_server(log_fh):
    code = f'''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("{ORIGIN_IP}", {ECHO_PORT}))
while True:
    data, addr = s.recvfrom(4096)
    if addr[0] == "{PEER_OUT}":
        s.sendto(data, addr)
'''
    return subprocess.Popen(ns(ORIGIN, sys.executable, '-c', code), stdout=log_fh, stderr=log_fh)


def run_udp_probe(seconds):
    code = f'''
import json, math, secrets, select, socket, time
from statistics import median
interval = 0.05
total = max(1, round({seconds} / interval))
token = secrets.token_bytes(8)
sent, recv = {{}}, {{}}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("{ORIGIN_IP}", {ECHO_PORT}))
s.setblocking(False)
start = time.monotonic()
deadline = start + {seconds} + 1.0
while time.monotonic() < deadline:
    now = time.monotonic()
    if len(sent) < total and now >= start + len(sent) * interval:
        seq = len(sent)
        s.send(token + seq.to_bytes(4, "big"))
        sent[seq] = time.monotonic()
    nxt = start + len(sent) * interval if len(sent) < total else deadline
    if select.select([s], [], [], max(0.0, nxt - time.monotonic()))[0]:
        pkt = s.recv(4096)
        if len(pkt) == 12 and pkt[:8] == token:
            seq = int.from_bytes(pkt[8:], "big")
            if seq in sent and seq not in recv:
                recv[seq] = (time.monotonic() - sent[seq]) * 1000.0
    if len(recv) == total:
        break
times = sorted(recv.values())
print(json.dumps({{
    "sent": len(sent),
    "received": len(times),
    "loss_pct": round(100.0 * (len(sent) - len(times)) / max(1, len(sent)), 2),
    "p50_ms": round(median(times), 2) if times else None,
    "p95_ms": round(times[math.ceil(0.95 * len(times)) - 1], 2) if times else None,
    "p99_ms": round(times[math.ceil(0.99 * len(times)) - 1], 2) if times else None,
    "max_ms": round(max(times), 2) if times else None,
    "missed_40ms": len(sent) - sum(t <= 40.0 for t in times),
    "missed_80ms": len(sent) - sum(t <= 80.0 for t in times),
    "missed_100ms": len(sent) - sum(t <= 100.0 for t in times),
}}))
'''
    return json.loads(run(*ns(LAN, sys.executable, '-c', code), timeout=seconds + 8).stdout)


def summarize_stats(work):
    out = {}
    for role in ('client', 'server'):
        s = json.loads((work / f'{role}.stats').read_text())
        out[role] = {
            'tun_mtu': s['tun_mtu'],
            'generation': s['generation'],
            'bulk_path': s['bulk_path'],
            'fast_switches': s['fast_switches'],
            'paths': [
                {
                    'name': p['name'],
                    'transport': p['transport'],
                    'ready': p['transport_ready'],
                    'inner_mtu': p['inner_mtu'],
                    'logical_inner_mtu': p.get('logical_inner_mtu'),
                    'srtt_us': p['srtt_us'],
                    'probe_loss_per_mille': p.get('probe_loss_per_mille'),
                    'inner_tx_bytes': p['inner_tx_bytes'],
                    'inner_rx_bytes': p['inner_rx_bytes'],
                    'parallel_tcp_eligible': p.get('parallel_tcp_eligible'),
                }
                for p in s['paths']
            ],
            'counters': {k: v for k, v in s['counters'].items() if v},
        }
        if s.get('split_tcp') is not None:
            out[role]['split_tcp'] = s['split_tcp']
    return out


def suite_mtu(binary, modes, wan_mtus, rate_mbps, rtt_ms):
    results = {}
    for wan_mtu in wan_mtus:
        results[str(wan_mtu)] = {}
        for mode in modes:
            created = []
            jobs = []
            with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile('w+') as log:
                work = Path(t)
                try:
                    setup_topology(created, rate_mbps, rtt_ms, 0.0, wan_mtu)
                    cfgs = build_configs(binary, work, mode, wan_mtu=wan_mtu)
                    procs = start_workers(binary, cfgs, log)
                    jobs.extend([procs['server'], procs['client']])
                    # Add ICMP responder on origin (kernel responds to ping automatically!)
                    # Binary search largest DF IPv4 packet size (1000..1500)
                    lo, hi = 1000, 1500
                    best = 0
                    while lo <= hi:
                        mid = (lo + hi) // 2
                        payload = mid - 28
                        # Flush LAN route cache to prevent sticky PMTU from earlier failures
                        run(*ns(LAN, 'ip', 'route', 'replace', 'default', 'via', GW_LAN))
                        p = run(*ns(LAN, 'ping', '-M', 'do', '-n', '-c', '1', '-W', '1', '-s', str(payload), ORIGIN_IP),
                                check=False, timeout=8)
                        if p.returncode == 0:
                            best = mid
                            lo = mid + 1
                        else:
                            hi = mid - 1
                    # Double check best passes and best + 1 fails
                    run(*ns(LAN, 'ip', 'route', 'replace', 'default', 'via', GW_LAN))
                    ok_chk = run(*ns(LAN, 'ping', '-M', 'do', '-n', '-c', '3', '-W', '1', '-s', str(best - 28), ORIGIN_IP),
                                 check=False, timeout=8)
                    fail_chk = run(*ns(LAN, 'ping', '-M', 'do', '-n', '-c', '2', '-W', '1', '-s', str(best + 1 - 28), ORIGIN_IP),
                                   check=False, timeout=8)
                    snap = summarize_stats(work)
                    results[str(wan_mtu)][mode] = {
                        'max_df_inner_ipv4_bytes': best,
                        'best_passed': ok_chk.returncode == 0,
                        'next_byte_failed': fail_chk.returncode != 0,
                        'client_tun_mtu': snap['client']['tun_mtu'],
                        'server_tun_mtu': snap['server']['tun_mtu'],
                        'client_paths': snap['client']['paths'],
                        'server_paths': snap['server']['paths'],
                    }
                finally:
                    for p in reversed(jobs):
                        stop_proc(p)
                    teardown_topology(created)
    return results


def suite_throughput(binary, modes, rate_mbps, rtt_ms, seconds, loss_pct=0.0,
                     quic_cc=None, tls_conns=None, multipath_mode=None, multipath_rate_bias=False,
                     split_tcp=False, split_scheduler='auto'):
    results = {}
    clk = os.sysconf('SC_CLK_TCK')
    for mode in modes:
        created = []
        jobs = []
        with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile('w+') as log:
            work = Path(t)
            try:
                setup_topology(created, rate_mbps, rtt_ms, loss_pct, 1500)
                cfgs = build_configs(
                    binary, work, mode, wan_mtu=1500,
                    quic_cc=quic_cc, tls_conns=tls_conns,
                    multipath_mode=multipath_mode, multipath_rate_bias=multipath_rate_bias,
                    split_tcp=split_tcp, split_scheduler=split_scheduler,
                )
                procs = start_workers(binary, cfgs, log)
                jobs.extend([procs['server'], procs['client']])
                echo = start_udp_echo_server(log)
                jobs.append(echo)
                phases = []
                phase_idx = 0
                for streams in (1, 4):
                    for reverse in (True, False):
                        direction = 'down' if reverse else 'up'
                        port = IPERF_PORT + phase_idx
                        phase_idx += 1
                        iperf = subprocess.Popen(
                            ns(ORIGIN, 'iperf3', '-s', '-4', '-B', ORIGIN_IP, '-p', str(port)),
                            stdout=log, stderr=log,
                        )
                        jobs.append(iperf)
                        for _ in range(40):
                            if run(*ns(ORIGIN, 'ss', '-Hln', 'sport', '=', f':{port}')).stdout.strip():
                                break
                            time.sleep(0.05)
                        before_w = wire_counters()
                        t0_ticks = [proc_ticks(procs['client'].pid), proc_ticks(procs['server'].pid)]
                        t0 = time.monotonic()
                        udp_out = {}
                        def _udp():
                            time.sleep(1.0)
                            udp_out['res'] = run_udp_probe(seconds)
                        ut = threading.Thread(target=_udp)
                        ut.start()
                        cmd = [*ns(LAN, 'iperf3', '-4', '-c', ORIGIN_IP, '-p', str(port),
                                   '-P', str(streams), '-t', str(seconds), '-O', '1', '-J')]
                        if reverse:
                            cmd.append('-R')
                        ip_res = json.loads(run(*cmd, timeout=seconds + 25).stdout)
                        ut.join(timeout=seconds + 15)
                        dt = time.monotonic() - t0
                        t1_ticks = [proc_ticks(procs['client'].pid), proc_ticks(procs['server'].pid)]
                        after_w = wire_counters()
                        w_delta = delta_wire(before_w, after_w)
                        assert w_delta['clear-up']['packets'] == 0 and w_delta['clear-down']['packets'] == 0, (
                            f'CLEARTEXT LEAK DETECTED: {w_delta}'
                        )
                        recv_bytes = ip_res['end']['sum_received']['bytes']
                        mbps = round(ip_res['end']['sum_received']['bits_per_second'] / 1e6, 2)
                        intervals = [iv['sum']['bits_per_second'] / 1e6 for iv in ip_res.get('intervals', [])]
                        early_mbps = round(sum(intervals[:3]) / len(intervals[:3]), 2) if intervals[:3] else None
                        late_mbps = round(sum(intervals[3:]) / len(intervals[3:]), 2) if intervals[3:] else None
                        retrans = ip_res['end']['sum_sent'].get('retransmits')
                        mib = max(1e-6, recv_bytes / (1024 * 1024))
                        cpu_pct = [round(100.0 * (b - a) / (clk * dt), 2) for a, b in zip(t0_ticks, t1_ticks)]
                        cpu_ms_per_mib = [round(1000.0 * (b - a) / clk / mib, 2) for a, b in zip(t0_ticks, t1_ticks)]
                        peak_rss = [proc_peak_rss_mib(procs['client'].pid), proc_peak_rss_mib(procs['server'].pid)]
                        phases.append({
                            'streams': streams,
                            'direction': direction,
                            'mbps': mbps,
                            'early_mbps': early_mbps,
                            'late_mbps': late_mbps,
                            'bytes': recv_bytes,
                            'retransmits': retrans,
                            'cpu_pct_client_server': cpu_pct,
                            'cpu_ms_per_mib_client_server': cpu_ms_per_mib,
                            'peak_rss_mib_client_server': peak_rss,
                            'udp': udp_out.get('res'),
                            'wire': w_delta,
                            'stats': summarize_stats(work),
                        })
                        stop_proc(iperf)
                        if split_tcp:
                            drain_until = time.monotonic() + 8.0
                            while time.monotonic() < drain_until:
                                try:
                                    cs = json.loads((work / 'client.stats').read_text())
                                    ss_j = json.loads((work / 'server.stats').read_text())
                                    if (
                                        (cs.get('split_tcp') or {}).get('active_streams', 0) == 0
                                        and (ss_j.get('split_tcp') or {}).get('active_streams', 0) == 0
                                    ):
                                        break
                                except Exception:
                                    pass
                                time.sleep(0.25)
                results[mode] = phases
            finally:
                for p in reversed(jobs):
                    stop_proc(p)
                teardown_topology(created)
    return results


def suite_asymmetric(binary, cuts, rate_mbps, rtt_ms, quic_cc=None, tls_conns=None,
                     multipath_mode=None, split_tcp=False, split_scheduler='auto'):
    results = {}
    origin_script = f'''
import hashlib, json, socket, threading, time
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("{ORIGIN_IP}", {DUPLEX_PORT}))
srv.listen(4)
conn, addr = srv.accept()
assert addr[0] == "{PEER_OUT}", addr
rx_h = hashlib.sha256()
tx_h = hashlib.sha256()
rx_bytes = 0
tx_bytes = 0
stop = threading.Event()
rx_events = []
def reader():
    global rx_bytes
    while True:
        data = conn.recv(32768)
        if not data:
            break
        rx_h.update(data)
        rx_bytes += len(data)
        rx_events.append((time.monotonic_ns(), len(data)))
rt = threading.Thread(target=reader, daemon=True)
rt.start()
chunk = (b"ORIGIN_TO_CLIENT_ASYM_TEST_DATA_" * 1024)[:32768]
conn.settimeout(5.0)
start = time.monotonic()
while time.monotonic() - start < 16.5:
    try:
        conn.sendall(chunk)
        tx_h.update(chunk)
        tx_bytes += len(chunk)
    except Exception:
        break
    time.sleep(0.008)
try:
    conn.shutdown(socket.SHUT_WR)
except Exception:
    pass
rt.join(timeout=6)
conn.close()
srv.close()
print(json.dumps({{
    "rx_bytes": rx_bytes, "tx_bytes": tx_bytes,
    "rx_sha": rx_h.hexdigest(), "tx_sha": tx_h.hexdigest(),
    "peer": addr[0],
}}))
'''
    client_script = f'''
import hashlib, json, socket, threading, time
conn = socket.create_connection(("{ORIGIN_IP}", {DUPLEX_PORT}), timeout=5)
rx_h = hashlib.sha256()
tx_h = hashlib.sha256()
rx_bytes = 0
tx_bytes = 0
reads = []
def reader():
    global rx_bytes
    while True:
        data = conn.recv(32768)
        if not data:
            break
        rx_h.update(data)
        rx_bytes += len(data)
        reads.append((time.monotonic_ns(), len(data)))
rt = threading.Thread(target=reader, daemon=True)
rt.start()
chunk = (b"CLIENT_TO_ORIGIN_ASYM_TEST_DATA_" * 1024)[:32768]
start = time.monotonic()
while time.monotonic() - start < 16.5:
    try:
        conn.sendall(chunk)
        tx_h.update(chunk)
        tx_bytes += len(chunk)
    except Exception:
        break
    time.sleep(0.008)
try:
    conn.shutdown(socket.SHUT_WR)
except Exception:
    pass
rt.join(timeout=6)
conn.close()
gaps_ms = [round((b[0] - a[0]) / 1e6, 2) for a, b in zip(reads, reads[1:])]
print(json.dumps({{
    "rx_bytes": rx_bytes, "tx_bytes": tx_bytes,
    "rx_sha": rx_h.hexdigest(), "tx_sha": tx_h.hexdigest(),
    "max_rx_gap_ms": max(gaps_ms, default=None),
    "reads": reads,
}}))
'''
    for cut_proto, cut_dir in cuts:
        label = f'{cut_proto}-{cut_dir}'
        created = []
        jobs = []
        with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile('w+') as log:
            work = Path(t)
            try:
                setup_topology(created, rate_mbps, rtt_ms, 0.0, 1500)
                cfgs = build_configs(binary, work, 'tripath', wan_mtu=1500,
                                     quic_cc=quic_cc, tls_conns=tls_conns,
                                     multipath_mode=multipath_mode,
                                     split_tcp=split_tcp, split_scheduler=split_scheduler)
                procs = start_workers(binary, cfgs, log)
                jobs.extend([procs['server'], procs['client']])
                echo = start_udp_echo_server(log)
                jobs.append(echo)
                orig = subprocess.Popen(
                    ns(ORIGIN, sys.executable, '-c', origin_script),
                    stdout=subprocess.PIPE, stderr=log, text=True,
                )
                jobs.append(orig)
                for _ in range(40):
                    if run(*ns(ORIGIN, 'ss', '-Hln', 'sport', '=', f':{DUPLEX_PORT}')).stdout.strip():
                        break
                    time.sleep(0.05)

                udp_cut_res = {}
                cli = subprocess.Popen(
                    ns(LAN, sys.executable, '-c', client_script),
                    stdout=subprocess.PIPE, stderr=log, text=True,
                )
                jobs.append(cli)
                time.sleep(2.5)
                proto_match = 'ip protocol gre' if cut_proto == 'gre' else (
                    f'{"udp" if cut_proto == "quic" else "tcp"} {"dport" if cut_dir == "up" else "sport"} 443'
                )
                addr_match = f'ip daddr {PEER}' if cut_dir == 'up' else f'ip saddr {PEER}'
                cut_ns = time.monotonic_ns()
                nft(ISP, f'add rule ip edge asym_cut {addr_match} {proto_match} counter drop\n')
                w_before_cut = wire_counters()
                def _udp():
                    udp_cut_res['res'] = run_udp_probe(7.5)
                ut = threading.Thread(target=_udp)
                ut.start()
                time.sleep(8.0)
                ut.join(timeout=10)
                w_after_cut = wire_counters()
                nft(ISP, 'flush chain ip edge asym_cut\n')
                restore_ns = time.monotonic_ns()
                w_before_rec = wire_counters()
                time.sleep(6.0)
                w_after_rec = wire_counters()

                c_out, _ = cli.communicate(timeout=20)
                o_out, _ = orig.communicate(timeout=20)
                c_res = json.loads(c_out)
                o_res = json.loads(o_out)
                assert c_res['tx_sha'] == o_res['rx_sha'] and c_res['tx_bytes'] == o_res['rx_bytes'], 'upload sha mismatch'
                assert o_res['tx_sha'] == c_res['rx_sha'] and o_res['tx_bytes'] == c_res['rx_bytes'], 'download sha mismatch'

                during_reads = [b for ts, b in c_res['reads'] if cut_ns <= ts <= restore_ns]
                late_reads = [b for ts, b in c_res['reads'] if cut_ns + 3_000_000_000 <= ts <= restore_ns]
                post_reads = [b for ts, b in c_res['reads'] if ts >= restore_ns]
                cut_w = delta_wire(w_before_cut, w_after_cut)
                rec_w = delta_wire(w_before_rec, w_after_rec)
                assert cut_w[f'{cut_proto}-{cut_dir}']['packets'] == 0, f'cut {label} leaked!'
                assert cut_w['clear-up']['packets'] == 0 and cut_w['clear-down']['packets'] == 0
                results[label] = {
                    'sha_verified': True,
                    'upload_bytes': c_res['tx_bytes'],
                    'download_bytes': c_res['rx_bytes'],
                    'rx_bytes_during_cut': sum(during_reads),
                    'rx_bytes_after_3s_cut': sum(late_reads),
                    'rx_bytes_after_restore': sum(post_reads),
                    'max_rx_gap_ms': c_res['max_rx_gap_ms'],
                    'udp_during_cut': udp_cut_res.get('res'),
                    'cut_wire': cut_w,
                    'recovery_wire': rec_w,
                    'stats': summarize_stats(work),
                }
            finally:
                for p in reversed(jobs):
                    stop_proc(p)
                teardown_topology(created)
    return results


def suite_rekey(binary, rate_mbps, rtt_ms, rekey_seconds=10, duration=25,
                split_tcp=False, split_scheduler='auto'):
    created = []
    jobs = []
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile('w+') as log:
        work = Path(t)
        try:
            setup_topology(created, rate_mbps, rtt_ms, 0.0, 1500)
            cfgs = build_configs(
                binary, work, 'tripath', wan_mtu=1500, rekey_seconds=rekey_seconds,
                split_tcp=split_tcp, split_scheduler=split_scheduler,
            )
            procs = start_workers(binary, cfgs, log)
            jobs.extend([procs['server'], procs['client']])
            iperf = subprocess.Popen(
                ns(ORIGIN, 'iperf3', '-s', '-4', '-B', ORIGIN_IP, '-p', str(IPERF_PORT)),
                stdout=log, stderr=log,
            )
            jobs.append(iperf)
            for _ in range(40):
                if run(*ns(ORIGIN, 'ss', '-Hln', 'sport', '=', f':{IPERF_PORT}')).stdout.strip():
                    break
                time.sleep(0.05)

            samples = []
            stop_mon = threading.Event()
            def monitor():
                while not stop_mon.is_set():
                    row = {'t': round(time.monotonic(), 3)}
                    for role in ('client', 'server'):
                        try:
                            s = json.loads((work / f'{role}.stats').read_text())
                            row[role] = {
                                'gen': s['generation'],
                                'tun_mtu': s['tun_mtu'],
                                'decreases': s['counters'].get('tun_mtu_decreases', 0),
                                'checks': s['counters'].get('rekey_checks', 0),
                                'fallbacks': s['counters'].get('rekey_check_fallbacks', 0),
                                'pmtu_feedback': s['counters'].get('pmtu_feedback_sent', 0),
                            }
                        except Exception:
                            pass
                    samples.append(row)
                    stop_mon.wait(0.05)

            mt = threading.Thread(target=monitor)
            mt.start()
            ip_res = json.loads(run(*ns(LAN, 'iperf3', '-4', '-c', ORIGIN_IP, '-p', str(IPERF_PORT),
                                       '-P', '4', '-t', str(duration), '-R', '-J'), timeout=duration + 20).stdout)
            stop_mon.set()
            mt.join()
            cli_mtus = [s['client']['tun_mtu'] for s in samples if 'client' in s]
            srv_mtus = [s['server']['tun_mtu'] for s in samples if 'server' in s]
            cli_gens = sorted({s['client']['gen'] for s in samples if 'client' in s})
            srv_gens = sorted({s['server']['gen'] for s in samples if 'server' in s})
            interval_mbps = [
                round(iv['sum']['bits_per_second'] / 1e6, 2)
                for iv in ip_res.get('intervals', [])
            ]
            return {
                'mbps': round(ip_res['end']['sum_received']['bits_per_second'] / 1e6, 2),
                'min_1s_mbps': min(interval_mbps, default=None),
                'interval_mbps': interval_mbps,
                'client_generations': cli_gens,
                'server_generations': srv_gens,
                'client_min_tun_mtu': min(cli_mtus),
                'client_max_tun_mtu': max(cli_mtus),
                'server_min_tun_mtu': min(srv_mtus),
                'server_max_tun_mtu': max(srv_mtus),
                'peak_rss_mib_client_server': [
                    proc_peak_rss_mib(procs['client'].pid),
                    proc_peak_rss_mib(procs['server'].pid),
                ],
                'final_stats': summarize_stats(work),
            }
        finally:
            for p in reversed(jobs):
                stop_proc(p)
            teardown_topology(created)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    ap.add_argument('output', type=Path)
    ap.add_argument('--suites', nargs='+',
                    choices=('mtu', 'throughput', 'loss', 'asymmetric', 'rekey'),
                    default=['mtu', 'throughput'])
    ap.add_argument('--modes', nargs='+',
                    choices=('gre', 'quic', 'udp', 'tls', 'tripath'),
                    default=['gre', 'quic', 'tls', 'tripath'])
    ap.add_argument('--rate', type=int, default=900)
    ap.add_argument('--rtts', nargs='+', type=float, default=[24.0, 40.0])
    ap.add_argument('--loss-rtt', type=float, default=40.0)
    ap.add_argument('--asym-rtt', type=float, default=40.0)
    ap.add_argument('--rekey-rtt', type=float, default=24.0)
    ap.add_argument('--rekey-seconds', type=int, default=10)
    ap.add_argument('--rekey-duration', type=int, default=25)
    ap.add_argument('--seconds', type=int, default=8)
    ap.add_argument('--loss-pcts', nargs='+', type=float, default=[0.5, 1.0])
    ap.add_argument('--quic-cc', choices=('cubic', 'bbr'), default=None)
    ap.add_argument('--tls-conns', type=int, default=None)
    ap.add_argument('--multipath-mode', default=None)
    ap.add_argument('--split-tcp', action='store_true')
    ap.add_argument('--split-scheduler', choices=('auto', 'stripe', 'per_flow'), default='auto')
    ap.add_argument('--cuts', nargs='+', default=[
        'gre-up', 'gre-down', 'quic-up', 'quic-down', 'tls-up', 'tls-down',
    ])
    args = ap.parse_args()

    binary = args.binary.resolve(strict=True)
    os.umask(0o077)
    report = {
        'binary': str(binary),
        'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'rate_mbps': args.rate,
        'rtts': args.rtts,
        'loss_rtt': args.loss_rtt,
        'asym_rtt': args.asym_rtt,
        'seconds': args.seconds,
        'quic_cc': args.quic_cc,
        'tls_conns': args.tls_conns,
        'multipath_mode': args.multipath_mode,
        'split_tcp': args.split_tcp,
        'split_scheduler': args.split_scheduler,
        'suites': {},
    }
    if 'mtu' in args.suites:
        print('[bench] running mtu...', flush=True)
        report['suites']['mtu'] = suite_mtu(binary, args.modes, [1500, 1280], args.rate, args.rtts[0])
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    if 'throughput' in args.suites:
        report['suites']['throughput'] = {}
        for rtt in args.rtts:
            print(f'[bench] running throughput rtt={rtt}ms...', flush=True)
            report['suites']['throughput'][str(int(rtt))] = suite_throughput(
                binary, args.modes, args.rate, rtt, args.seconds, 0.0,
                args.quic_cc, args.tls_conns, args.multipath_mode,
                False, args.split_tcp, args.split_scheduler,
            )
            args.output.write_text(json.dumps(report, indent=2) + '\n')
    if 'loss' in args.suites:
        report['suites']['loss'] = {}
        loss_modes = [m for m in args.modes if m in ('gre', 'quic', 'tls', 'tripath')]
        for pct in args.loss_pcts:
            print(f'[bench] running loss {pct}% rtt={args.loss_rtt}ms...', flush=True)
            report['suites']['loss'][f'{pct}%'] = suite_throughput(
                binary, loss_modes, args.rate, args.loss_rtt, args.seconds, pct,
                args.quic_cc, args.tls_conns, args.multipath_mode,
                False, args.split_tcp, args.split_scheduler,
            )
            args.output.write_text(json.dumps(report, indent=2) + '\n')
    if 'asymmetric' in args.suites:
        print(f'[bench] running asymmetric {args.cuts} rtt={args.asym_rtt}ms...', flush=True)
        cuts = [tuple(c.split('-', 1)) for c in args.cuts]
        report['suites']['asymmetric'] = {
            str(int(args.asym_rtt)): suite_asymmetric(
                binary, cuts, args.rate, args.asym_rtt,
                args.quic_cc, args.tls_conns, args.multipath_mode,
                args.split_tcp, args.split_scheduler,
            )
        }
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    if 'rekey' in args.suites:
        print('[bench] running rekey...', flush=True)
        report['suites']['rekey'] = suite_rekey(
            binary, args.rate, args.rekey_rtt, args.rekey_seconds, args.rekey_duration,
            args.split_tcp, args.split_scheduler,
        )
        args.output.write_text(json.dumps(report, indent=2) + '\n')

    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Wrote {args.output}', flush=True)


if __name__ == '__main__':
    main()
