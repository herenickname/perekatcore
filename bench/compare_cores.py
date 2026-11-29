#!/usr/bin/env python3
"""Head-to-head isolated comparison of Mihomo and Xray in the exact 5-netns lab topology."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import honest_bench as hb

COMP_ROOT = Path(os.environ.get('PEREKAT_COMP_ROOT', './artifacts/linux-arm64'))
MIHOMO_BIN = COMP_ROOT / 'mihomo' / 'mihomo'
XRAY_BIN = COMP_ROOT / 'xray' / 'xray'


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def probe_udp_once(timeout=10.0):
    code = f'''
import secrets, socket, time
tok = secrets.token_bytes(8)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("{hb.ORIGIN_IP}", {hb.ECHO_PORT}))
s.settimeout(0.5)
deadline = time.monotonic() + {timeout}
while time.monotonic() < deadline:
    try:
        s.send(tok + b"0000")
        data = s.recv(1024)
        if data[:8] == tok:
            print("OK")
            raise SystemExit(0)
    except Exception:
        time.sleep(0.1)
raise SystemExit(1)
'''
    hb.run(*hb.ns(hb.LAN, sys.executable, '-c', code), timeout=timeout + 5)


def write_json_600(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + '\n')
    path.chmod(0o600)


def build_core_configs(core, work, pki):
    secret = hashlib.sha256(b'perekat-compare-bench-secret').hexdigest()
    bench_uuid = str(uuid.uuid4())
    cfgs = {}

    if core == 'mihomo-hy2':
        for role in ('server', 'client'):
            d = work / f'mihomo-{role}'
            d.mkdir(parents=True, exist_ok=True)
            c = {
                'mode': 'rule',
                'log-level': 'warning',
                'ipv6': False,
                'allow-lan': False,
                'dns': {'enable': False},
                'sniffer': {'enable': False},
                'profile': {'store-selected': False, 'store-fake-ip': False},
                'rules': ['MATCH,DIRECT'],
            }
            if role == 'server':
                c['interface-name'] = 'egress0'
                c['listeners'] = [{
                    'name': 'hy2-in',
                    'type': 'hysteria2',
                    'listen': hb.PEER,
                    'port': 443,
                    'users': {'bench': secret},
                    'certificate': pki['server']['cert_file'],
                    'private-key': pki['server']['key_file'],
                    'alpn': ['h3'],
                    'bbr-profile': 'standard',
                }]
            else:
                c['interface-name'] = 'cw'
                c['tun'] = {
                    'enable': True,
                    'device': 'bench0',
                    'stack': 'mips',
                    'mtu': 1500,
                    'inet4-address': ['172.19.0.1/30'],
                    'dns-mode': 'disabled',
                    'dns-hijack': [],
                    'auto-route': False,
                    'auto-redirect': False,
                    'auto-detect-interface': False,
                    'gso': False,
                }
                c['proxies'] = [{
                    'name': 'bench-out',
                    'type': 'hysteria2',
                    'server': hb.PEER,
                    'port': 443,
                    'password': secret,
                    'sni': 'perekat.test',
                    'fingerprint': pki['server']['sha256'],
                    'skip-cert-verify': False,
                    'alpn': ['h3'],
                    'bbr-profile': 'standard',
                }]
                c['rules'] = ['MATCH,bench-out']
            p = work / f'{core}-{role}.json'
            write_json_600(p, c)
            cfgs[role] = ([str(MIHOMO_BIN), '-d', str(d), '-f', str(p)], 'udp')

    elif core == 'xray-hy2':
        for role in ('server', 'client'):
            tls = {'minVersion': '1.3', 'maxVersion': '1.3', 'alpn': ['h3']}
            stream = {
                'network': 'hysteria',
                'security': 'tls',
                'tlsSettings': tls,
                'hysteriaSettings': {'version': 2},
                'finalmask': {'quicParams': {'congestion': 'bbr', 'bbrProfile': 'standard', 'disableGSO': True}},
            }
            c = {'log': {'loglevel': 'warning'}, 'inbounds': [], 'outbounds': []}
            if role == 'server':
                tls['certificates'] = [{
                    'certificateFile': pki['server']['cert_file'],
                    'keyFile': pki['server']['key_file'],
                }]
                c['inbounds'] = [{
                    'tag': 'hy2-in',
                    'listen': hb.PEER,
                    'port': 443,
                    'protocol': 'hysteria',
                    'settings': {'version': 2, 'users': [{'auth': secret}]},
                    'streamSettings': stream,
                }]
                c['outbounds'] = [{
                    'tag': 'direct',
                    'protocol': 'freedom',
                    'settings': {
                        'domainStrategy': 'AsIs',
                        'finalRules': [{
                            'action': 'allow',
                            'network': 'tcp,udp',
                            'port': '1-65535',
                            'ip': [f'{hb.ORIGIN_IP}/32'],
                        }],
                    },
                }]
            else:
                tls.update(
                    serverName='perekat.test',
                    allowInsecure=False,
                    disableSystemRoot=True,
                    certificates=[{'certificateFile': pki['server']['ca_file'], 'usage': 'verify'}],
                )
                stream['hysteriaSettings']['auth'] = secret
                c['inbounds'] = [{
                    'tag': 'bench-in',
                    'port': 0,
                    'protocol': 'tun',
                    'settings': {
                        'name': 'bench0',
                        'mtu': 1500,
                        'gateway': ['172.19.0.1/30'],
                        'autoSystemRoutingTable': [],
                        'autoSystemDnsToGateway': False,
                        'autoOutboundsInterface': 'cw',
                    },
                }]
                c['outbounds'] = [{
                    'tag': 'bench-out',
                    'protocol': 'hysteria',
                    'settings': {'version': 2, 'address': hb.PEER, 'port': 443},
                    'streamSettings': stream,
                    'mux': {'enabled': False},
                }]
            p = work / f'{core}-{role}.json'
            write_json_600(p, c)
            cfgs[role] = ([str(XRAY_BIN), 'run', '-config', str(p)], 'udp')

    elif core == 'xray-vless':
        for role in ('server', 'client'):
            tls = {'minVersion': '1.3', 'maxVersion': '1.3', 'alpn': ['h2', 'http/1.1']}
            stream = {'network': 'tcp', 'security': 'tls', 'tlsSettings': tls}
            c = {'log': {'loglevel': 'warning'}, 'inbounds': [], 'outbounds': []}
            if role == 'server':
                tls['certificates'] = [{
                    'certificateFile': pki['server']['cert_file'],
                    'keyFile': pki['server']['key_file'],
                }]
                c['inbounds'] = [{
                    'tag': 'vless-in',
                    'listen': hb.PEER,
                    'port': 443,
                    'protocol': 'vless',
                    'settings': {
                        'clients': [{'id': bench_uuid, 'flow': 'xtls-rprx-vision'}],
                        'decryption': 'none',
                    },
                    'streamSettings': stream,
                }]
                c['outbounds'] = [{
                    'tag': 'direct',
                    'protocol': 'freedom',
                    'settings': {
                        'domainStrategy': 'AsIs',
                        'finalRules': [{
                            'action': 'allow',
                            'network': 'tcp,udp',
                            'port': '1-65535',
                            'ip': [f'{hb.ORIGIN_IP}/32'],
                        }],
                    },
                }]
            else:
                tls.update(
                    serverName='perekat.test',
                    allowInsecure=False,
                    disableSystemRoot=True,
                    certificates=[{'certificateFile': pki['server']['ca_file'], 'usage': 'verify'}],
                )
                c['inbounds'] = [{
                    'tag': 'bench-in',
                    'port': 0,
                    'protocol': 'tun',
                    'settings': {
                        'name': 'bench0',
                        'mtu': 1500,
                        'gateway': ['172.19.0.1/30'],
                        'autoSystemRoutingTable': [],
                        'autoSystemDnsToGateway': False,
                        'autoOutboundsInterface': 'cw',
                    },
                }]
                c['outbounds'] = [{
                    'tag': 'bench-out',
                    'protocol': 'vless',
                    'settings': {
                        'vnext': [{
                            'address': hb.PEER,
                            'port': 443,
                            'users': [{'id': bench_uuid, 'encryption': 'none', 'flow': 'xtls-rprx-vision'}],
                        }],
                    },
                    'streamSettings': stream,
                    'mux': {'enabled': False},
                }]
            p = work / f'{core}-{role}.json'
            write_json_600(p, c)
            cfgs[role] = ([str(XRAY_BIN), 'run', '-config', str(p)], 'tcp')
    else:
        raise ValueError(f'unknown core {core}')

    return cfgs


def start_pair(core, work, cfgs, log_fh):
    env = dict(os.environ, QUIC_GO_DISABLE_GSO='true', SAFE_PATHS=str(work))
    procs = {}
    proto = cfgs['server'][1]
    for role, node in (('server', hb.SERVER), ('client', hb.CLIENT)):
        argv = cfgs[role][0]
        procs[role] = subprocess.Popen(
            hb.ns(node, *argv),
            stdout=log_fh,
            stderr=log_fh,
            env=env,
        )
    ss_flag = '-Hlun' if proto == 'udp' else '-Hltn'
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        for role, p in procs.items():
            if p.poll() is not None:
                log_fh.flush()
                raise RuntimeError(f'{core} {role} exited early ({p.returncode})')
        srv_ok = bool(hb.run(*hb.ns(hb.SERVER, 'ss', ss_flag, 'sport', '=', ':443'), check=False).stdout.strip())
        cli_ok = hb.run(*hb.ns(hb.CLIENT, 'ip', 'link', 'show', 'bench0'), check=False).returncode == 0
        if srv_ok and cli_ok:
            hb.run(*hb.ns(hb.CLIENT, 'ip', 'route', 'replace', 'table', '61041', f'{hb.ORIGIN_IP}/32', 'dev', 'bench0'))
            hb.run(*hb.ns(hb.CLIENT, 'ip', 'rule', 'del', 'priority', '100'), check=False)
            hb.run(*hb.ns(hb.CLIENT, 'ip', 'rule', 'add', 'priority', '100', 'iif', 'lan0', 'lookup', '61041'))
            hb.run(*hb.ns(hb.CLIENT, 'sysctl', '-qw', 'net.ipv4.conf.bench0.rp_filter=0'))
            return procs, proto
        time.sleep(0.1)
    raise RuntimeError(f'{core} readiness timeout')


def bench_core(core, rate_mbps, rtt_ms, loss_pct, seconds):
    created = []
    jobs = []
    clk = os.sysconf('SC_CLK_TCK')
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryFile('w+') as log:
        work = Path(t)
        try:
            hb.setup_topology(created, rate_mbps, rtt_ms, loss_pct, 1500)
            pki = hb.generate_pki(work / 'pki')
            cfgs = build_core_configs(core, work, pki)
            procs, proto = start_pair(core, work, cfgs, log)
            jobs.extend([procs['server'], procs['client']])
            echo = hb.start_udp_echo_server(log)
            jobs.append(echo)
            probe_udp_once(timeout=10.0)
            phases = []
            phase_idx = 0
            for streams in (1, 4):
                for reverse in (True, False):
                    direction = 'down' if reverse else 'up'
                    port = hb.IPERF_PORT + phase_idx
                    phase_idx += 1
                    iperf = subprocess.Popen(
                        hb.ns(hb.ORIGIN, 'iperf3', '-s', '-4', '-B', hb.ORIGIN_IP, '-p', str(port)),
                        stdout=log, stderr=log,
                    )
                    jobs.append(iperf)
                    for _ in range(40):
                        if hb.run(*hb.ns(hb.ORIGIN, 'ss', '-Hln', 'sport', '=', f':{port}')).stdout.strip():
                            break
                        time.sleep(0.05)
                    before_w = hb.wire_counters()
                    t0_ticks = [hb.proc_ticks(procs['client'].pid), hb.proc_ticks(procs['server'].pid)]
                    t0 = time.monotonic()
                    udp_out = {}
                    def _udp():
                        time.sleep(1.0)
                        udp_out['res'] = hb.run_udp_probe(seconds)
                    ut = threading.Thread(target=_udp)
                    ut.start()
                    cmd = [*hb.ns(hb.LAN, 'iperf3', '-4', '-c', hb.ORIGIN_IP, '-p', str(port),
                                  '-P', str(streams), '-t', str(seconds), '-O', '1', '-J')]
                    if reverse:
                        cmd.append('-R')
                    ip_res = json.loads(hb.run(*cmd, timeout=seconds + 30).stdout)
                    ut.join(timeout=seconds + 15)
                    dt = time.monotonic() - t0
                    t1_ticks = [hb.proc_ticks(procs['client'].pid), hb.proc_ticks(procs['server'].pid)]
                    after_w = hb.wire_counters()
                    w_delta = hb.delta_wire(before_w, after_w)
                    assert w_delta['clear-up']['packets'] == 0 and w_delta['clear-down']['packets'] == 0, (
                        f'CLEARTEXT LEAK DETECTED: {w_delta}'
                    )
                    proto_key = 'quic' if proto == 'udp' else 'tls'
                    assert w_delta[f'{proto_key}-up']['packets'] > 0 and w_delta[f'{proto_key}-down']['packets'] > 0, (
                        f'Expected outer {proto_key} packets for {core}: {w_delta}'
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
                    peak_rss = [hb.proc_peak_rss_mib(procs['client'].pid), hb.proc_peak_rss_mib(procs['server'].pid)]
                    outer_bytes = sum(
                        w_delta[k]['bytes'] for k in ('quic-up', 'quic-down', 'tls-up', 'tls-down')
                    )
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
                        'outer_wire_bytes': outer_bytes,
                        'wire_ratio': round(outer_bytes / max(1, recv_bytes), 3),
                        'udp': udp_out.get('res'),
                        'wire': w_delta,
                    })
                    hb.stop_proc(iperf)
                    if loss_pct > 0:
                        settle_deadline = time.monotonic() + 4.0
                        prev_w = hb.wire_counters()
                        while time.monotonic() < settle_deadline:
                            time.sleep(0.3)
                            cur_w = hb.wire_counters()
                            delta_b = sum(
                                cur_w[k]['bytes'] - prev_w[k]['bytes']
                                for k in ('quic-up', 'quic-down', 'tls-up', 'tls-down')
                            )
                            prev_w = cur_w
                            if delta_b < 2048:
                                break
            return phases
        finally:
            for p in reversed(jobs):
                hb.stop_proc(p)
            hb.teardown_topology(created)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('output', type=Path)
    ap.add_argument('--cores', nargs='+', choices=('mihomo-hy2', 'xray-hy2', 'xray-vless'),
                    default=['mihomo-hy2', 'xray-hy2', 'xray-vless'])
    ap.add_argument('--rate', type=int, default=900)
    ap.add_argument('--rtt', type=float, default=40.0)
    ap.add_argument('--loss-pcts', nargs='+', type=float, default=[0.0, 0.5, 1.0])
    ap.add_argument('--seconds', type=int, default=8)
    args = ap.parse_args()

    mihomo_ver = subprocess.check_output([str(MIHOMO_BIN), '-v'], text=True).strip().splitlines()[0]
    xray_ver = subprocess.check_output([str(XRAY_BIN), 'version'], text=True).strip().splitlines()[0]

    report = {
        'mihomo_binary': str(MIHOMO_BIN),
        'mihomo_version': mihomo_ver,
        'mihomo_sha256': file_sha256(MIHOMO_BIN),
        'xray_binary': str(XRAY_BIN),
        'xray_version': xray_ver,
        'xray_sha256': file_sha256(XRAY_BIN),
        'gso_disabled_env': 'QUIC_GO_DISABLE_GSO=true',
        'gomaxprocs': 'default',
        'rate_mbps': args.rate,
        'rtt_ms': args.rtt,
        'wan_mtu': 1500,
        'seconds': args.seconds,
        'conditions': {},
    }

    for pct in args.loss_pcts:
        key = f'{pct:g}%'
        report['conditions'][key] = {}
        for core in args.cores:
            print(f'[compare] core={core} rtt={args.rtt}ms loss={key}...', flush=True)
            report['conditions'][key][core] = bench_core(core, args.rate, args.rtt, pct, args.seconds)
            args.output.write_text(json.dumps(report, indent=2) + '\n')

    print(f'Wrote {args.output}', flush=True)


if __name__ == '__main__':
    main()
