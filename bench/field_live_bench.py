#!/usr/bin/env python3
"""Live non-disruptive field benchmark over Ethernet -> real WAN -> remote server.

Strictly uses temporary disjoint resources:
- Client side: Linux VM (`PEREKAT_BENCH_VM`, default `perekat-lab`)
  temporary netns `field-lan` (192.0.2.10/24) <-> `field-lan0` (192.0.2.1/24), TUN `pkfield0`
- Server side: Remote VPS (`PEREKAT_BENCH_VPS_IP`)
  temporary netns `field-origin` (203.0.113.80/24) <-> `field-eg0` (203.0.113.1/24), TUN `pkfield0`
  passive WAN wire counter table `perekat_field_wire` on `VPS_WAN_IF` for `src/dst HOME_EGRESS_IP`.
"""
import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import signal
import ssl
from statistics import median
import subprocess
import sys
import tempfile
import threading
import time

BENCH_DIR = Path(__file__).resolve().parent
VPS_IP = os.environ.get('PEREKAT_BENCH_VPS_IP', '198.51.100.20')
VPS_USER = os.environ.get('PEREKAT_BENCH_VPS_USER', 'ubuntu')
SSH_KEY = os.environ.get('PEREKAT_BENCH_SSH_KEY', str(Path.home() / '.ssh' / 'id_ed25519'))
HOME_EGRESS_IP = os.environ.get('PEREKAT_BENCH_HOME_IP', '198.51.100.50')
VPS_WAN_IF = os.environ.get('PEREKAT_BENCH_VPS_IF', 'eth0')
LAB_VM = os.environ.get('PEREKAT_BENCH_VM', 'perekat-lab')
CLIENT_BIN = BENCH_DIR / 'bin-m3-perekatd-arm64'
XRAY_ARM64 = Path(os.environ.get('PEREKAT_XRAY_BIN', './artifacts/linux-arm64/xray/xray'))
VPS_PEREKAT_BIN = '/tmp/perekat-field-m3/perekatd'
LOCAL_SERVER_BIN = BENCH_DIR.parent / 'dist/perekat-m3/perekatd-linux-amd64'
VPS_XRAY_BIN = os.environ.get('PEREKAT_VPS_XRAY_BIN', '/usr/local/bin/xray')

LAB_LAN_NS = 'field-lan'
LAB_VETH_LAN = 'flan0'
LAB_VETH_GW = 'field-lan0'
LAN_IP = '192.0.2.10'
GW_LAN_IP = '192.0.2.1'

VPS_ORIG_NS = 'field-origin'
VPS_VETH_ORIG = 'forig0'
VPS_VETH_GW = 'field-eg0'
ORIGIN_IP = '203.0.113.80'
SERVER_EG_IP = '203.0.113.1'

TUN_NAME = 'pkfield0'
TUN_CLIENT = '10.177.0.1'
TUN_SERVER = '10.177.0.2'
TABLE_ID = 47199
RULE_PRIO = 17899
XRAY_TABLE = 61099
XRAY_PRIO = 101

UDP_ECHO_PORT = 34053
TCP_BASE_PORT = 34100
SNI_NAME = os.environ.get('PEREKAT_BENCH_SNI', 'cdn.example.com')


class RemoteRunner:
    def __init__(self, control_sock: Path):
        self.control_sock = str(control_sock)
        self.ssh_base = [
            'ssh', '-T', '-4',
            '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=12',
            '-o', 'ServerAliveInterval=5',
            '-o', 'ServerAliveCountMax=3',
            '-o', 'TCPKeepAlive=yes',
            '-o', 'StrictHostKeyChecking=accept-new',
            '-o', 'IdentitiesOnly=yes',
            '-i', SSH_KEY,
            '-o', f'ControlPath={self.control_sock}',
        ]

    def open_master(self):
        sock_path = Path(self.control_sock)
        for attempt in range(1, 4):
            try:
                subprocess.run(
                    [*self.ssh_base, '-o', 'ControlMaster=yes', '-o', 'ControlPersist=900',
                     f'{VPS_USER}@{VPS_IP}', 'true'],
                    check=True, capture_output=True, text=True, timeout=18,
                )
                probe = subprocess.run(
                    [*self.ssh_base, f'{VPS_USER}@{VPS_IP}', 'echo MUX_OK'],
                    check=True, capture_output=True, text=True, timeout=12,
                )
                if 'MUX_OK' in probe.stdout:
                    return
                raise RuntimeError(f'Unexpected mux probe output: {probe.stdout!r}')
            except Exception as e:
                subprocess.run(
                    [*self.ssh_base, '-O', 'exit', f'{VPS_USER}@{VPS_IP}'],
                    check=False, capture_output=True, text=True, timeout=5,
                )
                if sock_path.exists():
                    try:
                        sock_path.unlink()
                    except OSError:
                        pass
                if attempt == 3:
                    raise RuntimeError(f'Failed to open live SSH mux after 3 attempts: {e}') from e
                print(f'[ssh-mux] attempt {attempt} failed ({e}); sleeping 22s before retry...', flush=True)
                time.sleep(22.0)

    def close_master(self):
        subprocess.run(
            [*self.ssh_base, '-O', 'exit', f'{VPS_USER}@{VPS_IP}'],
            check=False, capture_output=True, text=True, timeout=5,
        )
        sock_path = Path(self.control_sock)
        if sock_path.exists():
            try:
                sock_path.unlink()
            except OSError:
                pass

    def vps(self, script: str, sudo: bool = True, check: bool = True, timeout: float = 30.0, input_bytes: bytes | None = None):
        cmd = ['sudo', '-n', 'bash', '-s'] if sudo else ['bash', '-s']
        payload = script.encode() if input_bytes is None else (script.encode() + b'\n' + input_bytes)
        p = subprocess.run(
            [*self.ssh_base, f'{VPS_USER}@{VPS_IP}', *cmd],
            input=payload if input_bytes is None else None,
            capture_output=True, timeout=timeout,
        )
        if check and p.returncode != 0:
            raise RuntimeError(f'VPS cmd failed ({p.returncode}): {p.stderr.decode(errors="replace")[:800]}')
        return p.stdout.decode(errors='replace')

    def vps_put_files(self, remote_dir: str, files: dict[str, bytes]):
        bundle = {name: base64.b64encode(data).decode() for name, data in files.items()}
        loader = f'''set -euo pipefail
mkdir -p {remote_dir}
chmod 0700 {remote_dir}
python3 - <<'PY'
import base64, json, os
from pathlib import Path
d = json.loads({json.dumps(json.dumps(bundle))})
root = Path({json.dumps(remote_dir)})
for k, v in d.items():
    p = root / k
    p.write_bytes(base64.b64decode(v))
    os.chmod(p, 0o600)
PY
'''
        self.vps(loader, sudo=True, timeout=20)

    def vps_popen(self, cmd_str: str):
        return subprocess.Popen(
            [*self.ssh_base, f'{VPS_USER}@{VPS_IP}', f'sudo -n bash -c {json.dumps(cmd_str)}'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

    def lab(self, script: str, check: bool = True, timeout: float = 30.0):
        p = subprocess.run(
            ['orb', '-m', LAB_VM, 'sudo', '-n', 'bash', '-s'],
            input=script, text=True, capture_output=True, timeout=timeout,
        )
        if check and p.returncode != 0:
            raise RuntimeError(f'LAB cmd failed ({p.returncode}): {p.stderr[:800]}')
        return p.stdout

    def lab_popen(self, cmd_list: list[str], env: dict[str, str] | None = None):
        prefix = ['orb', '-m', LAB_VM, 'sudo', '-n']
        if env:
            prefix.append('env')
            prefix.extend(f'{k}={v}' for k, v in env.items())
        return subprocess.Popen([*prefix, *cmd_list], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def generate_pki(work: Path):
    pki = work / 'pki'
    pki.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_crt, ca_key = pki / 'ca.crt', pki / 'ca.key'
    subprocess.run([
        'openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-days', '1', '-sha256', '-subj', '/CN=Perekat-Field-CA',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-keyout', ca_key, '-out', ca_crt,
    ], check=True, capture_output=True)
    res = {'ca_crt': ca_crt.read_bytes()}
    for idx, role in enumerate(('server', 'client')):
        dns = SNI_NAME if role == 'server' else 'client.perekat-field.test'
        eku = 'serverAuth' if role == 'server' else 'clientAuth'
        key, csr, crt, ext = [pki / f'{role}{s}' for s in ('.key', '.csr', '.crt', '.ext')]
        subprocess.run([
            'openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-sha256', '-subj', f'/CN={dns}', '-keyout', key, '-out', csr,
        ], check=True, capture_output=True)
        ext.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\nsubjectAltName=DNS:{dns}\n')
        subprocess.run([
            'openssl', 'x509', '-req', '-in', csr, '-CA', ca_crt, '-CAkey', ca_key,
            '-set_serial', str(200 + idx), '-days', '1', '-sha256', '-extfile', ext, '-out', crt,
        ], check=True, capture_output=True)
        der = subprocess.check_output(['openssl', 'x509', '-in', str(crt), '-outform', 'DER'])
        res[role] = {
            'crt': crt.read_bytes(),
            'key': key.read_bytes(),
            'sha256': hashlib.sha256(der).hexdigest(),
        }
    return res


def setup_field_endpoints(rr: RemoteRunner):
    lab_info = rr.lab(f'''set -euo pipefail
ip netns del {LAB_LAN_NS} 2>/dev/null || true
ip link del {LAB_VETH_GW} 2>/dev/null || true
ip rule del priority {RULE_PRIO} 2>/dev/null || true
ip rule del priority {XRAY_PRIO} 2>/dev/null || true
ip route flush table {TABLE_ID} 2>/dev/null || true
ip route flush table {XRAY_TABLE} 2>/dev/null || true
ip link del {TUN_NAME} 2>/dev/null || true
ip link del bench0 2>/dev/null || true
nft delete table ip perekat_split_tcp 2>/dev/null || true
nft delete table ip field_cut 2>/dev/null || true

ip netns add {LAB_LAN_NS}
ip -n {LAB_LAN_NS} link set lo up
ip link add {LAB_VETH_LAN} netns {LAB_LAN_NS} type veth peer name {LAB_VETH_GW}
ip -n {LAB_LAN_NS} addr add {LAN_IP}/24 dev {LAB_VETH_LAN}
ip -n {LAB_LAN_NS} link set {LAB_VETH_LAN} mtu 1500 up
ip -n {LAB_LAN_NS} route add default via {GW_LAN_IP}
ip addr add {GW_LAN_IP}/24 dev {LAB_VETH_GW}
ip link set {LAB_VETH_GW} mtu 1500 up
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.{LAB_VETH_GW}.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0
ip -4 -j addr show dev eth0
''')
    eth0_ip = next(
        a['local'] for obj in json.loads(lab_info) for a in obj.get('addr_info', [])
        if a.get('family') == 'inet'
    )

    if rr.vps(f'[ -x {VPS_PEREKAT_BIN} ] && echo OK || echo MISSING').strip() != 'OK':
        rr.vps('mkdir -p /tmp/perekat-field-m3 && chmod 0755 /tmp/perekat-field-m3', sudo=False)
        subprocess.run(
            ['scp', '-4', '-q', '-o', 'StrictHostKeyChecking=accept-new',
             '-o', 'IdentitiesOnly=yes', '-i', SSH_KEY, '-o', f'ControlPath={rr.control_sock}',
             str(LOCAL_SERVER_BIN), f'{VPS_USER}@{VPS_IP}:{VPS_PEREKAT_BIN}'],
            check=True,
        )
        rr.vps(f'chmod 0755 {VPS_PEREKAT_BIN}', sudo=False)

    rr.vps(f'''set -euo pipefail
ip netns del {VPS_ORIG_NS} 2>/dev/null || true
ip link del {VPS_VETH_GW} 2>/dev/null || true
ip link del {TUN_NAME} 2>/dev/null || true
nft delete table ip perekat_field_wire 2>/dev/null || true
nft delete table ip pkgw_706b6669656c6430 2>/dev/null || true

ip netns add {VPS_ORIG_NS}
ip -n {VPS_ORIG_NS} link set lo up
ip link add {VPS_VETH_ORIG} netns {VPS_ORIG_NS} type veth peer name {VPS_VETH_GW}
ip -n {VPS_ORIG_NS} addr add {ORIGIN_IP}/24 dev {VPS_VETH_ORIG}
ip -n {VPS_ORIG_NS} link set {VPS_VETH_ORIG} mtu 1500 up
ip -n {VPS_ORIG_NS} route add default via {SERVER_EG_IP}
ip addr add {SERVER_EG_IP}/24 dev {VPS_VETH_GW}
ip link set {VPS_VETH_GW} mtu 1500 up
sysctl -qw net.ipv4.conf.{VPS_VETH_GW}.rp_filter=0
ip netns exec {VPS_ORIG_NS} nft -f - <<'NFT'
table ip field_sourcecheck {{
 chain input {{ type filter hook input priority filter; policy accept;
  iifname "{VPS_VETH_ORIG}" ip saddr != {SERVER_EG_IP} counter drop
 }}
}}
NFT
nft -f - <<'NFT'
table ip perekat_field_wire {{
 chain in_wan {{ type filter hook input priority -5; policy accept;
  iifname "{VPS_WAN_IF}" ip saddr {HOME_EGRESS_IP} ip daddr {VPS_IP} udp dport 443 counter comment "quic-up"
  iifname "{VPS_WAN_IF}" ip saddr {HOME_EGRESS_IP} ip daddr {VPS_IP} udp dport 4433 counter comment "udp-up"
  iifname "{VPS_WAN_IF}" ip saddr {HOME_EGRESS_IP} ip daddr {VPS_IP} tcp dport 443 counter comment "tls-up"
 }}
 chain out_wan {{ type filter hook output priority 5; policy accept;
  oifname "{VPS_WAN_IF}" ip saddr {VPS_IP} ip daddr {HOME_EGRESS_IP} udp sport 443 counter comment "quic-down"
  oifname "{VPS_WAN_IF}" ip saddr {VPS_IP} ip daddr {HOME_EGRESS_IP} udp sport 4433 counter comment "udp-down"
  oifname "{VPS_WAN_IF}" ip saddr {VPS_IP} ip daddr {HOME_EGRESS_IP} tcp sport 443 counter comment "tls-down"
 }}
}}
NFT
''')
    return eth0_ip


def teardown_field_endpoints(rr: RemoteRunner):
    rr.lab(f'''set +e
pkill -f '/tmp/perekat-field-client/' 2>/dev/null || true
pkill -f '{XRAY_ARM64}' 2>/dev/null || true
nft delete table ip field_cut 2>/dev/null || true
nft delete table ip perekat_split_tcp 2>/dev/null || true
nft delete table ip pkgw_706b6669656c6430 2>/dev/null || true
ip rule del priority {RULE_PRIO} 2>/dev/null || true
ip rule del priority {XRAY_PRIO} 2>/dev/null || true
ip route flush table {TABLE_ID} 2>/dev/null || true
ip route flush table {XRAY_TABLE} 2>/dev/null || true
ip netns del {LAB_LAN_NS} 2>/dev/null || true
ip link del {LAB_VETH_GW} 2>/dev/null || true
ip link del {TUN_NAME} 2>/dev/null || true
ip link del bench0 2>/dev/null || true
rm -rf /tmp/perekat-field-client
''', check=False)
    rr.vps(f'''set +e
pkill -f '/tmp/perekat-field-m3/' 2>/dev/null || true
pkill -f '/tmp/perekat-field-xray/' 2>/dev/null || true
nft delete table ip perekat_field_wire 2>/dev/null || true
nft delete table ip pkgw_706b6669656c6430 2>/dev/null || true
ip netns del {VPS_ORIG_NS} 2>/dev/null || true
ip link del {VPS_VETH_GW} 2>/dev/null || true
ip link del {TUN_NAME} 2>/dev/null || true
rm -rf /tmp/perekat-field-m3 /tmp/perekat-field-xray
''', check=False)


def read_vps_wire(rr: RemoteRunner):
    blob = json.loads(rr.vps('nft -j list table ip perekat_field_wire'))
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


def make_noise_keys(rr: RemoteRunner):
    cli_pub = rr.lab(f'''set -euo pipefail
mkdir -p /tmp/perekat-field-client/pki
chmod 0700 /tmp/perekat-field-client /tmp/perekat-field-client/pki
rm -f /tmp/perekat-field-client/client.key
{CLIENT_BIN} keygen --out /tmp/perekat-field-client/client.key
''').strip()
    srv_pub = rr.vps(f'''set -euo pipefail
mkdir -p /tmp/perekat-field-m3/run-cfg/pki
chmod 0700 /tmp/perekat-field-m3/run-cfg /tmp/perekat-field-m3/run-cfg/pki
rm -f /tmp/perekat-field-m3/run-cfg/server.key
{VPS_PEREKAT_BIN} keygen --out /tmp/perekat-field-m3/run-cfg/server.key
''').strip()
    return cli_pub, srv_pub


def write_perekat_configs(rr: RemoteRunner, pki: dict, eth0_ip: str, modes: tuple[str, ...],
                          split_tcp: bool = False, egress_internet: bool = False,
                          multipath_mode: str | None = None):
    cli_pub, srv_pub = make_noise_keys(rr)
    cli_pki_files = {
        'pki/ca.crt': pki['ca_crt'],
        'pki/client.crt': pki['client']['crt'],
        'pki/client.key': pki['client']['key'],
        'pki/server.crt': pki['server']['crt'],
    }
    srv_pki_files = {
        'pki/ca.crt': pki['ca_crt'],
        'pki/server.crt': pki['server']['crt'],
        'pki/server.key': pki['server']['key'],
        'pki/client.crt': pki['client']['crt'],
    }
    for name, data in cli_pki_files.items():
        b64 = base64.b64encode(data).decode()
        rr.lab(f'printf %s {b64} | base64 -d > /tmp/perekat-field-client/{name} && chmod 0600 /tmp/perekat-field-client/{name}')
    rr.vps_put_files('/tmp/perekat-field-m3/run-cfg', srv_pki_files)

    def build_paths(role):
        base = '/tmp/perekat-field-client' if role == 'client' else '/tmp/perekat-field-m3/run-cfg'
        plist = []
        for k in modes:
            port = 0 if role == 'client' else (4433 if k == 'udp' else 443)
            local_ip = eth0_ip if role == 'client' else VPS_IP
            entry = {
                'name': k,
                'transport': k,
                'outer_mtu': 1500,
                'local': f'{local_ip}:{port}',
            }
            if role == 'client':
                entry['peer'] = f'{VPS_IP}:{4433 if k == "udp" else 443}'
            if k == 'tls':
                tls_obj = {
                    'ca_file': f'{base}/pki/ca.crt',
                    'cert_file': f'{base}/pki/{role}.crt',
                    'key_file': f'{base}/pki/{role}.key',
                    'peer_cert_sha256': pki['server']['sha256'] if role == 'client' else pki['client']['sha256'],
                    'connections': 2,
                }
                if role == 'client':
                    tls_obj['server_name'] = SNI_NAME
                entry['tls'] = tls_obj
            elif k == 'quic':
                q_obj = {
                    'ca_file': f'{base}/pki/ca.crt',
                    'cert_file': f'{base}/pki/{role}.crt',
                    'key_file': f'{base}/pki/{role}.key',
                    'peer_cert_file': f'{base}/pki/{"server" if role == "client" else "client"}.crt',
                    'congestion_control': 'bbr',
                }
                if role == 'client':
                    q_obj['server_name'] = SNI_NAME
                entry['quic'] = q_obj
            plist.append(entry)
        return plist

    traffic = {'flow_affinity_receipts': True}
    if len(modes) > 1:
        traffic['multipath_tcp'] = True
        if multipath_mode:
            traffic['multipath_mode'] = multipath_mode

    cli_cfg = {
        'role': 'client',
        'private_key_file': '/tmp/perekat-field-client/client.key',
        'peer_public_key': srv_pub,
        'tun': {'name': TUN_NAME, 'local': TUN_CLIENT, 'peer': TUN_SERVER},
        'rekey_seconds': 120,
        'stats_file': '/tmp/perekat-field-client/client.stats',
        'paths': build_paths('client'),
        'gateway': {
            'mode': 'client',
            'lan_interface': LAB_VETH_GW,
            'source_cidr': '192.0.2.0/24',
            'table_id': TABLE_ID,
            'rule_priority': RULE_PRIO,
        },
        'traffic': traffic,
    }
    srv_cfg = {
        'role': 'server',
        'private_key_file': '/tmp/perekat-field-m3/run-cfg/server.key',
        'peer_public_key': cli_pub,
        'tun': {'name': TUN_NAME, 'local': TUN_SERVER, 'peer': TUN_CLIENT},
        'rekey_seconds': 120,
        'stats_file': '/tmp/perekat-field-m3/run-cfg/server.stats',
        'paths': build_paths('server'),
        'gateway': {
            'mode': 'server',
            'egress_interface': VPS_WAN_IF if egress_internet else VPS_VETH_GW,
            'egress_source_ip': VPS_IP if egress_internet else SERVER_EG_IP,
        },
        'traffic': traffic,
    }
    if split_tcp:
        cli_cfg['split_tcp'] = {'enabled': True, 'scheduler': 'auto'}
        srv_cfg['split_tcp'] = {'enabled': True, 'scheduler': 'auto'}

    cb64 = base64.b64encode(json.dumps(cli_cfg, indent=2).encode()).decode()
    rr.lab(f'''set -euo pipefail
printf %s {cb64} | base64 -d > /tmp/perekat-field-client/client.json
chmod 0600 /tmp/perekat-field-client/client.json
{CLIENT_BIN} check-config --config /tmp/perekat-field-client/client.json
''')
    rr.vps_put_files('/tmp/perekat-field-m3/run-cfg', {'server.json': json.dumps(srv_cfg, indent=2).encode()})
    rr.vps(f'{VPS_PEREKAT_BIN} check-config --config /tmp/perekat-field-m3/run-cfg/server.json')


def start_perekat_pair(rr: RemoteRunner, wait_all_paths: bool = True, timeout: float = 25.0):
    rr.vps('''set -euo pipefail
rm -f /tmp/perekat-field-m3/run-cfg/server.stats /tmp/perekat-field-m3/run-cfg/server.pid
nohup /tmp/perekat-field-m3/perekatd run --config /tmp/perekat-field-m3/run-cfg/server.json </dev/null >/tmp/perekat-field-m3/run-cfg/server.log 2>&1 &
echo $! > /tmp/perekat-field-m3/run-cfg/server.pid
for _ in $(seq 1 50); do
  [[ -s /tmp/perekat-field-m3/run-cfg/server.stats ]] && break
  sleep 0.1
done
''')
    rr.lab(f'''set -euo pipefail
rm -f /tmp/perekat-field-client/client.stats /tmp/perekat-field-client/client.pid
nohup {CLIENT_BIN} run --config /tmp/perekat-field-client/client.json </dev/null >/tmp/perekat-field-client/client.log 2>&1 &
echo $! > /tmp/perekat-field-client/client.pid
''')
    deadline = time.monotonic() + timeout
    last_cs = last_ss = None
    last_err = None
    while time.monotonic() < deadline:
        try:
            cs = json.loads(rr.lab('cat /tmp/perekat-field-client/client.stats', timeout=5))
            ss = json.loads(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats', timeout=5))
            last_cs, last_ss = cs, ss
            if cs.get('authenticated') and ss.get('authenticated'):
                c_ready = all(p['transport_ready'] and p['srtt_us'] is not None for p in cs['paths'])
                s_ready = all(p['transport_ready'] and p['srtt_us'] is not None for p in ss['paths'])
                if (c_ready and s_ready) or (not wait_all_paths and any(p['transport_ready'] for p in cs['paths'])):
                    time.sleep(0.8)
                    return cs, ss
        except Exception as e:
            last_err = str(e)
        time.sleep(0.25)
    c_log = rr.lab('cat /tmp/perekat-field-client/client.log 2>&1 || true', check=False)
    s_log = rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.log 2>&1 || true', check=False)
    def _sum(st):
        if not st:
            return None
        ps = []
        for p in st.get('paths', []):
            q = p.get('quic')
            q_sum = (
                {k: q.get(k) for k in ('online', 'handshakes_failed', 'sent_packets', 'lost_packets', 'udp_tx_bytes', 'udp_rx_bytes')}
                if isinstance(q, dict) else None
            )
            ps.append((p.get('name'), p.get('transport_ready'), p.get('srtt_us'), p.get('probe_loss_per_mille'), q_sum))
        return {'auth': st.get('authenticated'), 'paths': ps}
    diag = f'last_err={last_err}; cli={_sum(last_cs)}; srv={_sum(last_ss)}'
    return last_cs, last_ss, f'{c_log}\n[{diag}]', s_log


def start_perekat_pair_retry(rr: RemoteRunner, wait_all_paths: bool = True, timeout: float = 25.0):
    res = start_perekat_pair(rr, wait_all_paths=wait_all_paths, timeout=timeout)
    if len(res) == 2:
        return res
    print(f'[start-retry] attempt 1 timed out ({res[2][-300:]}); restarting cleanly in 3s...', flush=True)
    stop_perekat_pair(rr)
    time.sleep(3.0)
    return start_perekat_pair(rr, wait_all_paths=wait_all_paths, timeout=timeout)


def stop_perekat_pair(rr: RemoteRunner):
    rr.lab('''set +e
if [[ -f /tmp/perekat-field-client/client.pid ]]; then
  kill $(cat /tmp/perekat-field-client/client.pid) 2>/dev/null || true
  sleep 0.3
  kill -9 $(cat /tmp/perekat-field-client/client.pid) 2>/dev/null || true
fi
''', check=False)
    rr.vps('''set +e
if [[ -f /tmp/perekat-field-m3/run-cfg/server.pid ]]; then
  kill $(cat /tmp/perekat-field-m3/run-cfg/server.pid) 2>/dev/null || true
  sleep 0.3
  kill -9 $(cat /tmp/perekat-field-m3/run-cfg/server.pid) 2>/dev/null || true
fi
''', check=False)


def read_daemon_metrics(rr: RemoteRunner):
    cli_pid = int(rr.lab('cat /tmp/perekat-field-client/client.pid').strip())
    srv_pid = int(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.pid').strip())

    def stat_read(runner_fn, pid):
        raw = runner_fn(f'cat /proc/{pid}/stat && grep VmHWM /proc/{pid}/status')
        lines = raw.strip().splitlines()
        fields = lines[0].rsplit(') ', 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])
        hwm_kb = int(lines[1].split()[1])
        return ticks, round(hwm_kb / 1024.0, 2)

    ct, cr = stat_read(rr.lab, cli_pid)
    st, sr = stat_read(rr.vps, srv_pid)
    return ct, st, cr, sr


def start_origin_udp_echo(rr: RemoteRunner):
    rr.vps(f'''set -euo pipefail
cat > /tmp/perekat-field-m3/udp_echo.py <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("{ORIGIN_IP}", {UDP_ECHO_PORT}))
while True:
    data, addr = s.recvfrom(4096)
    if addr[0] == "{SERVER_EG_IP}":
        s.sendto(data, addr)
PY
nohup ip netns exec {VPS_ORIG_NS} python3 /tmp/perekat-field-m3/udp_echo.py </dev/null >/tmp/perekat-field-m3/udp_echo.log 2>&1 &
echo $! > /tmp/perekat-field-m3/udp_echo.pid
''')


def stop_origin_udp_echo(rr: RemoteRunner):
    rr.vps('if [[ -f /tmp/perekat-field-m3/udp_echo.pid ]]; then kill $(cat /tmp/perekat-field-m3/udp_echo.pid) 2>/dev/null || true; fi', check=False)


def run_lab_udp_probe(rr: RemoteRunner, seconds: float):
    code = f'''
import json, math, secrets, select, socket, time
from statistics import median
interval = 0.05
total = max(1, round({seconds} / interval))
token = secrets.token_bytes(8)
sent, recv = {{}}, {{}}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("{ORIGIN_IP}", {UDP_ECHO_PORT}))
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
    "p99_ms": round(times[math.ceil(0.99 * len(times)) - 1], 2) if times else None,
    "max_ms": round(max(times), 2) if times else None,
    "missed_40ms": len(sent) - sum(t <= 40.0 for t in times),
    "missed_80ms": len(sent) - sum(t <= 80.0 for t in times),
    "missed_100ms": len(sent) - sum(t <= 100.0 for t in times),
}}))
'''
    b64 = base64.b64encode(code.encode()).decode()
    out = rr.lab(f'echo {b64} | base64 -d | ip netns exec {LAB_LAN_NS} python3 -', timeout=seconds + 15)
    return json.loads(out)


def run_tcp_phase_remote(rr: RemoteRunner, streams: int, direction: str, seconds: float, port: int):
    # direction: 'down' = server writes to client; 'up' = client writes to server
    srv_role = 'sender' if direction == 'down' else 'receiver'
    cli_role = 'receiver' if direction == 'down' else 'sender'
    common_worker = f'''
import hashlib, json, socket, sys, threading, time
role, host, port, streams, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
CHUNK = (b"PEREKAT_FIELD_BENCH_BLOCK_012345" * 8192)[:262144]

def run_conn(sock, role, idx):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if role == "sender":
        h = hashlib.sha256()
        t0 = time.monotonic()
        end_t = t0 + seconds
        warm_t = t0 + 1.0
        total = 0
        post_warm = 0
        sec_bins = [0] * int(seconds + 2)
        while True:
            now = time.monotonic()
            if now >= end_t:
                break
            sock.sendall(CHUNK)
            n = len(CHUNK)
            h.update(CHUNK)
            total += n
            b = int(now - t0)
            if b < len(sec_bins):
                sec_bins[b] += n
            if now >= warm_t:
                post_warm += n
        try:
            sock.shutdown(socket.SHUT_WR)
        except Exception:
            pass
        # wait for ack byte from receiver so close aligns cleanly
        sock.settimeout(10.0)
        try:
            while sock.recv(64):
                pass
        except Exception:
            pass
        dt = max(1e-6, time.monotonic() - warm_t)
        return {{"bytes": total, "post_warm_bytes": post_warm, "sha256": h.hexdigest(), "bins": sec_bins, "dt": dt}}
    else:
        h = hashlib.sha256()
        buf = bytearray(262144)
        mv = memoryview(buf)
        t0 = time.monotonic()
        warm_t = t0 + 1.0
        total = 0
        post_warm = 0
        first_post = None
        sec_bins = [0] * int(seconds + 2)
        sock.settimeout(seconds + 15.0)
        while True:
            n = sock.recv_into(mv)
            if n == 0:
                break
            now = time.monotonic()
            h.update(mv[:n])
            total += n
            b = int(now - t0)
            if b < len(sec_bins):
                sec_bins[b] += n
            if now >= warm_t:
                if first_post is None:
                    first_post = warm_t
                post_warm += n
        dt = max(1e-6, time.monotonic() - (first_post or warm_t))
        return {{"bytes": total, "post_warm_bytes": post_warm, "sha256": h.hexdigest(), "bins": sec_bins, "dt": dt}}
'''
    srv_code = common_worker + f'''
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, port))
srv.listen(streams * 2)
srv.settimeout(15.0)
conns = []
for _ in range(streams):
    c, addr = srv.accept()
    assert addr[0] == "{SERVER_EG_IP}", f"Unexpected peer {{addr}}"
    conns.append(c)
out = [None] * streams
threads = []
def work(i, c):
    out[i] = run_conn(c, role, i)
for i, c in enumerate(conns):
    t = threading.Thread(target=work, args=(i, c))
    t.start()
    threads.append(t)
for t in threads:
    t.join()
for c in conns:
    c.close()
srv.close()
print(json.dumps(out))
'''
    cli_code = common_worker + f'''
conns = [socket.create_connection((host, port), timeout=10.0) for _ in range(streams)]
out = [None] * streams
threads = []
def work(i, c):
    out[i] = run_conn(c, role, i)
for i, c in enumerate(conns):
    t = threading.Thread(target=work, args=(i, c))
    t.start()
    threads.append(t)
for t in threads:
    t.join()
for c in conns:
    c.close()
print(json.dumps(out))
'''
    sb64 = base64.b64encode(srv_code.encode()).decode()
    rr.vps(f'mkdir -p /tmp/perekat-field-m3 && echo {sb64} | base64 -d > /tmp/perekat-field-m3/tcp_srv.py')
    srv_proc = rr.vps_popen(f'ip netns exec {VPS_ORIG_NS} python3 /tmp/perekat-field-m3/tcp_srv.py {srv_role} {ORIGIN_IP} {port} {streams} {seconds}')
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if rr.vps(f'ip netns exec {VPS_ORIG_NS} ss -Hln sport = :{port}').strip():
            break
        time.sleep(0.05)

    cb64 = base64.b64encode(cli_code.encode()).decode()
    rr.lab(f'mkdir -p /tmp/perekat-field-client && echo {cb64} | base64 -d > /tmp/perekat-field-client/tcp_cli.py')

    udp_res = {}
    tcp_info = {}
    def _udp():
        time.sleep(1.0)
        udp_res['res'] = run_lab_udp_probe(rr, seconds - 1.5)
    def _tcp_ss():
        time.sleep(max(1.5, seconds - 1.2))
        try:
            raw = rr.vps(f"ip netns exec {VPS_ORIG_NS} ss -Htin '( sport = :{port} or dport = :{port} )' 2>/dev/null || true", check=False)
            import re
            cwnds = [int(x) for x in re.findall(r'\bcwnd:(\d+)', raw)]
            retrans = [int(x) for x in re.findall(r'\bretrans:\d+/(\d+)', raw)]
            rtts = [float(x) for x in re.findall(r'\brtt:([0-9.]+)/', raw)]
            tcp_info['info'] = {
                'samples': len(cwnds),
                'max_cwnd': max(cwnds) if cwnds else None,
                'min_cwnd': min(cwnds) if cwnds else None,
                'total_retrans': sum(retrans) if retrans else 0,
                'rtt_ms': round(sum(rtts) / len(rtts), 2) if rtts else None,
            }
        except Exception as e:
            tcp_info['info'] = {'error': str(e)}
    ut = threading.Thread(target=_udp)
    st = threading.Thread(target=_tcp_ss)
    ut.start()
    st.start()

    try:
        cli_raw = rr.lab(
            f'ip netns exec {LAB_LAN_NS} python3 /tmp/perekat-field-client/tcp_cli.py {cli_role} {ORIGIN_IP} {port} {streams} {seconds}',
            timeout=seconds + 35.0,
        )
    except Exception as e:
        cs_dbg = rr.lab('cat /tmp/perekat-field-client/client.stats 2>/dev/null || true', check=False)
        ss_dbg = rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats 2>/dev/null || true', check=False)
        nft_dbg = rr.lab('nft list table ip perekat_split_tcp 2>/dev/null || true', check=False)
        lan_ss = rr.lab(f'ip netns exec {LAB_LAN_NS} ss -tin 2>/dev/null || true', check=False)
        orig_ss = rr.vps(f'ip netns exec {VPS_ORIG_NS} ss -tin 2>/dev/null || true', check=False)
        srv_proc.kill()
        ut.join(timeout=2.0)
        st.join(timeout=2.0)
        raise RuntimeError(
            f'tcp_cli P{streams} {direction} failed ({e}); '
            f'nft={nft_dbg.strip()}; lan_ss={lan_ss.strip()[:400]}; orig_ss={orig_ss.strip()[:400]}; '
            f'cli_stats={cs_dbg.strip()[-700:]}; srv_stats={ss_dbg.strip()[-700:]}'
        ) from e
    ut.join(timeout=seconds + 10.0)
    st.join(timeout=10.0)
    srv_out, srv_err = srv_proc.communicate(timeout=15.0)
    if srv_proc.returncode != 0:
        raise RuntimeError(f'VPS tcp_srv failed ({srv_proc.returncode}): {srv_err}')

    cli_list = json.loads(cli_raw)
    srv_list = json.loads(srv_out)
    rx_list = cli_list if direction == 'down' else srv_list
    tx_list = srv_list if direction == 'down' else cli_list
    sha_ok = sorted((r['bytes'], r['sha256']) for r in rx_list) == sorted((t['bytes'], t['sha256']) for t in tx_list)
    total_rx_bytes = sum(r['bytes'] for r in rx_list)
    post_bytes = sum(r['post_warm_bytes'] for r in rx_list)
    dt = max(r['dt'] for r in rx_list)
    mbps = round((post_bytes * 8.0) / (dt * 1e6), 2)
    n_bins = int(seconds)
    sum_bins = [sum(r['bins'][b] for r in rx_list) for b in range(n_bins)]
    # Early: bins 1, 2, 3 (post-warmup); Late: bins 4..n_bins
    early_bins = [sum_bins[b] * 8.0 / 1e6 for b in range(1, min(4, n_bins))]
    late_bins = [sum_bins[b] * 8.0 / 1e6 for b in range(4, n_bins)]
    early_mbps = round(sum(early_bins) / len(early_bins), 2) if early_bins else None
    late_mbps = round(sum(late_bins) / len(late_bins), 2) if late_bins else None
    return {
        'sha_verified': sha_ok,
        'bytes': total_rx_bytes,
        'post_warm_bytes': post_bytes,
        'mbps': mbps,
        'early_mbps': early_mbps,
        'late_mbps': late_mbps,
        'interval_mbps': [round(sum_bins[b] * 8.0 / 1e6, 2) for b in range(n_bins)],
        'origin_tcp_info': tcp_info.get('info'),
        'udp': udp_res.get('res'),
    }


def probe_df_mtu(rr: RemoteRunner):
    lo, hi, best = 1000, 1500, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        payload = mid - 28
        res = rr.lab(f'ip netns exec {LAB_LAN_NS} ping -c 1 -W 1 -M do -s {payload} {ORIGIN_IP} >/dev/null 2>&1 && echo OK || echo FAIL').strip()
        if res == 'OK':
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    next_fail = False
    if best > 0:
        nxt = rr.lab(f'ip netns exec {LAB_LAN_NS} ping -c 1 -W 1 -M do -s {best + 1 - 28} {ORIGIN_IP} >/dev/null 2>&1 && echo OK || echo FAIL').strip()
        next_fail = (nxt == 'FAIL')
    return best, next_fail


def phase_preflight(rr: RemoteRunner, pki: dict, eth0_ip: str):
    out = {'eth0_ip': eth0_ip, 'vps_ip': VPS_IP, 'transports': {}, 'tripath': None}
    for mode in ('quic', 'udp', 'tls'):
        print(f'[preflight] checking single transport: {mode}...', flush=True)
        write_perekat_configs(rr, pki, eth0_ip, (mode,), split_tcp=False)
        res = start_perekat_pair(rr, wait_all_paths=True, timeout=15.0)
        if len(res) == 4:
            cs, ss, clog, slog = res
            out['transports'][mode] = {'ready': False, 'client_log': clog[-400:], 'server_log': slog[-400:]}
        else:
            cs, ss = res
            df_mtu, next_fail = probe_df_mtu(rr)
            out['transports'][mode] = {
                'ready': True,
                'df_mtu': df_mtu,
                'next_byte_failed': next_fail,
                'client_tun_mtu': cs['tun_mtu'],
                'server_tun_mtu': ss['tun_mtu'],
                'client_paths': cs['paths'],
                'server_paths': ss['paths'],
            }
        stop_perekat_pair(rr)

    live_modes = tuple(
        m for m, info in out['transports'].items()
        if info.get('ready') and (info.get('df_mtu') or 0) > 0
    )
    print(f'[preflight] live transports: {live_modes}', flush=True)
    if len(live_modes) >= 2:
        write_perekat_configs(rr, pki, eth0_ip, live_modes, split_tcp=False)
        res = start_perekat_pair(rr, wait_all_paths=True, timeout=15.0)
        if len(res) == 2:
            cs, ss = res
            df_mtu, next_fail = probe_df_mtu(rr)
            out['tripath'] = {
                'modes': list(live_modes),
                'df_mtu': df_mtu,
                'next_byte_failed': next_fail,
                'client_tun_mtu': cs['tun_mtu'],
                'server_tun_mtu': ss['tun_mtu'],
                'client_paths': cs['paths'],
                'server_paths': ss['paths'],
            }
        stop_perekat_pair(rr)
    return out, live_modes


def run_perekat_bench_suite(rr: RemoteRunner, pki: dict, eth0_ip: str, modes: tuple[str, ...], split_tcp: bool, label: str, seconds: float):
    print(f'[field-bench] running {label} (modes={modes}, split_tcp={split_tcp})...', flush=True)
    write_perekat_configs(rr, pki, eth0_ip, modes, split_tcp=split_tcp)
    res = start_perekat_pair_retry(rr, wait_all_paths=True, timeout=25.0)
    if len(res) == 4:
        stop_perekat_pair(rr)
        raise RuntimeError(f'{label} failed to connect: {res[2][-400:]} | {res[3][-400:]}')
    start_origin_udp_echo(rr)
    phases = []
    pidx = 0
    try:
        for streams in (1, 4):
            for direction in ('down', 'up'):
                port = TCP_BASE_PORT + pidx
                pidx += 1
                print(f'[field-bench]   {label} P{streams} {direction} (port={port})...', flush=True)
                w0 = read_vps_wire(rr)
                ct0, st0, _, _ = read_daemon_metrics(rr)
                t0 = time.monotonic()
                tcp_res = run_tcp_phase_remote(rr, streams, direction, seconds, port)
                dt = time.monotonic() - t0
                ct1, st1, crss, srss = read_daemon_metrics(rr)
                w1 = read_vps_wire(rr)
                w_delta = delta_wire(w0, w1)
                mib = max(1e-6, tcp_res['bytes'] / (1024.0 * 1024.0))
                # 100 ticks/sec standard on Linux SC_CLK_TCK
                cpu_pct = [round(100.0 * (ct1 - ct0) / (100.0 * dt), 2), round(100.0 * (st1 - st0) / (100.0 * dt), 2)]
                cpu_ms_per_mib = [round(1000.0 * (ct1 - ct0) / 100.0 / mib, 2), round(1000.0 * (st1 - st0) / 100.0 / mib, 2)]
                outer_bytes = sum(v['bytes'] for v in w_delta.values())
                cs = json.loads(rr.lab('cat /tmp/perekat-field-client/client.stats'))
                ss = json.loads(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats'))
                phases.append({
                    'streams': streams,
                    'direction': direction,
                    **tcp_res,
                    'cpu_pct_client_server': cpu_pct,
                    'cpu_ms_per_mib_client_server': cpu_ms_per_mib,
                    'peak_rss_mib_client_server': [crss, srss],
                    'outer_wire_bytes': outer_bytes,
                    'wire_ratio': round(outer_bytes / max(1, tcp_res['bytes']), 3),
                    'wire': w_delta,
                    'stats': {'client': cs, 'server': ss},
                })
                if split_tcp:
                    time.sleep(0.5)
        return phases
    finally:
        stop_origin_udp_echo(rr)
        stop_perekat_pair(rr)


def run_xray_hy2_bench(rr: RemoteRunner, pki: dict, eth0_ip: str, seconds: float):
    print('[field-bench] running xray-hy2 (UDP/443)...', flush=True)
    secret = hashlib.sha256(b'perekat-field-xray-hy2').hexdigest()
    srv_cfg = {
        'log': {'loglevel': 'warning'},
        'inbounds': [{
            'tag': 'hy2-in',
            'listen': VPS_IP,
            'port': 443,
            'protocol': 'hysteria',
            'settings': {'version': 2, 'users': [{'auth': secret}]},
            'streamSettings': {
                'network': 'hysteria',
                'security': 'tls',
                'tlsSettings': {
                    'minVersion': '1.3', 'maxVersion': '1.3', 'alpn': ['h3'],
                    'certificates': [{'certificateFile': '/tmp/perekat-field-xray/server.crt', 'keyFile': '/tmp/perekat-field-xray/server.key'}],
                },
                'hysteriaSettings': {'version': 2},
                'finalmask': {'quicParams': {'congestion': 'bbr', 'bbrProfile': 'standard', 'disableGSO': True}},
            },
        }],
        'outbounds': [{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': {
                'domainStrategy': 'AsIs',
                'finalRules': [{'action': 'allow', 'network': 'tcp,udp', 'port': '1-65535', 'ip': [f'{ORIGIN_IP}/32']}],
            },
        }],
    }
    cli_cfg = {
        'log': {'loglevel': 'warning'},
        'inbounds': [{
            'tag': 'bench-in', 'port': 0, 'protocol': 'tun',
            'settings': {'name': 'bench0', 'mtu': 1500, 'gateway': ['172.19.0.1/30'],
                         'autoSystemRoutingTable': [], 'autoSystemDnsToGateway': False, 'autoOutboundsInterface': 'eth0'},
        }],
        'outbounds': [{
            'tag': 'bench-out', 'protocol': 'hysteria',
            'settings': {'version': 2, 'address': VPS_IP, 'port': 443},
            'streamSettings': {
                'network': 'hysteria', 'security': 'tls',
                'tlsSettings': {
                    'minVersion': '1.3', 'maxVersion': '1.3', 'alpn': ['h3'], 'serverName': SNI_NAME,
                    'allowInsecure': False, 'disableSystemRoot': True,
                    'certificates': [{'certificateFile': '/tmp/perekat-field-xray/ca.crt', 'usage': 'verify'}],
                },
                'hysteriaSettings': {'version': 2, 'auth': secret},
                'finalmask': {'quicParams': {'congestion': 'bbr', 'bbrProfile': 'standard', 'disableGSO': True}},
            },
            'mux': {'enabled': False},
        }],
    }
    rr.vps_put_files('/tmp/perekat-field-xray', {
        'server.crt': pki['server']['crt'],
        'server.key': pki['server']['key'],
        'server.json': json.dumps(srv_cfg, indent=2).encode(),
    })
    rr.lab('mkdir -p /tmp/perekat-field-xray && chmod 0700 /tmp/perekat-field-xray')
    for fname, data in [('ca.crt', pki['ca_crt']), ('client.json', json.dumps(cli_cfg, indent=2).encode())]:
        b64 = base64.b64encode(data).decode()
        rr.lab(f'printf %s {b64} | base64 -d > /tmp/perekat-field-xray/{fname} && chmod 0600 /tmp/perekat-field-xray/{fname}')

    rr.vps(f'''set -euo pipefail
nohup env QUIC_GO_DISABLE_GSO=true {VPS_XRAY_BIN} run -config /tmp/perekat-field-xray/server.json </dev/null >/tmp/perekat-field-xray/server.log 2>&1 &
echo $! > /tmp/perekat-field-xray/server.pid
''')
    rr.lab(f'''set -euo pipefail
nohup env QUIC_GO_DISABLE_GSO=true {XRAY_ARM64} run -config /tmp/perekat-field-xray/client.json </dev/null >/tmp/perekat-field-xray/client.log 2>&1 &
echo $! > /tmp/perekat-field-xray/client.pid
''')
    try:
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            s_ok = bool(rr.vps(f'ss -Hlun src {VPS_IP} sport = :443').strip())
            c_ok = rr.lab('ip link show bench0 >/dev/null 2>&1 && echo OK || echo NO').strip() == 'OK'
            if s_ok and c_ok:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError('xray-hy2 readiness timeout')

        rr.lab(f'''set -euo pipefail
ip route replace table {XRAY_TABLE} {ORIGIN_IP}/32 dev bench0
ip rule del priority {XRAY_PRIO} 2>/dev/null || true
ip rule add priority {XRAY_PRIO} iif {LAB_VETH_GW} lookup {XRAY_TABLE}
sysctl -qw net.ipv4.conf.bench0.rp_filter=0
''')
        start_origin_udp_echo(rr)
        # Warmup UDP echo once
        _ = run_lab_udp_probe(rr, 0.5)

        cli_pid = int(rr.lab('cat /tmp/perekat-field-xray/client.pid').strip())
        srv_pid = int(rr.vps('cat /tmp/perekat-field-xray/server.pid').strip())

        def stat_pid(fn, pid):
            raw = fn(f'cat /proc/{pid}/stat && grep VmHWM /proc/{pid}/status')
            lines = raw.strip().splitlines()
            flds = lines[0].rsplit(') ', 1)[1].split()
            return int(flds[11]) + int(flds[12]), round(int(lines[1].split()[1]) / 1024.0, 2)

        phases = []
        pidx = 0
        for streams in (1, 4):
            for direction in ('down', 'up'):
                port = TCP_BASE_PORT + 20 + pidx
                pidx += 1
                print(f'[field-bench]   xray-hy2 P{streams} {direction} (port={port})...', flush=True)
                w0 = read_vps_wire(rr)
                ct0, _ = stat_pid(rr.lab, cli_pid)
                st0, _ = stat_pid(rr.vps, srv_pid)
                t0 = time.monotonic()
                tcp_res = run_tcp_phase_remote(rr, streams, direction, seconds, port)
                dt = time.monotonic() - t0
                ct1, crss = stat_pid(rr.lab, cli_pid)
                st1, srss = stat_pid(rr.vps, srv_pid)
                w1 = read_vps_wire(rr)
                w_delta = delta_wire(w0, w1)
                mib = max(1e-6, tcp_res['bytes'] / (1024.0 * 1024.0))
                outer_bytes = sum(v['bytes'] for v in w_delta.values())
                phases.append({
                    'streams': streams,
                    'direction': direction,
                    **tcp_res,
                    'cpu_pct_client_server': [round(100.0 * (ct1 - ct0) / (100.0 * dt), 2), round(100.0 * (st1 - st0) / (100.0 * dt), 2)],
                    'cpu_ms_per_mib_client_server': [round(1000.0 * (ct1 - ct0) / 100.0 / mib, 2), round(1000.0 * (st1 - st0) / 100.0 / mib, 2)],
                    'peak_rss_mib_client_server': [crss, srss],
                    'outer_wire_bytes': outer_bytes,
                    'wire_ratio': round(outer_bytes / max(1, tcp_res['bytes']), 3),
                    'wire': w_delta,
                })
        return phases
    finally:
        stop_origin_udp_echo(rr)
        rr.lab(f'if [[ -f /tmp/perekat-field-xray/client.pid ]]; then kill $(cat /tmp/perekat-field-xray/client.pid) 2>/dev/null || true; fi; ip rule del priority {XRAY_PRIO} 2>/dev/null || true; ip route flush table {XRAY_TABLE} 2>/dev/null || true; ip link del bench0 2>/dev/null || true; rm -rf /tmp/perekat-field-xray', check=False)
        rr.vps('if [[ -f /tmp/perekat-field-xray/server.pid ]]; then kill $(cat /tmp/perekat-field-xray/server.pid) 2>/dev/null || true; fi; rm -rf /tmp/perekat-field-xray', check=False)


def run_failover_test(rr: RemoteRunner, pki: dict, eth0_ip: str, modes: tuple[str, ...]):
    print(f'[field-failover] testing live single-TCP failover on {modes}...', flush=True)
    write_perekat_configs(rr, pki, eth0_ip, modes, split_tcp=True)
    res = start_perekat_pair_retry(rr, wait_all_paths=True, timeout=25.0)
    if len(res) == 4:
        stop_perekat_pair(rr)
        raise RuntimeError('failover failed to start')
    start_origin_udp_echo(rr)
    try:
        origin_script = f'''
import hashlib, json, socket, threading, time
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("{ORIGIN_IP}", 34200))
srv.listen(4)
conn, addr = srv.accept()
assert addr[0] == "{SERVER_EG_IP}", addr
rx_h, tx_h = hashlib.sha256(), hashlib.sha256()
rx_bytes = tx_bytes = 0
def reader():
    global rx_bytes
    while True:
        d = conn.recv(32768)
        if not d: break
        rx_h.update(d); rx_bytes += len(d)
rt = threading.Thread(target=reader, daemon=True)
rt.start()
chunk = (b"PEREKAT_FIELD_FAILOVER_ORIGIN___" * 1024)[:32768]
t0 = time.monotonic()
while time.monotonic() - t0 < 15.0:
    try:
        conn.sendall(chunk); tx_h.update(chunk); tx_bytes += len(chunk)
    except Exception:
        break
    time.sleep(0.015)
try: conn.shutdown(socket.SHUT_WR)
except Exception: pass
rt.join(timeout=8)
conn.close(); srv.close()
print(json.dumps({{"rx_bytes": rx_bytes, "tx_bytes": tx_bytes, "rx_sha": rx_h.hexdigest(), "tx_sha": tx_h.hexdigest()}}))
'''
        client_script = f'''
import hashlib, json, socket, threading, time
conn = socket.create_connection(("{ORIGIN_IP}", 34200), timeout=8)
rx_h, tx_h = hashlib.sha256(), hashlib.sha256()
rx_bytes = tx_bytes = 0
reads = []
def reader():
    global rx_bytes
    while True:
        d = conn.recv(32768)
        if not d: break
        rx_h.update(d); rx_bytes += len(d)
        reads.append((time.monotonic_ns(), len(d)))
rt = threading.Thread(target=reader, daemon=True)
rt.start()
chunk = (b"PEREKAT_FIELD_FAILOVER_CLIENT___" * 1024)[:32768]
t0 = time.monotonic()
while time.monotonic() - t0 < 15.0:
    try:
        conn.sendall(chunk); tx_h.update(chunk); tx_bytes += len(chunk)
    except Exception:
        break
    time.sleep(0.015)
try: conn.shutdown(socket.SHUT_WR)
except Exception: pass
rt.join(timeout=8)
conn.close()
gaps_ms = [round((b[0] - a[0]) / 1e6, 2) for a, b in zip(reads, reads[1:])]
print(json.dumps({{"rx_bytes": rx_bytes, "tx_bytes": tx_bytes, "rx_sha": rx_h.hexdigest(), "tx_sha": tx_h.hexdigest(), "max_rx_gap_ms": max(gaps_ms, default=None), "reads": reads}}))
'''
        sb64 = base64.b64encode(origin_script.encode()).decode()
        cb64 = base64.b64encode(client_script.encode()).decode()
        rr.vps(f'echo {sb64} | base64 -d > /tmp/perekat-field-m3/fo_orig.py')
        rr.lab(f'echo {cb64} | base64 -d > /tmp/perekat-field-client/fo_cli.py')

        orig_proc = rr.vps_popen(f'ip netns exec {VPS_ORIG_NS} python3 /tmp/perekat-field-m3/fo_orig.py')
        for _ in range(40):
            if rr.vps(f'ip netns exec {VPS_ORIG_NS} ss -Hln sport = :34200').strip():
                break
            time.sleep(0.05)

        w_pre = read_vps_wire(rr)
        cli_proc = rr.lab_popen(['ip', 'netns', 'exec', LAB_LAN_NS, 'python3', '/tmp/perekat-field-client/fo_cli.py'])
        time.sleep(2.5)
        w_active = read_vps_wire(rr)
        d_active = delta_wire(w_pre, w_active)
        # Identify active transport carrying most bytes right now
        candidates = []
        for m in modes:
            b_m = d_active.get(f'{m}-up', {}).get('bytes', 0) + d_active.get(f'{m}-down', {}).get('bytes', 0)
            candidates.append((b_m, m))
        candidates.sort(reverse=True)
        cut_mode = candidates[0][1]
        print(f'[field-failover] cutting active path={cut_mode} (pre_bytes={candidates}) for 6s...', flush=True)

        port = 4433 if cut_mode == 'udp' else 443
        proto = 'tcp' if cut_mode == 'tls' else 'udp'
        # Cut BOTH directions of the active transport cleanly on client lab filter
        nft_rule = f'''table ip field_cut {{
 chain out {{ type filter hook output priority -50; policy accept;
  ip daddr {VPS_IP} {proto} dport {port} counter drop
 }}
 chain inp {{ type filter hook input priority -50; policy accept;
  ip saddr {VPS_IP} {proto} sport {port} counter drop
 }}
}}
'''
        rr.lab("nft -f - <<'NFT'\n" + nft_rule + "\nNFT\n")
        cut_ns = time.monotonic_ns()
        w_before_cut = read_vps_wire(rr)
        cs_pre_cut = json.loads(rr.lab('cat /tmp/perekat-field-client/client.stats'))
        ss_pre_cut = json.loads(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats'))
        udp_cut = {}
        def _udp():
            udp_cut['res'] = run_lab_udp_probe(rr, 5.5)
        ut = threading.Thread(target=_udp)
        ut.start()
        time.sleep(3.5)
        cs_during_cut = json.loads(rr.lab('cat /tmp/perekat-field-client/client.stats'))
        ss_during_cut = json.loads(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats'))
        time.sleep(2.5)
        ut.join(timeout=10.0)
        w_after_cut = read_vps_wire(rr)
        rr.lab('nft delete table ip field_cut 2>/dev/null || true')
        restore_ns = time.monotonic_ns()

        cli_out, cli_err = cli_proc.communicate(timeout=20.0)
        orig_out, orig_err = orig_proc.communicate(timeout=20.0)
        w_after_restore = read_vps_wire(rr)
        cs_post = json.loads(rr.lab('cat /tmp/perekat-field-client/client.stats'))
        ss_post = json.loads(rr.vps('cat /tmp/perekat-field-m3/run-cfg/server.stats'))
        if cli_proc.returncode != 0 or orig_proc.returncode != 0:
            raise RuntimeError(f'Failover script failed: cli={cli_err} orig={orig_err}')
        c_res = json.loads(cli_out)
        o_res = json.loads(orig_out)
        sha_ok = (c_res['rx_sha'] == o_res['tx_sha']) and (o_res['rx_sha'] == c_res['tx_sha'])
        return {
            'cut_mode': cut_mode,
            'sha_verified': sha_ok,
            'upload_bytes': c_res['tx_bytes'],
            'download_bytes': c_res['rx_bytes'],
            'rx_chunks': len(c_res['reads']),
            'max_rx_gap_ms': c_res['max_rx_gap_ms'],
            'udp_during_cut': udp_cut.get('res'),
            'pre_cut_wire': d_active,
            'cut_wire': delta_wire(w_before_cut, w_after_cut),
            'post_restore_wire': delta_wire(w_after_cut, w_after_restore),
            'stats': {
                'pre_cut': {'client': cs_pre_cut, 'server': ss_pre_cut},
                'during_cut': {'client': cs_during_cut, 'server': ss_during_cut},
                'post_restore': {'client': cs_post, 'server': ss_post},
            },
        }
    finally:
        rr.lab('nft delete table ip field_cut 2>/dev/null || true', check=False)
        stop_origin_udp_echo(rr)
        stop_perekat_pair(rr)


def run_internet_egress_test(rr: RemoteRunner, pki: dict, eth0_ip: str, modes: tuple[str, ...]):
    print(f'[field-internet] checking real internet egress via {VPS_IP} (modes={modes})...', flush=True)
    # Also run a baseline 25 MB Cloudflare fetch directly from client VM root netns
    direct_ip = rr.lab('curl -4 -sS --max-time 6 https://api.ipify.org').strip()
    direct_cf = json.loads(rr.lab('curl -4 -sS -o /dev/null --max-time 20 -w \'{"bytes":%{size_download},"speed_bps":%{speed_download},"time_total":%{time_total}}\' "https://speed.cloudflare.com/__down?bytes=25000000"').strip())

    write_perekat_configs(rr, pki, eth0_ip, modes, split_tcp=True, egress_internet=True)
    res = start_perekat_pair_retry(rr, wait_all_paths=True, timeout=25.0)
    if len(res) == 4:
        stop_perekat_pair(rr)
        raise RuntimeError(f'internet config failed: {res[2][-400:]} | {res[3][-400:]}')
    try:
        # Temporarily set netns DNS to 1.1.1.1 so domain lookup goes through TUN too
        rr.lab(f'''set -euo pipefail
mkdir -p /etc/netns/{LAB_LAN_NS}
printf 'nameserver 1.1.1.1\n' > /etc/netns/{LAB_LAN_NS}/resolv.conf
''')
        vpn_ip = rr.lab(f'ip netns exec {LAB_LAN_NS} curl -4 -sS --max-time 10 https://api.ipify.org').strip()
        w0 = read_vps_wire(rr)
        vpn_cf = json.loads(rr.lab(f'ip netns exec {LAB_LAN_NS} curl -4 -sS -o /dev/null --max-time 30 -w \'{{"bytes":%{{size_download}},"speed_bps":%{{speed_download}},"time_total":%{{time_total}}}}\' "https://speed.cloudflare.com/__down?bytes=25000000"', timeout=35).strip())
        w1 = read_vps_wire(rr)
        return {
            'direct_ip': direct_ip,
            'direct_cf_25mb': {**direct_cf, 'mbps': round(direct_cf['speed_bps'] * 8 / 1e6, 2)},
            'perekat_exit_ip': vpn_ip,
            'exit_ip_verified': (vpn_ip == VPS_IP),
            'perekat_cf_25mb': {**vpn_cf, 'mbps': round(vpn_cf['speed_bps'] * 8 / 1e6, 2)},
            'wire_delta': delta_wire(w0, w1),
        }
    finally:
        rr.lab(f'rm -rf /etc/netns/{LAB_LAN_NS}', check=False)
        stop_perekat_pair(rr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('output', type=Path)
    ap.add_argument('--seconds', type=float, default=10.0)
    ap.add_argument('--resume', action='store_true')
    args = ap.parse_args()

    existing = None
    if args.resume and args.output.exists():
        existing = json.loads(args.output.read_text())

    mux_sock = Path(f'/tmp/perekat-field-ssh-{os.getpid()}.sock')
    with tempfile.TemporaryDirectory(prefix='perekat-field-') as td:
        work = Path(td)
        rr = RemoteRunner(mux_sock)
        rr.open_master()
        try:
            eth0_ip = setup_field_endpoints(rr)
            pki = generate_pki(work)

            if existing and existing.get('preflight') and existing.get('live_modes'):
                preflight = existing['preflight']
                live_modes = tuple(
                    m for m, info in preflight.get('transports', {}).items()
                    if info.get('ready') and (info.get('df_mtu') or 0) > 0
                )
                report = existing
                report.setdefault('suites', {})
                if (
                    'perekat_l3' in report['suites']
                    and 'perekat_l3_tripath' not in report['suites']
                    and existing.get('live_modes') != list(live_modes)
                ):
                    report['suites']['perekat_l3_tripath'] = report['suites'].pop('perekat_l3')
                report['live_modes'] = list(live_modes)
                args.output.write_text(json.dumps(report, indent=2) + '\n')
                print(f'[resume] reusing preflight (live_modes={live_modes}); completed suites={list(report["suites"])}', flush=True)
            else:
                preflight, live_modes = phase_preflight(rr, pki, eth0_ip)
                report = {
                    'home_egress_ip': HOME_EGRESS_IP,
                    'vps_ip': VPS_IP,
                    'client_arch': 'aarch64',
                    'server_arch': 'x86_64',
                    'client_sha256': hashlib.sha256(CLIENT_BIN.read_bytes()).hexdigest(),
                    'server_sha256': rr.vps(f'sha256sum {VPS_PEREKAT_BIN}').split()[0],
                    'live_modes': list(live_modes),
                    'preflight': preflight,
                    'suites': {},
                }
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            if len(live_modes) < 1:
                raise RuntimeError('No working transport over real WAN!')

            # 1. Perekat M3 L3
            if 'perekat_l3' not in report['suites']:
                report['suites']['perekat_l3'] = run_perekat_bench_suite(
                    rr, pki, eth0_ip, live_modes, split_tcp=False, label='perekat-m3-l3', seconds=args.seconds
                )
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            # 2. Perekat M3 Split-TCP multipath
            if 'perekat_split_multi' not in report['suites']:
                report['suites']['perekat_split_multi'] = run_perekat_bench_suite(
                    rr, pki, eth0_ip, live_modes, split_tcp=True, label='perekat-m3-split-multi', seconds=args.seconds
                )
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            # 3. Perekat M3 Split-TCP QUIC-only (if quic is live)
            if 'quic' in live_modes and 'perekat_split_quic' not in report['suites']:
                report['suites']['perekat_split_quic'] = run_perekat_bench_suite(
                    rr, pki, eth0_ip, ('quic',), split_tcp=True, label='perekat-m3-split-quic', seconds=args.seconds
                )
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            # 4. Xray Hysteria2 (UDP/443)
            if 'quic' in live_modes and 'xray_hy2' not in report['suites']:
                report['suites']['xray_hy2'] = run_xray_hy2_bench(rr, pki, eth0_ip, seconds=args.seconds)
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            # 5. Live single-TCP failover
            if len(live_modes) >= 2 and 'failover' not in report['suites']:
                report['suites']['failover'] = run_failover_test(rr, pki, eth0_ip, live_modes)
                args.output.write_text(json.dumps(report, indent=2) + '\n')

            # 6. Public Internet egress verification + 25MB Cloudflare comparison
            if 'internet_egress' not in report['suites']:
                report['suites']['internet_egress'] = run_internet_egress_test(rr, pki, eth0_ip, live_modes)
                args.output.write_text(json.dumps(report, indent=2) + '\n')
            print(f'Wrote {args.output}', flush=True)
        finally:
            teardown_field_endpoints(rr)
            rr.close_master()


if __name__ == '__main__':
    main()
