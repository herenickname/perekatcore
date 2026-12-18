"""Run only in the isolated lab namespace described in docs/perekat/qos.md."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import honest_bench as lab


def trial(binary, split, enabled):
    created, jobs = [], []
    with tempfile.TemporaryDirectory(prefix='qos-') as tmp, tempfile.TemporaryFile() as log:
        try:
            lab.setup_topology(created, 20, 20)
            configs = lab.build_configs(binary, Path(tmp), 'udp', split_tcp=split)
            for path in configs.values():
                cfg = json.loads(path.read_text())
                cfg['traffic']['realtime_udp_ports'] = [lab.ECHO_PORT]
                if enabled:
                    cfg['traffic']['qos'] = {}
                path.write_text(json.dumps(cfg))
            jobs.extend(lab.start_workers(binary, configs, log).values())
            jobs.append(lab.start_udp_echo_server(log))
            jobs.append(subprocess.Popen(lab.ns(lab.ORIGIN, 'iperf3', '-s', '-4'),
                                         stdout=log, stderr=log))
            time.sleep(.3)
            before = lab.wire_counters()
            with ThreadPoolExecutor(2) as pool:
                tcp = pool.submit(lab.run, *lab.ns(lab.LAN, 'iperf3', '-4', '-c', lab.ORIGIN_IP,
                                                   '--bidir', '-t', '12', '-J'), timeout=35)
                time.sleep(1)
                udp = pool.submit(lab.run_udp_probe, 10)
                for rate in (6, 20):
                    time.sleep(3.5)
                    for dev in ('priv0', 'pub0'):
                        lab.run(*lab.ns(lab.ISP, 'tc', 'qdisc', 'change', 'dev', dev, 'root',
                                        'netem', 'limit', '8000', 'delay', '10ms', 'rate', f'{rate}mbit'))
                result = json.loads(tcp.result().stdout)
                probe = udp.result()
            delta = lab.delta_wire(before, lab.wire_counters())
            if any(delta[key]['packets'] for key in ('clear-up', 'clear-down')):
                raise RuntimeError('cleartext leak')
            paths = [json.loads((Path(tmp) / f'{role}.stats').read_text())['paths'][0]
                     for role in ('client', 'server')]
            if split and not all(p['split_tx_bytes'] for p in paths):
                raise RuntimeError('Split inactive')
            if enabled and not all(p['qos']['base_us'] for p in paths):
                raise RuntimeError('missing RTT')
            rates = [round(result['end'][key]['bits_per_second'] / 1e6, 2)
                     for key in ('sum_received', 'sum_received_bidir_reverse')]
            print(json.dumps(dict(split=split, enabled=enabled, up_down_mbps=rates,
                                  udp=probe, qos=[p['qos'] for p in paths])), flush=True)
        finally:
            for proc in reversed(jobs):
                lab.stop_proc(proc)
            lab.teardown_topology(created)


if __name__ == '__main__':
    for split in (False, True):
        for enabled in (False, True):
            trial(Path(sys.argv[1]).resolve(), split, enabled)
