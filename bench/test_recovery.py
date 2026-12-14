#!/usr/bin/env python3
"""Reproduce the recovery suite in an empty private lab and emit one JSON report.

Use the isolated shell from test_managed.py. Each case creates and tears down
its own topology. Keep failed measurements and return nonzero on any failure.
"""

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

from test_syn_hedge import require_private_lab


def pressure_cases():
    for streams in ("6", "12"):
        for direction in ("upload", "download", "mixed"):
            yield "stream_pressure", ["--direction", direction, "--streams", streams]


def outage_cases():
    for direction in ("upload", "download"):
        side = ["--direction", direction]
        # Cross the recovery threshold with the OPEN still missing at the server.
        yield "window", [*side, "--open-cut-ms", "5000"]
        for transport in ("all", "tls", "quic"):
            for cut in ("5000", "10000"):
                yield "outage", [*side, "--transport", transport, "--cut-ms", cut]
        for transport in ("tls", "quic", "gre"):
            yield "outage", [*side, "--restore", transport, "--rtt-ms", "100"]
        for loss in ("fin", "ack"):
            yield "half_close", [*side, "--loss", loss]


def cases(full):
    for direction in ("upload", "download"):
        side = ["--direction", direction]
        yield "window", [*side, "--open-cut-ms", "1400"]
        yield "tls_stall", [*side, "--record-mtu", "9216", "--block-kib", "64", "--seconds", "5"]
        yield "path_stall", [*side, "--primary", "gre", "--rtt-ms", "100", "--block-kib", "256", "--both"]
        if full:
            for cut in ("1300", "2700"):
                yield "window", [*side, "--cut-ms", cut]
            yield "tls_stall", [*side, "--no-cut", "--record-mtu", "4096", "--block-kib", "64", "--seconds", "2"]
            yield "tls_stall", [*side, "--rtt-ms", "100"]
            for name in ("quic", "tls"):
                yield "path_stall", [*side, "--primary", name, "--rtt-ms", "100"]
    if full:
        yield from pressure_cases()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--full", action="store_true", help="include long loss, clean controls, other carriers and concurrent streams")
    group.add_argument("--pressure-only", action="store_true", help="only run the six concurrent-stream scenarios")
    group.add_argument("--outage-only", action="store_true", help="lost OPEN, full WAN loss, partial recovery and final FIN/ACK loss")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    require_private_lab()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    results = []
    for _ in range(args.repeat):
        scenarios = outage_cases() if args.outage_only else pressure_cases() if args.pressure_only else cases(args.full)
        for name, options in scenarios:
            if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
                raise RuntimeError("binary changed during the suite")
            script = Path(__file__).with_name(f"test_{name}.py")
            print(script.name, *options, file=sys.stderr, flush=True)
            run = subprocess.run([sys.executable, "-B", script, binary, *options],
                                 stdout=subprocess.PIPE, text=True)
            if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
                raise RuntimeError(f"binary changed while running {script.name}")
            row = dict(test=name, args=options, passed=run.returncode == 0)
            if run.stdout.strip():
                measurement = json.loads(run.stdout)
                for key in ("sockets", "victim_port", "bytes_by_port"):
                    measurement.pop(key, None)
                row.update(measurement)
                metric = next((k for k in ("max_echo_ms", "resumed_ms", "eof_after_restore_ms",
                                            "closed_observed_ms", "max_gap_ms") if row.get(k) is not None), None)
                if metric:
                    print(f"  {metric} {row[metric]:.1f} ms", file=sys.stderr)
            else:
                row["passed"] = False
            results.append(row)
    passed = sum(row["passed"] for row in results)
    print(json.dumps(dict(architecture=platform.machine(), binary_sha256=digest, limit_ms=700,
                          passed=passed, total=len(results), trials=results), indent=2))
    return int(passed != len(results))


if __name__ == "__main__":
    sys.exit(main())
