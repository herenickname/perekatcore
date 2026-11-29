#!/bin/bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <arm64-binary> <output-json> [extra honest_bench.py args...]" >&2
    exit 2
fi
BIN="$1"
OUT="$2"
shift 2
LAB_VM="${PEREKAT_LAB_VM:-perekat-lab}"
exec orb -m "$LAB_VM" sudo -n unshare --net --mount --propagation private bash -ec '
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    install -d /run/netns /run/lock
    exec flock -w 300 /run/lock/perekat-honest-bench.lock python3 -B "$@"
' -- "$HERE/honest_bench.py" "$BIN" "$OUT" "$@"
