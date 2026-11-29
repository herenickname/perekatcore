#!/bin/bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <output-json> [extra compare_cores.py args...]" >&2
    exit 2
fi
OUT="$1"
shift 1
LAB_VM="${PEREKAT_LAB_VM:-perekat-lab}"
exec orb -m "$LAB_VM" sudo -n unshare --net --mount --propagation private bash -ec '
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    install -d /run/netns /run/lock
    exec flock -w 300 /run/lock/perekat-honest-bench.lock python3 -B "$@"
' -- "$HERE/compare_cores.py" "$OUT" "$@"
