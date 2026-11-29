#!/bin/sh
set -eu
test "$(id -u)" = 0
RTGW_PARENT_NET=$(stat -Lc %i /proc/self/ns/net)
export RTGW_PARENT_NET
exec unshare --mount --propagation private --net --pid --fork --kill-child --mount-proc sh -eu -c '
    test "$$" = 1
    mount -t tmpfs -o mode=0755,size=4m tmpfs /run
    mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
    ip link set lo up
    exec "$1" --ignored --exact real_gateway_ownership_restart_and_collision --nocapture
' cell "$1"
