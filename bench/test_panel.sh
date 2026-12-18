#!/bin/bash
# Pass the compiled perekatd unit test executable. No network outside this namespace.
set -eu
parent=$(stat -Lc %i /proc/self/ns/net)
exec sudo -n unshare --net --mount --propagation private bash -ec '
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/lock /run/panel
export TMPDIR=/run/panel PANEL_PARENT_NET="$1"
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
for side in client wan; do
    ip netns add "$side"
    if [ "$side" = client ]; then dev=lan0; prefix=192.168.66; else dev=wan0; prefix=192.0.2; fi
    ip link add "$dev" type veth peer name eth0 netns "$side"
    ip addr add "$prefix.1/24" dev "$dev"
    ip link set "$dev" up
    ip -n "$side" addr add "$prefix.2/24" dev eth0
    ip -n "$side" link set eth0 up
    ip -n "$side" route add default via "$prefix.1"
done
ip tuntap add dev pktest mode tun
ip addr add 198.18.66.1/32 peer 198.18.66.2/32 dev pktest
ip link set pktest up
# Echo one ICMP request through the real TUN. The IP checksum survives
# swapping addresses. Recompute the ICMP checksum after changing its type.
python3 -B - "$2" <<"PYTHON"
import fcntl, select, struct, subprocess, sys
with open("/dev/net/tun", "r+b", buffering=0) as tun:
    fcntl.ioctl(tun, 0x400454ca, struct.pack("16sH", b"pktest", 0x1001))
    proc = subprocess.Popen([sys.argv[1], "--ignored", "--exact",
                             "dashboard::panel_tests::real_lan_meters", "--nocapture"])
    while proc.poll() is None and select.select([tun], [], [], 3)[0]:
        p = bytearray(tun.read(2048))
        if p[0] != 0x45 or p[9] != 1 or p[20] != 8:
            continue
        p[12:16], p[16:20] = p[16:20], p[12:16]
        p[20] = p[22] = p[23] = 0
        total = sum(v for v, in struct.iter_unpack("!H", p[20:]))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        p[22:24] = struct.pack("!H", total ^ 65535)
        tun.write(p)
        break
    sys.exit(proc.wait(timeout=10))
PYTHON
' panel "$parent" "$1"
