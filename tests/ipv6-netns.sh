#!/bin/bash
set -euo pipefail
bin=${1:?pass absolute path to perekatd}
exec sudo -n unshare --net --mount --propagation private bash -ec '
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/lock /run/ipv6
cd /run/ipv6
bin=$1
ns() { ip netns exec "$@"; }
cleanup() {
  for n in lan c s web; do
    ip netns pids "$n" | xargs -r kill || :
    ip netns del "$n" || :
  done
}
trap cleanup EXIT
for n in lan c s web; do
  ip netns add "$n"
  ip -n "$n" link set lo up
done
pair() {
  ip link add "$1" netns "$2" type veth peer name "$3" netns "$4"
  ip -n "$2" link set "$1" up
  ip -n "$4" link set "$3" up
}
pair host lan lan0 c
pair wan c wan s
pair out s eth0 web
address() {
  ip -n "$1" addr add "$3" dev "$2"
  ip -n "$1" -6 addr add "$4" dev "$2" nodad
}
address lan host 192.168.10.2/24 fd10::2/64
address c lan0 192.168.10.1/24 fd10::1/64
address c wan 192.0.2.1/24 fd20::1/64
address s wan 192.0.2.2/24 fd20::2/64
address s out 203.0.113.1/24 2001:db8:3::1/64
address web eth0 203.0.113.2/24 2001:db8:3::2/64
ip -n lan route add default via 192.168.10.1
ip -n lan -6 route add default via fd10::1
ip -n c route add default via 192.0.2.2
ip -n c -6 route add default via fd20::2
for n in c s; do
  ns "$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
done
ns c nft -f - <<RULES
table inet audit {
 chain post {
 type filter hook postrouting priority 200; policy accept;
 oifname "wan" ip6 daddr 2001:db8:3::2 counter
 oifname "wan" ip daddr 203.0.113.2 counter
 }
}
RULES
ck=$("$bin" keygen --out /run/ipv6/c.key)
sk=$("$bin" keygen --out /run/ipv6/s.key)
cat > c.json <<JSON
{"role":"client","private_key_file":"/run/ipv6/c.key","peer_public_key":"$sk",
"tun":{"name":"pk0","local":"10.77.0.1","peer":"10.77.0.2","ipv6":{"local":"fd77::1","peer":"fd77::2","lan":"fd10::/64"}},
"floor_outer_mtu":1400,"paths":[{"name":"lab","local":"192.0.2.1:5001","peer":"192.0.2.2:5002"}],
"routing":{},"dns":{"listen":"192.168.10.1:5353","upstream":"203.0.113.2:5353","trusted_clients":["192.168.10.0/24"]},
"gateway":{"mode":"client","lan_interface":"lan0","source_cidr":"192.168.10.0/24","table_id":48060,"rule_priority":18060}}
JSON
cat > s.json <<JSON
{"role":"server","private_key_file":"/run/ipv6/s.key","peer_public_key":"$ck",
"tun":{"name":"pk0","local":"10.77.0.2","peer":"10.77.0.1","ipv6":{"local":"fd77::2","peer":"fd77::1","lan":"fd10::/64","egress":"2001:db8:3::1"}},
"floor_outer_mtu":1400,"paths":[{"name":"lab","local":"192.0.2.2:5002"}],
"gateway":{"mode":"server","egress_interface":"out","egress_source_ip":"203.0.113.1"}}
JSON
ip netns exec s "$bin" run --config /run/ipv6/s.json &
server=$!
start() {
  ip netns exec c "$bin" run --config /run/ipv6/c.json &
  client=$!
  sleep 1
  kill -0 "$client" "$server"
  ns lan ping -c 1 -W 2 203.0.113.2
  ns lan ping -6 -c 1 -W 2 -s 1232 2001:db8:3::2
}
start
ns web python3 - <<PY &
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("203.0.113.2",5353))
s.settimeout(8)
q,a=s.recvfrom(1024)
assert q[-4:]==bytes.fromhex("001c0001")
s.sendto(q[:2]+bytes.fromhex("81800001000100000000")+q[12:]+bytes.fromhex("c00c001c00010000001e0010")+socket.inet_pton(10,"2001:db8:3::2"),a)
PY
resolver=$!
sleep 0.2
ns lan python3 - <<PY
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(4)
s.sendto(bytes.fromhex("123401000001000000000000036c616200001c0001"),("192.168.10.1",5353))
assert s.recv(1024).endswith(socket.inet_pton(10,"2001:db8:3::2"))
PY
wait "$resolver"
ns lan ping -6 -M do -s 1400 -c 1 -W 1 2001:db8:3::2 2>&1 | grep -i "packet too big"
ns web python3 - <<PY &
import socket
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as udp, socket.socket(socket.AF_INET6) as tcp:
    for sock in (udp,tcp):
        sock.settimeout(8)
        sock.bind(("2001:db8:3::2",8000))
    tcp.listen()
    data,addr=udp.recvfrom(1024)
    assert addr[0]=="2001:db8:3::1"
    udp.sendto(data,addr)
    conn,addr=tcp.accept()
    assert addr[0]=="2001:db8:3::1"
    conn.settimeout(8)
    with conn:
        while chunk:=conn.recv(4096):
            conn.sendall(chunk)
PY
echo_server=$!
sleep 0.2
ns lan python3 - <<PY
import socket
addr=("2001:db8:3::2",8000)
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as udp:
    udp.settimeout(4)
    udp.sendto(b"test",addr)
    assert udp.recv(1024)==b"test"
with socket.create_connection(addr,timeout=8) as tcp:
    data=bytes(range(256))*128
    tcp.sendall(data)
    tcp.shutdown(socket.SHUT_WR)
    assert tcp.makefile("rb").read()==data
PY
wait "$echo_server"
# A different source prefix must not fall through to the native default.
ip -n lan -6 addr add fd11::2/128 dev host nodad
if ns lan ping -6 -I fd11::2 -c 1 -W 1 2001:db8:3::2; then exit 1; fi
ip -n lan -6 addr del fd11::2/128 dev host
kill -KILL "$client"
wait "$client" || :
for target in 203.0.113.2 2001:db8:3::2; do
  if ns lan ping -c 1 -W 1 "$target"; then exit 1; fi
done
test "$(ns c nft list table inet audit | grep -c "counter packets 0 bytes 0")" = 2
start
kill -TERM "$client"
wait "$client"
# A legacy client still exchanges IPv4 with the dual-stack server.
python3 - <<PY
import json
with open("c.json") as f:
    c=json.load(f)
del c["tun"]["ipv6"]
with open("legacy.json","w") as f:
    json.dump(c,f)
PY
ip netns exec c "$bin" run --config /run/ipv6/legacy.json &
client=$!
sleep 1
kill -0 "$client"
ns lan ping -c 1 -W 2 203.0.113.2
if ns lan ping -6 -c 1 -W 1 2001:db8:3::2; then exit 1; fi
test "$(ns c nft list table inet audit | grep -c "counter packets 0 bytes 0")" = 2
kill -TERM "$client" "$server"
wait "$client"
wait "$server"
for n in c s; do
  if ip -n "$n" link show pk0 2>/dev/null; then exit 1; fi
  if ns "$n" nft list tables | grep -v audit; then exit 1; fi
  for family in -4 -6; do
    if ip -n "$n" "$family" rule | grep 48060; then exit 1; fi
    if ip -n "$n" "$family" route show table all | grep 48060; then exit 1; fi
  done
done
' -- "$bin"
