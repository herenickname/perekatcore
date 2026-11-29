# Linux gateway

The client selects IPv4 traffic by its incoming LAN interface and source prefix. Its policy rule looks up a separate routing table containing a low-metric default through the owned TUN and a higher-metric blackhole. Selected packets that would leave on another interface are dropped. Source NAT presents the client's stable tunnel VIP to the peer.

The server forwards authenticated inner IPv4 traffic from the dedicated TUN only toward its configured egress interface. It translates the peer VIP to the configured, locally assigned egress address. Reverse conntrack translation restores the peer VIP for replies. Forwarding a reply for that VIP from the egress interface to any other interface is blocked if the TUN or its /32 disappears. Locally terminated services on the peer VIP remain available. Ordinary end-host mode is selected by omitting gateway configuration from the daemon.

## Configuration

The daemon receives an optional tagged gateway object. For the client:

```json
{
  "mode": "client",
  "lan_interface": "lan0",
  "source_cidr": "192.168.66.0/24",
  "table_id": 48060,
  "rule_priority": 18060
}
```

For the server:

```json
{
  "mode": "server",
  "egress_interface": "svc0",
  "egress_source_ip": "192.0.3.1"
}
```

Use `Gateway::apply_on_link(&config, tun_name, tun_ifindex, local_vip, peer_vip)` after the owning daemon has created its TUN. Call `close()` before releasing the TUN if the caller needs to observe a teardown error. The controller also attempts cleanup in Drop.

The Linux control plane uses iproute2 and nftables. It checks that IPv4 forwarding is already enabled in the calling network namespace. It leaves the main default route and system forwarding settings untouched. The host's other forwarding and filtering chains continue to run, and their existing policies apply.

## Ownership and restart

The routing table and rule priority must initially be available. The module checks for other rules referring to that table. Its routes carry an owner protocol and a randomized metric; its nft table uses a random owner token, per-object comments, recorded handles and expressions. A root-only lease under `/run/perekat-gateway` is scoped to the network namespace and TUN name. A file lock prevents concurrent instances from managing the same object. Normal teardown removes the exact verified resources. If another controller has modified the table or routes, cleanup reports the conflict and preserves them.

After a process crash the surviving client policy table keeps its blackhole when the transient TUN is unregistered. A new owner with the same configuration verifies its lease and can rebind to a fresh TUN ifindex. The nft transition then uses one atomic transaction. Existing namespace-wide routes or rules are never flushed. The kernel and userspace commands cannot provide a compare-and-swap against a competing privileged controller deliberately changing the same resources between validation and mutation.

## Acceptance

The isolated Linux test exercises route selection, conflicting nft/route/rule ownership, shutdown, process crash and TUN replacement. It also sends a return packet through a deliberately configured alternate default after TUN removal and checks two independent forward-hook counters.

```sh
cargo test --release -p perekat-gateway --target aarch64-unknown-linux-gnu --test ownership --no-run
```

Run the printed test ELF under the supplied `tests/linux-cell.sh` launcher in a Linux VM. The launcher allocates private mount, PID and network namespaces. The historical five-namespace benchmark additionally verifies both authenticated daemons, the LAN policy route, both conntrack translations, TCP count/SHA, UDP datagram boundaries, the source actually observed by the external service and cleanup.
