# Perekat Core (`perekatd`)

**[English](README.md) · [Русский](README.ru.md)**

High-performance multipath encrypted VPN and Split-TCP gateway written in Rust for Linux (`aarch64` & `x86_64`). Engineered for mixed unmarked IP traffic—online gaming, real-time VoIP/RTC, streaming, and high-bandwidth transfers—over lossy, throttled, or DPI-filtered WAN links.

---

## Optional Linux features

Existing IPv4 configurations need no new fields. See the [combined examples](docs/perekat/combine.md) and [verification procedure](docs/perekat/verification.md) in Russian.

- Use [LAN device policies](docs/perekat/devices.md) and inspect decisions with `perekatd explain example.org --client 192.168.10.2 --config FILE --json`. Replace the configuration atomically and run `perekatd reload --config FILE` for [supported policy changes](docs/perekat/routing.md). Changing keys, endpoints or listeners requires a restart.
- [Dual WAN](docs/perekat/wan.md) requires UDP over IPv4. Configure [pacing and destination MTU](docs/perekat/transport.md) on senders and [adaptive TLS pools](docs/perekat/tls.md) on clients.
- For dual stack, add `--ipv6-lan fd10::/64 --ipv6-client fd77::1 --ipv6-server fd77::2 --ipv6-egress 2001:db8:3::1` to `init` with your own addresses. IPv6 uses the tunnel. Both IP families switch together on [VPS failover](docs/perekat/network.md). Applications may need to reconnect.
- Keep the [dashboard and metrics](docs/perekat/panel.md) on loopback. [Gateway repair](docs/perekat/repair.md) monitors the running gateway. SIGTERM removes its rules. Use an independent firewall to prevent WAN fallback during planned downtime.

## Key Capabilities

- **True Heterogeneous Multipath (4 Carrier Transports)**
  - **`quic` (`UDP/443`):** Primary datagram carrier over QUIC v1 + RFC 9221 `DATAGRAM` (`ALPN h3`, `BBR`/`CUBIC`, mutual TLS 1.3 with ECDSA P-256 + leaf pinning, single-crypto zero double-encryption overhead).
  - **`tls` (`TCP/443`):** Pre-warmed persistent mTLS 1.3 connection pool (`connections: 1..=4`, `ALPN h2` / `http/1.1`) backed by an in-process lock-free `RingBridge` (`EventFd`). Eliminates TCP/TLS handshake latency on the first packet (`0` extra RTT) and shards flows by hash across pooled streams to prevent Head-of-Line blocking.
  - **`gre` (`IP proto 47`):** Low-overhead sealed native GRE datagram path (dedicated 32-byte key + Noise AEAD) for direct routable links without NAT.
  - **`udp`:** Direct Noise-encrypted UDP datagram path with Linux `recvmmsg` / `sendmmsg` batching.

- **Built-in Userspace Split-TCP (`split_tcp`)**
  - Transparently intercepts forwarded TCP (`perekat_split_tcp` nftables redirect) on the client gateway, multiplexes stream frames across all healthy carriers using userspace **BBR-lite + SACK** (`TCP_NOTSENT_LOWAT` backpressure), and reconstructs outbound connections at the server gateway.
  - **Hitless Mid-Stream Failover:** Long-lived TCP downloads, uploads, SSH sessions, and streams survive total primary carrier blackouts (e.g., `UDP/443` or `GRE` cut mid-flight) by seamlessly shifting frames onto surviving paths (`tls443`) without resetting sockets.
  - Eliminates TCP-over-TCP congestion collapse when falling back onto `TCP/443`.

- **Real-Time Latency Protection & Loss Recovery**
  - **Fair Queueing (`fq`) & Priority Scheduling:** Isolates unmarked interactive/gaming UDP flows and DSCP/port-classified real-time traffic (`realtime_udp_ports`, `realtime_dscp`, `outer_realtime_dscp`) from bulk saturation downloads.
  - **Adaptive FEC & Selective ARQ:** Budget-gated Forward Error Correction (`fec`, `fec_gate`, `fec_budget`) and fast selective retransmission (`arq`, `probe_repair`) mask random WAN packet loss without wasting bandwidth on clean links.
  - **Wire & Kernel Efficiency:** Compact framing (`compact`), IPv6 edge support (`edge6`), and TUN `GSO`/`GRO` offloads (`tun_gso`, `tun_gro`).

- **Cryptography & Zero-Downtime Rekey (`secure-link`)**
  - `Noise_KK_25519_AESGCM_SHA256` with pinned static X25519 keys, fresh ephemeral DH per handshake, 1024-packet sliding anti-replay window, strict `0600` / `O_NOFOLLOW` key loading, and `Zeroizing` key material in memory.
  - **Hitless Live Rekey:** Automatic background key rotation (`rekey_seconds` plus soft/hard packet and byte budgets) across all active carriers with zero packet drops.

- **Fail-Closed Killswitch & Automatic Self-Healing (`gateway`, `path-policy`)**
  - Client policy routing (`ip rule` + dedicated routing table with `blackhole` fallback) and atomic `pkgw_*` nftables forward guards guarantee **zero cleartext WAN leaks** if all carriers fail or the daemon stops.
  - Continuous DF-PMTU discovery and Noise health probes (`fast_health`, `multipath_health`) detect blackholes/DPI blocks in sub-second time and automatically restore carriers within ~1–2 seconds upon link recovery.
  - Namespace-scoped root-only lease locks (`/run/perekat-gateway`) ensure clean crash recovery and conflict-free teardown.

- **Local DNS Forwarder & Live Telemetry**
  - Optional bounded UDP/TCP DNS forwarder (`crates/dns`) with `SO_BINDTODEVICE`, randomized upstream TXIDs, and automatic UDP truncation (`TC`) -> TCP retry.
  - Atomic JSON telemetry export (`stats_file`) reporting per-path RTT, PMTU, ALPN, loss/rekey counters, active bulk/realtime path selection, and Split-TCP stream metrics.

---

## Architecture

```mermaid
flowchart LR
    LAN["LAN Clients<br/>(TCP / UDP / Gaming / VoIP)"] --> CGW["Client Gateway (perekatd)<br/>Policy Route + Fail-Closed Guard"]
    CGW --> STCP_C["Split-TCP + FQ + FEC/ARQ<br/>Noise_KK Session"]
    STCP_C -->|UDP/443 h3 BBR| QUIC["QUIC v1 DATAGRAM"]
    STCP_C -->|TCP/443 h2 Pool 1..4| TLS["Warm mTLS 1.3 Pool"]
    STCP_C -->|IP Proto 47| GRE["Sealed Native GRE"]
    STCP_C -->|UDP Batch| UDP["Noise UDP"]
    QUIC & TLS & GRE & UDP --> STCP_S["Server Gateway (perekatd)<br/>Reorder + SACK + Egress NAT"]
    STCP_S --> WAN["Public Internet"]
```

### Repository Structure

| Path | Description |
| --- | --- |
| `src/` | Core `perekatd` daemon (`runtime`, `split_tcp`, `split_tcp_nft`, `quic_path`, `tls_path`, `stream_cc`, `stream_wire`, `fq`, `fec`, `arq`, `scheduler`, `config`) |
| `crates/secure-link` | `Noise_KK_25519_AESGCM_SHA256` handshake, AEAD session, anti-replay window, and hitless live rekey |
| `crates/linux-io` | Linux TUN (`GSO`/`GRO`), lock-free `RingBridge` (`EventFd`), batched UDP (`recvmmsg`/`sendmmsg`), and sealed GRE |
| `crates/path-policy` | Live DF-PMTU probing, RTT/loss tracking, fast roaming, and multipath selection |
| `crates/tls-carrier` | Pooled mTLS 1.3 over TCP/443 carrier (`1..=4` persistent connections, `h2`/`http/1.1`, flow-hashed `RingBridge`) |
| `crates/peer-quic` | QUIC v1 + RFC 9221 `DATAGRAM` carrier (`h3`, `BBR`/`CUBIC`, mutual TLS 1.3) |
| `crates/gateway` | Fail-closed Linux policy routing, `pkgw_*` nftables guards, SNAT/masquerade, and lease ownership |
| `crates/dns` | Bounded local UDP/TCP DNS forwarder with TC fallback and interface binding |
| `deploy/` | Ready-to-use anonymized `client.json` / `server.json` templates and hardened `systemd` units |
| `bench/` | Isolated 5-netns lab harness, WAN field benchmark suite, JSON datasets, and interactive HTML charts |

---

## Benchmarks

All benchmarks enforce strict isolation (`clear-up == 0`, `clear-down == 0`, WAN veth offloads disabled) with concurrent unmarked **20 Hz UDP** probes running alongside bulk TCP streams.

### 1. Isolated 5-Namespace Lab (`40 ms RTT`, `900 Mbps` Link, `1.0%` Packet Loss)

| Core / Mode | P4 Down / Up (Mbps) | P1 Down / Up (Mbps) | 20 Hz UDP p99 under P4 | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| **Perekat M3 Split-TCP (tripath)** | **833.5 / 847.5** | **468.5 / 441.4** | **63.8 ms** | **37.4** |
| **Perekat M3 Split-TCP (QUIC)** | **840.2 / 845.2** | **435.2 / 396.7** | **65.6 ms** | **36.1** |
| **Perekat M3 Split-TCP (GRE)** | **814.5 / 852.8** | **453.5 / 451.7** | **66.5 ms** | **32.1** |
| Mihomo v1.19.33 (Hysteria2) | 812.4 / 801.0 | 506.5 / 407.4 | 77.1 ms | 108.8 |
| Xray 26.10.21 (Hysteria2) | 808.4 / 829.7 | 491.4 / 488.8 | 89.2 ms | 86.6 |
| Xray 26.10.21 (VLESS-TLS) | 12.1 / 11.9 | 3.1 / 2.9 | 137.5 ms | 42.3 |

- **Live Rekey (`25 s` rotation under full load):** **841.3 Mbps** sustained (`min 1s = 768.9 Mbps`), `0` dropped/rejected packets.

### 2. Anonymized Real-WAN Field Trial (ARM64 Client `198.51.100.50` ↔ x86_64 Server `198.51.100.20`)

| Core / Mode | P1 Down (Mbps) | P4 Down (Mbps) | P4 Up (Mbps) | Concurrent UDP Loss | Peak RSS (Client / Server) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Perekat M3 Split-TCP (QUIC)** | **541.0** | **798.0** | **596.7** | **2.94%** | **24.6 / 47.7 MiB** |
| **Perekat M3 Split-TCP (QUIC + TLS)** | **429.0** | **563.9** | **516.0** | **1.76%** | **22.8 / 39.9 MiB** |
| Xray Hysteria2 (UDP/443) | 104.0 | 242.0 | 516.4 | 11.76%–16.47% | 63.1 / 102.0 MiB |

- **Live Mid-Transfer Failover (`QUIC -> TLS` 6s primary path cut):** Single TCP stream transferred `29.3 MiB ↑ / 30.5 MiB ↓` with **100% SHA-256 integrity**, max RX pause `332 ms`, and **0.0% UDP probe loss** (`p99 = 71.9 ms`) across the cut.

Interactive charts are available in [`bench/comparison.html`](bench/comparison.html) and [`bench/field-comparison.html`](bench/field-comparison.html).

---

## Building & Testing

Requires Rust `1.85+` (Edition 2021). Runtime data-plane features target Linux (`aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`).

```bash
# Check workspace targets
cargo check --workspace --target aarch64-unknown-linux-gnu --locked
cargo check --workspace --target x86_64-unknown-linux-gnu --locked

# Run unit and integration test suite
cargo test --workspace --locked

# Build stripped, LTO-optimized Linux release binary
cargo build --release --locked --target x86_64-unknown-linux-gnu --bin perekatd
cargo build --release --locked --target aarch64-unknown-linux-gnu --bin perekatd
```

---

Run the managed gateway integration test inside an OrbStack Debian machine with nftables, iproute2, ethtool, conntrack, OpenSSL with QUIC support, iputils-ping and python3-h2. The test creates five isolated network namespaces.

```bash
cargo build --release --locked --bin perekatd
sudo unshare --net --mount --propagation private bash -ec '
  mount -t tmpfs tmpfs /run
  mkdir -p /run/netns /run/lock
  exec python3 -B bench/test_managed.py target/release/perekatd
'
```

## Managed deployment

Generate the pair once. Use the IPv4 addresses assigned to the two hosts and their Linux interface names. For a server behind NAT, pass its public address with `--server-endpoint`. If the server uses another IPv4 address for outbound NAT, pass `--egress-ip`. Pass `--sni DOMAIN` to customize the TLS/QUIC certificate SAN and `server_name` (defaults to `perekat.internal`).

```bash
perekatd init --out nodes \
  --client-ip 192.0.2.10 --server-ip 203.0.113.20 \
  --lan-interface lan0 --lan-cidr 192.168.10.0/24 --server-interface eth0
```

For a DHCP lease, replace `--client-ip 192.0.2.10` with `--client-interface wan0` using the gateway's WAN device name. Choose exactly one option. You can run `init` on a different machine. The Linux client and `check-config` resolve the address on the gateway.

For an existing generated client config, set `"interface": "wan0"` and `"local": "0.0.0.0:0"` on each path that uses the dynamic address. Keep the remaining settings. After a restart, the client tracks IPv4 changes and rebinds the sockets automatically. The `paths[].rebinds` counter in `status` tracks successful rebinds. Path byte totals survive the change. Dashboard events list the affected paths without their addresses.

The command writes two standalone files with mode `0600`. Transfer `nodes/client.json` to the gateway and `nodes/server.json` to the server. Each host can name its file `test.json` and start the Linux binary directly.

```bash
sudo ./perekatd --config test.json
```

The JSON starts with the tunnel interface, transports, routes and service settings. Its final `identity` section holds the Noise and GRE keys, CA, peer certificate and the local certificate/key pair shared by TLS and QUIC. Each file contains only its own endpoint’s private identity. Preserve the file permissions during transfer or run `chmod 600 test.json`.

Running the gateway requires Linux, TUN, `ip`, `nft` and network administration privileges. The generated `enable_ip_forward` setting enables IPv4 forwarding in the current network namespace. A relative `stats_file` is resolved beside the configuration. The client exposes loopback SOCKS5 CONNECT on 1081 (WAN) and 1082 (tunnel).

```bash
./perekatd check-config --config test.json
sudo ./perekatd status --config test.json
sudo ./perekatd install --config test.json
```

The last command installs the executable and config under `/etc/perekat/installed` and starts `perekat.service`. Edit the installed `node.json` and restart the service to apply changes. The existing `perekatd run --config FILE` command and file-backed configurations remain supported.

### Client dashboard

Open [http://127.0.0.1:8787/](http://127.0.0.1:8787/) on the client to see path availability, receive and transmit rates derived from tunnel counters, DNS and Split-TCP statistics. The daemon keeps 15 minutes of detailed samples and hour, day and week aggregates. Set a separate `dashboard_history_file` to restore aggregates after restart. The dashboard works without `stats_file`.

A regular `cargo build` embeds the HTML, CSS and JavaScript in `perekatd` using `include_bytes!`. No Node.js or CDN is required.

New client configs from `perekatd init` and the [example](deploy/examples/client.json) include `"dashboard_listen": "127.0.0.1:8787"`. To enable the dashboard on an existing client, add that top-level field and restart the daemon. Omitting the field or setting it to `null` disables the dashboard. Only clients accept a listener address, which must use loopback and a nonzero port.

The dashboard is read-only and has no authentication. Keep it private. For remote access, run the following command on your workstation and open the same URL in your browser.

```bash
ssh -N -L 8787:127.0.0.1:8787 user@client
```

If the port is busy, the daemon keeps forwarding traffic and collecting history. It retries the same local address every two seconds. Check `dashboard_ready` in `status` before opening the page. A value of `false` means the dashboard is not listening and `null` means it is disabled.

A background worker atomically replaces `stats_file` with mode `0600`. If storage is unavailable, the tunnel and dashboard keep working and only the latest pending sample is retained. The Services view shows the write state and error count. The `stats_export` field reports the state at sampling time. Both `status` and `health` rely on the file, so a failed write may leave them with a stale or missing snapshot. Use a separate regular file for statistics. Keep it separate from configuration, credentials, CIDR lists and DoH trust stores.

Run the [lease change test](bench/test_dhcp.py) and [monitoring failure test](bench/test_telemetry.py) in the private `unshare` environment shown above, substituting the corresponding script name for `test_managed.py`.

### Tunnel health and DNS

Both `status` and `health` read the latest snapshot from `stats_file`. The `status` command prints the full JSON with `snapshot_age_ms`, even after the daemon stops. With DNS enabled, `dns.primary` and `dns.secondary` report separate counters for each resolver. Without a second resolver, `dns.secondary` is `null`.

```bash
sudo ./perekatd status --config test.json | jq '.dns'
sudo ./perekatd health --config test.json --max-age-ms 3000
```

With caching enabled on a resolver, up to 64 recipients of an identical simultaneous UDP question can share one upstream exchange. Each gets its own transaction ID. Primary and secondary resolvers have separate groups. Queries with EDNS options or different spelling or flags stay separate. Routing policy applies individually before each client receives an address.

Services shows admitted queries (`queries`), operations sent to the resolver (`upstream_queries`), requests joined to an existing operation (`coalesced`) and fresh cache hits (`cache_hits`). It also reports failed exchanges (`upstream_errors`), stale cache replies (`stale_replies`) and TCP retries after truncation (`tcp_retries`). A shared timeout counts as one exchange failure.

Clients can join an existing group even when all `max_in_flight` workers are busy. The `dns.udp_overflow` and `dns.tcp_overflow` counters report rejected UDP questions and TCP connections. The event log groups nearby bursts. Query names and client addresses stay out of dashboard data. See the [DNS details and tests](crates/dns/README.md).

In the [isolated Linux ARM64 DNS trials](bench/results-dns-burst.json), four workers served twelve simultaneous clients with one upstream exchange. An independent question took 12–17 ms while the first name waited. When the resolver stayed silent all twelve clients received SERVFAIL at timeout, and the next request succeeded once the resolver was back.

For monitoring, use the exit code of `health`. It returns `0` when the snapshot is fresh, the daemon is running, the session is authenticated and both selected paths (`bulk_path` and `realtime_path`) are available. One path can serve both traffic classes. Failure returns `1` with a reason on stderr. The default maximum snapshot age is 3000 ms.

### Split-TCP recovery and traffic by path

The dashboard's Services view shows the actual Split-TCP receive and transmit rates per carrier over up to five seconds. The bulk route can differ from the paths carrying stream data. The per-path `split_rx_bytes` and `split_tx_bytes` totals include data frame headers and retries and exclude control frames. Transmit counts acceptance by the carrier, including its local queue. The scheduler's existing `split_tcp.per_path_tx_bytes` also counts control frames and records requested paths before the final route choice.

When the chosen path's payload capacity is within 32 bytes of the narrowest healthy path, Split-TCP uses the common size so a standby can retransmit a full chunk in one frame. For larger differences the chosen path keeps its full payload size. A repair over a smaller path sends the remaining bytes before later offsets. TLS supports `record_mtu` up to 9216 bytes.

The `auto` scheduler accounts for queued datagrams inside QUIC. A repair can favor a lightly queued TLS path with a similar delivery cost. If a TLS record blocks the start of the outstanding data and the receiver selectively acknowledges at least three later chunks on another healthy carrier, Split-TCP can retry the missing data after `max(200 ms, 2 × RTT)`. This check covers the first 64 KiB beyond the cumulative acknowledgment.

At a two-way outage the final bytes of a burst can arrive after the return path has failed. After at least 64 KiB of contiguous progress and a 40 ms pause, the receiver can send one extra cumulative acknowledgment on a different healthy carrier with a short queue. It skips this copy when gaps remain or no alternate is available. The `split_tcp.backup_acks` status field counts these acknowledgments. They do not contribute RTT samples.

When the peer advertises a zero receive window, Split-TCP retains the unacknowledged bytes and frees congestion window capacity for other streams. If a window update is lost, the sender repeats the last acknowledged byte after 200 ms, then at intervals of 400 ms and 500 ms. If the receiver could not accept even the first record, the sender retries its first byte. Duplicate bytes never reach the application. Check `split_tcp.blocked_streams` for current waits, `window_probes` for probes sent and `window_resumes` for windows reopened after probing. The dashboard shows the client sender's view. Inspect the server status for downloads. Update both nodes to cover both directions.

#### Split-TCP buffer

`split_tcp.max_total_memory_bytes` bounds queued payload per node, with a default of 64 MiB. It includes pending and unacknowledged data, bytes waiting for the local socket and space reserved for gaps in out-of-order data. Reserving gaps allows missing prefixes to arrive even when the pool is full. Process memory can be higher due to metadata, unused allocation capacity and carrier queues. Kernel socket buffers are managed separately.

The pool sets aside up to 128 KiB per direction within the limit, at most one eighth of the budget each. A stream with a small queue can still obtain space for up to one record once the shared portion fills. Services and `split_tcp.buffered_bytes` report usage including reserved gaps. `peak_buffered_bytes` and `buffer_limit_bytes` show the peak since startup and the configured limit. `buffer_pressure_events` increases when the shared portion fills and rearms below seven eighths of that portion. The dashboard groups nearby events in the log.

`split_tcp.max_stream_window_bytes` controls the individual stream window, default 8 MiB. It must be between 256 KiB and 4,294,967,295 bytes and fit in the total budget.

The [window test](bench/test_window.py) uses the private lab described above. Run `python3 -B bench/test_window.py target/release/perekatd --direction upload --cut-ms 600` inside the isolated shell. It verifies an 8 MiB stream by SHA-256 and measures from restoration of the return path to the first new byte. Add `--open-cut-ms 1400` to lose the first stream opening requests as well. After eight quick attempts the client retries every 400 ms while leaving time for the origin connection inside the 12-second opening deadline.

The [transport outage test](bench/test_path_stall.py) drops an entire active carrier for five seconds with two standbys. Use `--primary gre --both --rtt-ms 100 --block-kib 256` for a loaded bidirectional outage. The test checks the longest application read gap, delivery over a standby, integrity and the eventual return of the bulk path. The default 700 ms limit applies to the read gap. The return to the original path can take longer.

The [recovery suite](bench/test_recovery.py) runs six scenarios by default or 24 with `--full`. Use `--pressure-only` for the six [concurrent stream tests](bench/test_stream_pressure.py). With a 1 MiB budget, six or twelve readers pause while an independent connection waits for ten echoes. Each echo must arrive before the readers resume. The test verifies SHA-256, unique byte counts, stream closure and dashboard counters for upload, download and simultaneous traffic in both directions.

The suite writes a JSON report to stdout including the binary SHA-256 and individual measurements, logs progress to stderr and exits nonzero on any failure. Use `--repeat 2` to run the suite twice. To test a new connection during the pause, run `python3 -B bench/test_stream_pressure.py target/release/perekatd --direction mixed --streams 12 --cold-echo` in the same private shell. The first measurement includes starting the test client and establishing the origin connection.

The concurrent stream test defaults to QUIC. Use `--transport tls` for one TLS pool or `--transport all` for the standard QUIC, TLS and GRE configuration. Compare the number of echoes returned before the readers resume. If an echo takes more than two seconds, the lab releases the readers and separately verifies all data. The final measurement in such a run includes waiting for the release.

In the [Linux ARM64 paused-reader results](bench/results-stream-pressure.json) the updated build returned all 340 echoes before release. At 30 ms RTT, the longest echo took 38 ms on an established connection and 83 ms including client startup and connection establishment. All 318 transfers of 2 MiB passed SHA-256 verification. Peak buffer usage on either node was 840 KiB with a 1 MiB budget. The report includes both binary hashes and six baseline trials.

```bash
sudo unshare --net --mount --propagation private bash -ec '
  mount -t tmpfs tmpfs /run
  mkdir -p /run/netns /run/lock
  exec python3 -B bench/test_recovery.py target/release/perekatd --full
' > target/recovery.json
```

The [earlier Linux ARM64 report](bench/results-split-recovery.json) includes 18 recovery scenarios and six additional GRE outage trials. All 24 streams finished with matching SHA-256 digests. The 18 read-gap tests measured a maximum of 510 ms. In the six window tests the maximum time from restoration of the return path to the first new byte was 522 ms. Both figures are measurements from the isolated lab.

### Recovering from a complete outage

After the first verified probe acknowledgment the daemon tracks gaps across all paths. After 500 ms without any acknowledgment the overview shows a warning. In `status` and `/api/live`, `reachability.state` is `starting`, `online` or `unconfirmed`. The `interruptions` counter increases when a gap begins. `current_gap_ms` measures the current gap, `last_gap_ms` and `longest_gap_ms` measure completed gaps, and `recovered_path` identifies the first path whose probe was confirmed again. Startup before the first receipt does not count.

The gap includes both the outage and the wait for another acknowledgment. Application read pauses can differ. The `health` command still checks snapshot freshness and selected routes. A brief warning can precede route expiry.

With an active Split-TCP stream the client accelerates reconnection between 1.5 and 15 seconds of tunnel-wide probe silence. The server can accept a replacement even if the opening request was lost. QUIC keeps the original connection until a replacement authenticates. In a TLS pool of at least two members, one designated slot can reconnect after sustained loss of both TCP progress and incoming records. Other slots retain their normal behavior. Retry deadlines account for measured RTT. Normal deadlines resume when acknowledgments return or the 15-second window ends. Update both nodes.

The sender retries a lost FIN until acknowledgment or the half-close timeout. A completed stream can acknowledge a duplicate FIN with the same offset without a second origin dial. The daemon keeps up to 4096 closed stream records for at most 30 seconds in the same session.

Run `python3 -B bench/test_recovery.py target/release/perekatd --outage-only` in the private shell to exercise [complete WAN outages](bench/test_outage.py). The 24 cases cover established streams offline for 5 or 10 seconds, single-carrier restoration, [lost OPEN](bench/test_window.py) and [lost FIN or ACK](bench/test_half_close.py). For a new stream the client retries OPEN for up to 7 seconds, leaving 5 seconds for the origin to connect. In full outage tests the 700 ms lab target applies from network restoration to the first byte and to subsequent read gaps. High RTT links can take longer.

The [Linux release report](bench/results-outage.json) records the binary hashes and separate results for both suites. In the 300 ms RTT measurements (`--rtt-ms 300 --cut-ms 10000 --max-resume-ms 0`), resuming the same download took about 1.5 s after connectivity returned. The zero limit disables the timing assertion for those measurements. The integrity and single-stream checks still run.

### Recovering a stalled TLS pool member

Update both nodes and set the same `tls.connections` value from 2 to 4. Generated configurations already use 2. Recovery for established connections is automatic and independent of `syn_hedge`. Single-socket paths still report telemetry but have no in-pool alternate.

Both peers rotate existing probes across sockets. Every 25 ms they sample Linux `TCP_INFO` for progress on acknowledged bytes while data is queued or in flight. After at least `max(200 ms, 3 × RTT)` without progress, a recent acknowledgment on another member allows the pool to steer traffic away from the delayed socket. Split-TCP repairs outstanding offsets. At `max(300 ms, 4 × RTT)` or later, evidence of retransmission or a blocked local send queue allows the pool to retire and replace the socket. This detector does not close idle sockets, a socket with a zero receive window, or a connection without a working alternate or sufficient kernel telemetry.

The alternate requirement applies to a single stalled socket. During tunnel-wide loss of probe acknowledgments, the separate recovery logic above may reconnect one slot even if no alternate has made progress.

Select the TLS path on the dashboard for per-slot RTT, unacknowledged segments, send queue, time without progress and cumulative counters. The event log includes stalls and recoveries between snapshots. Reconnects without local stall evidence are recorded separately. `last_stall_ms` measures the wait before retirement and `last_recovery_ms` measures the interval from retirement to reauthentication. The application stream can resume on a sibling socket sooner.

```bash
sudo ./perekatd status --config test.json | jq '.paths[] | select(.transport == "tls") | .tls.sockets'
```

Run the [stall test](bench/test_tls_stall.py) in the private `unshare` environment above, replacing the last command inside the shell with `exec python3 -B bench/test_tls_stall.py target/release/perekatd --direction download`. Repeat with `--direction upload`. The test drops one direction of the busiest socket for 20 s, verifies SHA-256 and checks the maximum gap between reads on one application connection against a 700 ms lab target. For a clean control add `--no-cut --connections 4 --idle-seconds 12`.

[Linux ARM64 results](bench/results-tls-stall.json) include 14 loss trials on the updated build. Across RTTs of 30, 60 and 100 ms, the longest observed interval between reads was 538 ms. All streams finished with matching SHA-256 digests. Add `--block-kib 256` to send 256 KiB every 50 ms.

### Optional SYN hedging for the TLS pool

If connections to the peer stall in `SYN_SENT` at startup or during recovery, set `"syn_hedge": true` inside the client path's `tls` object. The `local` port must be `0`. The option defaults to off and requires no server changes.

For ordinary dials, after 250 ms with TCP still pending, the client tries the same peer from a second ephemeral port. Both sockets use the same interface and share a three-second deadline. Only the winner starts TLS. A healthy link with RTT above 250 ms may also trigger a second attempt. The designated slot performing accelerated outage recovery uses a single socket per attempt with an RTT-based deadline of up to three seconds. The option does not affect established sessions or server-to-origin connections.

Select the TLS path under Channels in the dashboard or inspect the counters in the CLI.

```bash
sudo ./perekatd status --config test.json | jq '.paths[] | select(.transport == "tls") | .tls'
```

`connect_attempts` counts logical pool dials. `slow_connects` counts primaries still pending after 250 ms even with hedging disabled. `connect_timeouts` counts expired shared deadlines. `syn_hedges` and `syn_hedge_wins` count second attempts and how often the second socket connected first. These counters cannot establish a SYN loss rate.

Run the [isolated test](bench/test_syn_hedge.py) with the same `unshare` wrapper as [test_managed.py](bench/test_managed.py), replacing the script name.

### Split routing and DNS

Merge the following fields into the generated client configuration. Supply your own resolver addresses and LAN listen IP. Use `direct_cidrs` for inline networks and `doh.ca_pem` for an inline private CA. DoH uses system roots when a CA is omitted. All fields inside `routing` are optional.

```json
{
  "dns": {
    "listen": "192.168.10.1:53",
    "trusted_clients": ["192.168.10.0/24"],
    "upstream": "10.77.0.2:5300"
  },
  "routing": {
    "direct_cidrs": ["203.0.113.0/24"],
    "direct_domains": ["direct.example"],
    "tunnel_domains": ["private.direct.example"],
    "direct_dns": {
      "upstream": "192.0.2.53:443",
      "doh": {"hostname": "dns.example"}
    },
    "direct_gateway": "192.168.10.254",
    "quic_queue": 51421
  }
}
```

The primary DNS upstream uses the tunnel. The direct upstream uses the WAN. Both support UDP with TCP fallback or HTTPS POST to `/dns-query` with HTTP/2 or HTTP/1.1 negotiated over TLS. Point LAN clients at the listen address. DNS A records reached through the answer’s CNAME chain update per-client nft sets before the reply. The longest matching domain suffix wins, with tunnel priority on a tie. Set `suppress_ipv6_hints` to false to forward AAAA, SVCB and HTTPS queries.

Direct CIDRs and learned addresses use kernel forwarding. On previously unclassified destinations, Split-TCP checks TLS SNI on TCP/443 and `quic_queue` enables QUIC Initial classification on UDP/443. An unavailable name takes the tunnel. The optional `direct_gateway` is a spare LAN address on a managed macvlan with its own MAC and ARP settings. Reserve that address on the LAN. The generated server learns its GRE peer from authenticated QUIC/TLS carrier observations. GRE data requires IP protocol 47 along the path.

The managed client reserves marks `0x504b01` and `0x504b02`, blocks forwarded IPv6 by default, and blocks `198.18.0.0/15` except for an explicit server endpoint. Its blackhole route survives an unclean exit. SIGTERM releases the owned rules and restores the ARP settings. The status output includes snapshot age, carrier peers, DNS and SOCKS listener addresses.

### Route BitTorrent through a separate server interface

Choose an IPv4 interface that can reach BitTorrent peers directly, such as a configured WireGuard tunnel named `wg0`. Keep the server’s default route on its usual WAN interface. For a new installation, pass `--bittorrent-interface wg0` to `perekatd init`. For an existing installation, add `bittorrent` to the server’s `gateway` object, keeping the current WAN interface and source address.

```json
{
  "mode": "server",
  "egress_interface": "eth0",
  "egress_source_ip": "203.0.113.20",
  "bittorrent": { "interface": "wg0" }
}
```

Restart the server to apply the policy. Split-TCP and TCP forwarded through the IP tunnel (including the tunnel SOCKS listener) inspect up to the first KiB for a cleartext peer handshake or HTTP tracker announce. The first outbound UDP datagram is checked for a UDP tracker connect, DHT KRPC, or a typical uTP v1 opening. Conntrack pins the UDP route before SNAT. The classifier also retains a positive decision for that address and port tuple for 120 seconds so opaque retries keep their route during an outage. Recognized flows stop when the configured interface goes down. Bringing the same interface back up with its original address restores the route.

MSE/PE over TCP and HTTPS trackers use ordinary WAN egress. A silent TCP client waiting for a server greeting selects WAN after 500 ms on the raw IP path or an adaptive wait on Split-TCP. Data arriving after that decision follows the selected route. Client DIRECT rules apply before the traffic reaches the tunnel.

Outgoing TCP sockets bind to their selected interface. Raw IP forwarding uses a local TCP proxy. Established UDP flows stay in the kernel. Perekat reserves mark `0x504b03`, routing table `48061`, rule priority `18061`, NFQUEUE `481` and TCP port `48061` on the TUN. You can override the table, priority, queue and port through `table_id`, `rule_priority`, `queue` and `tcp_port` inside `gateway.bittorrent`. SNAT uses the configured interface’s first primary, global-scope IPv4 address. Restart Perekat after replacing that interface or address. With strict reverse-path filtering, asymmetric replies may require loose mode (`rp_filter=2`) on that interface.

In `perekatd status`, `split_tcp.bittorrent_streams` and `bittorrent.raw_tcp_connected` count successful BitTorrent TCP connections through the configured interface. `bittorrent.udp_matched` counts UDP classification verdicts that select it. Run the [BitTorrent egress test](bench/test_bittorrent.py) with the same isolated namespace wrapper as `bench/test_managed.py`.

## Manual deployment

Configuration templates and systemd units are in [`deploy/`](deploy/). See the [Russian release guide](deploy/RELEASE.ru.md) for installation, upgrade and rollback. To package verified binaries and `SHA256SUMS` from `target/dashboard`, run `python3 -B deploy/package.py --out dist/perekat-release` with a new output directory. The packager checks hashes, ELF architectures and embedded web assets.

### 1. Generate Static Noise Keys

```bash
sudo install -d -m 0700 /etc/perekat

# On client (prints 64-char hex public key for server's peer_public_key):
sudo perekatd keygen --out /etc/perekat/client.key

# On server (prints 64-char hex public key for client's peer_public_key):
sudo perekatd keygen --out /etc/perekat/server.key
```

*(Optional: if using native `gre`, generate a separate random 32-byte key file with mode `0600`: `head -c 32 /dev/urandom > /etc/perekat/gre.key && chmod 0600 /etc/perekat/gre.key`.)*

### 2. Generate Mutual TLS 1.3 PKI (ECDSA P-256)

```bash
cat > /tmp/pki.cnf <<'EOF'
[req]
distinguished_name=dn
[dn]
[ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:cdn.example.com
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:client.perekat.internal
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -sha256 -days 3650 -subj "/CN=perekat-ca" -config /tmp/pki.cnf -extensions ca \
  -keyout ca.key -out ca.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=cdn.example.com" -keyout server.key.pem -out server.csr
openssl x509 -req -sha256 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -extfile /tmp/pki.cnf -extensions server -out server.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=client.perekat.internal" -keyout client.key.pem -out client.csr
openssl x509 -req -sha256 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -extfile /tmp/pki.cnf -extensions client -out client.crt
```

Copy `ca.crt`, `server.crt`, `client.crt`, and the corresponding private `.key.pem` (`chmod 0600`, `chown root:root`) to `/etc/perekat/` on each node.

### 3. Configure & Validate

Copy [`deploy/examples/server.json`](deploy/examples/server.json) and [`deploy/examples/client.json`](deploy/examples/client.json) to `/etc/perekat/`, fill in WAN IPs, Noise public keys, and `server_name`, then validate before starting:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo perekatd check-config --config /etc/perekat/server.json
sudo perekatd check-config --config /etc/perekat/client.json
```

### 4. Enable `systemd` Services & Inspect Live Telemetry

```bash
sudo install -m 0644 deploy/systemd/perekat-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now perekat-server.service
```

Use `stats_file` to inspect paths, DNS and Split-TCP.

```bash
sudo jq '{
  running,
  authenticated,
  bulk_path,
  realtime_path,
  paths: [.paths[] | {name, transport_ready, srtt_us, inner_mtu, outer_mtu}],
  dns,
  split_tcp
}' /run/perekat/client-stats.json
```

---

## CLI Reference

```text
perekatd keygen       --out <FILE>      Generate a 0600 32-byte X25519 private key and print its hex public key
perekatd public-key   --private <FILE>  Derive and print the 64-char hex public key from an existing key file
perekatd check-config --config <FILE>   Validate JSON config, key permissions, TLS/QUIC PKI, and socket binds
perekatd status       --config <FILE>   Print the full JSON snapshot and its age
perekatd health       --config <FILE> [--max-age-ms N]   Check the session and selected paths
perekatd              --config <FILE>   Run the Perekat multipath gateway daemon
```
