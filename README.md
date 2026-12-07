# Perekat Core (`perekatd`)

**[English](README.md) · [Русский](README.ru.md)**

High-performance multipath encrypted VPN and Split-TCP gateway written in Rust for Linux (`aarch64` & `x86_64`). Engineered for mixed unmarked IP traffic—online gaming, real-time VoIP/RTC, streaming, and high-bandwidth transfers—over lossy, throttled, or DPI-filtered WAN links.

---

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

The managed client reserves marks `0x504b01` and `0x504b02`, filters forwarded IPv6, and blocks `198.18.0.0/15` except for an explicit server endpoint. Its blackhole route survives an unclean exit. SIGTERM releases the owned rules and restores the ARP settings. The status output includes snapshot age, carrier peers, DNS and SOCKS listener addresses.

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

Ready-to-use configuration templates and hardened `systemd` units are located in [`deploy/`](deploy/).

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

Inspect live path and Split-TCP status via `stats_file`:

```bash
sudo jq '{
  running,
  authenticated,
  bulk_path,
  realtime_path,
  paths: [.paths[] | {name, transport_ready, srtt_us, df_mtu}],
  split_tcp
}' /run/perekat/client-stats.json
```

---

## CLI Reference

```text
perekatd keygen       --out <FILE>      Generate a 0600 32-byte X25519 private key and print its hex public key
perekatd public-key   --private <FILE>  Derive and print the 64-char hex public key from an existing key file
perekatd check-config --config <FILE>   Validate JSON config, key permissions, TLS/QUIC PKI, and socket binds
perekatd              --config <FILE>   Run the Perekat multipath gateway daemon
```
