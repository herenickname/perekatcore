# Perekat Core (`perekatd`)

**[English](README.md) · [Русский](README.ru.md)**

Высокопроизводительный многопутевой шифрованный VPN-шлюз со встроенным **Split-TCP** на Rust для Linux (`aarch64` и `x86_64`). Спроектирован для смешанного неразмеченного IP-трафика — онлайн-игр, голосовой связи (VoIP/RTC), потокового видео и тяжёлых загрузок — поверх каналов с потерями пакетов, шейпингом и DPI-фильтрацией.

---

## Что умеет проект

- **Гетерогенный Multipath (4 транспорта одновременно)**
  - **`quic` (`UDP/443`):** основной датаграммный транспорт поверх QUIC v1 + RFC 9221 `DATAGRAM` (`ALPN h3`, `BBR` / `CUBIC`, взаимный mTLS 1.3 на ECDSA P-256 с пиннингом сертификата пира, single-crypto без двойного шифрования).
  - **`tls` (`TCP/443`):** постоянно прогретый пул параллельных mTLS 1.3 соединений (`connections: 1..=4`, `ALPN h2` / `http/1.1`) поверх внутрипроцессного lock-free кольца `RingBridge` (`EventFd`). На первый пакет тратится **0 лишних RTT** на рукопожатие, а потоки шардируются по `flow_hash` между открытыми сокетами без Head-of-Line blocking.
  - **`gre` (`IP proto 47`):** низкооверхедный запечатанный нативный GRE-путь (отдельный 32-байтный ключ + Noise AEAD) для маршрутов с прямыми IPv4 без NAT.
  - **`udp`:** прямой датаграммный путь поверх Noise с пакетным вводом-выводом Linux (`recvmmsg` / `sendmmsg`).

- **Встроенный Userspace Split-TCP (`split_tcp`)**
  - Прозрачно перехватывает транзитный TCP на клиентском шлюзе (`perekat_split_tcp` в `nftables`), мультиплексирует потоки поверх всех живых транспортов с собственным userspace **BBR-lite + SACK** и контролем очередей `TCP_NOTSENT_LOWAT`, открывая исходящие соединения на стороне сервера.
  - **Бесшовный Failover без обрыва сессий:** активные загрузки, выгрузки и SSH-соединения переживают полное отключение основного канала (например, блокировку `UDP/443` или `GRE` прямо во время передачи), мгновенно переключаясь на живой `tls443` без сброса клиентских TCP-сокетов.
  - Полностью устраняет проблему коллапса окна TCP-поверх-TCP при уходе в резервный `TCP/443`.

- **Защита пинга реального времени и восстановление потерь**
  - **Fair Queueing (`fq`) и приоритизация:** изолирует интерактивный игровой/голосовой UDP-трафик (`realtime_udp_ports`, `realtime_dscp`, `outer_realtime_dscp`) от многопоточных загрузок, не давая очередям раздувать `p99` задержку.
  - **Адаптивный FEC и селективный ARQ:** бюджетируемая прямая коррекция ошибок (`fec`, `fec_gate`, `fec_budget`) и быстрые выборочные повторы (`arq`, `probe_repair`) маскируют потери на WAN без лишнего расхода полосы на чистом канале.
  - **Эффективность на проводе и в ядре:** компактные заголовки (`compact`), поддержка IPv6 на границе (`edge6`) и ядерные оффлоады `TUN GSO/GRO` (`tun_gso`, `tun_gro`).

- **Криптография и бесшовная ротация ключей (`secure-link`)**
  - Протокол `Noise_KK_25519_AESGCM_SHA256` со статическими X25519-ключами, свежим эфемерным DH на каждое рукопожатие, скользящим анти-реплей окном на 1024 пакета, строгой проверкой прав ключевых файлов (`0600`, `O_NOFOLLOW`) и затиранием ключей в памяти (`Zeroizing`).
  - **Live Rekey без просадок:** фоновая смена сессионных ключей по таймеру (`rekey_seconds`) и лимитам байтов/пакетов сразу для всех путей с нулевыми потерями.

- **Строгий Killswitch (Fail-Closed) и автоматический Self-Healing (`gateway`, `path-policy`)**
  - Policy routing на клиенте (`ip rule` + выделенная таблица маршрутизации с `blackhole`) и атомарные цепочки фильтрации `pkgw_*` в `nftables` гарантируют **0 утечек открытого трафика в WAN** при падении всех каналов или аварийной остановке демона.
  - Непрерывные пробы DF-PMTU и health-пакеты Noise (`fast_health`, `multipath_health`) за доли секунды выявляют blackhole/DPI-блокировки и автоматически возвращают каналы в строй за ~1–2 секунды после восстановления связи.
  - Lease-блокировки в `/run/perekat-gateway` корректно восстанавливают состояние после рестарта и чисто удаляют свои правила при штатном `SIGTERM`.

- **Локальный DNS-форвардер и живая телеметрия**
  - Опциональный UDP/TCP DNS-форвардер (`crates/dns`) с `SO_BINDTODEVICE`, рандомизацией TXID и автоматическим повтором по TCP при усечении ответа (`TC`).
  - Атомарная выгрузка метрик в `stats_file` (JSON): RTT, подтверждённый DF-PMTU, согласованный ALPN, счётчики потерь/рекеев, активные `bulk_path` / `realtime_path` и статистика потоков Split-TCP.

---

## Архитектура

```mermaid
flowchart LR
    LAN["Клиенты LAN<br/>(TCP / UDP / Игры / VoIP)"] --> CGW["Клиентский шлюз (perekatd)<br/>Policy Route + Fail-Closed Killswitch"]
    CGW --> STCP_C["Split-TCP + FQ + FEC/ARQ<br/>Сеанс Noise_KK"]
    STCP_C -->|UDP/443 h3 BBR| QUIC["QUIC v1 DATAGRAM"]
    STCP_C -->|TCP/443 h2 Пул 1..4| TLS["Тёплый пул mTLS 1.3"]
    STCP_C -->|IP Proto 47| GRE["Запечатанный GRE"]
    STCP_C -->|UDP Batch| UDP["Noise UDP"]
    QUIC & TLS & GRE & UDP --> STCP_S["Серверный шлюз (perekatd)<br/>Сборка потоков + SACK + Egress NAT"]
    STCP_S --> WAN["Интернет"]
```

### Структура репозитория

| Путь | Назначение |
| --- | --- |
| `src/` | Ядро демона `perekatd` (`runtime`, `split_tcp`, `split_tcp_nft`, `quic_path`, `tls_path`, `stream_cc`, `stream_wire`, `fq`, `fec`, `arq`, `scheduler`, `config`) |
| `crates/secure-link` | Рукопожатие и сессия `Noise_KK_25519_AESGCM_SHA256`, анти-реплей окно и бесшовный live rekey |
| `crates/linux-io` | Linux TUN (`GSO`/`GRO`), lock-free мост `RingBridge` (`EventFd`), батчинг UDP (`recvmmsg`/`sendmmsg`) и нативный GRE |
| `crates/path-policy` | Контроль DF-PMTU, измерение RTT/потерь, быстрый роуминг и выбор оптимального пути |
| `crates/tls-carrier` | Пул постоянных mTLS 1.3 соединений поверх TCP/443 (`1..=4` потока, `h2`/`http/1.1`, шардирование по `flow_hash`) |
| `crates/peer-quic` | Транспорт QUIC v1 + RFC 9221 `DATAGRAM` (`h3`, `BBR`/`CUBIC`, mTLS 1.3) |
| `crates/gateway` | Fail-closed маршрутизация шлюза Linux, защитные правила `pkgw_*` в `nftables`, NAT и контроль владения ресурсами |
| `crates/dns` | Локальный форвардер DNS (UDP/TCP) с повтором при усечении (`TC`) и привязкой к интерфейсу |
| `deploy/` | Готовые обезличенные шаблоны `client.json` / `server.json` и hardened `systemd`-юниты |
| `bench/` | Сценарии изолированного 5-netns стенда и полевых WAN-испытаний, JSON-замеры и интерактивные HTML-графики |

---

## Результаты замеров

Все тесты выполняются со строгой проверкой отсутствия утечек (`clear-up == 0`, `clear-down == 0`, оффлоады на veth отключены) и одновременной отправкой немаркированных **20 Гц UDP-проб** на фоне нагрузочных потоков TCP.

### 1. Изолированный стенд из 5 netns (`40 мс RTT`, канал `900 Мбит/с`, `1.0%` потерь)

| Ядро / Режим | P4 Down / Up (Мбит/с) | P1 Down / Up (Мбит/с) | 20 Гц UDP p99 под P4 | Пик RSS (МиБ) |
| --- | ---: | ---: | ---: | ---: |
| **Perekat M3 Split-TCP (tripath)** | **833.5 / 847.5** | **468.5 / 441.4** | **63.8 мс** | **37.4** |
| **Perekat M3 Split-TCP (QUIC)** | **840.2 / 845.2** | **435.2 / 396.7** | **65.6 мс** | **36.1** |
| **Perekat M3 Split-TCP (GRE)** | **814.5 / 852.8** | **453.5 / 451.7** | **66.5 мс** | **32.1** |
| Mihomo v1.19.33 (Hysteria2) | 812.4 / 801.0 | 506.5 / 407.4 | 77.1 мс | 108.8 |
| Xray 26.10.21 (Hysteria2) | 808.4 / 829.7 | 491.4 / 488.8 | 89.2 мс | 86.6 |
| Xray 26.10.21 (VLESS-TLS) | 12.1 / 11.9 | 3.1 / 2.9 | 137.5 мс | 42.3 |

- **Ротация ключей под полной нагрузкой (`25 с` интервал):** **841.3 Мбит/с** средняя (`min 1s = 768.9 Мбит/с`), `0` отброшенных пакетов.

### 2. Полевой тест через реальный WAN (обезличенный стенд: ARM64 `198.51.100.50` ↔ x86_64 `198.51.100.20`)

| Ядро / Режим | P1 Down (Мбит/с) | P4 Down (Мбит/с) | P4 Up (Мбит/с) | Потери 20 Гц UDP | Пик RSS (Клиент / Сервер) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Perekat M3 Split-TCP (QUIC)** | **541.0** | **798.0** | **596.7** | **2.94%** | **24.6 / 47.7 МиБ** |
| **Perekat M3 Split-TCP (QUIC + TLS)** | **429.0** | **563.9** | **516.0** | **1.76%** | **22.8 / 39.9 МиБ** |
| Xray Hysteria2 (UDP/443) | 104.0 | 242.0 | 516.4 | 11.76%–16.47% | 63.1 / 102.0 МиБ |

- **Живой Failover одиночного TCP-потока (`QUIC -> TLS`, отключение активного пути на 6 с):** передано `29.3 МиБ ↑ / 30.5 МиБ ↓` со **100% совпадением SHA-256**, максимальная пауза чтения `332 мс`, потери фонового 20 Гц UDP во время разрыва — **0.0%** (`p99 = 71.9 мс`).

Интерактивные дашборды находятся в [`bench/comparison.html`](bench/comparison.html) и [`bench/field-comparison.html`](bench/field-comparison.html).

---

## Сборка и тестирование

Требуется Rust `1.85+` (Edition 2021). Целевая платформа сетевого тракта — Linux (`aarch64-unknown-linux-gnu` и `x86_64-unknown-linux-gnu`).

```bash
# Проверка Linux-таргетов
cargo check --workspace --target aarch64-unknown-linux-gnu --locked
cargo check --workspace --target x86_64-unknown-linux-gnu --locked

# Запуск юнит- и интеграционных тестов
cargo test --workspace --locked

# Сборка релизного бинарника (thin LTO, strip = "symbols")
cargo build --release --locked --target x86_64-unknown-linux-gnu --bin perekatd
cargo build --release --locked --target aarch64-unknown-linux-gnu --bin perekatd
```

---

Для сквозной проверки в Debian под OrbStack нужны nftables, iproute2, ethtool, conntrack, OpenSSL с поддержкой QUIC, iputils-ping и python3-h2. Тест создаёт пять изолированных сетевых пространств имён.

```bash
cargo build --release --locked --bin perekatd
sudo unshare --net --mount --propagation private bash -ec '
  mount -t tmpfs tmpfs /run
  mkdir -p /run/netns /run/lock
  exec python3 -B bench/test_managed.py target/release/perekatd
'
```

## Установка одного сервиса

Сгенерируйте пару конфигураций один раз. Укажите IPv4-адреса, назначенные клиенту и серверу, интерфейс клиентской LAN и выходной интерфейс сервера. Если сервер за NAT, передайте его публичный адрес через `--server-endpoint`. Если для исходящего NAT нужен другой адрес сервера, укажите `--egress-ip`. Через `--sni DOMAIN` можно задать собственный SNI и SAN сертификата для TLS/QUIC (по умолчанию `perekat.internal`).

```bash
perekatd init --out nodes \
  --client-ip 192.0.2.10 --server-ip 203.0.113.20 \
  --lan-interface lan0 --lan-cidr 192.168.10.0/24 --server-interface eth0
```

Команда создаёт два самостоятельных файла с правами `0600`. Передайте `nodes/client.json` на шлюз, а `nodes/server.json` на сервер. На каждом узле файл можно назвать `test.json` и запустить рядом с Linux-бинарником.

```bash
sudo ./perekatd --config test.json
```

Сначала в JSON идут интерфейс туннеля, транспорты, маршруты и параметры служб. В конце находится `identity` с ключами Noise и GRE и одной парой сертификат/ключ для TLS и QUIC. Сертификат партнёра и CA также включены. Закрытый ключ каждой стороны хранится только в её файле. При переносе сохраните права файла или выполните `chmod 600 test.json`.

Для запуска нужны Linux, TUN, `ip`, `nft` и права на настройку сети. В сгенерированном конфиге `enable_ip_forward` включает IPv4 forwarding в текущем сетевом пространстве имён. Путь к `stats_file` отсчитывается от каталога конфига. На клиенте порт 1081 на loopback даёт SOCKS5 CONNECT через WAN, а порт 1082 через туннель.

```bash
./perekatd check-config --config test.json
sudo ./perekatd status --config test.json
sudo ./perekatd install --config test.json
```

Последняя команда устанавливает бинарник и конфиг в `/etc/perekat/installed` и запускает `perekat.service`. После установки редактируйте `/etc/perekat/installed/node.json` и перезапускайте службу. Прежняя форма `perekatd run --config FILE` и конфиги с отдельными файлами ключей также поддерживаются.

### Правила маршрутизации и DNS

Добавьте эти поля в конфиг клиента и подставьте свои адреса резолверов и LAN. IPv4-сети задаются в `direct_cidrs`. Если DoH использует частный CA, добавьте его PEM в `doh.ca_pem`. По умолчанию используются системные корневые сертификаты. Все поля внутри `routing` опциональны.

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

Основной DNS upstream доступен через туннель, а `direct_dns` через WAN. Оба поддерживают UDP с повтором по TCP и DoH с POST на `/dns-query` по HTTP/2 или HTTP/1.1. Укажите LAN-клиентам адрес из `dns.listen`. До отправки ответа DNS записывает связанные с именем A-записи в nft-набор для этого клиента и в память процесса. При пересечении доменов выигрывает самый длинный суффикс, при равной длине — правило туннеля. Чтобы передавать запросы AAAA, SVCB и HTTPS, задайте `suppress_ipv6_hints: false`.

Ядро маршрутизирует прямые сети и адреса, известные из DNS. Для остальных назначений Split-TCP проверяет TLS SNI на TCP/443. Поле `quic_queue` включает разбор QUIC Initial на UDP/443. Если имя недоступно, поток идёт в туннель. Опциональный `direct_gateway` создаёт macvlan с отдельным MAC и настройками ARP. Зарезервируйте для него свободный адрес в LAN. Сервер узнаёт адрес GRE-партнёра после аутентификации QUIC/TLS. Для передачи данных по GRE сеть должна пропускать IP-протокол 47.

Клиент резервирует метки `0x504b01` и `0x504b02`, блокирует транзитный IPv6 и диапазон `198.18.0.0/15` с исключением для явно заданного адреса сервера. После аварийного завершения остаётся маршрут blackhole. При SIGTERM служба снимает свои правила и восстанавливает параметры ARP. Команда `status` показывает возраст снимка, адреса партнёров, DNS и SOCKS.

### Отдельный серверный интерфейс для BitTorrent

Выберите IPv4-интерфейс с прямым маршрутом к пирам, например настроенный туннель WireGuard `wg0`. Оставьте основной маршрут сервера на обычном WAN-интерфейсе. При создании конфигурации передайте `perekatd init` параметр `--bittorrent-interface wg0`. В существующем `server.json` добавьте поле `bittorrent` в объект `gateway`, сохранив текущие имя и адрес WAN-интерфейса.

```json
{
  "mode": "server",
  "egress_interface": "eth0",
  "egress_source_ip": "203.0.113.20",
  "bittorrent": { "interface": "wg0" }
}
```

После перезапуска сервер проверяет начало исходящего IPv4-соединения из туннеля. Для TCP он распознаёт открытое рукопожатие пира и HTTP announce в пределах первого КиБ. Это работает для Split-TCP и для TCP внутри IP-туннеля, включая туннельный SOCKS. До NAT сервер проверяет, начинается ли UDP-поток с запроса подключения к трекеру, сообщения DHT KRPC или характерного заголовка uTP v1. Linux сохраняет выбор в conntrack. Классификатор запоминает положительное решение для этой пары адресов и портов на 120 секунд. При отключении выбранного интерфейса распознанные потоки останавливаются, а повторные UDP-пакеты сохраняют свой маршрут. Когда тот же интерфейс снова поднимется с прежним адресом, сервер восстановит маршрут.

MSE/PE поверх TCP и HTTPS-трекеры используют обычный WAN. Если TCP-клиент молчит в ожидании приветствия, сервер выбирает WAN после 500 мс для IP-туннеля или адаптивного интервала для Split-TCP. Данные, впервые пришедшие после этого выбора, следуют установленному маршруту. Клиентские правила DIRECT продолжают действовать до входа в туннель.

Perekat привязывает исходящие TCP-сокеты к выбранному интерфейсу. При обычной IP-пересылке TCP проходит через локальный прокси. Установившиеся UDP-потоки обрабатывает ядро. Сервер резервирует метку `0x504b03`, таблицу `48061`, приоритет правила `18061`, NFQUEUE `481` и TCP-порт `48061` на TUN. Таблицу, приоритет, очередь и порт можно изменить в полях `table_id`, `rule_priority`, `queue` и `tcp_port` внутри `gateway.bittorrent`. Для SNAT используется первый основной IPv4-адрес выбранного интерфейса со `scope global`. После замены интерфейса или адреса перезапустите Perekat. При строгом `rp_filter` для асимметричных ответов может потребоваться значение `2` на этом интерфейсе.

В `perekatd status` поля `split_tcp.bittorrent_streams` и `bittorrent.raw_tcp_connected` показывают число успешных TCP-подключений BitTorrent через выбранный интерфейс. Поле `bittorrent.udp_matched` считает датаграммы, которым классификатор назначил этот маршрут. [Сквозной тест](bench/test_bittorrent.py) запускается так же, как `bench/test_managed.py`.

## Ручная установка

Готовые шаблоны конфигураций и hardened `systemd`-юниты лежат в каталоге [`deploy/`](deploy/) (подробная инструкция для релизных архивов — в [`dist/perekat-m3/README.md`](dist/perekat-m3/README.md)).

### 1. Генерация статических ключей Noise

```bash
sudo install -d -m 0700 /etc/perekat

# На клиенте (выводит 64-символьный hex публичного ключа для peer_public_key сервера):
sudo perekatd keygen --out /etc/perekat/client.key

# На сервере (выводит 64-символьный hex публичного ключа для peer_public_key клиента):
sudo perekatd keygen --out /etc/perekat/server.key
```

*(Опционально: для нативного `gre` сгенерируйте отдельный 32-байтный ключ с правами `0600`: `head -c 32 /dev/urandom > /etc/perekat/gre.key && chmod 0600 /etc/perekat/gre.key`.)*

### 2. Выпуск сертификатов взаимного mTLS 1.3 (ECDSA P-256)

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

Разместите `ca.crt`, `server.crt`, `client.crt` и соответствующий роли закрытый ключ `.key.pem` (`chmod 0600`, `chown root:root`) в `/etc/perekat/` на каждом узле.

### 3. Настройка и валидация конфигов

Скопируйте [`deploy/examples/server.json`](deploy/examples/server.json) и [`deploy/examples/client.json`](deploy/examples/client.json) в `/etc/perekat/`, подставьте WAN IP, публичные ключи Noise и `server_name`, после чего проверьте конфигурацию:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo perekatd check-config --config /etc/perekat/server.json
sudo perekatd check-config --config /etc/perekat/client.json
```

### 4. Запуск `systemd`-службы и проверка телеметрии

```bash
sudo install -m 0644 deploy/systemd/perekat-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now perekat-server.service
```

Проверка живого состояния путей и Split-TCP:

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

## Команды CLI

```text
perekatd keygen       --out <FILE>      Создать закрытый 32-байтный ключ X25519 (0600) и вывести hex публичного ключа
perekatd public-key   --private <FILE>  Вывести 64-символьный hex публичного ключа из существующего файла ключа
perekatd check-config --config <FILE>   Проверить синтаксис JSON, права ключей, сертификаты TLS/QUIC и привязку сокетов
perekatd              --config <FILE>   Запустить демон многопутевого шлюза Perekat
```
