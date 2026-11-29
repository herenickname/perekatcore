# Perekat M3 (perekatd) — Продакшен-комплект

Универсальный point-to-point шлюз для смешанного неразмеченного трафика (игры, голос, потоковое видео, загрузки) поверх многопутевого шифрованного туннеля и встроенного Split-TCP.

## Состав архива

- `bin/perekatd` — релизный ELF-бинарник Linux (`arm64` / `amd64`, glibc, PIE, `strip = "symbols"`).
- `systemd/perekat-client.service` — hardened systemd-юнит клиентского шлюза.
- `systemd/perekat-server.service` — hardened systemd-юнит серверного шлюза.
- `examples/client.json`, `examples/server.json` — базовые универсальные конфиги:
  - Основной транспорт: `quic` (`UDP/443`, `BBR`, стандартный ALPN `h3`).
  - Резервный транспорт: `tls` (`TCP/443`, `2` параллельных потока `RingBridge`, стандартный ALPN `h2`, `http/1.1`).
  - Split-TCP: включён (`origin_cc: "bbr"`, `install_nft: true`).

## 1. Проверка контрольных сумм и установка бинарника

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf perekat-m3-linux-*.tar.gz
sudo install -m 0755 perekat-m3/bin/perekatd /usr/local/bin/perekatd
perekatd --version
```

## 2. Генерация ключей Noise и mTLS PKI

Создайте каталог `/etc/perekat` с правами `0700`:

```bash
sudo install -d -m 0700 /etc/perekat
# На клиенте:
sudo perekatd keygen --out /etc/perekat/client.key
# На сервере:
sudo perekatd keygen --out /etc/perekat/server.key
```

Команда `keygen` печатает 64-символьный hex публичный ключ для поля `peer_public_key` на противоположном конце.

Выпустите единый CA и пару клиент/серверных сертификатов ECDSA P-256 (с `SAN DNS:perekat-peer.invalid` на сервере и `EKU serverAuth` / `clientAuth`):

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
subjectAltName=DNS:perekat-peer.invalid
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -sha256 -days 3650 -subj "/CN=perekat-ca" -config /tmp/pki.cnf -extensions ca \
  -keyout ca.key -out ca.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=perekat-server" -keyout server.key.pem -out server.csr
openssl x509 -req -sha256 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -extfile /tmp/pki.cnf -extensions server -out server.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=perekat-client" -keyout client.key.pem -out client.csr
openssl x509 -req -sha256 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -extfile /tmp/pki.cnf -extensions client -out client.crt
```

Разложите `ca.crt`, а также соответствующие роли `.crt` / `.key.pem` и сертификат пира (`server.crt` / `client.crt`) в `/etc/perekat/` с правами `0600` (`chown root:root`). При необходимости дополнительного leaf-пина TLS можно добавить `peer_cert_sha256`:

```bash
openssl x509 -in server.crt -outform DER | sha256sum
```

## 3. Проверка конфигурации и запуск через systemd

Отредактируйте `examples/client.json` и `examples/server.json` (IP-адреса WAN, LAN/egress-интерфейсы, `source_cidr`, публичные ключи) и скопируйте их в `/etc/perekat/<role>.json` с правами `0600`.

Обязательно проверьте конфиг до запуска службы:

```bash
sudo perekatd check-config --config /etc/perekat/server.json
# На клиенте:
sudo perekatd check-config --config /etc/perekat/client.json
```

Установите и запустите systemd-юнит:

```bash
# На сервере:
sudo install -m 0644 perekat-m3/systemd/perekat-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now perekat-server.service

# На клиенте:
sudo install -m 0644 perekat-m3/systemd/perekat-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now perekat-client.service
```

Убедитесь, что ядро допускает forwarding (`net.ipv4.ip_forward = 1`) и на клиенте включена таблица маршрутизации/политики шлюза.

## 4. Проверка состояния в работе

Служба атомарно обновляет `/run/perekat/<role>-stats.json`:

- `running: true`, `authenticated: true`
- для `quic443`: `"transport_ready": true`, `"quic.negotiated_alpn": "h3"`
- для `tls443`: `"transport_ready": true`, `"tls.negotiated_alpn": "h2"`
- `split_tcp.enabled: true`, счётчики `active_streams`, `bytes_tx`, `bytes_rx`

Пример быстрой проверки:

```bash
sudo cat /run/perekat/client-stats.json | jq '{running,authenticated,bulk_path,realtime_path,paths:[.paths[]|{name,transport_ready,srtt_us,quic_alpn:.quic.negotiated_alpn,tls_alpn:.tls.negotiated_alpn}],split_tcp}'
```

## 5. Примечание о GRE через NAT и откате

- Прямой GRE (`IP proto 47`) не проходит через типовой домашний NAT/CGNAT, поэтому в конфигурации по умолчанию используются только пробиваемые NAT транспорты `quic` (`UDP/443`) и `tls` (`TCP/443`). GRE стоит добавлять только между узлами с белыми маршрутизируемыми IPv4 без NAT.
- Для штатного отката или остановки:

```bash
sudo systemctl disable --now perekat-client.service   # или perekat-server.service
```

При штатном `SIGTERM` демон сам удаляет созданные правила/таблицы `perekat_split_tcp`, правила маршрутизации шлюза (`pkgw_*`) и интерфейс `pk0`.
