# Perekat M3 для Linux

Один архив подходит для обеих ролей на одной архитектуре. Устанавливайте клиент на шлюз локальной сети, сервер на узел с выходом в интернет. Если Perekat уже работает, после проверки архива перейдите к разделу **Обновление и откат**. Повторный `init` создаёт другую пару ключей.

## 1. Проверка архива и узла

Возьмите `SHA256SUMS` из доверенного источника для этого выпуска. Из каталога с архивом выполните команды в Bash. Для `uname -m` со значением `x86_64` выберите `amd64`, для `aarch64` — `arm64`. Распакуйте в новый каталог.

```bash
arch=amd64
file="perekat-m3-linux-$arch.tar.gz"
grep -F "  $file" SHA256SUMS | sha256sum -c - &&
  mkdir perekat-release &&
  tar -xzf "$file" -C perekat-release &&
  cd perekat-release/perekat-m3 &&
  ./bin/perekatd --version
```

Дальше команды выполняются из распакованного `perekat-m3`. При ошибке остановитесь. Поставляемые для обеих архитектур сборки проверены на Debian 12 и требуют glibc 2.34 или новее и libgcc. Также нужны Linux с TUN, nftables, iproute2, sysctl и права на настройку сети. Для приведённых способов установки нужен systemd. Панель уже внутри бинарника.

```bash
getconf GNU_LIBC_VERSION
test -c /dev/net/tun
command -v ip nft sysctl systemctl
ip -br -4 addr
ip rule show
sudo ss -lntup
```

Проверьте доступ к узлам в обход туннеля до изменения маршрутов. Освободите имя `pk0`, адреса `10.77.0.1` и `10.77.0.2`, на клиенте также таблицу маршрутов `48060` и приоритет `18060`. На сервере должны быть доступны UDP/443 и TCP/443. Для GRE нужен IP-протокол 47. Убедитесь, что межсетевой экран разрешает нужную пересылку. Служебный порт Split-TCP 4443 не публикуйте в WAN.

## 2. Первая установка

На доверенной машине один раз создайте пару конфигураций. Замените пример адреса, имена интерфейсов и подсеть своими. `--server-ip` задаёт локальный IPv4 сервера. Если он за NAT, добавьте `--server-endpoint` с адресом, доступным клиенту. При другом исходящем IPv4 укажите `--egress-ip`. Вместо `--client-interface wan0` для статического адреса допустим `--client-ip 192.0.2.10`.

```bash
umask 077
./bin/perekatd init --out nodes \
  --client-interface wan0 --lan-interface lan0 --lan-cidr 192.168.10.0/24 \
  --server-ip 203.0.113.10 --server-interface eth0
```

В `nodes/client.json` и `nodes/server.json` встроены секреты. Передайте на каждый узел только его файл через защищённый канал. Сохраните права `0600`. Убедитесь, что адреса и интерфейсы уже доступны. Сначала установите сервер, затем клиент. На каждом узле выбирайте один способ установки.

### Встроенный установщик

На целевой машине укажите путь к полученному файлу своей роли. Установщик создаёт `perekat.service`, включает IPv4 forwarding, копирует бинарник и настройки в `/etc/perekat/installed` и запускает службу. Раздел с `/etc` должен разрешать исполнение файлов.

```bash
node=nodes/server.json  # на клиенте — nodes/client.json
chmod 600 "$node"
sudo ./bin/perekatd check-config --config "$node" &&
  sudo ./bin/perekatd install --config "$node"
```

Дальнейшие изменения вносите в `/etc/perekat/installed/node.json`. Относительный путь `stats_file` отсчитывается от каталога конфига. Оставьте для статистики отдельный файл.

### Ручные юниты systemd

Для ручной установки используются `systemd/perekat-client.service` или `systemd/perekat-server.service`. Файлы в `examples/` требуют подстановки адресов, ключей и путей к сертификатам. Для конфига от `init` задайте абсолютный `stats_file` под `/run/perekat/`, например `/run/perekat/server-stats.json`. Юниты ограничивают запись в `/etc`. Включите `net.ipv4.ip_forward=1` в настройках sysctl на обоих узлах и проверьте его значение после перезагрузки.

```bash
role=server  # на клиенте — client
sudo sysctl -w net.ipv4.ip_forward=1
sudo install -d -m 0700 /etc/perekat
sudo install -m 0600 "nodes/$role.json" "/etc/perekat/$role.json"
sudo ./bin/perekatd check-config --config "/etc/perekat/$role.json" &&
  sudo install -m 0755 bin/perekatd /usr/local/bin/perekatd &&
  sudo install -m 0644 "systemd/perekat-$role.service" /etc/systemd/system/ &&
  sudo systemctl daemon-reload &&
  sudo systemctl enable --now "perekat-$role.service"
```

## 3. Проверка работы

Для встроенной установки задайте переменные в текущей оболочке.

```bash
unit=perekat.service
bin=/etc/perekat/installed/perekatd
cfg=/etc/perekat/installed/node.json
```

Для ручной установки используйте эти значения с ролью текущего узла.

```bash
role=server  # на клиенте — client
unit="perekat-$role.service"
bin=/usr/local/bin/perekatd
cfg="/etc/perekat/$role.json"
```

Когда оба узла запущены, проверьте их по отдельности.

```bash
sudo systemctl is-active "$unit"
sudo "$bin" health --config "$cfg" --max-age-ms 3000
sudo "$bin" status --config "$cfg"
sudo journalctl -u "$unit" -n 50 --no-pager
```

`health` возвращает 0 при свежем снимке, работающем демоне, аутентификации и доступных выбранных путях. Командам `health` и `status` нужен `stats_file`. При ошибке проверьте его путь и свободное место. С компьютера в LAN с этим шлюзом отдельно проверьте доступ к нужному сервису и ожидаемый исходящий адрес.

Панель клиента работает только на loopback. Убедитесь в `dashboard_ready=true` в выводе `status`. Для существующего клиента при необходимости добавьте в корень JSON `"dashboard_listen": "127.0.0.1:8787"` и перезапустите службу. Откройте [локальную панель](http://127.0.0.1:8787/) на клиенте или с рабочей станции через SSH.

```bash
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 user@client
```

В панели нет авторизации. Не публикуйте порт в сети. Перерыв между ответами на пробы и пауза приложения измеряют разные события. Восстановление зависит от доступных каналов, RTT и длительности обрыва. Для восстановления внутри TLS-пула нужны как минимум два соединения на каждом узле.

## 4. Обновление и откат

Запланируйте окно обслуживания. Перезапуск демона прерывает активные подключения. Проверьте конфиги новой версией на обоих узлах до обновления. Сохраните ключи и топологию. Сначала обновите сервер, затем клиент. После каждого шага повторите проверки из раздела 3.

На каждом узле задайте `unit`, `bin` и `cfg` из раздела 3. Запишите путь к резервной копии на этом узле. Если ключи и сертификаты лежат вне `/etc/perekat`, сохраните их отдельно с исходными правами.

```bash
sudo ./bin/perekatd check-config --config "$cfg" &&
  backup=$(sudo mktemp -d /root/perekat-backup.XXXXXXXX) &&
  sudo cp -a /etc/perekat "$backup/config" &&
  sudo cp -p "$bin" "$backup/perekatd" &&
  sudo cp -p "/etc/systemd/system/$unit" "$backup/$unit" &&
  printf '%s\n' "$backup"
```

Для встроенной установки используйте действующий конфиг. Если установщик сообщает о несовпадении юнита, проверьте локальные изменения, прежде чем продолжать.

```bash
sudo ./bin/perekatd install --config /etc/perekat/installed/node.json
```

При ручной установке замените только бинарник, оставив настроенный юнит на месте.

```bash
tmp=$(sudo mktemp /usr/local/bin/.perekatd.XXXXXXXX) &&
  sudo install -m 0755 bin/perekatd "$tmp" &&
  sudo mv -fT "$tmp" "$bin" &&
  sudo systemctl restart "$unit"
```

При сбое откатите обновлённые узлы в обратном порядке. Следующие команды рассчитаны на обновление без изменений конфига и юнита. Подставьте сохранённое значение `backup`, если открыли новую оболочку, и снова задайте переменные из раздела 3.

```bash
test -n "$backup" && test -n "$bin" && test -n "$unit" &&
  sudo test -x "$backup/perekatd" &&
  tmp=$(sudo mktemp "$(dirname "$bin")/.perekatd.XXXXXXXX") &&
  sudo cp -p "$backup/perekatd" "$tmp" &&
  sudo mv -fT "$tmp" "$bin" &&
  sudo systemctl restart "$unit"
sudo "$bin" health --config "$cfg"
```

Если конфиг или юнит менялись, восстановите соответствующие файлы этой же резервной копии и выполните `sudo systemctl daemon-reload` перед перезапуском. Расширенный справочник — [README.ru.md](README.ru.md). Ссылки из него на исходный код и стенды относятся к репозиторию.
