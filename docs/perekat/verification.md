# Протокол проверки общей сборки

Debian aarch64 в лабораторной VM, Cargo 1.85.1, предыдущий этап combine, профиль dev без отладочных символов. Сборка workspace прошла. В стандартном запуске 390 тестов прошли, 0 упали, 8 помечены ignored. Отдельно в одноразовых пространствах прошли device_marks, kernel_batch, worker_dns_and_shutdown, repair_cycle, real_gateway_ownership_restart_and_collision, real_lan_meters и connected_gre_uses_one_kernel_protocol_and_independent_messages. Оставшийся terminate_after_install запускает сам тест владения шлюзом.

## Воспроизведение

Из корня проекта в лабораторной VM с готовым кэшем Cargo и зависимостями из README.ru.md. Каждая команда lab получает новую сеть и временный /run. Запускайте только в тестовой VM.

```bash
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$HOME/.cache/perekat-verify"
mkdir -p "$CARGO_TARGET_DIR"
lock="$HOME/.cache/perekat-build.lock"
flock "$lock" cargo fmt --all -- --check  # известные отличия базы, см. ниже
flock "$lock" cargo build --workspace --release --locked --offline
lab() {
  sudo -n unshare --net --mount --propagation private bash -ec '
    umask 077
    mount -t tmpfs tmpfs /run
    mkdir -p /run/netns /run/lock /run/verify
    export TMPDIR=/run/verify
    ip link set lo up
    exec "$@"
  ' bash "$@"
}
lab bash -ec '
  chown "$1" "$TMPDIR"
  exec sudo -u "$1" env TMPDIR="$TMPDIR" CARGO_TARGET_DIR="$2" \
    CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 \
    flock "$3" cargo test --workspace --locked --offline
' bash "$USER" "$CARGO_TARGET_DIR" "$lock"
bin="$CARGO_TARGET_DIR/release/perekatd"
for opt in "" --multi-client --doh-stall --overflow; do
  lab python3 -Bu bench/test_dns_burst.py "$bin" $opt
done
for name in dhcp outage telemetry qos; do
  lab python3 -Bu "bench/test_$name.py" "$bin"
done
lab python3 -Bu bench/test_destination_mtu.py "$bin" --qos
lab python3 -Bu bench/test_managed.py "$bin"
lab python3 -Bu bench/test_failover.py "$bin"
lab python3 -Bu bench/test_failover.py "$bin" --managed --dual --combined
lab python3 -Bu bench/test_wan.py "$bin" --combined --standby
lab bash tests/ipv6-netns.sh "$bin"
```

Выполните на машине с Git и Node из корня той же рабочей копии. Вариант для OrbStack передаёт исходный сценарий в VM через stdin. В самой VM Git не требуется.

```bash
node --check web/app.js && node bench/test_panel_ui.js
git show 356c6d6:bench/test_managed.py | orb -m roamtun-lab bash -lc '
  pwd
  sudo -n unshare --net --mount --propagation private bash -ec "
    umask 077
    mount -t tmpfs tmpfs /run
    mkdir -p /run/netns /run/lock /run/verify
    export TMPDIR=/run/verify
    ip link set lo up
    cd bench
    exec python3 -Bu - \"$HOME/.cache/perekat-verify/release/perekatd\"
  "
'
```

Для отдельных ignored используйте пути к тестовым файлам из строк Running команды cargo test. Задайте их в переменных owner (ownership), repair (repair), daemon (perekatd, src/main.rs), linuxio (perekat_linux_io) и выполните в той же оболочке Linux с функцией lab.

```bash
parent=$(stat -Lc %i /proc/self/ns/net)
for test in device_marks real_gateway_ownership_restart_and_collision; do
  lab env RTGW_PARENT_NET="$parent" "$owner" --ignored "$test"
done
lab env RTGW_PARENT_NET="$parent" "$repair" --ignored repair_cycle
lab env RTGW_PARENT_NET="$parent" "$daemon" --ignored worker_dns_and_shutdown
lab "$daemon" --ignored kernel_batch --nocapture
lab bash -ec 'ip addr add 192.0.2.101/32 dev lo
  ip addr add 192.0.2.102/32 dev lo
  exec "$1" --ignored connected_gre' bash "$linuxio"
bash bench/test_panel.sh "$daemon"
```

## Результаты этапа combine

- Исходный managed из 356c6d6 прошёл на новом бинарнике без новых полей. Актуальный managed проверил также reload, отказ при некорректных изменениях, сохранение открытых потоков, DNS/DoH, диагностику, аварийное восстановление и штатную очистку.
- UDP failover прошёл с неверным ключом резерва, потерей одного пути и общим отказом. Совместный тест прошёл с QUIC/TLS/GRE, динамическим TLS, QoS, PMTU, устройством LAN и двумя стеками. На резерве проверены reload, прогноз для адреса VPS и домена устройства, восстановление IPv6 rule, маршрута и blackhole, доступ после удаления nft на VPS, метрики, LAN и архив. Проверены возврат, общий отказ, отсутствие обхода во время отказа и перезапуск с чтением истории. Отдельный IPv6-сценарий проверил и прежнего IPv4-клиента.
- WAN с настроенным резервным профилем прошёл холодный старт без адреса LTE, reload, привязку, смену адреса, выбор классов, DF, отказ и возврат линии. Утечек по контрольным счётчикам не обнаружено. При моделировании потерь в трёх окнах получено 40, 39 и 40 из 40 UDP-проб. Окна не измеряют паузу сходимости. В этом сценарии резервный VPS не поднимался.
- В Linux проверены help, генерация и check-config [примера](combine.md). На macOS прошёл автономный SVG-тест `node bench/test_panel_ui.js`. Установка службы и внешние сети не использовались. Сравнение производительности с исходным бинарником не проводилось. Непрерывная защита при SIGTERM требует [отдельного фильтра](network.md).

## Независимая проверка verify относительно 356c6d6

Debian aarch64, Cargo 1.85.1, один процесс сборки под общей блокировкой, зависимости из кэша. Release workspace собран. Тесты workspace в отдельной сети дали 391 passed, 0 failed, 8 ignored. Семь отдельных сценариев из списка combine прошли, восьмой служит дочерним процессом ownership. Сетевые сценарии Python и IPv6 использовали release. В обеих версиях README команды explain и reload соответствуют help и проверенным вызовам. Диагностика требует клиентского gateway с routing, reload требует того же UID, пути и сетевого пространства.

**Форматирование.** cargo fmt --all -- --check вернул 1. После форматирования только файлов с новыми отличиями осталось 64 фрагмента в 18 файлах. В исходном журнале было 65 в 19 файлах. Сравнение текстов блоков с учётом повторений без заголовков Diff in не выявило новых отличий. git diff --check прошёл.

| Направление | Проверенный результат |
|---|---|
| devices | device_marks и managed прошли. Проверены разные решения для клиентов, SNI TLS/QUIC, совпадение CLI JSON с HTTP после reload и отказ CLI для чужой подсети. |
| netlink | kernel_batch прошёл, включая отказ ядра. По 500 вызовов для восьми адресов в dev. При TTL 120 с CPU за серию 11,63 мс, p50/p95 вызова 20,5/28 мкс. Повтор с TTL 30 с дал 0,78 мс и 1,375/1,5 мкс. DNS burst прошёл во всех четырёх режимах. Для 13 клиентов получено 12 direct, 1 tunnel, 0 двойных записей. |
| repair | repair_cycle, ownership, worker_dns_and_shutdown и managed прошли. Проверены удаление таблицы, возврат DNS, коллизии, смена выхода и остановка. Одновременная потеря независимых защит вне гарантии. |
| qos | Два прогона test_qos с двунаправленным TCP и UDP, обе стороны публиковали RTT при включённом контроллере. Результаты ниже. |
| wan | Два интерфейса, холодный старт без LTE, DHCP, отказ и возврат. В трёх окнах 40/40, 40/40, 40/40. DF показал внутренние MTU 1458, 1358, 1458. Контрольные счётчики утечки нулевые. Резервный профиль задан без второго запущенного VPS. |
| tls | Тест dynamic_pool_drains_busy_slot_recovers_and_grows_again на соединениях прошёл. В managed проверялись также обычные подключения. |
| mtu | test_destination_mtu --qos прошёл на двух назначениях с MTU 1100 и 1250, включая DF, сборку фрагментов и TCP MSS. |
| ipv6 | ipv6-netns прошёл с обоими стеками, чужим источником, SIGKILL, перезапуском, старым IPv4-клиентом и очисткой. Потеря пинга при запрете IPv6 ожидаема. |
| failover | UDP прошёл потерю пути, неверный ключ, возврат, общий отказ и восстановление. Совместный тест подтвердил новый трафик через резерв. Открытый поток Split завершился при смене VPS. |
| panel | real_lan_meters и telemetry прошли, включая ENOSPC и конфликт порта. Rust проверил ограничения HTTP, приватность отчёта, метрики, архив и [свежесть диагностики](verify.md). На macOS Node проверил синтаксис, 4 ширины, 6 интервалов, 5 режимов графика, нажатие диагностики и ошибку ответа в имитации DOM. Полноценный браузер не запускался. |
| routing | Исходный managed из Git и текущий прошли. Новый тест отверг совместную смену пина и политики, проверил прежний маршрут, открытые SIP-потоки и отсутствие приватного ключа в выводе reload и explain. Проверены также ошибочный CIDR, чужая цепочка, DNS и DoH. |
| transport | DHCP сохранил TCP, первый ответ через 137 мс, затем 10/10 LAN. В outage после обрыва 5007 мс передача возобновилась через 119,2 мс, SHA совпал для 225280 байт. Совместный WAN подтвердил L3 и Split по счётчикам. |
| network | failover --managed --dual --combined прошёл reload на резерве, ремонт IPv6 и nft, возврат, потерю обоих VPS, архивирование отказа и чтение истории после перезапуска. |

**Первые неудачные запуски.** GRE-тест без адресов на lo упал на поиске интерфейса. После настройки двух тестовых /32 прошёл без изменений кода. Стенд PMTU создал GRE-ключ с лишними правами при обычной umask. check-config отказал. После исправления создания файла на 0600 сценарий прошёл при той же umask. Проверки демона не ослаблялись.

### QoS в лаборатории

По 200 UDP-проб на строку, netem 20 → 6 → 20 Мбит/с. Процентили рассчитаны для полученных ответов. Первая серия пересекалась со сборкой и другими тестами, вторая выполнена после сборки.

| Серия | Тракт | QoS | TCP вверх/вниз, Мбит/с | UDP получено | p95/p99, мс |
|---|---|---|---|---|---|
| 1 | L3 | выкл | 4,97/9,94 | 175 | 1950,75/2063,56 |
| 1 | L3 | вкл | 6,45/7,76 | 200 | 39,73/123,02 |
| 1 | Split | выкл | 7,92/7,57 | 60 | 234,07/260,97 |
| 1 | Split | вкл | 6,45/8,54 | 200 | 41,18/105,05 |
| 2 | L3 | выкл | 4,79/12,64 | 179 | 1860,05/1965,91 |
| 2 | L3 | вкл | 9,23/9,06 | 200 | 39,67/115,43 |
| 2 | Split | выкл | 5,93/6,80 | 66 | 822,66/905,48 |
| 2 | Split | вкл | 6,71/6,97 | 200 | 49,54/280,09 |

В обоих прогонах при включении QoS уменьшились потери UDP, но снизилась скорость загрузки L3. Даже при QoS p99 Split достиг 280,09 мс во второй серии. Сравнения с исходным бинарником нет. Замеры зависят от загрузки VM.

Проверки не исключают все гонки и блокировки. Контроль утечек ограничен трафиком и точками наблюдения стенда. До включения перехвата TCP возможен L3. При штатном снятии правил нужна внешняя защита. Установка systemd, внешние сети и длительная эксплуатация не проверялись.
