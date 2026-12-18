'use strict';

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[c]);
const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });
const integer = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 0 });
const clock = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fmt = n => Number.isFinite(n) ? number.format(n) : '—';
const ms = us => us == null ? '—' : fmt(us / 1000);
const dot = color => `<span class="dot ${color}"></span>`;
const up = p => p && p.transport_ready && !p.link_down && p.inner_mtu != null;
const awaitingProbe = () => data?.latest.reachability?.state === 'unconfirmed';
const socketUp = socket => socket.online && !socket.stalled && !socket.deferred;
const partialPool = p => p.tls?.sockets?.some(socketUp) && p.tls.sockets.some(s => !s.sleeping && !s.draining && !socketUp(s));
const pathColor = p => !up(p) ? 'bad' : awaitingProbe() || partialPool(p) ? 'warn' : 'good';
const poolCount = sockets => `${sockets.filter(socketUp).length} из ${sockets.length}`;
let data, samples = [], page = 'overview', selected = -1;
let range = 1, mode = 'speed', paused = false, disconnected = false;
let timer, pending, chart, cursor = null, refreshed = 0;
const last = () => samples.at(-1);
const timeAt = t => clock.format(data.started_ms + t);
const nameOf = id => data.latest.paths.find(p => p.id === id)?.name ?? 'нет пути';

function units(value, base, names) {
  let i = 0;
  while (value >= base && i < names.length - 1) { value /= base; i++; }
  return [fmt(value), names[i]];
}

const size = n => units(n, 1024, ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ']);
const speed = n => units(n, 1000, ['бит/с', 'кбит/с', 'Мбит/с', 'Гбит/с']);
function duration(t) {
  const min = Math.floor(t / 60000);
  if (!min) return `${Math.floor(t / 1000)} с`;
  if (min < 60) return `${min} мин`;
  const hours = Math.floor(min / 60);
  return hours < 24 ? `${hours} ч ${min % 60} мин` : `${Math.floor(hours / 24)} д ${hours % 24} ч`;
}

function probeDuration(t) {
  if (!Number.isFinite(t)) return '—';
  if (t < 1000) return `${integer.format(t)} мс`;
  if (t < 60000) return `${fmt(t / 1000)} с`;
  return `${Math.floor(t / 60000)} мин ${Math.floor(t / 1000) % 60} с`;
}

function renderProbeStats(r) {
  let el = $('probe-summary');
  if (!r || disconnected || r.state === 'starting') {
    if (el) el.hidden = true;
    return;
  }
  if (!el) {
    el = document.createElement('dl');
    el.id = 'probe-summary';
    el.setAttribute('aria-label', 'Ответы на пробы по всем каналам');
    $('overview').append(el);
  }
  el.hidden = false;
  const item = (label, value, color = '') =>
    `<div><dt>${label}</dt><dd class="${color}">${value}</dd></div>`;
  const path = r.recovered_path != null && r.last_gap_ms != null ?
    ` <span>· ${esc(nameOf(r.recovered_path))}</span>` : '';
  const age = r.last_ack_age_ms == null ? '—' : probeDuration(r.last_ack_age_ms) + ' назад';
  el.innerHTML = item('Последний ответ на пробу', age, awaitingProbe() ? 'warn' : '') +
    item('Перерывы с запуска', integer.format(r.interruptions)) +
    item('Последний перерыв', probeDuration(r.last_gap_ms) + path) +
    item('Самый долгий перерыв', probeDuration(r.longest_gap_ms));
}

// Do not interpolate a daemon restart, a counter reset or a gap in telemetry.
function rate(a, b, i) {
  if (!a || !b || b.t <= a.t || b.t - a.t > 3000) return [null, null];
  const before = i < 0 ? [a.rx, a.tx] : a.paths[i];
  const after = i < 0 ? [b.rx, b.tx] : b.paths[i];
  return [0, 1].map(k => after[k] >= before[k] ? (after[k] - before[k]) * 8000 / (b.t - a.t) : null);
}

function role(p) {
  if (p.link_down) return 'Нет связи';
  if (!p.transport_ready) return 'Недоступен';
  if (!up(p) || awaitingProbe()) return 'Проверка';
  const bulk = p.id === data.latest.bulk_path, real = p.id === data.latest.realtime_path;
  if (bulk && real) return 'Основной';
  if (bulk) return 'Данные';
  return real ? 'Реалтайм' : 'Резерв';
}

function metric(title, value, unit = '', color = '', icon = '') {
  return `<div class="metric"><div class="metric-label">${icon}${title}</div>
    <div class="metric-value ${color}">${value}${unit ? `<small>${unit}</small>` : ''}</div></div>`;
}

function icon(path, color = '') {
  return `<svg class="${color}" viewBox="0 0 20 20" fill="none" stroke="currentColor"
    stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="${path}"/></svg>`;
}

function renderOverview() {
  const s = data.latest;
  const waiting = s.running && s.authenticated && awaitingProbe();
  const starting = s.running && s.authenticated && s.reachability?.state === 'starting';
  const n = s.paths.filter(up).length;
  const active = s.running && s.authenticated && [s.bulk_path, s.realtime_path]
    .every(id => s.paths.some(p => p.id === id && up(p)));
  $('tun').textContent = data.tun;
  $('uptime').textContent = `Клиент работает ${duration(last().t)}`;
  $('condition').textContent = disconnected ? 'Нет свежих данных' :
    !s.running ? 'Клиент остановлен' : waiting ? 'Нет ответов на пробы' :
    starting ? 'Проверяем связь' : active ? 'Туннель активен' :
    s.authenticated ? 'Нет маршрута' : 'Нет соединения';
  const partial = s.paths.filter(partialPool);
  const color = !active ? 'bad' : n < s.paths.length || partial.length ? 'warn' : 'good';
  $('summary').innerHTML = disconnected ? `Последний снимок в ${timeAt(last().t)}` :
    waiting ? `${dot('warn')}Без подтверждений по всем каналам · ${probeDuration(s.reachability.current_gap_ms)}` :
    starting ? `${dot('warn')}Ожидаем первый ответ на пробу` :
    `${dot(color)}Каналы в сети — ${n} из ${s.paths.length} &nbsp;·&nbsp; MTU ${s.tun_mtu}` +
    partial.map(p => `<span class="pool-note warn">${esc(p.name)} · Сокеты в сети — ${poolCount(p.tls.sockets)}</span>`).join('');
  renderProbeStats(s.reachability);
  drawNetwork(s.paths);
  renderRows(s.paths);
}

// Keep the SVG nodes alive between samples so that focus and packet motion persist.
function drawNetwork(paths) {
  const el = $('topology');
  const w = Math.max(300, el.clientWidth), compact = w < 500;
  const step = compact ? 38 : 45, h = Math.max(112, step * paths.length + 2);
  const mid = h / 2, x = w / 2, pad = compact ? 30 : 54, radius = compact ? 20 : 26;
  const half = compact ? 67 : 77;
  const end = (pos, glyph, label) => `<g transform="translate(${pos} ${mid})">
    <circle r="${radius}" fill="#151a22" stroke="#394353"/>
    <g fill="none" stroke="#c6d3e6" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
      ${glyph}</g><text y="${radius + 19}" class="endpoint">${label}</text></g>`;
  const key = [w, paths.length, data.started_ms].join('/');
  if (el.dataset.key !== key) {
    el.dataset.key = key;
    const a = pad + radius, b = x - half, bend = (b - a) * .55;
    const lanes = paths.map((p, i) => {
      const y = mid + (i - (paths.length - 1) / 2) * step;
      const d = `M${a} ${mid} C${a + bend} ${mid} ${b - bend} ${y} ${b} ${y}
        L${w - b} ${y} C${w - b + bend} ${y} ${w - a - bend} ${mid} ${w - a} ${mid}`;
      return `<a class="lane" href="#path-${p.id}" aria-label="Канал ${esc(p.name)}">
        <path class="wire" d="${d}"/><path class="flow" d="${d}" pathLength="100"/>
        <path class="flow up" d="${d}" pathLength="100"/>
        <rect class="lane-box" x="${b}" y="${y - 15}" width="${half * 2}" height="30" rx="8"/>
        <circle cx="${b + 14}" cy="${y}" r="3"/>
        <text x="${b + 25}" y="${y + 4.5}">${esc(p.transport.toUpperCase())}</text>
        <text class="rtt" x="${w - b - 12}" y="${y + 4}" text-anchor="end"></text></a>`;
    });
    el.innerHTML = `<svg viewBox="0 0 ${w} ${h}">
      ${lanes.join('')}
      ${end(pad, '<rect x="-12" y="-7" width="24" height="14" rx="3"/><path d="M-8 2h2m3 0h2m3 0h2m3 0h1"/>', 'Клиент')}
      ${end(w-pad, '<rect x="-10" y="-10" width="20" height="8" rx="2"/><rect x="-10" y="2" width="20" height="8" rx="2"/><path d="M-6 -6h1M-6 6h1"/>', 'Сервер')}
    </svg>`;
  }
  el.querySelectorAll('.lane').forEach((lane, i) => {
    const p = paths[i], waiting = up(p) && awaitingProbe(), ready = up(p) && !waiting;
    lane.classList.toggle('selected', ready && [data.latest.bulk_path, data.latest.realtime_path].includes(p.id));
    lane.classList.toggle('down', !ready);
    lane.querySelector('circle').setAttribute('fill', waiting ? 'var(--amber)' :
      !ready ? 'var(--quiet)' : partialPool(p) ? 'var(--amber)' : 'var(--green)');
    lane.querySelector('.rtt').textContent = ready && p.srtt_us != null ?
      `${integer.format(p.srtt_us / 1000)} мс` : '—';
    const rates = rate(samples.at(-2), last(), i);
    lane.querySelectorAll('.flow').forEach((line, k) => {
      line.style.display = ready && rates[k] > 0 ? '' : 'none';
      line.style.animationDuration = `${Math.max(.85, 3.8 - Math.log10(rates[k] + 1) * .32)}s`;
    });
  });
}

const intervals = {60: ['hour', 10000], 1440: ['day', 180000], 10080: ['week', 900000]};
let archive;
const historyPoints = () => range <= 15 ? samples :
  archive?.range === range && archive.start === data.started_ms ? archive.points : [];
const intervalLabel = () => ({60:'1 час', 1440:'сутки', 10080:'7 дней'})[range] || range + ' мин';
function bucket(b, start) {
  const avg = ([sum, n]) => n ? sum / n : null;
  return {...b, t:b.end - start, channels:b.paths,
    paths:b.paths.map(p => [0, 0, avg(p.rtt), avg(p.loss), !!p.state[0]]),
    queue:b.paths.map(p => p.qos_delay ? avg(p.qos_delay) : null),
    jitter:b.paths.map(p => avg(p.jitter))};
}

function gatewaySummary(list, start) {
  const {gateway_repair: g, destination_mtu: m} = data.latest;
  const total = key => list.reduce((n, p) => n + (p.t >= start ? p[key] || 0 : 0), 0);
  return (g ? (range > 15 ?
    `<p>Шлюз за период · восстановлений ${total('repairs')} · ошибок ${total('repair_failures')}</p>` :
    `<p>Шлюз с запуска · восстановлений ${g.repairs} · ошибок ${g.failures} · конфликтов ${g.conflicts}</p>`) : '') +
    (m ? `<p>PMTU сейчас · записей ${m.entries} · принято ${m.accepted} · отклонено ${m.rejected}</p>` : '');
}

function quality(list, start) {
  const labels = ['В работе', 'Нет связи', 'Транспорт недоступен', 'Нет MTU', 'Нет ответа на общие пробы'];
  const rows = data.latest.paths.map((path, i) => {
    if (selected >= 0 && selected !== i) return '';
    const totals = labels.map(() => 0);
    list.forEach((p, j) => {
      if (p.t <= start) return;
      if (p.channels) {
        p.channels[i].state.forEach((n, k) => totals[k] += n);
      } else if (j && p.t - list[j-1].t <= 3000) {
        const a = list[j-1];
        totals[a.reasons[i] || (a.probe_unconfirmed ? 4 : 0)] += p.t - Math.max(start, a.t);
      }
    });
    const observed = totals.reduce((a,b) => a+b);
    const known = observed - totals[4];
    const share = known ? fmt(totals[0] * 100 / known) + ' %' : '—';
    const details = totals.map((v,k) => v && k ? labels[k] + ' ' + probeDuration(v) : '').filter(Boolean);
    details.push('Нет данных ' + probeDuration(Math.max(0, range * 60000 - observed)));
    return `<p><b>${esc(path.name)} · доступность ${share}</b> · ${details.join(' · ')}</p>`;
  });
  const count = list.reduce((n,p) => n + (p.t >= start ? p.switches : 0), 0);
  const gaps = list.filter(p => p.t >= start && p.probe_gap_ms);
  const gapCount = gaps.reduce((sum,p) => sum + (p.probe_gaps || 1),0);
  const gapTime = gaps.reduce((sum,p) => sum + p.probe_gap_ms,0);
  let servers = '';
  if (data.latest.failover && range > 15 && list.length) {
    const total = key => list.reduce((n,p) => n + (p.t >= start ? p[key] || 0 : 0), 0);
    servers = `<p>Смена VPS · ${total('server_switches')} · Таймауты проверки · ${total('server_timeouts')}
      · Выбран резерв · ${probeDuration(total('backup_ms'))}
      · Оба недоступны · ${probeDuration(total('unavailable_ms'))}</p>`;
  }
  $('quality').innerHTML = `<b>Переключения · ${count}</b> · штрихи на графике` +
    (range > 15 ? ' · средние за ' + durationLabel(intervals[range][1]) : '') +
    (gapCount ? `<p>Перерывы общих проб · ${gapCount} · зафиксировано ${probeDuration(gapTime)}</p>` : '') +
    servers + gatewaySummary(list, start) + rows.join('') +
    (data.disk === 'failed' ? '<p>История на диске недоступна</p>' : '');
}
const durationLabel = t => t < 60000 ? probeDuration(t) : duration(t);

function devices(d) {
  $('lan').hidden = !d;
  if (!d) return;
  const rows = Object.entries(d.rows).map(([id, values]) =>
    `<div><b>Устройство ${esc(id)}</b>${['Напрямую','Туннель'].map((label,i) =>
      `<span>${label} ↑ ${size(values[2*i]).join(' ')} ↓ ${size(values[2*i+1]).join(' ')}</span>`).join('')}</div>`);
  $('lan').innerHTML = '<h2>Трафик LAN · только IPv4</h2>' + (!d.available ? 'Счётчики недоступны' :
    (d.full ? '<p>Достигнут лимит, данные могут быть неполными</p>' : '') + (rows.join('') || 'Нет трафика'));
}

function availability(i) {
  const slots = 50;
  const windows = Array(slots).fill(null), span = range * 60000;
  for (const point of historyPoints()) {
    const j = slots - 1 - Math.floor((last().t - point.t) * slots / span);
    if (j < 0 || windows[j] === false) continue;
    const states = point.channels?.[i].state;
    if (states?.slice(1,4).some(Boolean)) windows[j] = false;
    else if (states?.[4]) windows[j] = 'pending';
    else if (states && !states[0]) continue;
    else if (!point.paths[i][4]) windows[j] = false;
    else if (point.probe_unconfirmed) windows[j] = 'pending';
    else if (windows[j] == null) windows[j] = true;
  }
  const bars = windows.map((v, j) => `<rect x="${j*4}" width="2.6" height="20" rx=".8"
    fill="${v == null ? '#252932' : v === 'pending' ? 'var(--amber)' : v ? '#5cba9a' : '#e9878a'}"/>`);
  return `<svg class="timeline" viewBox="0 0 200 20" preserveAspectRatio="none" role="img"
    aria-label="Доступность за ${intervalLabel()}"><title>Красная полоса — канал был недоступен. Жёлтая — нет ответов на пробы. Серая — нет данных.</title>${bars.join('')}</svg>`;
}

function renderRows(paths) {
  if ($('path-list').dataset.start !== String(data.started_ms)) {
    $('path-list').dataset.start = data.started_ms;
    $('path-list').innerHTML = `<div class="path-row heading"><span>Транспорт</span><span>Назначение</span>
      <span></span><span>RTT</span><span>Потери</span><span>Приём</span><span>Передача</span></div>` +
      paths.map(p => `<a href="#path-${p.id}" class="path-row"></a>`).join('');
  }
  $('path-list').querySelector('.heading > :nth-child(3)').textContent = `Связь за ${intervalLabel()}`;
  $('path-list').querySelectorAll('a').forEach((row, i) => {
    const p = paths[i], [rx, tx] = rate(samples.at(-2), last(), i);
    const cell = (label, text) => `<span><small class="mobile-label">${label}</small>${text}</span>`;
    const ready = up(p) && !awaitingProbe();
    row.innerHTML = `<span class="path-title">${dot(pathColor(p))}
      <span><b>${esc(p.transport.toUpperCase())}</b><small>${esc(p.name)}</small></span></span>
      <span class="path-state ${ready ? '' : 'inactive'}">${role(p)}</span>
      ${availability(i)}
      ${cell('RTT', ready && p.srtt_us != null ? ms(p.srtt_us) + ' мс' : '—')}
      ${cell('Потери', ready && p.probe_loss_per_mille != null ? fmt(p.probe_loss_per_mille / 10) + ' %' : '—')}
      ${cell('Приём', rx == null ? '—' : speed(rx).join(' '))}
      ${cell('Передача', tx == null ? '—' : speed(tx).join(' '))}
      <span class="chevron">›</span>`;
  });
}

function renderPath(s) {
  const p = s.paths[selected];
  $('available').textContent = awaitingProbe() ? 'Нет ответов на пробы' :
    `В сети ${s.paths.filter(up).length} из ${s.paths.length}`;
  if ($('path-tabs').dataset.start !== String(data.started_ms)) {
    $('path-tabs').dataset.start = data.started_ms;
    $('path-tabs').innerHTML = s.paths.map(path =>
      `<a href="#path-${path.id}">${dot('')}<span>${esc(path.name)}</span></a>`).join('');
  }
  $('path-tabs').querySelectorAll('a').forEach((a, i) => {
    a.firstChild.className = `dot ${pathColor(s.paths[i])}`;
    if (i === selected) a.setAttribute('aria-current', 'true');
    else a.removeAttribute('aria-current');
  });
  $('path-info').innerHTML = `<h2>${esc(p.transport.toUpperCase())} · ${role(p)}</h2>
    <div class="metrics">${metric('Внутренний MTU', p.inner_mtu ?? '—', 'Б')}
    ${metric('Джиттер', up(p) && !awaitingProbe() ? ms(p.jitter_us) : '—', 'мс')}
    ${metric('Принято', ...size(p.inner_rx_bytes))}
    ${metric('Передано', ...size(p.inner_tx_bytes))}
    ${s.split_tcp && p.split_rx_bytes != null ?
      metric('Split-TCP · принято', ...size(p.split_rx_bytes), 'rx') +
      metric('Split-TCP · передано', ...size(p.split_tx_bytes), 'tx') : ''}
    ${p.wan_cost_ms != null ? metric('Стоимость WAN', p.wan_cost_ms, 'мс') : ''}
    ${p.qos ? metric('Лимит QoS', p.qos.rate_kbps, 'кбит/с') +
      metric('Задержка очереди', ms(p.qos.queue_delay_us), 'мс') +
      metric('Отброшено QoS', p.qos.drops) : ''}
    ${p.tls?.target_connections != null ? metric('Цель пула TLS', p.tls.target_connections) : ''}
    ${p.rebinds ? metric('Смены WAN', integer.format(p.rebinds)) : ''}</div>
    ${p.transport === 'tls' && p.tls ? renderSockets(p.tls.sockets) + renderConnects(p.tls) : ''}`;
}

function renderSockets(sockets) {
  if (!sockets?.length) return '';
  const cell = (label, text) => `<div><dt>${label}</dt><dd>${text}</dd></div>`;
  const rows = sockets.map(s => {
    const ready = s.online && !s.stalled;
    const color = s.sleeping || s.draining ? '' : s.stalled || s.deferred ? 'warn' : ready ? 'good' : 'bad';
    const state = s.sleeping ? 'Резерв' : s.draining ? 'Завершение передачи' : s.stalled ? 'Восстановление' : s.deferred ? 'На паузе' : ready ? 'В сети' : 'Не в сети';
    const lastFailure = [];
    if (s.last_stall_ms != null) lastFailure.push(`без прогресса ${fmt(s.last_stall_ms)} мс`);
    if (!s.stalled && s.last_recovery_ms != null) lastFailure.push(`сокет восстановлен за ${fmt(s.last_recovery_ms)} мс`);
    return `<article class="socket-row">
      <div class="socket-title"><h4>Сокет ${s.id + 1}</h4>
        <span class="${color}">${dot(color)}${state}</span></div>
      <dl>
        ${cell('RTT', ready && s.rtt_us != null ? ms(s.rtt_us) + ' мс' : '—')}
        ${cell('Без ACK', ready && s.unacked != null ? fmt(s.unacked) + ' сегм.' : '—')}
        ${cell('Без прогресса', ready && s.ack_wait_ms != null ? fmt(s.ack_wait_ms) + ' мс' : '—')}
        ${cell('В очереди', ready && s.not_sent_bytes != null ? size(s.not_sent_bytes).join(' ') : '—')}
        ${cell('Принято', size(s.rx_bytes).join(' '))}
        ${cell('Передано', size(s.tx_bytes).join(' '))}
        ${cell('Зависания', integer.format(s.stalls))}
        ${cell('Перезапуски', integer.format(Math.max(0, s.generation - 1)))}
      </dl>
      ${lastFailure.length ? `<p>Последний сбой · ${lastFailure.join(' · ')}</p>` : ''}
    </article>`;
  });
  return `<section class="socket-pool" aria-label="Сокеты TLS">
    <div class="section-title"><h3>Сокеты TLS</h3><span>В сети ${poolCount(sockets)}</span></div>
    ${rows.join('')}
  </section>`;
}

function renderConnects(tls) {
  return `<section class="tcp-connects" aria-label="Подключения TCP">
    ${metric('SYN-hedging', tls.syn_hedge ? 'Включён' : 'Выключен', '', tls.syn_hedge ? 'rx' : '')}
    ${metric('Подключения TCP', integer.format(tls.connect_attempts))}
    ${metric('Дольше 250 мс', integer.format(tls.slow_connects))}
    ${metric('Таймауты TCP', integer.format(tls.connect_timeouts))}
    ${metric('Вторые попытки', integer.format(tls.syn_hedges))}
    ${metric('Вторая быстрее', integer.format(tls.syn_hedge_wins))}
  </section>`;
}

function drawPlot() {
  const plot = $('plot');
  if (plot.parentElement.hidden || !last()) return;
  const s = data.latest, [rx, tx] = rate(samples.at(-2), last(), selected);
  const primary = selected < 0 ? s.paths.find(p => p.id === s.realtime_path) : s.paths[selected];
  const measured = up(primary) && !awaitingProbe();
  const rtt = measured ? ms(primary.srtt_us) : '—';
  const jitter = measured ? ms(primary.jitter_us) : '—';
  const loss = measured ? primary.probe_loss_per_mille : null;
  const active = selected < 0 ? ' канала реального времени' : '';
  $('qos-mode').hidden = !s.paths.some(p => p.qos);
  if ($('qos-mode').hidden && mode === 'queue') mode = 'rtt';
  const latency = mode !== 'speed';
  const start = last().t - range * 60000;
  const points = [];
  let max = 0;
  const list = historyPoints().filter(p => p.t <= last().t);
  quality(list, start);
  list.forEach((point, index) => {
    if (point.t < start) return;
    const i = selected < 0 ? s.paths.findIndex(p => p.id === point.realtime) : selected;
    const route = point.paths[i];
    const value = mode === 'queue' ? point.queue?.[i] : mode === 'jitter' ? point.jitter[i] : route?.[mode === 'loss' ? 3 : 2];
    const totals = selected < 0 ? point.bytes : point.channels?.[selected].bytes;
    const y = latency ? [!point.probe_unconfirmed && route?.[4] && value != null ? value / (mode === 'loss' ? 10 : 1000) : null] :
      totals ? totals.map(n => point.observed ? n * 8000 / point.observed : null) : rate(list[index-1], point, selected);
    max = Math.max(max, ...y);
    const prev = list[index-1]?.gateway;
    const repaired = point.repairs || (prev && point.gateway?.[0] > prev[0]);
    const failed = point.repair_failures || (prev && point.gateway?.[1] > prev[1]);
    points.push({ t: point.t, y, gap:point.gap, switches:point.switches, repaired, failed });
  });
  const delays = latency ? points.map(p => p.y[0]).filter(Number.isFinite).sort((a, b) => a - b) : [];
  const p95 = delays[Math.ceil(delays.length * .95) - 1];
  $('metrics').innerHTML = (latency ?
    metric('Задержка', rtt, 'мс', 'rx', icon('M2 10h4l3-7 3 14 3-7h3', 'rx')) +
    metric('Джиттер', jitter, 'мс', '', icon('M2 11h3l3-6 4 10 3-7h3')) :
    metric('Приём', ...speed(rx), 'rx', icon('M10 3v14m-6-6 6 6 6-6', 'rx')) +
    metric('Передача', ...speed(tx), 'tx', icon('M10 17V3M4 9l6-6 6 6', 'tx'))) +
    (latency ? metric('p95 графика', fmt(p95), mode === 'loss' ? '%' : 'мс') :
      metric('Задержка', rtt, 'мс', '', icon('M2 10h4l3-7 3 14 3-7h3'))) +
    metric('Потери', loss == null ? '—' : fmt(loss / 10), '%', '', icon('M3 16v-2m4 2v-6m4 6V7m4 9V3'));
  $('metrics').title = `Задержка и потери проб${active}${selected < 0 && primary ? ' · ' + primary.name : ''}`;

  const w = plot.clientWidth, h = plot.clientHeight, top = 26, bottom = h - 26;
  const unit = mode === 'loss' ? '%' : latency ? 'мс' : max >= 1e9 ? 'Гбит/с' : max >= 1e6 || !max ? 'Мбит/с' : max >= 1000 ? 'кбит/с' : 'бит/с';
  const scale = { 'Гбит/с': 1e9, 'Мбит/с': 1e6, 'кбит/с': 1000 }[unit] || 1;
  const peak = max / scale;
  const step = 10 ** Math.floor(Math.log10(Math.max(peak, .1) / 8));
  const cap = peak ? Math.ceil(peak / step / 4) * step * 4 : 4;
  const left = w < 500 ? 34 : 45, right = w - 5;
  const x = t => left + (t - start) / (range * 60000) * (right - left);
  const y = value => bottom - value / scale / cap * (bottom - top);
  const formatAxis = n => n < 1 && n > 0 ? String(+n.toPrecision(2)).replace('.', ',') : fmt(n);
  let svg = `<text x="0" y="10">${unit}</text>`;
  for (let i = 0; i <= 4; i++) {
    const yPos = bottom - (bottom - top) * i / 4;
    svg += `<line class="grid" x1="${left}" y1="${yPos}" x2="${right}" y2="${yPos}"/>
      <text x="0" y="${yPos + 3}">${formatAxis(cap * i / 4)}</text>`;
  }
  const ticks = w < 480 ? 3 : w < 800 ? 5 : 6;
  for (let i = 0; i <= ticks; i++) {
    const t = start + range * 60000 * i / ticks;
    const label = i === ticks ? (paused || disconnected ? timeAt(t) : 'Сейчас') : range === 10080 ? new Date(data.started_ms+t).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}) : timeAt(t);
    svg += `<text x="${x(t)}" y="${h - 3}" text-anchor="${i === ticks ? 'end' : i ? 'middle' : 'start'}">${label}</text>`;
  }
  const series = latency ? [{rtt:'Задержка', jitter:'Джиттер', queue:'Очередь QoS', loss:'Потери'}[mode]] : ['Приём', 'Передача'];
  let populated = false;
  series.forEach((_, k) => {
    const color = k ? 'var(--purple)' : 'var(--blue)';
    svg += `<defs><linearGradient id="fade${k}" x1="0" x2="0" y1="0" y2="1">
      <stop stop-color="${color}" stop-opacity=".29"/><stop offset="1" stop-color="${color}" stop-opacity=".015"/>
      </linearGradient></defs>`;
    let line = '', from, previous;
    function finishLine() {
      if (!line) return;
      svg += `<path d="${line} L${x(previous.t)} ${bottom} L${from} ${bottom} Z" fill="url(#fade${k})"/>
        <path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>`;
      line = '';
    }
    for (const point of points) {
      if (point.y[k] == null || (point.gap || previous && point.t - previous.t > (intervals[range] ? intervals[range][1] + 1500 : 3000))) finishLine();
      if (point.y[k] == null) continue;
      const xx = x(point.t).toFixed(1), yy = y(point.y[k]).toFixed(1);
      if (!line) from = xx;
      line += `${line ? 'L' : 'M'}${xx} ${yy}`;
      previous = point;
      populated = true;
    }
    finishLine();
    if (previous && previous === points.at(-1)) {
      svg += `<circle cx="${x(previous.t)}" cy="${y(previous.y[k])}" r="3.5" stroke="var(--panel)" stroke-width="1.5" fill="${color}"/>`;
    }
  });
  for (const p of points) if (p.failed || p.repaired)
    svg += `<circle cx="${x(p.t)}" cy="${top}" r="3" fill="var(--${p.failed ? 'amber' : 'green'})"><title>${p.failed ? 'Ошибка проверки шлюза' : 'Шлюз восстановлен'}</title></circle>`;
  for (const p of points) if (p.switches) svg += `<path d="M${x(p.t)} ${top}V${bottom}" stroke="var(--amber)" stroke-dasharray="3 4"><title>Переключения · ${p.switches}</title></path>`;
  $('chart').innerHTML = svg;
  $('empty-chart').hidden = populated;
  $('empty-chart').textContent = latency ? 'Нет замеров' : 'Ожидаем следующий замер…';
  plot.setAttribute('aria-label', `${series.join(' и ')}, ${unit}, за ${intervalLabel()}. Листайте значения стрелками.`);
  chart = { points, x, left, right, series, start };
  showCursor();
}

function showCursor() {
  const hint = $('tooltip'), hair = $('crosshair');
  hint.hidden = hair.hidden = true;
  if (cursor == null || !chart) return;
  const {points, x, left, right, series, start} = chart;
  const t = start + ((cursor - left) / (right - left)) * range * 60000;
  if (!points.length) return;
  const nearest = points.reduce((a, b) => Math.abs(a.t - t) < Math.abs(b.t - t) ? a : b);
  if (Math.abs(t - nearest.t) > Math.max(1500, range * 60000 / (right - left) * 2)) return;
  hint.innerHTML = `<time>${timeAt(nearest.t)}</time>` + series.map((name, k) => {
    const n = nearest.y[k];
    const text = n == null ? '—' : mode === 'loss' ? fmt(n) + ' %' : mode !== 'speed' ? fmt(n) + ' мс' : speed(n).join(' ');
    return `<div class="${k ? 'tx' : 'rx'}"><span>${name}</span><span>${text}</span></div>`;
  }).join('');
  hint.hidden = hair.hidden = false;
  const pos = x(nearest.t);
  hair.style.left = `${pos}px`;
  hint.style.left = `${pos + hint.offsetWidth + 15 < right ? pos + 12 : Math.max(0, pos - hint.offsetWidth - 12)}px`;
}

function renderExport(info) {
  if (!info) return '';
  const label = {starting: 'Запуск', ok: 'Работает', failed: 'Ошибка', late: 'Задержка'}[info.state];
  const color = info.state === 'ok' ? 'good' : 'warn';
  const age = info.last_success_age_ms;
  const since = age == null ? '—' : age < 1000 ? 'Только что' : duration(age) + ' назад';
  return `<section class="service-block"><h2>Запись статистики</h2>
    <div class="metrics">${metric('Состояние', label, '', color)}
    ${metric('Последняя запись', since)}
    ${metric('Ошибки записи', integer.format(info.failures))}</div></section>`;
}

function splitDistribution(paths) {
  const end = last();
  if (!end.split?.length) return '';
  // Measure only contiguous samples. A telemetry interruption must not look
  // like a quiet link, and the bulk path need not carry the Split-TCP stream.
  let first = end;
  for (let i = samples.length - 2; i >= 0; i--) {
    const p = samples[i];
    if (!p.split || first.t - p.t > 3000 || end.t - p.t > 5000) break;
    first = p;
  }
  const span = end.t - first.t;
  if (!span) return '<p class="hint">Ожидаем следующий замер по каналам…</p>';
  const rates = paths.map((_, i) => [0, 1].map(k => {
    const delta = end.split[i]?.[k] - first.split[i]?.[k];
    return delta >= 0 ? delta * 8000 / span : null;
  }));
  const totals = [0, 1].map(k => rates.reduce((sum, pair) => sum + pair[k], 0));
  const bar = (value, k) => {
    const percent = totals[k] ? 100 * value / totals[k] : 0;
    return `<div class="split-rate ${k ? 'tx' : 'rx'}">
      <span class="split-track"><i style="width:${percent}%"></i></span>
      <span>${value == null ? '—' : speed(value).join(' ')}</span></div>`;
  };
  return `<h3>Трафик Split-TCP по каналам</h3>
    <p class="hint">Средняя скорость за ${fmt(span / 1000)} с. Учтены заголовки кадров и повторные передачи.</p>
    <div class="split-distribution">
      <div class="split-label">Канал</div><div class="split-label">Приём</div><div class="split-label">Передача</div>
      ${paths.map((p, i) => `<div class="split-name">${dot(pathColor(p))}${esc(p.name)}</div>
        ${bar(rates[i][0], 0)}${bar(rates[i][1], 1)}`).join('')}
    </div>`;
}

function splitBuffer(tcp) {
  const {buffered_bytes: used, peak_buffered_bytes: peak, buffer_limit_bytes: limit,
    buffer_pressure_events: events} = tcp;
  if (!Number.isFinite(limit) || limit <= 0 || !Number.isFinite(used)) return '';
  const percent = n => Math.min(100, Math.max(0, 100 * n / limit));
  const usage = `${size(used).join(' ')} из ${size(limit).join(' ')}`;
  const full = used >= limit;
  return `<div class="split-buffer">
    <div class="buffer-head"><h3>Буфер Split-TCP</h3>
      <span class="${full ? 'warn' : ''}">${usage} · ${full ? 'Заполнен' : fmt(Math.min(99.9, percent(used))) + ' %'}</span>
    </div>
    <div class="buffer-track" role="meter" aria-label="Буфер Split-TCP" aria-valuemin="0"
      aria-valuemax="${limit}" aria-valuenow="${Math.min(used, limit)}" aria-valuetext="${usage}">
      <i class="${full ? 'warn' : 'rx'}" style="width:${percent(used)}%"></i>
      ${peak > 0 ? `<b style="left:${percent(peak)}%"></b>` : ''}
    </div>
    <div class="buffer-details">
      ${Number.isFinite(peak) ? `<span class="buffer-peak">Пик · ${size(peak).join(' ')}</span>` : ''}
      ${Number.isFinite(events) ? `<span>Эпизоды нехватки места · ${integer.format(events)}</span>` : ''}
    </div>
  </div>`;
}

function dnsView(v, i) {
  if (!v) return '';
  const ratio = count => v.queries ? Math.min(100, 100 * count / v.queries) : 0;
  const cached = ratio(v.cache_hits), joined = ratio(v.coalesced ?? 0);
  const help = v.queries ? `<span>${dot('rx')}Свежий кэш · ${fmt(cached)} %</span>
    ${v.coalesced == null ? '' : `<span>${dot('tx')}Объединено · ${fmt(joined)} %</span>`}` : 'Запросов пока нет';
  return `<h3>${i ? 'Дополнительный резолвер' : 'Основной резолвер'}</h3>
    <div class="metrics dns-counts">${metric('Запросы', integer.format(v.queries))}
      ${v.upstream_queries == null ? '' : metric('К резолверу', integer.format(v.upstream_queries))}
      ${metric('Из свежего кэша', integer.format(v.cache_hits), '', 'rx')}
      ${v.coalesced == null ? '' : metric('Объединено', integer.format(v.coalesced), '', 'tx')}</div>
    <div class="cache-bar"><i style="width:${cached}%"></i><i style="width:${Math.min(100 - cached, joined)}%"></i></div>
    <div class="dns-key">${help}</div>
    <div class="dns-extra"><span>Ошибки обмена <b>${integer.format(v.upstream_errors)}</b></span>
      <span>Из устаревшего кэша <b>${integer.format(v.stale_replies)}</b></span>
      <span>Повторы по TCP <b>${integer.format(v.tcp_retries)}</b></span></div>`;
}

function renderServices({dns, split_tcp: tcp, stats_export: output, paths}) {
  const views = dns ? [dns.primary, dns.secondary].map(dnsView).join('') :
    '<p class="hint">Встроенный DNS выключен.</p>';
  const overflow = dns?.udp_overflow || dns?.tcp_overflow ?
    `<p class="dns-limit warn">С запуска из-за перегрузки отклонено UDP-запросов — ${integer.format(dns.udp_overflow ?? 0)}, TCP-соединений — ${integer.format(dns.tcp_overflow ?? 0)}.</p>` : '';
  $('services-body').innerHTML = `<section class="service-block"><h2>Split-TCP</h2>
    ${tcp ? `<div class="metrics">${metric('Активные потоки', integer.format(tcp.active_streams), '', 'rx')}
      ${metric('Всего потоков', integer.format(tcp.total_streams))}
      ${metric('Повторные передачи', integer.format(tcp.retransmits))}
      ${metric('Перенесено блоков', integer.format(tcp.path_migrations))}
      ${metric('Принято', ...size(tcp.bytes_rx))}
      ${metric('Передано', ...size(tcp.bytes_tx))}</div>
      ${splitDistribution(paths)}
      ${splitBuffer(tcp)}
      ${tcp.window_probes != null ? `<h3>Окно приёма на сервере</h3>
      <div class="metrics">
        ${metric('Потоки в ожидании', integer.format(tcp.blocked_streams), '', tcp.blocked_streams ? 'warn' : '')}
        ${metric('Проверки окна', integer.format(tcp.window_probes))}
        ${metric('Возобновления', integer.format(tcp.window_resumes))}
      </div>
      <p class="hint">Если сервер приостановил приём, клиент проверяет, когда можно продолжить передачу.</p>` : ''}`
      : '<p class="hint">Split-TCP выключен.</p>'}
    </section><section class="service-block"><h2>DNS</h2>${overflow}${views}</section>${renderExport(output)}`;
}

// A busy stream can hit the limit repeatedly between two polls. Group bursts
// at the most recent event time, keeping other events in chronological order.
function groupBursts(points, field) {
  const bursts = new Map();
  let latest, previous;
  for (const point of points) {
    if (previous != null && point.t - previous > 3000) latest = null;
    previous = point.t;
    if (!point[field]) continue;
    let count = point[field];
    if (latest != null && point.t - latest <= 10000) {
      count += bursts.get(latest);
      bursts.delete(latest);
    }
    bursts.set(point.t, count);
    latest = point.t;
  }
  return bursts;
}

function renderEvents() {
  const rows = [];
  const bursts = groupBursts(samples, 'buffer_pressure_events');
  const udp = groupBursts(samples, 'dns_udp_overflow'), tcp = groupBursts(samples, 'dns_tcp_overflow');
  for (let i = 0; i < samples.length; i++) {
    const prev = samples[i - 1], cur = samples[i];
    const add = (color, message) => rows.push(`<div class="event"><time>${timeAt(cur.t)}</time>
      ${dot(color)}<span>${esc(message)}</span></div>`);
    const g = cur.gateway, last = prev?.gateway;
    if (g && last && g[0] > last[0]) add('good', 'Восстановлены объекты шлюза');
    if (g && last && g[1] > last[1]) add('warn', 'Ошибка проверки шлюза');
    if (g && last?.[2] && !g[2]) add('good', 'Проверка шлюза снова проходит');
    const f = cur.failover, old = prev?.failover;
    if (f && old && f.switches > old.switches)
      add('rx', f.backup_active ? 'Выбран резервный VPS' : 'Выбран основной VPS');
    if (f?.unavailable && !old?.unavailable) add('warn', 'Оба VPS недоступны');
    if (old?.unavailable && f && !f.unavailable) add('good', 'VPS снова доступен');
    if (f && old && f.timeouts > old.timeouts)
      add('warn', 'Таймаут проверки ' + (f.backup_active ? 'основного VPS' : 'резервного VPS'));
    if (cur.export_event === 'failed') add('warn', 'Не удалось сохранить статистику в файл');
    if (cur.export_event === 'late') add('warn', 'Запись статистики задерживается');
    if (cur.export_event === 'ok') add('good', 'Запись статистики возобновлена');
    if (cur.rebound?.length) add('rx', 'Смена привязки WAN · ' + cur.rebound.map(nameOf).join(', '));
    if (cur.probe_gap_ms > 0) {
      const path = cur.probe_recovered_path == null ? '' : ' · ' + nameOf(cur.probe_recovered_path);
      add('good', `Ответы на пробы возобновились${path} · перерыв ${probeDuration(cur.probe_gap_ms)}`);
    }
    if (cur.probe_unconfirmed && (!prev?.probe_unconfirmed || cur.probe_gap_ms > 0)) {
      add('warn', 'Нет ответов на пробы по всем каналам');
    }
    if (udp.has(cur.t)) add('warn', 'Перегрузка DNS · отклонено UDP-запросов — ' + integer.format(udp.get(cur.t)));
    if (tcp.has(cur.t)) add('warn', 'Перегрузка DNS · отклонено TCP-соединений — ' + integer.format(tcp.get(cur.t)));
    const episodes = bursts.get(cur.t);
    if (episodes) add('warn', 'Split-TCP · не хватало места в буфере' +
      (episodes > 1 ? ' × ' + integer.format(episodes) : ''));
    if (cur.window_resumes) add('good', 'Split-TCP · сервер снова готов принимать данные' +
      (cur.window_resumes > 1 ? ' × ' + integer.format(cur.window_resumes) : ''));
    for (const e of cur.socket_events ?? []) {
      const label = `${nameOf(e.path)} · Сокет ${e.id + 1}`;
      if (e.reconnect) add('rx', `${label} переподключён`);
      if (e.stalls) {
        const detail = e.wait_ms == null ? '' : ` · без прогресса ${fmt(e.wait_ms)} мс`;
        add('warn', `${label} завис${e.stalls > 1 ? ' × ' + e.stalls : ''}${detail}`);
      }
      if (e.recovered) {
        const delay = e.recovery_ms == null ? '' : ` за ${fmt(e.recovery_ms)} мс`;
        add('good', `${label} восстановлен${delay}`);
      }
    }
    if (!prev) continue;
    if (cur.t - prev.t > 3000) {
      add('warn', 'Перерыв в измерениях');
      continue;
    }
    if (prev.auth !== cur.auth) add(cur.auth ? 'good' : 'bad', cur.auth ? 'Сессия установлена' : 'Сессия прервана');
    cur.paths.forEach((path, j) => {
      if (path[4] === prev.paths[j][4]) return;
      add(path[4] ? 'good' : 'bad', `${data.latest.paths[j].name} ${path[4] ? 'снова доступен' : 'недоступен'}`);
    });
    for (const [k, label] of [['bulk', 'Данные'], ['realtime', 'Реалтайм']]) {
      if (prev[k] !== cur[k]) add('rx', `${label} · ${nameOf(prev[k])} → ${nameOf(cur[k])}`);
    }
  }
  $('events-body').innerHTML = rows.reverse().join('') ||
    '<p class="hint">За этот интервал событий не было.</p>';
}


function render() {
  const match = location.hash.match(/^#path-(\d+)$/);
  page = match ? 'paths' : ['paths', 'services', 'events', 'diagnostics'].includes(location.hash.slice(1)) ?
    location.hash.slice(1) : 'overview';
  for (const a of document.querySelectorAll('nav a')) {
    if (a.hash === '#' + page) {
      a.setAttribute('aria-current', 'page');
      document.title = `Perekat · ${a.textContent}`;
    } else a.removeAttribute('aria-current');
  }
  const state = paused ? 'paused' : disconnected ? 'lost' : data ? 'ok' : 'waiting';
  document.body.dataset.state = state;
  $('feed').textContent = { paused: 'Пауза', lost: 'Нет связи', ok: 'В эфире', waiting: 'Подключение' }[state];
  const warning = {
    failed: 'Не удалось записать статистику в файл. Проверьте свободное место и права на каталог. Панель продолжает получать данные.',
    late: 'Запись статистики задерживается. Панель продолжает получать данные.'
  }[data?.latest.stats_export?.state];
  $('notice').hidden = !!data && !disconnected && !warning;
  $('notice').textContent = disconnected ?
    'Клиент не обновляет данные. Проверьте perekatd и подключение к панели. Повторяем запрос автоматически.' :
    warning || 'Ожидаем первый снимок клиента…';
  $('pause').disabled = !data || (disconnected && !paused);
  if (!data) return;
  const s = data.latest;
  selected = page !== 'paths' ? -1 : Math.max(0, s.paths.findIndex(p => p.id === (match ? +match[1] : s.bulk_path)));
  $('clock').textContent = timeAt(last().t);
  $('version').textContent = `Perekat ${data.version}`;
  const f = s.failover;
  const server = !f ? '' : (f.unavailable ? 'Оба VPS недоступны' :
    f.backup_active ? 'Выбран резервный VPS' : 'Выбран основной VPS') +
    (f.probing ? ' · Проверка ' + (f.backup_active ? 'основного' : 'резервного') : '') + ' · ';
  $('footnote').textContent = server + `${data.tun} · Быстрые переключения — ${s.fast_switches}`;
  for (const id of ['overview', 'paths', 'services', 'events', 'diagnostics']) $(id).hidden = page !== id;
  $('traffic').hidden = !['overview', 'paths'].includes(page);
  $('channels').hidden = page !== 'overview';
  if (page === 'overview') { renderOverview(); devices(data.devices); }
  if (page === 'paths') renderPath(s);
  if (page === 'services') renderServices(s);
  if (page === 'events') renderEvents();
  drawPlot();
}

function clearCursor() { cursor = null; showCursor(); }
$('plot').addEventListener('pointermove', e => {
  cursor = e.clientX - $('plot').getBoundingClientRect().left;
  showCursor();
});
$('plot').addEventListener('pointerleave', clearCursor);
$('plot').addEventListener('blur', clearCursor);
$('plot').addEventListener('keydown', e => {
  if (e.key === 'Escape') clearCursor();
  if (!chart || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
  e.preventDefault();
  const { points, x } = chart;
  const next = e.key === 'ArrowLeft'
    ? points.findLast(p => x(p.t) < (cursor ?? Infinity) - .01)
    : points.find(p => x(p.t) > (cursor ?? 0) + .01);
  if (next) { cursor = x(next.t); showCursor(); }
});
for (const el of document.querySelectorAll('button[data-range],button[data-mode]')) {
  el.addEventListener('click', () => {
    if (el.dataset.range) {
      range = Number(el.dataset.range);
      clearTimeout(timer);
      poll();
    }
    if (el.dataset.mode) mode = el.dataset.mode;
    for (const b of el.parentNode.children) b.setAttribute('aria-pressed', b === el);
    clearCursor();
    render();
  });
}

window.addEventListener('hashchange', () => {
  clearCursor();
  render();
  window.scrollTo(0, 0);
});
new ResizeObserver(() => {
  if (page === 'overview' && data) drawNetwork(data.latest.paths);
  drawPlot();
}).observe(document.querySelector('main'));

async function poll() {
  if (paused || pending || document.hidden) return;
  const controller = new AbortController();
  pending = controller;
  const timeout = setTimeout(() => controller.abort(), 3500);
  const get = async query => {
    const response = await fetch('/api/live' + query, {
      signal: controller.signal, cache: 'no-store', credentials: 'omit'
    });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    return response.json();
  };
  try {
    let reply = await get(last() ? '?since=' + last().t : '');
    const restarted = !!data && reply.started_ms !== data.started_ms;
    if (restarted) reply = await get('');
    if (paused) return;
    if (reply.latest && ((!restarted && last()) || reply.history.length)) {
      if (data?.started_ms !== reply.started_ms) samples = [];
      for (const point of reply.history) {
        const prev = last();
        if (prev && point.t === prev.t) samples[samples.length - 1] = point;
        else if (!prev || point.t > prev.t) samples.push(point);
      }
      if (samples.length) {
        const oldest = last().t - 900000;
        samples = samples.filter(point => point.t >= oldest);
        data = reply;
      }
    }
    const wanted = range;
    if (intervals[wanted] && data && (archive?.range !== wanted || archive.start !== data.started_ms ||
        performance.now() - archive.at > 10000)) {
      const response = await fetch('/api/' + intervals[wanted][0], {signal:controller.signal, credentials:'omit'});
      if (!response.ok) throw new Error('history');
      const [start, rows] = await response.json();
      if (!paused && start === data.started_ms)
        archive = {range:wanted, start, at:performance.now(), points:rows.map(b => bucket(b,start))};
    }
    refreshed = performance.now() - reply.age_ms;
    disconnected = reply.age_ms > 3000 || (!reply.latest && !!data);
  } catch {
    if (!paused) disconnected = true;
  } finally {
    clearTimeout(timeout);
    pending = null;
    if (!paused && !document.hidden) timer = setTimeout(poll, 1000);
  }
  render();
}

$('pause').addEventListener('click', () => {
  paused = !paused;
  const btn = $('pause');
  btn.title = paused ? 'Возобновить обновление' : 'Приостановить обновление';
  btn.setAttribute('aria-label', btn.title);
  btn.setAttribute('aria-pressed', paused);
  btn.querySelector('path').setAttribute('d', paused ? 'M5 3l7 5-7 5z' : 'M5 3v10M11 3v10');
  clearTimeout(timer);
  if (paused) {
    pending?.abort();
    render();
  } else resume();
});
function resume() {
  if (paused) return;
  if (data && performance.now() - refreshed > 3000) {
    disconnected = true;
    render();
    $('feed').textContent = 'Обновление';
    $('notice').textContent = 'Запрашиваем свежие данные…';
  }
  poll();
}
document.addEventListener('visibilitychange', () => {
  clearTimeout(timer);
  if (!document.hidden) resume();
});
render();
poll();

$('explain').addEventListener('click', async () => {
  const output = $('forecast');
  $('explain').disabled = true;
  output.textContent = 'Проверяем правила…';
  try {
    const response = await fetch('/api/explain', {credentials: 'omit', cache: 'no-store', redirect: 'error', headers: {
      'X-Perekat-Client': $('client-ip').value.trim(),
      'X-Perekat-Target': $('destination').value.trim()
    }});
    if (!response.ok) throw Error();
    const v = await response.json();
    const lines = [`Прогноз · ${v.route} (${v.reason})`, `DNS · ${v.dns}`];
    if (v.source) lines.push('Правило для ' + v.source);
    if (v.suffix) lines.push('Суффикс · ' + v.suffix);
    if (v.cidr) lines.push('Сеть · ' + v.cidr);
    lines.push('Настроены · ' + v.configured_transports.join(', '));
    lines.push('Готовы по снимку · ' + (v.observed_ready ? (v.observed_ready.join(', ') || 'нет готовых') : 'нет данных'));
    const ttl = v.observed_ttl_seconds;
    if (ttl) lines.push(`Остаток TTL по наблюдениям · direct ${ttl.direct} с, tunnel ${ttl.tunnel} с`);
    output.textContent = lines.join('\n');
  } catch {
    output.textContent = 'Проверьте IPv4 клиента в LAN, домен или адрес назначения и наличие настроек routing.';
  } finally { $('explain').disabled = false; }
});
