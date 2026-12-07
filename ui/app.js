'use strict';
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/** Небольшой помощник: создаёт элементы без innerHTML (имена серверов недоверенные). */
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null) n.append(c.nodeType ? c : document.createTextNode(c));
  return n;
}
const svg = (d) => {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  for (const p of d) {
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', p);
    s.append(path);
  }
  return s;
};
const ICON = {
  refresh: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 4v7h-7'],
  close: ['M6 6l12 12', 'M18 6L6 18'],
  trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
  search: ['M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z', 'M16.2 16.2L21 21'],
};

const S = {
  servers: [], subscriptions: [], selected: null, settings: {}, platform: '',
  status: { state: 'disconnected', message: '' }, killSwitchActive: false,
  filter: 'all', sortPing: false, tab: 'servers', pending: false,
  connectedAt: 0, traffic: { up_speed: 0, down_speed: 0, up_total: 0, down_total: 0 },
  apps: null, reconnecting: false, update: null, updateDismissed: false,
  updateProgress: null, updating: false, lastChangelog: null,
};

// ───────── форматирование ─────────
function fmtBytes(n) {
  const u = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
}
const fmtSpeed = (n) => fmtBytes(n) + '/с';
const pad = (n) => String(n).padStart(2, '0');
function fmtTime(sec) {
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return (h ? pad(h) + ':' : '') + pad(m) + ':' + pad(s);
}

// ───────── сообщения ─────────
function toast(text, err = false) {
  const t = el('div', { class: 'toast' + (err ? ' err' : ''), role: err ? 'alert' : 'status' }, text);
  $('#toasts').append(t);
  setTimeout(() => {
    t.classList.add('out');
    setTimeout(() => t.remove(), 220);
  }, err ? 7000 : 3500);
}
function openDialog(d) {
  if (!d) return false;
  if (!d.open) {
    if (d.showModal) {
      try {
        d.showModal();
      } catch (e) {
        // showModal() может отказать, если документ ещё не готов или окно
        // скрыто. Немодальный open всё равно покажет содержимое.
        console.error('showModal failed:', e);
        d.setAttribute('open', '');
      }
    } else {
      d.setAttribute('open', '');
    }
  }
  // showModal() фокусирует первую кнопку и может промотать длинный диалог
  // сразу к «Понятно». Возвращаем чтение с начала.
  d.scrollTop = 0;
  if (typeof d.focus === 'function') {
    try { d.focus({ preventScroll: true }); } catch (_) {}
  }
  requestAnimationFrame(() => { d.scrollTop = 0; });
  return !!d.open;
}
function closeDialog(d) {
  if (!d) return;
  if (d.close && d.open) d.close();
  else d.removeAttribute('open');
}
async function copy(text, ok = 'Скопировано') {
  try { await navigator.clipboard.writeText(text); toast(ok); }
  catch { toast('Не удалось скопировать', true); }
}
const msg = (e) => (typeof e === 'string' ? e : (e && e.message) || String(e));

// ───────── данные ─────────
async function refresh() {
  const d = await invoke('snapshot');
  Object.assign(S, {
    servers: d.servers, subscriptions: d.subscriptions, selected: d.selected,
    settings: d.settings, status: d.status, platform: d.platform || '',
    killSwitchActive: !!d.kill_switch_active,
  });
  $('#ver').textContent = `v${d.version} · ${d.core_version}`;
  applyPlatform();
  applyFestive();
  if (S.status.state === 'connected' && !S.connectedAt) S.connectedAt = Date.now();
  renderAll();
}

function applyPlatform() {
  const android = S.platform === 'android';
  document.body.dataset.platform = S.platform || '';
  $$('#mode button').forEach((b) => {
    const m = b.dataset.mode;
    if (android) {
      b.hidden = m === 'system';
      b.disabled = false;
      b.textContent = m === 'tun' ? 'VPN' : 'Только порт';
      b.title = m === 'tun' ? 'TUN: весь трафик телефона через сервер' : 'Локальный прокси 127.0.0.1 — без перехвата трафика';
    } else if (S.platform === 'windows') {
      b.hidden = false;
      b.disabled = false;
      b.textContent = m === 'tun' ? 'Весь ПК' : m === 'system' ? 'Системный' : 'Только порт';
      b.title = m === 'tun' ? 'TUN: весь трафик Windows через сервер (нужен администратор)'
        : m === 'system' ? 'Системный прокси Windows' : 'Локальный прокси 127.0.0.1 — без перехвата трафика';
    } else {
      b.hidden = m !== 'proxy';
      b.disabled = false;
      b.textContent = 'Только порт';
    }
  });
  $$('.mode-card[data-platform="windows"]').forEach((c) => {
    c.classList.toggle('other-platform', S.platform !== 'windows');
  });
}

// ───────── левая колонка ─────────
function modeHint(mode) {
  if (mode === 'tun') {
    return S.platform === 'android'
      ? 'VPN (TUN): весь трафик телефона идёт через сервер. Android один раз попросит разрешение.'
      : 'Весь ПК (TUN): виртуальный адаптер забирает трафик Windows. Нужен запуск от имени администратора.';
  }
  if (mode === 'system') {
    return 'Системный прокси Windows: через Vela идут браузер и программы, которые учитывают настройку прокси.';
  }
  return S.platform === 'android'
    ? 'Только порт: локальный прокси 127.0.0.1. Трафик сам не перехватывается — укажите прокси в приложении.'
    : 'Только порт: локальный прокси 127.0.0.1. Ничего не меняем в системе — прокси нужно указать вручную.';
}

function renderHero() {
  const st = S.status.state;
  document.body.dataset.state = st;
  const title = { disconnected: 'Отключено', connecting: 'Подключаем…', connected: 'Подключено', error: 'Не удалось подключиться' }[st];
  $('#state-title').textContent = title;
  const pill = $('#conn-pill');
  if (pill) {
    pill.dataset.state = st;
    $('#pill-text').textContent = { disconnected: 'Отключено', connecting: 'Подключаем…', connected: 'Защищено', error: 'Ошибка' }[st];
  }
  const sel = S.servers.find((s) => s.id === S.selected);
  let sub = '';
  if (st === 'connected') sub = S.status.message || (sel && sel.name) || '';
  else if (st === 'connecting') sub = sel ? sel.name : '';
  else if (!S.servers.length) sub = 'Добавьте сервер, чтобы начать';
  else sub = sel ? 'Нажмите, чтобы подключиться к «' + sel.name + '»' : 'Выберите сервер';
  $('#state-sub').textContent = sub;
  $('#power').setAttribute('aria-label', st === 'connected' ? 'Отключить' : 'Подключить');

  const box = $('#error-box');
  box.hidden = st !== 'error';
  if (st === 'error') $('#error-text').textContent = S.status.message;

  $('#stats').hidden = st !== 'connected';
  $$('#mode button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.mode === S.settings.mode)));
  $('#mode-hint').textContent = modeHint(S.settings.mode);
  $('#apply').hidden = !(S.pending && st === 'connected');
}

function renderTraffic() {
  const t = S.traffic;
  $('#s-down').textContent = fmtSpeed(t.down_speed);
  $('#s-up').textContent = fmtSpeed(t.up_speed);
  $('#s-down-total').textContent = fmtBytes(t.down_total);
}
setInterval(() => {
  if (S.status.state === 'connected' && S.connectedAt) $('#s-time').textContent = fmtTime(Math.floor((Date.now() - S.connectedAt) / 1000));
}, 1000);

// ───────── серверы ─────────
function pingClass(ms) { return ms == null ? '' : ms < 150 ? 'good' : ms < 400 ? 'mid' : 'bad'; }
function pingText(s) {
  if (s.ping != null) return s.ping + ' мс';
  if (!s.pinged) return '';
  return ['hysteria2', 'tuic', 'wireguard'].includes(s.protocol) ? 'UDP' : 'нет ответа';
}

function visibleServers() {
  let list = S.servers.filter((s) =>
    S.filter === 'all' ? true : S.filter === 'manual' ? !s.subscription : s.subscription === S.filter);
  if (S.sortPing) {
    list = [...list].sort((a, b) => (a.ping ?? 1e9) - (b.ping ?? 1e9));
  }
  return list;
}

function renderChips() {
  const box = $('#chips');
  box.replaceChildren();
  const hasManual = S.servers.some((s) => !s.subscription);
  if (!S.subscriptions.length && !hasManual) return;
  const chip = (id, label) => el('button', { class: 'chip plain', 'aria-pressed': String(S.filter === id), onclick: () => { S.filter = id; renderServers(); renderChips(); } }, label);
  box.append(chip('all', 'Все'));
  if (hasManual && S.subscriptions.length) box.append(chip('manual', 'Свои'));
  for (const sub of S.subscriptions) {
    const n = S.servers.filter((s) => s.subscription === sub.id).length;
    const refreshBtn = el('button', { class: 'chip-btn', title: 'Обновить подписку', 'aria-label': 'Обновить подписку ' + sub.name }, svg(ICON.refresh));
    refreshBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      refreshBtn.classList.add('spinning');
      try { const r = await invoke('refresh_subscription', { id: sub.id }); toast(r.message); }
      catch (err) { toast(msg(err), true); }
      await refresh();
    });
    const delBtn = el('button', { class: 'chip-btn', title: 'Удалить подписку', 'aria-label': 'Удалить подписку ' + sub.name }, svg(ICON.close));
    delBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!confirm(`Удалить подписку «${sub.name}» и её серверы (${n})?`)) return;
      await invoke('delete_subscription', { id: sub.id });
      if (S.filter === sub.id) S.filter = 'all';
      await refresh();
    });
    const c = el('span', { class: 'chip', role: 'group' },
      el('button', { class: 'chip-label', style: 'background:none;border:0;padding:0;color:inherit', 'aria-pressed': String(S.filter === sub.id), onclick: () => { S.filter = sub.id; renderServers(); renderChips(); } }, `${sub.name} · ${n}`),
      refreshBtn, delBtn);
    c.setAttribute('aria-pressed', String(S.filter === sub.id));
    box.append(c);
  }
}

function renderSubInfo() {
  const box = $('#sub-info');
  const sub = S.subscriptions.find((s) => s.id === S.filter);
  box.hidden = !sub;
  if (!sub) return;
  box.replaceChildren();
  const parts = [];
  if (sub.updated) parts.push('обновлена ' + new Date(sub.updated * 1000).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }));
  if (sub.total) parts.push(`использовано ${fmtBytes(sub.upload + sub.download)} из ${fmtBytes(sub.total)}`);
  if (sub.expire) parts.push('действует до ' + new Date(sub.expire * 1000).toLocaleDateString('ru-RU'));
  box.append(parts.join(', '));
  if (sub.total) box.append(el('div', { class: 'bar' }, el('i', { style: `width:${Math.min(100, ((sub.upload + sub.download) / sub.total) * 100)}%` })));
}

function renderServers() {
  const list = $('#list');
  list.replaceChildren();
  const vis = visibleServers();
  $('#empty').hidden = S.servers.length > 0;
  $('#count').textContent = S.servers.length ? String(S.servers.length) : '';
  $('#sort').hidden = $('#ping').hidden = !S.servers.length;
  renderSubInfo();
  let rowIndex = 0;
  for (const s of vis) {
    const ping = el('span', { class: 'ping ' + pingClass(s.ping), 'data-ping': s.id }, pingText(s));
    const del = el('button', { class: 'del', title: 'Удалить сервер', 'aria-label': 'Удалить ' + s.name }, svg(ICON.trash));
    del.addEventListener('click', async (e) => { e.stopPropagation(); await invoke('delete_server', { id: s.id }); await refresh(); });
    const row = el('li', { class: 'row', role: 'option', tabindex: '0', 'aria-selected': String(s.id === S.selected), 'data-id': s.id },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-name' }, el('b', {}, s.name), el('span', { class: 'proto' }, s.protocol)),
        el('div', { class: 'row-addr' }, s.address ? `${s.address}:${s.port}` : '')),
      ping, del);
    const choose = async () => {
      try { await invoke('select_server', { id: s.id }); } catch (e) { toast(msg(e), true); }
      await refresh();
    };
    row.addEventListener('click', choose);
    row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(); } });
    row.style.animationDelay = Math.min(rowIndex++, 12) * 18 + 'ms';
    list.append(row);
  }
}

// ───────── настройки ─────────
function applyFestive() {
  if (window.VelaFestive) window.VelaFestive.set(S.settings.festive !== false);
}

const SETTINGS_SCHEMA = [
  { title: 'Подключение', items: [
    { k: 'mixed_port', t: 'number', label: 'Локальный порт', hint: 'Прокси HTTP и SOCKS5 на 127.0.0.1. Нужен только в режиме «Только порт».' },
    { k: 'allow_lan', t: 'switch', label: 'Доступ из локальной сети', hint: 'Другие устройства смогут использовать этот прокси. Авторизации нет — включайте только в доверенной сети.' },
    { k: 'dns_mode', t: 'select', label: 'DNS', opts: [['auto', 'Авто'], ['dot', 'DoT (шифрованный)'], ['doh', 'DoH (шифрованный)']], hint: 'DoT и DoH не откатываются в открытый DNS: при ошибке приложение просто не получит ответ.' },
    { k: 'dns_server', t: 'text', label: 'DNS-сервер', hint: 'DoT: адрес:порт. DoH: https:// URL. Пусто — Cloudflare.' },
    { k: 'dns_bootstrap', t: 'text', label: 'Bootstrap IP для DoH', hint: 'IP, к которому подключаться за DoH-сервером, чтобы не резолвить его через себя. Пусто — автоматически для Cloudflare, Google и Quad9; для другого сервера укажите IP вручную.' },
    { k: 'kill_switch', t: 'switch', label: 'Kill switch', hint: 'Windows: WFP блокирует новые подключения, кроме Vela, loopback, TUN и служебных DHCP/NDP (нужен администратор). Уже открытые соединения не разрываются. Android: не откатываться в direct при падении VPN/DNS; полный kill switch требует system Always-on VPN + «Block connections without VPN».' },
    { k: 'auto_select_best', t: 'switch', label: 'Выбирать самый быстрый сервер', hint: 'Health-check перед подключением, автоматический выбор минимальной TCP-задержки.' },
  ] },
  { title: 'Маршруты', items: [
    { k: 'bypass_ru', t: 'switch', label: 'Российские сайты напрямую', hint: 'Домены .ru, .рф, .su, Яндекс, VK и другие идут без прокси.' },
    { k: 'bypass_lan', t: 'switch', label: 'Локальная сеть напрямую', hint: 'Принтеры, NAS и роутер доступны как обычно.' },
    { k: 'direct_domains', t: 'lines', label: 'Домены напрямую', hint: 'По одному в строке. Поддерживаются full:, keyword:, regexp:' },
    { k: 'proxy_domains', t: 'lines', label: 'Домены через прокси', hint: 'Приоритетнее правил выше.' },
  ] },
  { title: 'Запуск', items: [
    { k: 'autostart', t: 'switch', label: 'Запускать вместе с Windows', hint: 'Окно сразу сворачивается в трей.' },
    { k: 'connect_on_start', t: 'switch', label: 'Подключаться при запуске' },
  ] },
  { title: 'Android per-app', items: [
    { k: 'split_mode', t: 'select', label: 'Раздельное туннелирование', opts: [['off', 'Выключено'], ['allow', 'Только выбранные приложения'], ['disallow', 'Все кроме выбранных']], hint: 'Android addAllowedApplication / addDisallowedApplication. Vela всегда вне VPN.', androidOnly: true },
    { k: 'split_apps', t: 'apps', label: 'Приложения', hint: 'Отметьте приложения. Изменения вступят после переподключения.', androidOnly: true },
  ] },
  { title: 'Оформление', items: [
    { k: 'festive', t: 'switch', label: 'Новогоднее оформление', hint: 'Снег, гирлянда и мягкие праздничные акценты. На VPN не влияет.' },
  ] },
  { title: 'Обновления', items: [
    { k: 'update', t: 'button', label: 'Проверка обновлений', button: 'Проверить обновления', hint: 'Сравнит установленную сборку с последним релизом на GitHub.' },
  ] },
];

let saveTimer = null;
function buildSettings() {
  const root = $('#tab-settings');
  root.replaceChildren();
  for (const g of SETTINGS_SCHEMA) {
    const grp = el('div', { class: 'group' }, el('h2', {}, g.title));
    for (const it of g.items) {
      // Автозапуск реализован только для Windows (schtasks).
      if (it.k === 'autostart' && S.platform && S.platform !== 'windows') continue;
      if (it.androidOnly && S.platform !== 'android') continue;
      const id = 'set-' + it.k;
      let ctl;
      const v = S.settings[it.k];
      if (it.t === 'button') {
        ctl = el('button', { type: 'button', class: 'btn', id }, it.button || 'Выполнить');
        ctl.addEventListener('click', () => checkUpdate(true));
      } else if (it.t === 'switch') {
        ctl = el('span', { class: 'switch' }, el('input', { type: 'checkbox', id, checked: !!v }), el('i'));
        $('input', ctl).addEventListener('change', (e) => setSetting(it.k, e.target.checked));
      } else if (it.t === 'number') {
        ctl = el('input', { type: 'number', id, value: v, min: 1024, max: 65535 });
        ctl.addEventListener('change', (e) => setSetting(it.k, parseInt(e.target.value, 10) || 2080));
      } else if (it.t === 'select') {
        ctl = el('select', { id }, it.opts.map(([val, name]) => el('option', { value: val, selected: val === v }, name)));
        ctl.addEventListener('change', (e) => setSetting(it.k, e.target.value));
      } else if (it.t === 'text') {
        ctl = el('input', { type: 'text', id, value: v ?? '', spellcheck: 'false' });
        ctl.addEventListener('change', (e) => setSetting(it.k, e.target.value.trim()));
      } else if (it.t === 'lines') {
        ctl = el('textarea', { id, rows: 3, spellcheck: 'false' }, (v || []).join('\n'));
        ctl.addEventListener('change', (e) => setSetting(it.k, e.target.value.split('\n').map((x) => x.trim()).filter(Boolean)));
      } else if (it.t === 'apps') {
        ctl = el('div', { class: 'app-picker', id });
        renderAppPicker(ctl, it.k, v || []);
      }
      const stack = it.t === 'lines' || it.t === 'text' || it.t === 'apps';
      const wide = stack || it.t === 'number' || it.t === 'select';
      let hint = it.hint;
      if (it.k === 'kill_switch' && S.platform === 'windows' && v && !S.killSwitchActive) {
        hint = 'WFP-фильтры не активны: запустите Vela от имени администратора, иначе kill switch не защищает. ' + hint;
      }
      grp.append(el('div', { class: 'field' + (stack ? ' stack' : '') + (wide ? ' wide' : '') },
        el('label', { for: id }, it.label), stack ? null : ctl, hint ? el('p', { class: 'hint', id: it.t === 'button' ? 'update-status' : null }, hint) : null, stack ? ctl : null));
    }
    root.append(grp);
  }
  root.append(el('div', { class: 'saved', id: 'saved' }, 'Сохранено'));
}

function renderAppPicker(root, key, selected) {
  const selectedSet = new Set((S.settings[key] || selected || []).map((x) => String(x)));
  let query = '';
  let onlySelected = false;
  let apps = [];
  let saveTimerApps = null;

  const search = el('input', { type: 'search', placeholder: 'Поиск: название или пакет', 'aria-label': 'Поиск приложений' });
  const filters = el('div', { class: 'app-filter', role: 'group', 'aria-label': 'Фильтр приложений' });
  const allBtn = el('button', { type: 'button', 'aria-pressed': 'true' }, 'Все');
  const selBtn = el('button', { type: 'button', 'aria-pressed': 'false' }, 'Выбранные');
  filters.append(allBtn, selBtn);

  const count = el('span', { class: 'app-count' }, '');
  const selectVisible = el('button', { type: 'button', class: 'link' }, 'Выбрать найденные');
  const clearAll = el('button', { type: 'button', class: 'link danger' }, 'Снять все');
  const rows = el('div', { class: 'app-rows', role: 'group', 'aria-label': 'Приложения' });

  root.replaceChildren(
    el('div', { class: 'app-tools' },
      el('label', { class: 'app-search' }, svg(ICON.search), search),
      filters),
    el('div', { class: 'app-meta' }, count, el('div', { class: 'app-links' }, selectVisible, clearAll)),
  );
  root.append(rows);
  rows.append(el('p', { class: 'hint' }, 'Загружаю список приложений…'));
  refreshCount(0);

  function persist() {
    clearTimeout(saveTimerApps);
    saveTimerApps = setTimeout(() => setSetting(key, [...selectedSet].sort()), 180);
  }

  function refreshCount(visibleCount) {
    const n = selectedSet.size;
    count.textContent = `${n ? 'Выбрано: ' + n : 'Ничего не выбрано'}${query ? ` · найдено: ${visibleCount}` : ''}`;
    selectVisible.disabled = visibleCount === 0;
    clearAll.disabled = n === 0;
  }

  function applyFilter() {
    allBtn.setAttribute('aria-pressed', String(!onlySelected));
    selBtn.setAttribute('aria-pressed', String(onlySelected));
  }

  function renderRows() {
    const q = query.trim().toLowerCase();
    const vis = apps.filter((app) => {
      if (onlySelected && !selectedSet.has(app.package)) return false;
      if (!q) return true;
      return app.name.toLowerCase().includes(q) || app.package.toLowerCase().includes(q);
    });
    rows.replaceChildren();
    if (!vis.length) {
      rows.append(el('p', { class: 'hint app-empty' },
        onlySelected ? 'Пока ничего не выбрано. Переключитесь на «Все» и отметьте приложения.'
          : 'Ничего не найдено. Попробуйте другое название или часть пакета.'));
    } else {
      for (const app of vis) {
        const input = el('input', { type: 'checkbox', checked: selectedSet.has(app.package), 'aria-label': app.name });
        input.addEventListener('change', () => {
          if (input.checked) selectedSet.add(app.package); else selectedSet.delete(app.package);
          refreshCount(vis.length);
          persist();
          if (onlySelected && !input.checked) renderRows();
        });
        rows.append(el('label', { class: 'app-row' }, input,
          el('span', { class: 'app-name' }, app.name),
          el('code', { class: 'mono muted' }, app.package)));
      }
    }
    refreshCount(vis.length);
  }

  search.addEventListener('input', () => {
    query = search.value;
    renderRows();
  });
  allBtn.addEventListener('click', () => { onlySelected = false; applyFilter(); renderRows(); });
  selBtn.addEventListener('click', () => { onlySelected = true; applyFilter(); renderRows(); });
  selectVisible.addEventListener('click', () => {
    const q = query.trim().toLowerCase();
    for (const app of apps) {
      if (onlySelected && !selectedSet.has(app.package)) continue;
      if (q && !(app.name.toLowerCase().includes(q) || app.package.toLowerCase().includes(q))) continue;
      selectedSet.add(app.package);
    }
    persist();
    renderRows();
  });
  clearAll.addEventListener('click', () => {
    selectedSet.clear();
    persist();
    renderRows();
  });

  (S.apps ? Promise.resolve(S.apps) : invoke('installed_apps')).then((list) => {
    apps = Array.isArray(list) ? list : [];
    S.apps = apps;
    if (!apps.length) {
      rows.replaceChildren(el('p', { class: 'hint' }, 'Список приложений пуст или недоступен. Раздельное туннелирование работает только на Android.'));
      refreshCount(0);
      return;
    }
    applyFilter();
    renderRows();
  }).catch((e) => {
    rows.replaceChildren(el('p', { class: 'hint' }, 'Не удалось получить список: ' + msg(e)));
    refreshCount(0);
  });
}

async function reconnect() {
  if (S.reconnecting) return;
  S.reconnecting = true;
  S.pending = false;
  renderHero();
  try {
    await invoke('disconnect');
    await invoke('connect');
  } catch (e) {
    toast(msg(e), true);
  } finally {
    S.reconnecting = false;
    renderHero();
  }
}

async function setSetting(key, value) {
  const prev = S.settings[key];
  S.settings[key] = value;
  if (key === 'festive') applyFestive();
  try {
    await invoke('set_settings', { settings: S.settings });
    const quiet = key === 'autostart' || key === 'connect_on_start' || key === 'festive';
    if (key === 'mode' && prev !== value && S.status.state === 'connected') {
      // Смена режима во время работы применяется сразу, без поиска кнопки
      // «Переподключить». Это же чинит застревание после «Только порт».
      toast('Переключаю режим…');
      await reconnect();
    } else if (!quiet && (S.status.state === 'connected' || S.status.state === 'connecting')) {
      S.pending = true;
    }
    const s = $('#saved');
    if (s) { s.classList.add('on'); clearTimeout(saveTimer); saveTimer = setTimeout(() => s.classList.remove('on'), 1500); }
    renderHero();
  } catch (e) { toast(msg(e), true); await refresh(); buildSettings(); }
}

// ───────── журнал ─────────
function addLogLine(line, scroll = true) {
  const box = $('#log');
  const cls = /\b(ERROR|FATAL|PANIC)\b/.test(line) ? 'l-err' : /\bWARN/.test(line) ? 'l-warn' : line.startsWith('—') ? 'l-sys' : '';
  box.append(el('div', { class: cls }, line));
  while (box.childElementCount > 800) box.firstChild.remove();
  if (scroll) box.scrollTop = box.scrollHeight;
}

// ───────── вкладки ─────────
function setTab(name) {
  S.tab = name;
  $$('.tabs [role=tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  for (const t of ['servers', 'log', 'settings']) $('#tab-' + t).hidden = t !== name;
  const active = $(`.tabs [data-tab="${name}"]`);
  const ind = $('#tab-ind');
  ind.style.left = active.offsetLeft + 'px';
  ind.style.width = active.offsetWidth + 'px';
  if (name === 'log') { const b = $('#log'); b.scrollTop = b.scrollHeight; }
}

function renderAll() { renderHero(); renderChips(); renderServers(); renderTraffic(); }

// ───────── действия ─────────
async function addFromText(text) {
  const btn = $('#add');
  btn.disabled = true;
  try {
    const r = await invoke('import_text', { text });
    toast(r.message + (r.errors.length ? `. Пропущено: ${r.errors.length}` : ''));
    $('#paste').value = '';
    await refresh();
  } catch (e) { toast(msg(e), true); }
  btn.disabled = false;
}
async function pasteFromClipboard() {
  try {
    const t = await navigator.clipboard.readText();
    if (!t.trim()) return toast('В буфере обмена пусто', true);
    await addFromText(t);
  } catch { toast('Нет доступа к буферу обмена. Вставьте текст в поле вручную.', true); }
}

$('#power').addEventListener('click', async () => {
  const st = S.status.state;
  S.pending = false;
  try {
    // «Подключаем…» можно отменить: раньше кнопка молча игнорировала клик,
    // из-за чего интерфейс казался зависшим.
    if (st === 'connecting') {
      await invoke('disconnect');
      toast('Подключение отменено');
      return;
    }
    if (st === 'connected') await invoke('disconnect');
    else await invoke('connect');
  } catch (e) { toast(msg(e), true); }
});
$('#apply').addEventListener('click', reconnect);
$$('#mode button').forEach((b) => b.addEventListener('click', async () => {
  const m = b.dataset.mode;
  if (m === S.settings.mode || S.reconnecting) return;
  await setSetting('mode', m);
}));
$('#error-copy').addEventListener('click', () => copy(S.status.message, 'Ошибка скопирована'));
$('#add').addEventListener('click', () => addFromText($('#paste').value));
$('#paste').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) addFromText($('#paste').value); });
$('#paste-clip').addEventListener('click', pasteFromClipboard);
// ───── QR-код: понятный сценарий вместо «магической» кнопки ─────
const qrDlg = $('#qr-dlg');
function friendlyQrError(e) {
  const raw = msg(e);
  if (/QR-код не найден/i.test(raw)) {
    return 'QR-код не найден на изображении. Сделайте скриншот, где код целиком, ровно и не размыт.';
  }
  if (/Изображение/i.test(raw)) {
    return 'Не удалось открыть файл как изображение. Подойдут PNG, JPG или WebP.';
  }
  return 'Не удалось добавить из QR: ' + raw;
}
async function processQrFile(file) {
  if (!file) return;
  const pick = $('#qr-pick');
  const drop = $('#qr-drop');
  const err = $('#qr-error');
  err.hidden = true;
  if (file.size > 12 * 1024 * 1024) {
    err.textContent = 'Файл больше 12 МБ. Выберите скриншот QR-кода поменьше.';
    err.hidden = false;
    return;
  }
  if (!/^image\//.test(file.type) && !/\.(png|jpe?g|webp|gif|bmp)$/i.test(file.name)) {
    err.textContent = 'Это не изображение. Нужен скриншот или фото QR-кода (PNG, JPG, WebP).';
    err.hidden = false;
    return;
  }
  const oldText = pick.textContent;
  pick.disabled = true;
  pick.textContent = 'Распознаю…';
  drop.classList.add('busy');
  try {
    const buf = await file.arrayBuffer();
    const r = await invoke('import_qr_image', { data: Array.from(new Uint8Array(buf)) });
    closeDialog(qrDlg);
    toast(r.message + (r.errors.length ? `. Пропущено: ${r.errors.length}` : ''));
    await refresh();
  } catch (e) {
    err.textContent = friendlyQrError(e);
    err.hidden = false;
  } finally {
    pick.disabled = false;
    pick.textContent = oldText;
    drop.classList.remove('busy');
  }
}
$('#qr').addEventListener('click', () => {
  $('#qr-error').hidden = true;
  openDialog(qrDlg);
});
$('#qr-cancel').addEventListener('click', () => closeDialog(qrDlg));
$('#qr-pick').addEventListener('click', () => $('#qr-file').click());
$('#qr-drop').addEventListener('click', () => $('#qr-file').click());
$('#qr-file').addEventListener('change', (e) => {
  const file = e.target.files && e.target.files[0];
  e.target.value = '';
  processQrFile(file);
});
const qrDrop = $('#qr-drop');
['dragenter', 'dragover'].forEach((ev) => qrDrop.addEventListener(ev, (e) => {
  e.preventDefault();
  qrDrop.classList.add('over');
}));
['dragleave', 'drop'].forEach((ev) => qrDrop.addEventListener(ev, (e) => {
  e.preventDefault();
  qrDrop.classList.remove('over');
}));
qrDrop.addEventListener('drop', (e) => {
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  processQrFile(file);
});
// Файл, брошенный мимо зоны QR, не должен уводить WebView на этот файл.
const hasFiles = (e) => !!(e.dataTransfer && [...e.dataTransfer.types].includes('Files'));
window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
window.addEventListener('drop', (e) => { if (hasFiles(e)) e.preventDefault(); });

// ───── справка по режимам ─────
const modeDlg = $('#mode-dlg');
$('#mode-help').addEventListener('click', () => openDialog(modeDlg));
$('#mode-close').addEventListener('click', () => closeDialog(modeDlg));
[modeDlg, qrDlg].forEach((d) => d.addEventListener('click', (e) => {
  if (e.target === d) closeDialog(d);
}));

// ───── ручной ввод: адрес, порт, логин, пароль ─────
const dlg = $('#manual-dlg');
const mf = { kind: $('#m-kind'), host: $('#m-host'), port: $('#m-port'), login: $('#m-login'), pass: $('#m-pass'), name: $('#m-name') };

/** Разбирает строку вида ip:port:login:pass, login:pass@ip:port, «ip порт логин пароль». */
function splitBare(t) {
  t = t.trim();
  let m;
  if ((m = t.match(/^(?:\w+:\/\/)?(.+?)@(.+):(\d{1,5})$/))) return { login: m[1].split(':')[0], pass: m[1].split(':').slice(1).join(':'), host: m[2], port: m[3] };
  if ((m = t.match(/^(?:\w+:\/\/)?([^\s:@]+):(\d{1,5})@(.+)$/))) return { host: m[1], port: m[2], login: m[3].split(':')[0], pass: m[3].split(':').slice(1).join(':') };
  const tok = t.split(/[\s;,]+/).filter(Boolean);
  if (tok.length >= 2 && /^\d{1,5}$/.test(tok[1])) return { host: tok[0], port: tok[1], login: tok[2] || '', pass: tok.slice(3).join(' ') };
  const c = t.split(':');
  if (c.length >= 2 && /^\d{1,5}$/.test(c[1]) && c[0] && !/\s/.test(c[0])) return { host: c[0], port: c[1], login: c[2] || '', pass: c.slice(3).join(':') };
  return null;
}
function openManual() {
  for (const k of ['host', 'port', 'login', 'pass', 'name']) mf[k].value = '';
  mf.kind.value = 'socks5'; mf.pass.type = 'password'; $('#m-show').textContent = 'Показать';
  $('#m-error').hidden = true;
  if (dlg.showModal) dlg.showModal(); else dlg.setAttribute('open', '');
  mf.host.focus();
}
function closeManual() { if (dlg.close) dlg.close(); else dlg.removeAttribute('open'); }
mf.host.addEventListener('paste', (e) => {
  const t = (e.clipboardData || window.clipboardData).getData('text');
  const r = splitBare(t);
  if (!r) return;
  e.preventDefault();
  mf.host.value = r.host; mf.port.value = r.port; mf.login.value = r.login; mf.pass.value = r.pass;
});
$('#m-show').addEventListener('click', () => {
  const show = mf.pass.type === 'password';
  mf.pass.type = show ? 'text' : 'password';
  $('#m-show').textContent = show ? 'Скрыть' : 'Показать';
});
async function saveManual() {
  const err = $('#m-error');
  const port = parseInt(mf.port.value, 10);
  const fail = (t) => { err.textContent = t; err.hidden = false; };
  if (!mf.host.value.trim()) return fail('Укажите адрес сервера');
  if (!(port >= 1 && port <= 65535)) return fail('Порт должен быть числом от 1 до 65535');
  try {
    const m = await invoke('add_manual_proxy', {
      kind: mf.kind.value, host: mf.host.value.trim(), port,
      login: mf.login.value.trim(), password: mf.pass.value, name: mf.name.value.trim(),
    });
    closeManual(); toast(m); await refresh();
  } catch (e) { fail(msg(e)); }
}
$('#manual').addEventListener('click', openManual);
$('#m-cancel').addEventListener('click', closeManual);
$('#m-save').addEventListener('click', saveManual);
dlg.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.tagName !== 'SELECT') { e.preventDefault(); saveManual(); } });
$('#empty-paste').addEventListener('click', pasteFromClipboard);
$('#empty-manual').addEventListener('click', openManual);
$('#sort').addEventListener('click', (e) => { S.sortPing = !S.sortPing; e.currentTarget.setAttribute('aria-pressed', String(S.sortPing)); renderServers(); });
$('#ping').addEventListener('click', async (e) => {
  const b = e.currentTarget; b.disabled = true; b.textContent = 'Проверяем…';
  await invoke('ping_all');
  b.disabled = false; b.textContent = 'Проверить задержку';
  await refresh();
});
$('#log-copy').addEventListener('click', () => copy($('#log').innerText, 'Журнал скопирован'));
$('#log-clear').addEventListener('click', async () => { await invoke('clear_logs'); $('#log').replaceChildren(); });
$$('.tabs [role=tab]').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
window.addEventListener('resize', () => setTab(S.tab));

// ───────── события из ядра приложения ─────────
listen('status', (e) => {
  const prev = S.status.state;
  S.status = e.payload;
  if (S.status.state === 'connected' && prev !== 'connected') { S.connectedAt = Date.now(); S.traffic = { up_speed: 0, down_speed: 0, up_total: 0, down_total: 0 }; renderTraffic(); }
  if (S.status.state !== 'connected') S.connectedAt = 0;
  if (S.status.state !== 'connected') S.pending = false;
  renderHero();
});
listen('traffic', (e) => { S.traffic = e.payload; renderTraffic(); });
listen('ping', (e) => {
  const s = S.servers.find((x) => x.id === e.payload.id);
  if (!s) return;
  s.ping = e.payload.ms; s.pinged = true;
  const n = document.querySelector(`[data-ping="${CSS.escape(s.id)}"]`);
  if (n) { n.textContent = pingText(s); n.className = 'ping ' + pingClass(s.ping); }
});
listen('log', (e) => addLogLine(e.payload));
listen('changed', refresh);

(async function init() {
  try {
    await refresh();
    buildSettings();
    for (const l of await invoke('get_logs')) addLogLine(l, false);
    setTab('servers');
    await showPendingChangelog();
    setTimeout(() => checkUpdate(false), 1200);
    $('#log').scrollTop = $('#log').scrollHeight;
  } catch (e) {
    toast('Ошибка запуска интерфейса: ' + msg(e), true);
  }
})();


// ───────────────────────── автообновление ─────────────────────────
function changelogLines(u) {
  const src = u && Array.isArray(u.changelog) && u.changelog.length
    ? u.changelog
    : String((u && u.notes) || '').split('\n');
  return src
    .map((line) => String(line).replace(/^[\s\-•*·]+/, '').trim())
    .filter(Boolean)
    .slice(0, 60);
}

const updateBox = el('div', { id: 'update', class: 'update', hidden: true },
  el('div', { class: 'update-text' },
    el('div', { class: 'update-head' },
      el('span', { id: 'update-badge', class: 'badge' }, 'Обновление'),
      el('b', { id: 'update-title' }, 'Доступно обновление'),
    ),
    el('span', { id: 'update-notes', class: 'muted small' }, ''),
  ),
  el('div', { class: 'update-actions' },
    el('button', { id: 'update-install', class: 'btn primary' }, 'Обновить'),
    el('button', { id: 'update-later', class: 'btn ghost' }, 'Позже'),
  ),
  el('div', { class: 'update-bar', hidden: true }, el('i', { id: 'update-fill' })),
);
$('.topbar').after(updateBox);

function renderUpdate() {
  const box = $('#update');
  if (!box) return;
  const u = S.update;
  const mandatory = !!(u && u.mandatory);
  if (!u || (S.updateDismissed && !mandatory)) { box.hidden = true; return; }
  box.hidden = false;
  box.classList.toggle('mandatory', mandatory);
  const p = S.updateProgress;
  const pct = p && p.total ? Math.min(100, Math.round((p.downloaded / p.total) * 100)) : 0;
  const badge = $('#update-badge');
  const title = $('#update-title');
  const notes = $('#update-notes');
  const btn = $('#update-install');
  const later = $('#update-later');
  const bar = $('.update-bar', box);
  badge.textContent = mandatory ? 'Обязательное' : 'Необязательное';
  later.hidden = mandatory;
  if (S.updating) {
    title.textContent = pct ? `Скачиваю обновление… ${pct}%` : 'Скачиваю обновление…';
    notes.textContent = p && p.downloaded
      ? `${fmtBytes(p.downloaded)}${p.total ? ' из ' + fmtBytes(p.total) : ''}`
      : 'Проверяю файл и SHA256';
    btn.textContent = 'Обновляю…';
    btn.disabled = true;
    bar.hidden = false;
    $('#update-fill').style.width = pct + '%';
    return;
  }
  title.textContent = (mandatory ? 'Обязательное обновление' : 'Доступно обновление')
    + (u.version ? ' ' + u.version : '');
  const lines = changelogLines(u);
  notes.textContent = lines.length
    ? lines.slice(0, 3).map((l) => '• ' + l).join('\n')
      + (lines.length > 3 ? `\n… ещё ${lines.length - 3}` : '')
    : (u.notes || 'Новая сборка Vela. Установка займёт несколько секунд.');
  btn.textContent = mandatory ? 'Обновить сейчас' : 'Обновить';
  btn.disabled = false;
  bar.hidden = true;
}

$('#update-later').addEventListener('click', () => {
  if (S.update && S.update.mandatory) return;
  S.updateDismissed = true;
  renderUpdate();
});

$('#update-install').addEventListener('click', async () => {
  if (!S.update || S.updating) return;
  const u = S.update;
  const android = S.platform === 'android';
  const url = android ? u.apk : u.windows;
  const sha256 = android ? u.sha256 : u.windows_sha256;
  if (!url) {
    toast('В update.json нет файла для этой платформы', true);
    return;
  }
  S.updating = true;
  S.updateProgress = null;
  renderUpdate();
  try {
    // Changelog сохраняем до перезапуска: после установки покажем его один раз.
    try { await invoke('remember_update', { info: u }); } catch (_) {}
    await invoke('install_update', { url, sha256: sha256 || '' });
    if (android) {
      // Системный установщик мог быть отменён. Возвращаем баннер в рабочее
      // состояние, чтобы после возврата в Vela можно было попробовать снова.
      S.updating = false;
      S.updateProgress = null;
      renderUpdate();
    }
    toast(android ? 'Открываю установщик…' : 'Обновление скачано, перезапускаю Vela…');
  } catch (e) {
    S.updating = false;
    S.updateProgress = null;
    renderUpdate();
    toast(msg(e), true);
  }
});

listen('update-progress', (e) => {
  S.updateProgress = e.payload;
  renderUpdate();
});

let updateChecking = false;

async function checkUpdate(manual = false) {
  if (updateChecking) {
    if (manual) toast('Проверка обновлений уже идёт');
    return;
  }
  updateChecking = true;
  const btn = $('#set-update');
  const status = $('#update-status');
  if (manual) {
    if (btn) { btn.disabled = true; btn.textContent = 'Проверяю…'; }
    if (status) status.textContent = 'Соединяюсь с GitHub…';
  }
  try {
    const u = await invoke('check_update');
    if (u) {
      S.update = u;
      S.updateDismissed = false;
      renderUpdate();
      const v = u.version ? ' ' + u.version : '';
      const text = (u.mandatory ? 'Обязательное обновление' : 'Доступно обновление') + v;
      if (status) status.textContent = text + '.';
      if (manual) toast(text);
    } else {
      if (status) status.textContent = 'Установлена последняя версия.';
      if (manual) toast('У вас последняя версия');
    }
  } catch (e) {
    if (status && manual) status.textContent = 'Не удалось проверить: ' + msg(e);
    if (manual) toast(msg(e), true);
    // Нет сети или релиз недоступен — автопроверка молча пропускается.
  } finally {
    updateChecking = false;
    if (btn) { btn.disabled = false; btn.textContent = 'Проверить обновления'; }
  }
}

// ───── changelog после обновления ─────
function fillChangelog(info) {
  $('#changelog-title').textContent = info.version ? `Vela ${info.version} установлена` : 'Vela обновлена';
  $('#changelog-sub').textContent = 'Что изменилось в этой сборке:';
  const list = $('#changelog-list');
  list.replaceChildren();
  const lines = changelogLines(info);
  for (const line of (lines.length ? lines : ['Улучшения стабильности и интерфейса.'])) {
    list.append(el('li', {}, line));
  }
}

async function showPendingChangelog() {
  let info;
  try {
    info = await invoke('take_update_changelog');
  } catch (e) {
    console.error('take_update_changelog failed:', e);
    toast('Не удалось прочитать список изменений: ' + msg(e), true);
    return;
  }
  if (!info) return;
  try {
    fillChangelog(info);
    if (!openDialog($('#changelog-dlg'))) {
      throw new Error('диалог не открылся');
    }
  } catch (e) {
    console.error('changelog dialog failed:', e);
    toast('Не удалось показать список изменений: ' + msg(e), true);
  }
}

$('#changelog-ok').addEventListener('click', () => closeDialog($('#changelog-dlg')));
$('#changelog-dlg').addEventListener('click', (e) => {
  if (e.target === e.currentTarget) closeDialog(e.currentTarget);
});
