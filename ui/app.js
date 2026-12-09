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
const svg = (name, cls = 'icon') => {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('class', cls);
  s.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '#i-' + name);
  s.append(use);
  return s;
};
const ICON = {
  refresh: 'refresh-cw',
  close: 'x',
  trash: 'trash-2',
  search: 'search',
};

const S = {
  servers: [], subscriptions: [], selected: null, settings: {}, platform: '',
  status: { state: 'disconnected', message: '' }, killSwitchActive: false,
  filter: 'all', sortPing: false, tab: 'servers', pending: false,
  connectedAt: 0, traffic: { up_speed: 0, down_speed: 0, up_total: 0, down_total: 0 },
  apps: null, reconnecting: false, update: null, updateDismissed: false,
  updateProgress: null, updating: false, updateError: '', lastChangelog: null,
  version: '', buildTime: 0, updateCheckedAt: 0,
  wantConnected: false, retryTimer: null, retryAt: 0, retryDelay: 3000, retryCount: 0,
  offline: !navigator.onLine,
  coreLines: [],
  soundOn: localStorage.getItem('vela-sound') !== 'off',
};

// ───────── светлая / тёмная тема ─────────
const THEME_MODES = ['system', 'light', 'dark'];
const THEME_LABELS = { system: 'Системная', light: 'Светлая', dark: 'Тёмная' };
const themeMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
const reduceMotion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };

function currentThemeMode() {
  const saved = localStorage.getItem('vela-theme-mode');
  return THEME_MODES.includes(saved) ? saved : 'dark';
}
function resolvedTheme(mode = currentThemeMode()) {
  if (mode === 'light' || mode === 'dark') return mode;
  return themeMedia && themeMedia.matches ? 'dark' : 'light';
}
function syncMetaTheme() {
  const meta = $('#meta-theme');
  if (!meta) return;
  const css = getComputedStyle(document.body);
  const color = (css.getPropertyValue('--m3-surface') || css.getPropertyValue('--ink') || '').trim();
  if (color) meta.setAttribute('content', color);
}
function withViewTransition(change) {
  if (!document.startViewTransition || reduceMotion.matches) {
    change();
    return;
  }
  try { document.startViewTransition(change); } catch (_) { change(); }
}
function applyTheme(mode, save = true) {
  if (!THEME_MODES.includes(mode)) mode = 'system';
  const next = resolvedTheme(mode);
  const changed = document.body.dataset.theme !== next;
  const commit = () => { document.body.dataset.theme = next; };
  if (changed) withViewTransition(commit); else commit();
  if (save) localStorage.setItem('vela-theme-mode', mode);
  $$('.m3-seg [data-theme-mode]').forEach((b) => {
    b.setAttribute('aria-checked', String(b.dataset.themeMode === mode));
  });
  syncMetaTheme();
}
if (themeMedia && themeMedia.addEventListener) {
  themeMedia.addEventListener('change', () => {
    if (currentThemeMode() === 'system') applyTheme('system', false);
  });
}
applyTheme(currentThemeMode(), false);

// ───────── акцентная тема ─────────
const ACCENTS = ['teal', 'amber', 'violet', 'mono'];
const ACCENT_LABELS = { teal: 'Бирюза', amber: 'Янтарь', violet: 'Неон', mono: 'Монохром' };
function currentAccent() {
  const saved = localStorage.getItem('vela-accent');
  return ACCENTS.includes(saved) ? saved : 'violet';
}
function renderThemeLabels() {
  const label = ACCENT_LABELS[currentAccent()];
  $$('.theme-current').forEach((n) => { n.textContent = label; });
}
function applyAccent(name, save = true) {
  if (!ACCENTS.includes(name)) name = 'mono';
  const changed = document.body.dataset.accent !== name;
  const commit = () => { document.body.dataset.accent = name; };
  if (changed) withViewTransition(commit); else commit();
  if (save) localStorage.setItem('vela-accent', name);
  $$('.theme-card').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.accent === name)));
  renderThemeLabels();
  syncMetaTheme();
}
applyAccent(currentAccent(), false);
function bindAccentPicker(root) {
  $$('.theme-card', root).forEach((b) => b.addEventListener('click', () => applyAccent(b.dataset.accent)));
}

// ───────── стиль оформления ─────────
const SKINS = ['neumorph', 'normal', 'pixel'];
const SKIN_LABELS = { neumorph: 'Неоморфизм', normal: 'Обычный', pixel: 'Pixel' };
const SKIN_HINTS = { neumorph: 'Мягкие тени', normal: 'Плоский', pixel: 'Material 3' };
function currentSkin() {
  const saved = localStorage.getItem('vela-skin');
  return SKINS.includes(saved) ? saved : 'pixel';
}
function applySkin(name, save = true) {
  if (!SKINS.includes(name)) name = 'pixel';
  const changed = document.body.dataset.skin !== name;
  const commit = () => { document.body.dataset.skin = name; };
  if (changed) withViewTransition(commit); else commit();
  if (save) localStorage.setItem('vela-skin', name);
  $$('.skin-card').forEach((b) => {
    b.setAttribute('aria-pressed', String(b.dataset.skinOption === name));
  });
  syncMetaTheme();
}
function skinCard(name) {
  return el('button', {
    type: 'button', class: 'skin-card', 'data-skin-option': name,
    'aria-pressed': String((document.body.dataset.skin || currentSkin()) === name),
    title: SKIN_LABELS[name],
  },
  el('span', { class: 'skin-shot', 'aria-hidden': 'true' },
    el('span', { class: 'ss-top' }),
    el('span', { class: 'ss-side' }),
    el('span', { class: 'ss-main' },
      el('span', { class: 'ss-dot' }),
      el('span', { class: 'ss-line' }),
      el('span', { class: 'ss-line short' }))),
  el('span', { class: 'skin-name' },
    el('b', {}, SKIN_LABELS[name]),
    el('small', {}, SKIN_HINTS[name])),
  svg('check', 'icon skin-check'));
}
function mountSkinPicker(root) {
  if (!root) return;
  root.replaceChildren(...SKINS.map(skinCard));
  root.addEventListener('click', (e) => {
    const card = e.target.closest('.skin-card');
    if (card && root.contains(card)) applySkin(card.dataset.skinOption);
  });
  applySkin(document.body.dataset.skin || currentSkin(), false);
}
applySkin(currentSkin(), false);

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
  if (err) text = friendlyError(text);
  const t = el('div', { class: 'toast' + (err ? ' err' : ''), role: err ? 'alert' : 'status' },
    svg(err ? 'triangle-alert' : 'circle-check'), el('span', {}, text));
  $('#toasts').append(t);
  setTimeout(() => {
    t.classList.add('out');
    setTimeout(() => t.remove(), 220);
  }, err ? 7000 : 3500);
}
function openDialog(d) {
  if (d && d._closeTimer) {
    clearTimeout(d._closeTimer);
    d._closeTimer = null;
  }
  if (!d) return false;
  d.classList.remove('closing');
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
  if (!d || !d.open || d._closeTimer) return;
  const finish = () => {
    d._closeTimer = null;
    d.classList.remove('closing');
    if (d.close && d.open) d.close();
    else d.removeAttribute('open');
  };
  if (reduceMotion.matches) { finish(); return; }
  d.classList.add('closing');
  d._closeTimer = setTimeout(finish, 190);
}
async function copy(text, ok = 'Скопировано') {
  try { await navigator.clipboard.writeText(text); toast(ok); }
  catch { toast('Не удалось скопировать', true); }
}
const msg = (e) => (typeof e === 'string' ? e : (e && e.message) || String(e));

// ───────── понятные ошибки ─────────
// Ядро пишет технические ошибки (io, TLS, HTTP-код). Переводим частые случаи
// на человеческий и даём подсказку, что делать. Сырой текст остаётся в журнале
// и в «Скопировать ошибку», ничего не теряем.
const ERROR_HINTS = [
  [/требует прав администратора|requires administrator|access is denied|отказано в доступе/i,
    'Нужны права администратора', 'Закройте Vela и запустите exe через «Запуск от имени администратора». TUN и Windows kill switch без этого не работают.'],
  [/не удалось занять порт|address already in use|10048/i,
    'Порт уже занят', 'Закройте программу, которая использует этот порт, или смените «Локальный порт» в настройках.'],
  [/connection refused|отказано в подключении|10061/i,
    'Сервер отклонил подключение', 'Проверьте адрес и порт: сервер может быть выключен или недоступен.'],
  [/timed out|таймаут|время ожидания|10060/i,
    'Сервер не ответил вовремя', 'Возможна блокировка или медленная сеть. Попробуйте другой сервер.'],
  [/HTTP-прокси ответил: HTTP\/1\.[01] 40[13]/i,
    'Сервер не принял логин или пароль', 'Проверьте данные прокси: логин, пароль и тип (HTTP/HTTPS).'],
  [/HTTP-прокси ответил: HTTP\/1\.[01] 50[234]/i,
    'Сервер временно недоступен', 'Сервер перегружен или упал. Попробуйте позже или выберите другой сервер.'],
  [/HTTP-прокси ответил/i,
    'Прокси вернул ошибку', 'Подробности в журнале. Попробуйте другой сервер или проверьте данные прокси.'],
  [/certificate|сертификат|invalid peer|TLS/i,
    'Ошибка TLS-сертификата', 'Сертификат сервера мог истечь или соединение подменяют.'],
  [/DNS|dns/i,
    'Проблема с DNS', 'Попробуйте другой DNS-сервер или режим DNS в настройках.'],
];
function friendlyError(raw) {
  const text = String(raw || '');
  const hit = ERROR_HINTS.find(([re]) => re.test(text));
  return hit ? hit[1] : text;
}
function errorHint(raw) {
  const text = String(raw || '');
  const hit = ERROR_HINTS.find(([re]) => re.test(text));
  return hit ? hit[2] : '';
}
// Такие ошибки не исправятся сами: ретраить их бессмысленно и вредно —
// пользователь видит бесконечное «Переподключение через…».
const FATAL_ERRORS = /требует прав администратора|requires administrator|access is denied|отказано в доступе|не удалось занять порт|address already in use|10048/i;
const isFatalError = (raw) => FATAL_ERRORS.test(String(raw || ''));
// Ошибки загрузки обновления: технический текст reqwest пользователю не нужен.
const UPDATE_NET_ERRORS = /error sending request|failed to fetch|network error|connection refused|dns|timed out|время ожидания/i;
function updateErrorText(raw) {
  const text = String(raw || '');
  if (UPDATE_NET_ERRORS.test(text)) {
    return 'Не удалось скачать обновление: нет связи с GitHub. Проверьте интернет и нажмите «Повторить загрузку».';
  }
  return friendlyError(text) || text;
}

// ───────── данные ─────────
async function refresh() {
  const d = await invoke('snapshot');
  Object.assign(S, {
    servers: d.servers, subscriptions: d.subscriptions, selected: d.selected,
    settings: d.settings, status: d.status, platform: d.platform || '',
    killSwitchActive: !!d.kill_switch_active, version: d.version || '',
    buildTime: d.build_time || 0,
  });
  $('#ver').textContent = `v${d.version} · ${d.core_version}`;
  applyPlatform();
  applyFestive();
  if (S.status.state === 'connected') S.wantConnected = true;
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

function retryText() {
  if (!S.retryAt) return '';
  const sec = Math.max(1, Math.ceil((S.retryAt - Date.now()) / 1000));
  return `Переподключение через ${sec} с… Питание отменит.`;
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
  else if (st === 'error') {
    sub = retryText();
    if (!sub) {
      const friendly = friendlyError(S.status.message);
      sub = friendly === 'Нужны права администратора'
        ? 'Запустите Vela от имени администратора'
        : friendly === 'Порт уже занят'
          ? 'Освободите порт или смените его в настройках'
          : 'Проверьте журнал или попробуйте другой сервер';
    }
  }
  else if (!S.servers.length) sub = 'Добавьте сервер, чтобы начать';
  else sub = sel ? 'Нажмите, чтобы подключиться к «' + sel.name + '»' : 'Выберите сервер';
  $('#state-sub').textContent = sub;
  const powerLabel = st === 'connecting' ? 'Отменить подключение'
    : st === 'error' ? 'Отключить и остановить переподключение'
    : st === 'connected' ? 'Отключить' : 'Подключить';
  $('#power').setAttribute('aria-label', powerLabel);
  $('#power').title = powerLabel;

  const box = $('#error-box');
  box.hidden = st !== 'error';
  if (st === 'error') {
    const raw = S.status.message;
    $('#error-text').textContent = friendlyError(raw) || raw;
    $('#error-hint').textContent = errorHint(raw);
  }

  $('#stats').hidden = st !== 'connected';
  $$('#mode button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.mode === S.settings.mode)));
  $('#mode-hint').textContent = modeHint(S.settings.mode);
  $('#apply').hidden = !(S.pending && st === 'connected');
  renderCore();
}

const CORE_MODE = { tun: 'Весь ПК', system: 'Системный прокси', proxy: 'Только порт' };
function renderCore() {
  const panel = $('#core-panel');
  if (!panel) return;
  const st = S.status.state;
  if (st === 'disconnected') { panel.hidden = true; return; }
  panel.hidden = false;
  panel.dataset.state = st;
  $('#core-phase').textContent = st === 'connecting' ? 'Ядро запускается…'
    : st === 'connected' ? 'Ядро работает' : 'Ядро остановлено';
  const box = $('#core-now');
  const lines = S.coreLines.slice(-2);
  if (lines.length) {
    box.replaceChildren(...lines.map((t) => el('span', {}, t.replace(/^—\s*/, ''))));
  } else {
    box.replaceChildren(el('span', { class: 'core-idle' }, S.status.message || 'Ожидание сообщений ядра…'));
  }
  const sel = S.servers.find((s) => s.id === S.selected);
  $('#core-proto').textContent = sel && sel.protocol ? String(sel.protocol).toUpperCase() : '—';
  $('#core-mode').textContent = CORE_MODE[S.settings.mode] || '—';
  $('#core-port').textContent = S.settings.mixed_port ? 'порт ' + S.settings.mixed_port : '—';
  $('#core-up').textContent = st === 'connected' && S.connectedAt
    ? fmtTime(Math.floor((Date.now() - S.connectedAt) / 1000))
    : st === 'error' ? 'остановлено' : 'старт…';
}

function renderTraffic() {
  const t = S.traffic;
  $('#s-down').textContent = fmtSpeed(t.down_speed);
  $('#s-up').textContent = fmtSpeed(t.up_speed);
  $('#s-down-total').textContent = fmtBytes(t.down_total);
}
setInterval(() => {
  if (S.status.state === 'connected' && S.connectedAt) $('#s-time').textContent = fmtTime(Math.floor((Date.now() - S.connectedAt) / 1000));
  else if (S.status.state === 'error' && S.retryAt) $('#state-sub').textContent = retryText();
  renderCore();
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
      el('span', { class: 'row-icon', 'aria-hidden': 'true' }, svg('server')),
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
    { k: 'mtu', t: 'number', label: 'MTU', min: 1280, max: 1500, hint: 'Размер пакета TUN: 1500 по умолчанию, 1280 помогает в сетях с фрагментацией (мобильный интернет, некоторые провайдеры).' },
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
    { k: 'appearance', t: 'segmented', label: 'Тема приложения', opts: [['system', 'Системная'], ['light', 'Светлая'], ['dark', 'Тёмная']], hint: 'Системная следует настройке Windows или Android. Светлая и тёмная применяются сразу; на VPN не влияют.' },
    { k: 'skin', t: 'skin', label: 'Стиль оформления', hint: 'Pixel — основная тема в духе Material 3 Expressive: динамический цвет, крупные формы и мягкие анимации. «Обычный» — сдержанные плоские панели, «Неоморфизм» — мягкие объёмные поверхности. Применяется сразу, на VPN не влияет.' },
    { k: 'accent', t: 'theme', label: 'Акцентный цвет', hint: 'Динамическая палитра Material You для кнопок, вкладок, переключателей и кольца подключения. Открывается панель с превью. На VPN не влияет.' },
    { k: 'festive', t: 'switch', label: 'Новогоднее оформление', hint: 'Снег, гирлянда и мягкие праздничные акценты. На VPN не влияет.' },
  ] },
  { title: 'Обновления', items: [
    { k: 'update', t: 'button', label: 'Проверка обновлений', button: 'Проверить обновления', hint: 'Сравнит установленную сборку с последним релизом на GitHub.' },
  ] },
];

const SETTINGS_ICONS = {
  'Подключение': 'sliders-horizontal',
  'Маршруты': 'route',
  'Запуск': 'power',
  'Android per-app': 'smartphone',
  'Оформление': 'palette',
  'Обновления': 'refresh-cw',
};

let saveTimer = null;
function buildSettings() {
  const root = $('#tab-settings');
  root.replaceChildren();
  for (const g of SETTINGS_SCHEMA) {
    const grp = el('div', { class: 'group' },
      el('h2', {}, svg(SETTINGS_ICONS[g.title] || 'settings-2'), el('span', {}, g.title)));
    for (const it of g.items) {
      // Автозапуск реализован только для Windows (schtasks).
      if (it.k === 'autostart' && S.platform && S.platform !== 'windows') continue;
      if (it.androidOnly && S.platform !== 'android') continue;
      const id = 'set-' + it.k;
      let ctl;
      const v = it.t === 'segmented' ? currentThemeMode() : S.settings[it.k];
      if (it.t === 'button') {
        ctl = el('button', { type: 'button', class: 'btn', id },
          it.k === 'update' ? svg('refresh-cw') : null, it.button || 'Выполнить');
        ctl.addEventListener('click', () => checkUpdate(true));
      } else if (it.t === 'switch') {
        ctl = el('span', { class: 'switch' }, el('input', { type: 'checkbox', id, checked: !!v }), el('i'));
        $('input', ctl).addEventListener('change', (e) => setSetting(it.k, e.target.checked));
      } else if (it.t === 'number') {
        ctl = el('input', { type: 'number', id, value: v, min: it.min ?? 1024, max: it.max ?? 65535 });
        ctl.addEventListener('change', (e) => setSetting(it.k, parseInt(e.target.value, 10) || (it.min ?? 2080)));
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
      } else if (it.t === 'segmented') {
        ctl = el('div', { class: 'm3-seg', id, role: 'radiogroup', 'aria-label': it.label },
          it.opts.map(([val, name]) => el('button', {
            type: 'button', role: 'radio', 'data-theme-mode': val,
            'aria-checked': String(val === v),
          }, name)));
        ctl.addEventListener('click', (e) => {
          const b = e.target.closest('[data-theme-mode]');
          if (b) applyTheme(b.dataset.themeMode);
        });
      } else if (it.t === 'skin') {
        ctl = el('div', { class: 'skin-picker', id, role: 'radiogroup', 'aria-label': it.label });
        mountSkinPicker(ctl);
      } else if (it.t === 'theme') {
        ctl = el('button', { type: 'button', class: 'btn theme-open-btn', id },
          svg('palette'),
          el('span', { class: 'theme-current' }, ACCENT_LABELS[currentAccent()]),
          svg('chevron-right'));
        ctl.addEventListener('click', () => openDialog($('#theme-dlg')));
      }
      const stack = it.t === 'lines' || it.t === 'text' || it.t === 'apps' || it.t === 'skin' || it.t === 'segmented';
      const wide = stack || it.t === 'number' || it.t === 'select' || it.t === 'theme';
      let hint = it.hint;
      if (it.k === 'kill_switch' && S.platform === 'windows' && v && !S.killSwitchActive) {
        hint = 'WFP-фильтры не активны: запустите Vela от имени администратора, иначе kill switch не защищает. ' + hint;
      }
      // У выбора стиля и темы контрол идёт сразу под заголовком, подсказка — под ним.
      const ctlBeforeHint = it.t === 'skin' || it.t === 'segmented' || !stack;
      const ctlAfterHint = it.t !== 'skin' && it.t !== 'segmented' && stack;
      grp.append(el('div', { class: 'field' + (stack ? ' stack' : '') + (wide ? ' wide' : '') },
        el('label', { for: id }, it.label),
        ctlBeforeHint ? ctl : null,
        hint ? el('p', { class: 'hint', id: it.t === 'button' ? 'update-status' : null }, hint) : null,
        ctlAfterHint ? ctl : null));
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

// ───────── звук и вибрация ─────────
let audioCtx = null;
function playTone(ok = true) {
  if (!S.soundOn) return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const now = audioCtx.currentTime;
    const notes = ok ? [523.25, 659.25, 783.99] : [392, 311.13];
    notes.forEach((freq, i) => {
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      const t = now + i * 0.07;
      gain.gain.setValueAtTime(0.0001, t);
      gain.gain.exponentialRampToValueAtTime(0.05, t + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.22);
      osc.connect(gain).connect(audioCtx.destination);
      osc.start(t);
      osc.stop(t + 0.24);
    });
  } catch (_) {}
}
function feedback(ok = true) {
  playTone(ok);
  if (ok && S.platform === 'android' && navigator.vibrate) {
    try { navigator.vibrate([18, 40, 24]); } catch (_) {}
  }
}

// ───────── нет сети / автопереподключение ─────────
const offlineBanner = $('#offline-banner');
function cancelRetry() {
  clearTimeout(S.retryTimer);
  S.retryTimer = null;
  S.retryAt = 0;
}
function scheduleRetry() {
  if (!S.wantConnected || S.offline || S.retryTimer) return;
  S.retryCount += 1;
  if (S.retryCount > 6) {
    toast('Автопереподключение остановлено: сервер не отвечает. Нажмите кнопку, чтобы попробовать снова.', true);
    return;
  }
  const delay = S.retryDelay;
  S.retryAt = Date.now() + delay;
  S.retryTimer = setTimeout(async () => {
    S.retryTimer = null;
    S.retryAt = 0;
    if (!S.wantConnected || S.offline || S.status.state === 'connected') return;
    try {
      await invoke('connect');
    } catch (_) {
      if (S.wantConnected && !S.offline) {
        S.retryDelay = Math.min(S.retryDelay * 2, 60000);
        scheduleRetry();
      }
    }
  }, delay);
}
function updateOffline() {
  S.offline = !navigator.onLine;
  offlineBanner.hidden = !S.offline;
  if (S.offline) cancelRetry();
  else if (S.wantConnected && S.status.state !== 'connected') scheduleRetry();
}
window.addEventListener('online', updateOffline);
window.addEventListener('offline', updateOffline);

// ───────── пасхалка: 7 кликов по логотипу ─────────
let logoClicks = 0;
let logoTimer = null;
$('.brand-mark').addEventListener('click', () => {
  logoClicks++;
  clearTimeout(logoTimer);
  logoTimer = setTimeout(() => { logoClicks = 0; }, 1200);
  if (logoClicks >= 7) {
    logoClicks = 0;
    party();
    toast('🎉 Пасхалка найдена! Хорошей сети и попутного ветра.');
  }
});
function party() {
  const colors = ['#ffd28a', '#ff9d9d', '#8bf0c0', '#9ed8ff', '#f3e7ff'];
  for (let i = 0; i < 48; i++) {
    const c = el('span', { class: 'confetti' });
    c.style.left = 50 + (Math.random() - 0.5) * 24 + 'vw';
    c.style.top = '16vh';
    c.style.background = colors[i % colors.length];
    c.style.setProperty('--dx', (Math.random() - 0.5) * 90 + 'vw');
    c.style.setProperty('--dy', 40 + Math.random() * 45 + 'vh');
    c.style.setProperty('--rot', Math.random() * 720 - 360 + 'deg');
    c.style.animationDelay = Math.random() * 0.25 + 's';
    document.body.append(c);
    setTimeout(() => c.remove(), 3200);
  }
}

// ───────── мини-игра «Поймай пакеты» ─────────
const gameDlg = $('#game-dlg');
const gameCanvas = $('#game-canvas');
const gameCtx = gameCanvas.getContext('2d');
const GAME_W = 480, GAME_H = 300;
const game = {
  raf: 0, running: false, paused: false, score: 0,
  best: +(localStorage.getItem('vela-game-best') || 0),
  packets: [], x: GAME_W / 2, keys: new Set(), last: 0, spawn: 0,
};
function gameBest() {
  if (game.score > game.best) {
    game.best = game.score;
    localStorage.setItem('vela-game-best', String(game.best));
  }
  $('#game-best').textContent = game.best ? `Рекорд: ${game.best}` : '';
}
function gameReset() {
  gameBest();
  game.score = 0;
  game.packets = [];
  game.x = GAME_W / 2;
  game.spawn = 0;
  game.paused = false;
  $('#game-score').textContent = '0';
}
function gameDraw() {
  gameCtx.clearRect(0, 0, GAME_W, GAME_H);
  gameCtx.strokeStyle = 'rgba(255,255,255,.05)';
  gameCtx.lineWidth = 1;
  for (let x = 0; x < GAME_W; x += 60) {
    gameCtx.beginPath(); gameCtx.moveTo(x, 0); gameCtx.lineTo(x, GAME_H); gameCtx.stroke();
  }
  for (const p of game.packets) {
    gameCtx.fillStyle = p.bad ? '#ff6f7d' : '#8bf0c0';
    gameCtx.fillRect(p.x - 7, p.y - 5, 14, 10);
    gameCtx.fillStyle = 'rgba(0,0,0,.35)';
    gameCtx.fillRect(p.x - 4, p.y - 2, 8, 4);
  }
  gameCtx.fillStyle = '#d3d6de';
  gameCtx.fillRect(game.x - 34, GAME_H - 22, 68, 9);
  gameCtx.fillStyle = 'rgba(211,214,222,.35)';
  gameCtx.fillRect(game.x - 20, GAME_H - 30, 40, 6);
  if (game.paused) {
    gameCtx.fillStyle = 'rgba(0,0,0,.45)';
    gameCtx.fillRect(0, 0, GAME_W, GAME_H);
    gameCtx.fillStyle = '#ececee';
    gameCtx.font = '600 20px sans-serif';
    gameCtx.textAlign = 'center';
    gameCtx.fillText('Пауза', GAME_W / 2, GAME_H / 2);
  }
}
function gameStep(t) {
  if (!game.running) return;
  const dt = Math.min(40, t - (game.last || t));
  game.last = t;
  if (!game.paused) {
    game.spawn -= dt;
    if (game.spawn <= 0) {
      game.spawn = Math.max(320, 900 - game.score * 18);
      game.packets.push({
        x: 24 + Math.random() * (GAME_W - 48), y: -10,
        vy: 0.12 + Math.random() * 0.1 + game.score * 0.004,
        bad: Math.random() < 0.18,
      });
    }
    if (game.keys.has('ArrowLeft') || game.keys.has('a')) game.x -= 0.32 * dt;
    if (game.keys.has('ArrowRight') || game.keys.has('d')) game.x += 0.32 * dt;
    game.x = Math.max(38, Math.min(GAME_W - 38, game.x));
    for (const p of game.packets) p.y += p.vy * dt;
    game.packets = game.packets.filter((p) => {
      if (p.y >= GAME_H - 26 && p.y <= GAME_H - 8 && Math.abs(p.x - game.x) < 40) {
        game.score = p.bad ? Math.max(0, game.score - 1) : game.score + 1;
        $('#game-score').textContent = game.score;
        return false;
      }
      return p.y < GAME_H + 12;
    });
  }
  gameDraw();
  game.raf = requestAnimationFrame(gameStep);
}
function gameStart() {
  gameReset();
  if (!game.running) {
    game.running = true;
    game.last = 0;
    game.raf = requestAnimationFrame(gameStep);
  }
}
function gameStop() {
  game.running = false;
  cancelAnimationFrame(game.raf);
  gameBest();
}
$('#offline-game').addEventListener('click', () => { openDialog(gameDlg); gameStart(); });
$('#game-close').addEventListener('click', () => { gameStop(); closeDialog(gameDlg); });
$('#game-restart').addEventListener('click', gameStart);
gameDlg.addEventListener('close', gameStop);
gameCanvas.addEventListener('pointermove', (e) => {
  const r = gameCanvas.getBoundingClientRect();
  game.x = ((e.clientX - r.left) / r.width) * GAME_W;
});
gameCanvas.addEventListener('pointerdown', (e) => {
  const r = gameCanvas.getBoundingClientRect();
  game.x = ((e.clientX - r.left) / r.width) * GAME_W;
});
window.addEventListener('keydown', (e) => {
  if (!gameDlg.open) return;
  if (['ArrowLeft', 'ArrowRight', 'a', 'd'].includes(e.key)) { e.preventDefault(); game.keys.add(e.key); }
  if (e.key === ' ') { e.preventDefault(); game.paused = !game.paused; }
});
window.addEventListener('keyup', (e) => game.keys.delete(e.key));

// ───────── переключатель звука ─────────
const soundBtn = $('#sound-toggle');
function renderSound() {
  soundBtn.setAttribute('aria-pressed', String(S.soundOn));
  const label = S.soundOn ? 'Выключить звук' : 'Включить звук';
  soundBtn.title = label;
  soundBtn.setAttribute('aria-label', label);
}
soundBtn.addEventListener('click', () => {
  S.soundOn = !S.soundOn;
  localStorage.setItem('vela-sound', S.soundOn ? 'on' : 'off');
  renderSound();
  if (S.soundOn) playTone(true);
});
renderSound();

// ───────── журнал ─────────
function addLogLine(line, scroll = true) {
  const box = $('#log');
  const cls = /\b(ERROR|FATAL|PANIC)\b/.test(line) ? 'l-err' : /\bWARN/.test(line) ? 'l-warn' : line.startsWith('—') ? 'l-sys' : '';
  box.append(el('div', { class: cls }, line));
  while (box.childElementCount > 800) box.firstChild.remove();
  if (scroll) box.scrollTop = box.scrollHeight;
  // Короткая сводка последних событий ядра для карточки на экране подключения.
  if (line && !/^Kill switch/.test(line)) {
    S.coreLines.push(line);
    if (S.coreLines.length > 8) S.coreLines.shift();
    renderCore();
  }
}

// ───────── вкладки ─────────
function setTab(name) {
  S.tab = name;
  $$('.tabs [role=tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  for (const t of ['servers', 'log', 'settings']) $('#tab-' + t).hidden = t !== name;
  const active = $(`.tabs [data-tab="${name}"]`);
  const ind = $('#tab-ind');
  if (ind && active) {
    ind.style.left = active.offsetLeft + 'px';
    ind.style.width = active.offsetWidth + 'px';
  }
  const panel = $('#tab-' + name);
  if (panel) {
    panel.classList.remove('m3-panel-in');
    void panel.offsetWidth;
    panel.classList.add('m3-panel-in');
  }
  const fab = $('#fab');
  if (fab) fab.classList.toggle('is-hidden', name !== 'servers');
  syncFab();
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
  // Обязательное обновление блокирует VPN: сначала установка, потом работа.
  if (S.update && S.update.mandatory) {
    toast('Сначала установите обязательное обновление', true);
    renderUpdate();
    return;
  }
  const st = S.status.state;
  S.pending = false;
  try {
    // «Подключаем…» и ошибку можно отменить: раньше в ошибке кнопка
    // запускала новый коннект, и выключить Vela было невозможно.
    if (st === 'connecting' || st === 'error') {
      S.wantConnected = false;
      S.retryCount = 0;
      S.retryDelay = 3000;
      cancelRetry();
      await invoke('disconnect');
      toast('Подключение отменено');
      return;
    }
    if (st === 'connected') {
      S.wantConnected = false;
      cancelRetry();
      await invoke('disconnect');
    } else {
      // Пользователь нажал «вкл» без сервера — не отправляем в никуда,
      // а сразу даём понятную инструкцию вместо технической ошибки.
      if (!S.servers.length) {
        S.wantConnected = false;
        cancelRetry();
        openDialog(helpDlg);
        return;
      }
      S.wantConnected = true;
      S.retryDelay = 3000;
      S.retryCount = 0;
      cancelRetry();
      await invoke('connect');
    }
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

// ───── справка: как подключиться ─────
const helpDlg = $('#help-dlg');
$('#hero-help').addEventListener('click', () => openDialog(helpDlg));
$('#help-close').addEventListener('click', () => closeDialog(helpDlg));
[helpDlg, modeDlg, qrDlg].forEach((d) => d.addEventListener('click', (e) => {
  if (e.target === d) closeDialog(d);
}));

// ───── стартовый экран и тема оформления ─────
const welcomeDlg = $('#welcome-dlg');
const themeDlg = $('#theme-dlg');
mountSkinPicker($('#welcome-skins'));
bindAccentPicker(themeDlg);
$('#theme-open').addEventListener('click', () => openDialog(themeDlg));
$('#theme-close').addEventListener('click', () => closeDialog(themeDlg));
themeDlg.addEventListener('click', (e) => {
  if (e.target === themeDlg) closeDialog(themeDlg);
});
$$('.dlg-x').forEach((b) => b.addEventListener('click', () => closeDialog(b.closest('dialog'))));
$('#welcome-start').addEventListener('click', () => {
  localStorage.setItem('vela-onboarded', '1');
  closeDialog(welcomeDlg);
});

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
  mf.kind.value = 'socks5'; mf.pass.type = 'password';
  const eye = $('#m-show');
  eye.setAttribute('aria-pressed', 'false');
  eye.title = 'Показать пароль';
  eye.setAttribute('aria-label', 'Показать пароль');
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
  const eye = $('#m-show');
  const label = show ? 'Скрыть пароль' : 'Показать пароль';
  eye.setAttribute('aria-pressed', String(show));
  eye.title = label;
  eye.setAttribute('aria-label', label);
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
const fab = $('#fab');
if (fab) fab.addEventListener('click', () => { setTab('servers'); openManual(); });
// FAB не должен перекрывать кнопку «Добавить» в форме: показываем его,
// только когда форма ушла за экран.
function syncFab() {
  const f = $('#fab');
  if (!f) return;
  const mobile = window.matchMedia('(max-width: 900px)').matches;
  if (!mobile || S.tab !== 'servers') { f.classList.add('is-hidden'); return; }
  const add = $('#add');
  let addVisible = false;
  if (add) {
    const r = add.getBoundingClientRect();
    addVisible = r.bottom > 0 && r.top < window.innerHeight;
  }
  f.classList.toggle('is-hidden', addVisible);
}
window.addEventListener('scroll', syncFab, { passive: true });
window.addEventListener('resize', syncFab);
syncFab();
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
const coreLogBtn = $('#core-log-btn');
if (coreLogBtn) coreLogBtn.addEventListener('click', () => setTab('log'));
$$('.tabs [role=tab]').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
window.addEventListener('resize', () => setTab(S.tab));

// ───────── события из ядра приложения ─────────
listen('status', (e) => {
  const prev = S.status.state;
  S.status = e.payload;
  const st = S.status.state;
  if (st === 'connecting' && prev !== 'connecting') S.coreLines = [];
  if (st === 'connected' && prev !== 'connected') {
    S.connectedAt = Date.now();
    S.traffic = { up_speed: 0, down_speed: 0, up_total: 0, down_total: 0 };
    renderTraffic();
    S.wantConnected = true;
    S.retryDelay = 3000;
    S.retryCount = 0;
    cancelRetry();
    feedback(true);
  }
  if (st === 'error' && S.wantConnected && !S.offline) {
    if (isFatalError(S.status.message)) {
      // Права администратора и занятый порт сами не появятся: не крутим
      // бесконечный обратный отсчёт, а оставляем ошибку и ждём действий.
      S.wantConnected = false;
      cancelRetry();
      S.retryDelay = 3000;
      S.retryCount = 0;
    } else {
      scheduleRetry();
      S.retryDelay = Math.min(S.retryDelay * 2, 60000);
    }
  }
  if (st !== 'connected') S.connectedAt = 0;
  if (st !== 'connected') S.pending = false;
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
    updateOffline();
    buildSettings();
    for (const l of await invoke('get_logs')) addLogLine(l, false);
    setTab('servers');
    restoreForcedUpdate();
    // При обязательном обновлении не показываем welcome/changelog поверх
    // блокирующего окна: сначала установка, потом остальные экраны.
    if (!(S.update && S.update.mandatory)) {
      await showPendingChangelog();
      if (!localStorage.getItem('vela-onboarded') && !$('#changelog-dlg').open) openDialog(welcomeDlg);
    }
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
  el('span', { class: 'update-icon', 'aria-hidden': 'true' }, svg('download')),
  el('div', { class: 'update-text' },
    el('div', { class: 'update-head' },
      el('span', { id: 'update-badge', class: 'badge' }, 'Обновление'),
      el('b', { id: 'update-title' }, 'Доступно обновление'),
    ),
    el('span', { id: 'update-notes', class: 'muted small' }, ''),
  ),
  el('div', { class: 'update-actions' },
    el('button', { id: 'update-install', class: 'btn primary' }, svg('download'),
      el('span', { id: 'update-install-text' }, 'Обновить')),
    el('button', { id: 'update-later', class: 'btn ghost' }, 'Позже'),
  ),
  el('div', { class: 'update-bar', hidden: true }, el('i', { id: 'update-fill' })),
);
$('.topbar').after(updateBox);

const forceDlg = $('#force-dlg');

function forceOpen() {
  document.body.classList.add('update-locked');
  if (!forceDlg || forceDlg.open) return;
  try { forceDlg.showModal(); }
  catch (_) { forceDlg.setAttribute('open', ''); }
  const b = $('#force-install');
  if (b) { try { b.focus({ preventScroll: true }); } catch (_) {} }
}

function forceClose() {
  document.body.classList.remove('update-locked');
  if (forceDlg && forceDlg.open) forceDlg.close();
}

if (forceDlg) {
  // Обязательное обновление нельзя закрыть ни Escape, ни кликом по фону.
  forceDlg.addEventListener('cancel', (e) => e.preventDefault());
}

// Обязательное обновление запоминаем: перезапуск Vela не должен снимать
// блокировку. Запись стирается, когда установленная сборка уже не старее цели.
const FORCED_KEY = 'vela-forced-update';
function saveForcedUpdate(u) {
  try { localStorage.setItem(FORCED_KEY, JSON.stringify(u)); } catch (_) {}
}
function clearForcedUpdate() {
  try { localStorage.removeItem(FORCED_KEY); } catch (_) {}
}
function restoreForcedUpdate() {
  let u = null;
  try { u = JSON.parse(localStorage.getItem(FORCED_KEY) || 'null'); } catch (_) {}
  if (!u || !u.mandatory) { clearForcedUpdate(); return; }
  const built = S.platform === 'android' ? u.built_at : (u.windows_built_at || u.built_at);
  if (built && S.buildTime && S.buildTime + 5 * 60 * 1000 >= built) {
    // Сборка уже применена: снимаем блокировку до сетевой проверки.
    clearForcedUpdate();
    return;
  }
  S.update = u;
  renderUpdate();
  invoke('set_update_required', { required: true }).catch(() => {});
}

function renderForceUpdate(u) {
  forceOpen();
  const p = S.updateProgress;
  const pct = p && p.total ? Math.min(100, Math.round((p.downloaded / p.total) * 100)) : 0;
  const built = S.platform === 'android' ? u.built_at : (u.windows_built_at || u.built_at);
  const when = built ? new Date(built).toLocaleDateString('ru-RU', { day: 'numeric', month: 'long', year: 'numeric' }) : '';
  $('#force-title').textContent = u.version ? `Vela ${u.version}` : 'Новая сборка Vela';
  $('#force-version').textContent = when ? `Сборка от ${when}` : 'Новая сборка Vela';
  const list = $('#force-list');
  const lines = changelogLines(u);
  list.replaceChildren();
  for (const line of lines.slice(0, 6)) {
    list.append(el('li', {}, svg('circle-check'), el('span', {}, line)));
  }
  if (!lines.length) {
    list.append(el('li', {}, svg('circle-check'), el('span', {},
      u.notes || 'Улучшения стабильности и интерфейса.')));
  }
  const more = $('#force-more');
  more.hidden = lines.length <= 6;
  more.textContent = lines.length > 6 ? `… ещё ${lines.length - 6}` : '';
  const err = $('#force-error');
  err.hidden = !S.updateError;
  err.textContent = S.updateError ? updateErrorText(S.updateError) : '';
  const bar = $('#force-bar');
  const prog = $('#force-progress');
  const btn = $('#force-install');
  const label = $('#force-install-text');
  if (S.updating) {
    prog.hidden = false;
    prog.textContent = p && p.total
      ? `${fmtBytes(p.downloaded)} из ${fmtBytes(p.total)} (${pct}%)`
      : 'Скачиваю и проверяю SHA256…';
    bar.hidden = false;
    $('#force-fill').style.width = pct + '%';
    label.textContent = pct ? `Скачиваю… ${pct}%` : 'Скачиваю…';
    btn.disabled = true;
    return;
  }
  prog.hidden = true;
  bar.hidden = true;
  label.textContent = S.updateError ? 'Повторить загрузку' : 'Обновить сейчас';
  btn.disabled = false;
}

function renderUpdate() {
  const box = $('#update');
  if (!box) return;
  const u = S.update;
  if (!u) {
    box.hidden = true;
    forceClose();
    return;
  }
  if (u.mandatory) {
    // Обязательное обновление — не баннер, а блокирующее окно.
    box.hidden = true;
    renderForceUpdate(u);
    return;
  }
  forceClose();
  if (S.updateDismissed) { box.hidden = true; return; }
  box.hidden = false;
  const p = S.updateProgress;
  const pct = p && p.total ? Math.min(100, Math.round((p.downloaded / p.total) * 100)) : 0;
  const title = $('#update-title');
  const notes = $('#update-notes');
  const btn = $('#update-install');
  const label = $('#update-install-text');
  const bar = $('.update-bar', box);
  if (S.updating) {
    title.textContent = pct ? `Скачиваю обновление… ${pct}%` : 'Скачиваю обновление…';
    notes.textContent = p && p.downloaded
      ? `${fmtBytes(p.downloaded)}${p.total ? ' из ' + fmtBytes(p.total) : ''}`
      : 'Проверяю файл и SHA256';
    label.textContent = 'Обновляю…';
    btn.disabled = true;
    bar.hidden = false;
    $('#update-fill').style.width = pct + '%';
    return;
  }
  title.textContent = 'Доступно обновление' + (u.version ? ' ' + u.version : '');
  const lines = changelogLines(u);
  notes.textContent = lines.length
    ? lines.slice(0, 3).map((l) => '• ' + l).join('\n')
      + (lines.length > 3 ? `\n… ещё ${lines.length - 3}` : '')
    : (u.notes || 'Новая сборка Vela. Установка займёт несколько секунд.');
  label.textContent = 'Обновить';
  btn.disabled = false;
  bar.hidden = true;
}

$('#update-later').addEventListener('click', () => {
  if (S.update && S.update.mandatory) return;
  S.updateDismissed = true;
  renderUpdate();
});

async function startUpdateInstall() {
  if (!S.update || S.updating) return;
  const u = S.update;
  const android = S.platform === 'android';
  const url = android ? u.apk : u.windows;
  const sha256 = android ? u.sha256 : u.windows_sha256;
  if (!url) {
    S.updateError = 'В update.json нет файла для этой платформы';
    toast(S.updateError, true);
    renderUpdate();
    return;
  }
  S.updating = true;
  S.updateProgress = null;
  S.updateError = '';
  renderUpdate();
  try {
    // Changelog сохраняем до перезапуска: после установки покажем его один раз.
    try { await invoke('remember_update', { info: u }); } catch (_) {}
    await invoke('install_update', { url, sha256: sha256 || '' });
    if (android) {
      // Системный установщик мог быть отменён. Оставляем блокировку, чтобы
      // после возврата в Vela можно было сразу повторить установку.
      S.updating = false;
      S.updateProgress = null;
      renderUpdate();
    }
    toast(android ? 'Открываю установщик…' : 'Обновление скачано, перезапускаю Vela…');
  } catch (e) {
    S.updating = false;
    S.updateProgress = null;
    S.updateError = msg(e);
    renderUpdate();
    toast(msg(e), true);
  }
}

$('#update-install').addEventListener('click', startUpdateInstall);
$('#force-install').addEventListener('click', startUpdateInstall);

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
    const prevVersion = S.update && S.update.version;
    if (u) {
      S.update = u;
      if (u.mandatory || u.version !== prevVersion) S.updateDismissed = false;
      if (!u.mandatory) S.updateError = '';
      if (u.mandatory) saveForcedUpdate(u); else clearForcedUpdate();
      renderUpdate();
      // Ядро тоже блокирует подключение (включая пункт трея), а не только UI.
      try { await invoke('set_update_required', { required: !!u.mandatory }); } catch (_) {}
      if (u.mandatory) {
        S.wantConnected = false;
        S.retryCount = 0;
        S.retryDelay = 3000;
        cancelRetry();
        if (S.status.state === 'connected' || S.status.state === 'connecting') {
          try { await invoke('disconnect'); } catch (_) {}
        }
        if (!S.updating) toast('Обязательное обновление: пока не установлено, Vela заблокирована');
      }
      const v = u.version ? ' ' + u.version : '';
      const text = (u.mandatory ? 'Обязательное обновление' : 'Доступно обновление') + v;
      if (status) status.textContent = text + '.';
      if (manual) toast(text);
    } else {
      S.update = null;
      S.updateError = '';
      clearForcedUpdate();
      renderUpdate();
      try { await invoke('set_update_required', { required: false }); } catch (_) {}
      if (status) status.textContent = 'Установлена последняя версия.';
      if (manual) toast('У вас последняя версия');
    }
  } catch (e) {
    if (status && manual) status.textContent = 'Не удалось проверить: ' + msg(e);
    if (manual) toast(msg(e), true);
    // Нет сети или релиз недоступен — автопроверка молча пропускается.
  } finally {
    updateChecking = false;
    S.updateCheckedAt = Date.now();
    if (btn) { btn.disabled = false; btn.textContent = 'Проверить обновления'; }
  }
}

// Регулярная проверка: если обязательный релиз выйдет, пока Vela открыта,
// блокировка включится сама, без перезапуска.
setInterval(() => checkUpdate(false), 30 * 60 * 1000);
window.addEventListener('focus', () => {
  if (!S.updateCheckedAt || Date.now() - S.updateCheckedAt > 15 * 60 * 1000) checkUpdate(false);
});

// ───── changelog после обновления ─────
function fillChangelog(info) {
  $('#changelog-title').textContent = info.version ? `Vela ${info.version} установлена` : 'Vela обновлена';
  $('#changelog-sub').textContent = 'Что изменилось в этой сборке:';
  const list = $('#changelog-list');
  list.replaceChildren();
  const lines = changelogLines(info);
  for (const line of (lines.length ? lines : ['Улучшения стабильности и интерфейса.'])) {
    list.append(el('li', {}, svg('circle-check'), el('span', {}, line)));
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

// ───────── ripple и тактильный отклик ─────────
const RIPPLE_SELECTOR = [
  '.btn', '.icon-btn', '.chip', '.chip-btn', '.tabs button', '.theme-card',
  '.skin-card', '.m3-seg button', '.hero-help', '.fab', '.dlg-x', '.pass-eye',
  '.row', '.del', '.apply', '.theme-open-btn',
].join(', ');
document.addEventListener('pointerdown', (e) => {
  const target = e.target.closest(RIPPLE_SELECTOR);
  if (!target || target.disabled || target.getAttribute('aria-disabled') === 'true') return;
  if (navigator.vibrate && window.matchMedia('(pointer: coarse)').matches) {
    try { navigator.vibrate(6); } catch (_) {}
  }
  if (reduceMotion.matches || (e.pointerType === 'mouse' && e.button !== 0)) return;
  const rect = target.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  target.classList.add('ripple-host');
  target.querySelectorAll(':scope > .ripple').forEach((n) => n.remove());
  const size = Math.max(rect.width, rect.height) * 1.6;
  const dot = document.createElement('span');
  dot.className = 'ripple';
  dot.style.width = dot.style.height = size + 'px';
  dot.style.left = (e.clientX - rect.left - size / 2) + 'px';
  dot.style.top = (e.clientY - rect.top - size / 2) + 'px';
  target.append(dot);
  setTimeout(() => dot.remove(), 620);
}, { passive: true });
