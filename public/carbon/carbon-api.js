'use strict';

window.__CARBON_API__ = true;

/* Carbon SPA API bridge. Keeps the final layout while using the real panel API. */

const carbon = {
  user: '',
  role: 'admin',
  stats: [],
  clients: [],
  modules: [],
  services: [],
  security: null,
  interfaces: [],
  ufwSelected: new Map(),
  update: null,
  server: null,
  sys: null,
  loaded: false,
  chartRange: '1h',
  clientSort: { key: 'name', desc: false },
  history: null,
  distribution: null,
  cascadeInterfaces: null,
  cascadeSchedule: null,
  dnsCascade: null,
  iptables: null,
  toolsStatus: null,
  fail2ban: null,
  warp: null,
  keenetic: { overview: null, routers: [], events: [], selected: null, tab: 'overview' }
};

async function api(path, options = {}) {
  const opts = { credentials: 'same-origin', ...options };
  if (opts.body && typeof opts.body !== 'string') {
    opts.headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, opts);
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json().catch(() => ({})) : await res.text();
  if (!res.ok) {
    if (res.status === 401) showCarbonLogin();
    const raw = (data && data.error) || (typeof data === 'string' ? data : 'Ошибка запроса');
    const msg = String(raw).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 240);
    throw new Error(msg || 'Ошибка запроса');
  }
  return data;
}

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v >= 1099511627776) return (v / 1099511627776).toFixed(2) + ' TB';
  if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GB';
  if (v >= 1048576) return (v / 1048576).toFixed(1) + ' MB';
  if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
  return v + ' B';
}

function fmtSpeed(n) {
  return fmtBytes(Math.round(Number(n) || 0)) + '/s';
}

function panelTimezone() {
  return (carbon.panelSettings && carbon.panelSettings.timezone) || 'UTC';
}

function panelTimezoneLabel() {
  return panelTimezone().split('/').pop().replace(/_/g, ' ');
}

function panelTimezones() {
  let supported = [];
  try {
    if (typeof Intl.supportedValuesOf === 'function') supported = Intl.supportedValuesOf('timeZone');
  } catch (e) { /* старый браузер */ }
  const curated = [
    'UTC', 'Europe/Moscow', 'Europe/Kaliningrad', 'Europe/Samara', 'Asia/Yekaterinburg',
    'Asia/Omsk', 'Asia/Novosibirsk', 'Asia/Krasnoyarsk', 'Asia/Irkutsk', 'Asia/Yakutsk',
    'Asia/Vladivostok', 'Asia/Magadan', 'Asia/Kamchatka', 'Europe/Kyiv', 'Europe/Minsk',
    'Asia/Almaty', 'Asia/Tbilisi', 'Asia/Yerevan', 'Europe/Berlin', 'Europe/Paris',
    'Europe/London', 'Asia/Dubai', 'Asia/Tokyo', 'America/New_York'
  ];
  const current = panelTimezone();
  return [...new Set([...curated, ...supported, current])].sort((a, b) => a.localeCompare(b));
}

function panelTimeText(date = new Date(), withSeconds = true) {
  const opts = { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: panelTimezone() };
  if (withSeconds) opts.second = '2-digit';
  try { return new Intl.DateTimeFormat('ru-RU', opts).format(date); }
  catch (e) { return date.toLocaleTimeString('ru-RU'); }
}

function escHtml(v) {
  return String(v ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

function fmtDate(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value).slice(0, 10);
  return d.toLocaleDateString('ru-RU');
}

function fmtUptime(seconds) {
  const total = Number(seconds) || 0;
  if (total <= 0) return '—';
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  return [d ? d + 'д' : '', h ? h + 'ч' : '', m ? m + 'м' : ''].filter(Boolean).join(' ') || '—';
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'servpanel.conf';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ---- Скачивание файлов с индикатором прогресса -------------------------
let carbonDownloadBusy = false;
let carbonDownloadAbort = null;
let carbonDownloadHideTimer = null;

function carbonDecodeName(value) {
  try { return decodeURIComponent(value); } catch (e) { return value; }
}

function carbonDownloadName(url) {
  try {
    const last = new URL(url, location.href).pathname.split('/').filter(Boolean).pop() || 'file';
    return carbonDecodeName(last) || 'file';
  } catch (e) {
    return 'file';
  }
}

function carbonDownloadPanel(name) {
  let el = document.getElementById('carbonDownloadPanel');
  if (!el) {
    el = document.createElement('div');
    el.id = 'carbonDownloadPanel';
    el.className = 'upload-panel download-panel';
    el.innerHTML = `<div class="upload-head"><span class="upload-name"></span><span class="upload-pct"></span><button class="download-cancel" type="button" title="Отменить скачивание">✕</button></div><div class="upload-bar download-bar"><span></span></div><div class="upload-status"></div>`;
    el.querySelector('.download-cancel').addEventListener('click', () => {
      if (carbonDownloadAbort) carbonDownloadAbort.abort();
    });
    document.body.appendChild(el);
  }
  clearTimeout(carbonDownloadHideTimer);
  el.hidden = false;
  el.classList.remove('is-ok', 'is-err');
  el.querySelector('.upload-name').textContent = name || 'Файл';
  el.querySelector('.upload-pct').textContent = '';
  el.querySelector('.upload-bar').classList.remove('is-indeterminate');
  el.querySelector('.upload-bar span').style.width = '0%';
  el.querySelector('.upload-status').textContent = 'Подготовка файла…';
  el.querySelector('.download-cancel').hidden = false;
  const uploads = document.getElementById('carbonUploadPanel');
  el.style.bottom = uploads && !uploads.hidden ? (uploads.offsetHeight + 28) + 'px' : '';
  return el;
}

function carbonDownloadState(pct, text, tone, indeterminate) {
  const el = document.getElementById('carbonDownloadPanel');
  if (!el) return;
  const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  el.hidden = false;
  el.classList.toggle('is-ok', tone === 'ok');
  el.classList.toggle('is-err', tone === 'err');
  const bar = el.querySelector('.upload-bar');
  if (bar) {
    bar.classList.toggle('is-indeterminate', !!indeterminate);
    bar.querySelector('span').style.width = indeterminate ? '' : p + '%';
  }
  el.querySelector('.upload-pct').textContent = indeterminate ? '' : p + '%';
  if (text != null) el.querySelector('.upload-status').textContent = text;
}

function carbonDownloadDone(text) {
  carbonDownloadState(100, text || 'Файл сохранён', 'ok');
  const el = document.getElementById('carbonDownloadPanel');
  if (el) el.querySelector('.download-cancel').hidden = true;
  carbonDownloadHideTimer = setTimeout(() => {
    const panel = document.getElementById('carbonDownloadPanel');
    if (panel) panel.hidden = true;
  }, 3200);
}

function carbonDownloadFail(text) {
  carbonDownloadState(100, text || 'Ошибка скачивания', 'err');
  const el = document.getElementById('carbonDownloadPanel');
  if (el) el.querySelector('.download-cancel').hidden = true;
  carbonDownloadHideTimer = setTimeout(() => {
    const panel = document.getElementById('carbonDownloadPanel');
    if (panel) panel.hidden = true;
  }, 7000);
}

function carbonDownloadText(received, total, elapsedMs) {
  const speed = received / Math.max(0.2, elapsedMs / 1000);
  if (total > 0) {
    const pct = Math.min(100, Math.round(received / total * 100));
    return `${fmtBytes(received)} из ${fmtBytes(total)} · ${pct}% · ${fmtSpeed(speed)}`;
  }
  return `${fmtBytes(received)} · ${fmtSpeed(speed)}`;
}

async function carbonFetchFile(url, options = {}) {
  if (carbonDownloadBusy) {
    showToast('Дождитесь завершения текущего скачивания');
    const busy = new Error('Скачивание уже выполняется');
    busy.silent = true;
    throw busy;
  }
  carbonDownloadBusy = true;
  const panel = carbonDownloadPanel(options.filename || carbonDownloadName(url));
  const controller = new AbortController();
  carbonDownloadAbort = controller;
  const started = performance.now();
  let prepareTimer = setInterval(() => {
    const sec = Math.max(1, Math.round((performance.now() - started) / 1000));
    carbonDownloadState(0, `Сервер готовит файл… ${sec} с`, null, true);
  }, 700);
  try {
    const init = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      redirect: 'follow',
      signal: controller.signal
    };
    if (options.body !== undefined) {
      init.headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
      init.body = JSON.stringify(options.body);
    } else if (options.headers) {
      init.headers = options.headers;
    }
    const res = await fetch(url, init);
    clearInterval(prepareTimer);
    prepareTimer = null;
    if (res.status === 401) {
      showCarbonLogin();
      throw new Error('Требуется вход в панель');
    }
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || ('HTTP ' + res.status));
    }
    const cd = res.headers.get('content-disposition') || '';
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
    const filename = match ? carbonDecodeName(match[1]) : (options.filename || carbonDownloadName(url));
    const nameEl = panel.querySelector('.upload-name');
    if (nameEl) nameEl.textContent = filename;
    const total = Number(res.headers.get('content-length')) || 0;
    const type = res.headers.get('content-type') || 'application/octet-stream';
    const reader = res.body && res.body.getReader ? res.body.getReader() : null;
    let blob;
    if (!reader) {
      blob = await res.blob();
      carbonDownloadState(100, `Получено ${fmtBytes(blob.size)}`, null, false);
    } else {
      const chunks = [];
      let received = 0;
      let lastPaint = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        received += value.length;
        const now = performance.now();
        if (now - lastPaint > 120) {
          lastPaint = now;
          carbonDownloadState(total ? received / total * 100 : 0, carbonDownloadText(received, total, now - started), null, !total);
        }
      }
      const encoded = (res.headers.get('content-encoding') || '').toLowerCase();
      if (total && received !== total && (!encoded || encoded === 'identity')) {
        throw new Error(`Файл получен не полностью: ${received} из ${total} байт`);
      }
      blob = new Blob(chunks, { type });
      carbonDownloadState(100, `Получено ${fmtBytes(blob.size)}`, null, false);
    }
    if (options.save !== false) saveBlob(blob, filename);
    carbonDownloadDone(options.save === false ? 'Файл готов' : 'Файл сохранён');
    return { blob, filename };
  } catch (e) {
    if (prepareTimer) clearInterval(prepareTimer);
    if (e && e.name === 'AbortError') {
      carbonDownloadFail('Скачивание отменено');
      const aborted = new Error('Скачивание отменено');
      aborted.silent = true;
      throw aborted;
    }
    carbonDownloadFail(e && e.message ? e.message : 'Ошибка скачивания');
    throw e;
  } finally {
    if (prepareTimer) clearInterval(prepareTimer);
    carbonDownloadAbort = null;
    carbonDownloadBusy = false;
  }
}

async function carbonDownload(url, options = {}) {
  return carbonFetchFile(url, options);
}

async function downloadRequest(path, body) {
  return carbonFetchFile(path, { method: 'POST', body: body || {}, save: false });
}

function showCarbonLog(title, text) {
  let modal = document.getElementById('carbonLogModal');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonLogModal';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide">
      <div class="modal-head"><div><div class="modal-title">Журнал</div><div class="modal-sub"></div></div>
      <button class="icon-btn" data-carbon-close-log aria-label="Закрыть">✕</button></div>
      <pre class="code" style="margin:0;max-height:60vh;overflow:auto;padding:12px;white-space:pre-wrap"></pre>
    </div>`;
    document.body.appendChild(modal);
    modal.querySelector('[data-carbon-close-log]').addEventListener('click', () => { modal.hidden = true; });
  }
  modal.querySelector('.modal-title').textContent = title || 'Журнал';
  modal.querySelector('.modal-sub').textContent = '';
  modal.querySelector('pre').textContent = text || 'Пусто';
  modal.hidden = false;
}

function applyShellData() {
  const users = (carbon.users && carbon.users.users) || [];
  const current = (carbon.users && carbon.users.current) || carbon.user || '';
  if (current) carbon.user = current;
  const me = users.find(u => u.username === carbon.user);
  if (me && me.role) carbon.role = me.role;
  const initial = (carbon.user || '?').slice(0, 1).toUpperCase();
  document.querySelectorAll('.nav-count').forEach(el => { el.textContent = String(carbon.clients.length); });
  document.querySelectorAll('.user-name').forEach(el => { el.textContent = carbon.user || '—'; });
  document.querySelectorAll('.user-role').forEach(el => { el.textContent = carbon.role || '—'; });
  document.querySelectorAll('.avatar').forEach(el => { el.textContent = initial; });
}

function bindMobileMenu() {
  const btn = document.getElementById('mobileMenuBtn');
  const backdrop = document.getElementById('sidebarBackdrop');
  const close = () => document.body.classList.remove('menu-open');
  if (btn && !btn.dataset.bound) {
    btn.dataset.bound = '1';
    btn.addEventListener('click', event => {
      event.preventDefault();
      document.body.classList.toggle('menu-open');
    });
  }
  if (backdrop && !backdrop.dataset.bound) {
    backdrop.dataset.bound = '1';
    backdrop.addEventListener('click', close);
  }
  document.querySelectorAll('.sidebar .nav-item, .sidebar .user-chip a').forEach(el => {
    if (el.dataset.menuBound) return;
    el.dataset.menuBound = '1';
    el.addEventListener('click', () => { if (window.innerWidth <= 900) close(); });
  });
  document.addEventListener('keydown', event => { if (event.key === 'Escape') close(); });
}

function bindGlobalSearch() {
  const input = document.getElementById('globalSearch');
  if (!input || input.dataset.bound) return;
  input.dataset.bound = '1';
  input.addEventListener('keydown', event => {
    if (event.key !== 'Enter') return;
    const q = input.value.trim().toLowerCase();
    if (!q) return;
    const nav = [...document.querySelectorAll('.nav-item[data-tab]')]
      .find(b => (b.textContent || '').toLowerCase().includes(q));
    if (nav) { input.value = ''; nav.click(); return; }
    const client = (carbon.clients || []).find(c =>
      String(c.name || '').toLowerCase().includes(q) || String(c.ip || '').toLowerCase().includes(q));
    if (client) {
      input.value = '';
      document.querySelector('.nav-item[data-tab="clients"]')?.click();
      setTimeout(() => {
        const search = document.getElementById('clientSearch');
        if (search) {
          search.value = client.name;
          search.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }, 60);
      return;
    }
    showToast('Ничего не найдено');
  });
}

function showCarbonLogin() {
  let modal = document.getElementById('carbonLogin');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonLogin';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card">
      <div class="modal-head"><div><div class="modal-title">Вход в Servpanel</div><div class="modal-sub">Интерфейс панели использует ту же сессию.</div></div></div>
      <div class="form-grid" style="grid-template-columns:1fr">
        <label class="field"><span>Логин</span><input id="carbonUser" name="username" value="admin" autocomplete="username"></label>
        <label class="field"><span>Пароль</span><input id="carbonPass" name="password" type="password" autocomplete="current-password"></label>
        <label class="field"><span>Код 2FA</span><input id="carbonCode" name="otp" inputmode="numeric" autocomplete="one-time-code" placeholder="Если включена"></label>
      </div>
      <div id="carbonLoginError" style="color:var(--bad);font-size:12px;margin-top:10px;display:none"></div>
      <div class="modal-actions"><button class="btn" onclick="location.href='/old/'">Старая панель</button><button class="btn btn-primary" id="carbonLoginBtn">Войти</button></div>
    </div>`;
    document.body.appendChild(modal);
    modal.querySelector('#carbonLoginBtn').addEventListener('click', carbonLogin);
    modal.querySelector('#carbonPass').addEventListener('keydown', e => { if (e.key === 'Enter') carbonLogin(); });
  }
  modal.hidden = false;
  setTimeout(() => document.getElementById('carbonPass')?.focus(), 0);
}

async function carbonLogin() {
  const err = document.getElementById('carbonLoginError');
  const btn = document.getElementById('carbonLoginBtn');
  err.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Вход…';
  try {
    const data = await api('/api/login', {
      method: 'POST',
      body: {
        username: document.getElementById('carbonUser').value.trim() || 'admin',
        password: document.getElementById('carbonPass').value,
        code: document.getElementById('carbonCode').value.trim()
      }
    });
    carbon.user = data.user || 'admin';
    carbon.role = data.role || 'admin';
    const loginModal = document.getElementById('carbonLogin');
    if (loginModal) {
      const pass = loginModal.querySelector('#carbonPass');
      if (pass) pass.value = '';
      loginModal.remove();
    }
    await loadCarbonData();
    render();
    startDashboardLive();
    showToast('Вход выполнен: ' + carbon.user);
  } catch (e) {
    err.textContent = e.message || 'Неверный пароль';
    err.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Войти';
  }
}

async function carbonLogout() {
  try { await api('/api/logout', { method: 'POST' }); } catch (e) {}
  showCarbonLogin();
}

async function loadCarbonData() {
  const safe = (p, ms = 4000) => Promise.race([
    api(p).catch(() => null),
    new Promise(resolve => setTimeout(() => resolve(null), ms))
  ]);
  // 1. Минимум для первого экрана: KPI, сервер, обновления, службы.
  // Остальные разделы догружаются в фоне и не задерживают отрисовку.
  const [stats, modules, services, security, interfaces, update, server, sys, panelSettings] = await Promise.all([
    safe('/api/stats'), safe('/api/modules'), safe('/api/services'),
    safe('/api/security/status'), safe('/api/interfaces'), safe('/api/update/info'),
    safe('/api/server-info'), safe('/api/sysinfo'), safe('/api/panel/settings')
  ]);
  carbon.stats = Array.isArray(stats) ? stats : [];
  if (carbon.stats.length) carbon.clients = mergeClientData(carbon.clients, carbon.stats);
  carbon.modules = (modules && modules.modules) || carbon.modules;
  carbon.services = Array.isArray(services) ? services : carbon.services;
  if (security) carbon.security = security;
  carbon.interfaces = Array.isArray(interfaces) ? interfaces : carbon.interfaces;
  if (update) carbon.update = update;
  if (server) carbon.server = server;
  if (sys) carbon.sys = sys;
  if (panelSettings && !panelSettings.error) carbon.panelSettings = panelSettings;
  carbon.loaded = true;
  applyShellData();
  // 2. Диаграмма, история и прокси — в фоне, без очереди из всех разделов.
  loadDashboardExtras();
  loadProxyData();
}

let dashboardExtrasLoading = null;

function assignCarbonPath(path, data) {
  if (!data) return false;
  const p = String(path).split('?')[0];
  if (p === '/api/stats') { if (Array.isArray(data)) { carbon.stats = data; carbon.clients = mergeClientData(carbon.clients, data); } else return false; }
  else if (p === '/api/keenetic/overview') { carbon.keenetic.overview = data; carbon.keenetic.routers = Array.isArray(data && data.routers) ? data.routers : []; carbon.keenetic.events = Array.isArray(data && data.events) ? data.events : []; }
  else if (p === '/api/keenetic/routers') { carbon.keenetic.routers = Array.isArray(data) ? data : (Array.isArray(data && data.routers) ? data.routers : carbon.keenetic.routers); }
  else if (p === '/api/keenetic/events') { carbon.keenetic.events = Array.isArray(data) ? data : (Array.isArray(data && data.events) ? data.events : carbon.keenetic.events); }
  else if (p === '/api/sysinfo') carbon.sys = data;
  else if (p === '/api/modules') { carbon.modules = data.modules || carbon.modules; }
  else if (p === '/api/services') { if (Array.isArray(data)) carbon.services = data; else return false; }
  else if (p === '/api/security/status') carbon.security = data;
  else if (p === '/api/interfaces') { if (Array.isArray(data)) carbon.interfaces = data; else return false; }
  else if (p === '/api/update/info') carbon.update = data;
  else if (p === '/api/clients') { if (Array.isArray(data)) carbon.clients = mergeClientData(carbon.clients, data); else return false; }
  else if (p === '/api/ufw') carbon.ufw = data;
  else if (p === '/api/ipv6/status') carbon.ipv6 = data;
  else if (p === '/api/iptables') carbon.iptables = data;
  else if (p === '/api/tools/status') carbon.toolsStatus = data;
  else if (p === '/api/dns/cascade') carbon.dnsCascade = data;
  else if (p === '/api/fail2ban/status') carbon.fail2ban = data;
  else if (p === '/api/warp/status') carbon.warp = data;
  else if (p === '/api/cascade/status') carbon.cascade = data;
  else if (p === '/api/cascade2/status') carbon.cascade2 = data;
  else if (p === '/api/cascade/proxy') carbon.cascadeProxy = data;
  else if (p === '/api/obf/current') carbon.obf = data;
  else if (p === '/api/obf/profiles') carbon.profiles = data;
  else if (p === '/api/ssl/status') carbon.ssl = data;
  else if (p === '/api/app/status') carbon.app = data;
  else if (p === '/api/rustdesk/status') carbon.rustdesk = data;
  else if (p === '/api/users') carbon.users = data;
  else if (p === '/api/audit') carbon.audit = data;
  else if (p === '/api/backup/auto') carbon.backup = data;
  else if (p === '/api/notify/status') carbon.notify = data;
  else if (p === '/api/awg/config') carbon.awgConfig = data;
  else if (p === '/api/history') carbon.history = data;
  else if (p === '/api/panel/settings') carbon.panelSettings = data;
  else if (p === '/api/traffic/distribution') carbon.distribution = data;
  else if (p === '/api/cascade/interfaces') { if (!data.error) carbon.cascadeInterfaces = data; else return false; }
  else if (p === '/api/cascade/schedule') { if (!data.error) carbon.cascadeSchedule = data; else return false; }
  else if (p === '/api/cascade2/schedule') { if (!data.error) carbon.cascade2Schedule = data; else return false; }
  else return false;
  return true;
}

function loadDashboardExtras() {
  if (dashboardExtrasLoading) return dashboardExtrasLoading;
  const paths = [
    '/api/history?range=' + encodeURIComponent(carbon.chartRange) + '&view=global',
    '/api/traffic/distribution',
    '/api/cascade2/status'
  ];
  dashboardExtrasLoading = Promise.all(paths.map(p => api(p).catch(() => null))).then(results => {
    dashboardExtrasLoading = null;
    paths.forEach((p, i) => assignCarbonPath(p, results[i]));
    if (typeof state !== 'undefined' && state.tab === 'dashboard') {
      updateDashboardSystem();
      updateDashboardDonut();
    }
    const c2 = carbon.cascade2;
    if (c2 && c2.state && c2.state.type === 'relay') {
      const cc = c2.counters || {};
      const rxEl = document.getElementById('liveRx');
      const txEl = document.getElementById('liveTx');
      if (rxEl) rxEl.textContent = fmtBytes(Number(cc.totalRx) || 0);
      if (txEl) txEl.textContent = fmtBytes(Number(cc.totalTx) || 0);
    }
  }).catch(() => { dashboardExtrasLoading = null; });
  // Если /api/stats не успел за первый проход, повторяем отдельно,
  // иначе нижняя таблица клиентов останется пустой.
  if (!carbon.clients.length) {
    api('/api/stats').then(stats => {
      if (!Array.isArray(stats)) return;
      carbon.clients = mergeClientData(carbon.clients, stats);
      carbonLastStatsAt = Date.now();
      if (typeof state !== 'undefined' && state.tab === 'dashboard') {
        updateDashboardClients();
        applyShellData();
      }
    }).catch(() => null);
  }
  return dashboardExtrasLoading;
}

const TAB_DATA = {
  dashboard: ['/api/stats', '/api/sysinfo', '/api/history?range=' + encodeURIComponent(carbon.chartRange) + '&view=global', '/api/traffic/distribution', '/api/cascade2/status', '/api/tools/status'],
  keenetic: ['/api/keenetic/overview', '/api/keenetic/events'],
  clients: ['/api/clients'],
  install: ['/api/modules'],
  network: ['/api/interfaces', '/api/ufw', '/api/iptables', '/api/awg/config', '/api/ipv6/status'],
  cascade: ['/api/cascade/status', '/api/cascade/proxy', '/api/cascade/interfaces', '/api/cascade/schedule', '/api/cascade2/status', '/api/cascade2/schedule', '/api/traffic/distribution', '/api/clients', '/api/tools/status', '/api/dns/cascade'],
  obfuscation: ['/api/obf/current', '/api/obf/profiles'],
  services: ['/api/services', '/api/warp/status'],
  domains: ['/api/ssl/status'],
  security: ['/api/security/status', '/api/ufw', '/api/tools/status', '/api/fail2ban/status'],
  admin: ['/api/users', '/api/audit?limit=50', '/api/backup/auto', '/api/notify/status'],
  app: ['/api/app/status'],
  rustdesk: ['/api/rustdesk/status'],
  update: ['/api/update/info']
};
const tabDataBusy = {};

function ensureTabData(tab) {
  if (tab === 'proxy') { ensureProxyData(); return; }
  const paths = TAB_DATA[tab];
  if (!paths || tabDataBusy[tab]) return;
  tabDataBusy[tab] = true;
  Promise.all(paths.map(p => api(p).catch(() => null))).then(results => {
    tabDataBusy[tab] = false;
    let got = false;
    paths.forEach((p, i) => { if (assignCarbonPath(p, results[i])) got = true; });
    applyShellData();
    if (typeof state !== 'undefined' && state.tab === tab) render();
  }).catch(() => { tabDataBusy[tab] = false; });
}

// Принудительно перечитать данные текущей вкладки (кнопка «Обновить»,
// удаление UFW и т.п.). ensureTabData не подходит: он может быть занят.
async function reloadTabData(tab) {
  const paths = TAB_DATA[tab];
  if (!paths) return;
  const results = await Promise.all(paths.map(p => api(p).catch(() => null)));
  let got = false;
  paths.forEach((p, i) => { if (assignCarbonPath(p, results[i])) got = true; });
  applyShellData();
  return got;
}

function clientStatus(c) {
  return c.status_code === 'active';
}

const CLIENT_STATE_RU = {
  active: 'Активен',
  recent: 'Недавно',
  inactive: 'Неактивен',
  online: 'В сети',
  offline: 'Не в сети',
  idle: 'Неактивен'
};

function clientStateText(c, online) {
  if (c && c.disabled) return 'Выключен';
  const raw = String(c.status || '').trim();
  return CLIENT_STATE_RU[raw.toLowerCase()] || raw || (online ? 'Активен' : 'Неактивен');
}

function clientTrafficValue(c) {
  const total = Number(c && c.total_octets);
  if (Number.isFinite(total) && total > 0) return total;
  return (Number(c && c.rx) || 0) + (Number(c && c.tx) || 0);
}

// Объединяет свежие данные клиента со старыми полями, которых нет в
// /api/stats (лимиты, квоты). Новые поля всегда перекрывают старые.
function mergeClientData(prev, next) {
  const old = new Map();
  (Array.isArray(prev) ? prev : []).forEach(c => {
    if (c && (c.ip || c.name)) old.set(c.ip || c.name, c);
  });
  return (Array.isArray(next) ? next : []).map(c => {
    const base = old.get(c.ip || c.name) || {};
    return { ...base, ...c };
  });
}

function lastHandshakeText(ts) {
  const sec = Number(ts) || 0;
  if (!sec) return '—';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - sec);
  if (diff < 60) return diff + ' сек. назад';
  if (diff < 3600) return Math.floor(diff / 60) + ' мин. назад';
  if (diff < 86400) return Math.floor(diff / 3600) + ' ч. назад';
  return Math.floor(diff / 86400) + ' дн. назад';
}

function lastHandshakeTitle(ts) {
  const sec = Number(ts) || 0;
  return sec ? new Date(sec * 1000).toLocaleString('ru-RU') : 'Нет данных';
}

function clientSortValue(c, key) {
  switch (key) {
    case 'ip': {
      const p = String(c.ip || '').split('.').map(Number);
      return p.length === 4 && p.every(Number.isFinite) ? (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) : 0;
    }
    case 'state': {
      const order = { active: 3, recent: 2, inactive: 1, no_handshake: 0 };
      return order[c.status_code] != null ? order[c.status_code] : 0;
    }
    case 'isolation': {
      const order = { isolated: 3, 'open-plus': 2, open: 1, default: 0 };
      return order[c.isolation_mode] != null ? order[c.isolation_mode] : 0;
    }
    case 'traffic':
      return clientTrafficValue(c);
    case 'speed':
      return Number(c.total_speed) || 0;
    case 'handshake':
      return Number(c.last_handshake || c.latest_handshake) || 0;
    case 'ru': {
      const cascade = Number(c.split_cascade) || 0;
      const direct = Number(c.split_direct) || 0;
      const total = cascade + direct;
      return total > 0 ? direct / total : 0;
    }
    case 'connection':
      return clientStatus(c) ? 1 : 0;
    case 'name':
    default:
      return String(c.name || '').toLowerCase();
  }
}

function carbonClientSort(key) {
  const s = carbon.clientSort || (carbon.clientSort = { key: 'name', desc: false });
  if (s.key === key) s.desc = !s.desc;
  else { s.key = key; s.desc = key === 'ru' || key === 'isolation' || key === 'speed'; }
  const tbody = document.querySelector('#clientsTable tbody');
  if (tbody) tbody.innerHTML = realClientRows();
  if (typeof filterClientRows === 'function') filterClientRows();
  document.querySelectorAll('#clientsTable [data-carbon-sort]').forEach(th => {
    const active = th.dataset.key === s.key;
    th.classList.toggle('active', active);
    const arrow = th.querySelector('.sort-arrow');
    if (arrow) arrow.textContent = active ? (s.desc ? '▼' : '▲') : '';
  });
}

function realClientRows() {
  if (!carbon.clients.length) return `<tr class="empty-row"><td colspan="11">Клиентов пока нет. Создайте первого.</td></tr>`;
  const d = carbon.distribution || {};
  const isEu = (d.role || 'ru') === 'eu';
  const pctText = v => v >= 10 ? Math.round(v) + '%' : v >= 0.1 ? v.toFixed(1) + '%' : '0%';
  const sort = carbon.clientSort || { key: 'name', desc: false };
  const clients = [...carbon.clients].sort((a, b) => {
    const av = clientSortValue(a, sort.key);
    const bv = clientSortValue(b, sort.key);
    let cmp = av < bv ? -1 : av > bv ? 1 : 0;
    if (cmp === 0) return String(a.name || '').localeCompare(String(b.name || ''));
    return sort.desc ? -cmp : cmp;
  });
  return clients.map((c, index) => {
    const online = clientStatus(c);
    const traffic = clientTrafficValue(c);
    const handshake = Number(c.last_handshake || c.latest_handshake) || 0;
    const rateLimit = Number(c.rate_limit_mbps) || 0;
    const quota = Number(c.quota_bytes) || 0;
    const quotaUsed = Number(c.quota_used_bytes) || 0;
    const limitBits = [];
    if (rateLimit) limitBits.push(rateLimit + ' Мбит/с');
    if (quota) limitBits.push(fmtBytes(quotaUsed) + ' / ' + fmtBytes(quota));
    const limitNote = limitBits.length
      ? `<div class="donut-note" style="font-size:9px;margin-top:4px">${limitBits.join(' · ')}${c.quota_blocked ? ' · <span class="tag bad">лимит</span>' : ''}</div>`
      : '';
    const cascade = Number(c.split_cascade) || 0;
    let direct = Number(c.split_direct) || 0;
    const splitExits = c.split_exits && typeof c.split_exits === 'object' ? c.split_exits : {};
    const exitLabels = c.split_exit_labels && typeof c.split_exit_labels === 'object' ? c.split_exit_labels : {};
    const exitColors = ['#5b8cff', '#8b5cf6', '#2dd4a7', '#f5b84b', '#ff6b6b', '#4dd0e1'];
    const splitParts = [];
    Object.entries(splitExits).forEach(([id, bytes], i) => {
      const value = Number(bytes) || 0;
      if (value > 0) splitParts.push({ id, label: exitLabels[id] || ('EU-' + (i + 1)), value, color: exitColors[i % exitColors.length] });
    });
    if (!splitParts.length && cascade > 0) splitParts.push({ id: 'cascade', label: isEu ? 'Через RU' : 'EU', value: cascade, color: exitColors[0] });
    let splitTotal = splitParts.reduce((a, p) => a + p.value, 0) + direct;
    let hasSplit = splitTotal > 0;
    // На EU-выходе каскада v1 пиры ru_host — транспортные: разбивку
    // «RU / напрямую» считает RU-вход, а здесь весь их трафик выходит напрямую.
    if (!hasSplit && isEu) {
      const total = clientTrafficValue(c);
      if (total > 0) { direct = total; splitTotal = total; hasSplit = true; }
    }
    const directPct = hasSplit ? direct / splitTotal * 100 : 0;
    const directLabel = isEu ? 'Напрямую' : 'RU';
    const cascadeLabel = isEu ? 'Через RU' : 'EU';
    const title = hasSplit
      ? splitParts.map(p => `${p.label}: ${fmtBytes(p.value)}`).concat([directLabel + ': ' + fmtBytes(direct)]).join(' · ')
      : 'Нет данных по клиенту';
    const segments = splitParts.map(p => `<span style="width:${(p.value / splitTotal * 100).toFixed(1)}%;background:${p.color}"></span>`).join('')
      + (direct > 0 ? `<span style="width:${directPct.toFixed(1)}%;background:var(--accent)"></span>` : '');
    const shareText = [
      splitParts.map(p => p.label).join(' / '),
      direct > 0 ? directLabel + ' ' + pctText(directPct) : ''
    ].filter(Boolean).join(' · ');
    const splitCell = hasSplit
      ? `<div class="split-bar" title="${escHtml(title)}">${segments}</div><span class="share-pct">${escHtml(shareText || cascadeLabel)}</span>`
      : `<div class="split-bar" title="Нет данных"><span style="width:100%;background:var(--surface-3)"></span></div><span class="share-pct">нет данных</span>`;
    const isoMode = c.isolation_mode || 'default';
    const isoPeers = Array.isArray(c.isolation_peers) ? c.isolation_peers : [];
    const isoPeerNames = isoPeers.map(ip => {
      const peer = (carbon.clients || []).find(x => x && x.ip === ip);
      return peer ? peer.name : ip;
    });
    const isoCell = isoMode === 'isolated'
      ? '<span class="status"><span class="dot"></span>изолирован</span>'
      : isoMode === 'open-plus'
        ? `<span class="status open-plus" title="Открыт для: ${escHtml(isoPeerNames.join(', ') || 'выбранных клиентов')}"><span class="dot"></span>Открытый+</span>`
        : isoMode === 'open'
          ? '<span class="status open"><span class="dot"></span>Открытый</span>'
          : '<span class="status muted"><span class="dot"></span>по умолчанию</span>';
    const rxSpeed = Number(c.rx_speed) || 0;
    const txSpeed = Number(c.tx_speed) || 0;
    const totalSpeed = Number(c.total_speed) || (rxSpeed + txSpeed);
    const speedCell = totalSpeed > 0
      ? `<span class="client-speed"><b>↓ ${fmtSpeed(rxSpeed)}</b><span>↑ ${fmtSpeed(txSpeed)}</span></span>`
      : '<span class="muted">0 B/s</span>';
    return `<tr data-name="${escHtml(c.name)}" data-ip="${escHtml(c.ip)}" data-speed="${totalSpeed}">
      <td class="idx-cell">${index + 1}</td>
      <td class="name">${escHtml(c.name)}${c.disabled ? `<span class="tag bad" style="margin-left:6px;font-size:8px;padding:2px 5px">выключен</span>` : ''}${c.exit_name ? `<span class="tag blue" style="margin-left:6px;font-size:8px;padding:2px 5px" title="Выход каскада">${c.exit_mode === 'auto' ? 'Авто → ' : c.exit_mode === 'manual' ? 'Вручную → ' : ''}${escHtml(c.exit_name)}</span>` : ''}</td>
      <td class="mono">${escHtml(c.ip || '—')}</td>
      <td>${escHtml(clientStateText(c, online))}</td>
      <td>${isoCell}</td>
      <td class="mono">${fmtBytes(traffic)}${limitNote}</td>
      <td class="mono">${speedCell}</td>
      <td class="mono" title="${escHtml(lastHandshakeTitle(handshake))}">${escHtml(lastHandshakeText(handshake))}</td>
      <td>${splitCell}</td>
      <td><span class="status ${online ? '' : 'idle'}"><span class="dot"></span>${online ? 'в сети' : 'не в сети'}</span></td>
      <td><div class="client-actions">
        <button class="client-action" data-carbon-action="download" data-url="/api/download/${encodeURIComponent(c.name)}" data-name="${escHtml(c.name)}.conf" title="Скачать конфиг">${icon('download')}<span>Скачать конфиг</span></button>
        <button class="client-action" data-carbon-action="client-url" data-name="${escHtml(c.name)}" title="URL для подключения">${icon('link')}<span>URL для подключения</span></button>
        <button class="client-action" data-carbon-action="client-rename" data-name="${escHtml(c.name)}" title="Редактировать">${icon('edit')}<span>Редактировать</span></button>
        <button class="client-action danger" data-carbon-action="client-delete" data-name="${escHtml(c.name)}" title="Удалить">${icon('trash')}<span>Удалить</span></button>
      </div></td>
    </tr>`;
  }).join('');
}

function clientSortHead(key, label, title = 'Сортировать') {
  const s = carbon.clientSort || {};
  const active = s.key === key;
  return `<th class="sortable" data-carbon-sort data-carbon-action="client-sort" data-key="${key}" title="${escHtml(title)}">${label}<span class="sort-arrow">${active ? (s.desc ? '▼' : '▲') : ''}</span></th>`;
}

function realClientsTable() {
  return `<div class="table-tools"><div class="table-search">${icon('search')}<input id="clientSearch" type="search" name="client-search" placeholder="Имя или IP" aria-label="Фильтр клиентов" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true"></div><div class="speed-filter" title="Показывать клиентов со скоростью не ниже">${icon('pulse')}<input id="clientSpeedFilter" type="number" min="0" step="1" placeholder="от, КБ/с" aria-label="Минимальная скорость, КБ/с" autocomplete="off"></div><button class="tag" data-toast="Клиентов: ${carbon.clients.length}">Все клиенты ${icon('arrow', 'ico')}</button></div>
    <div class="table-scroll"><table class="table" id="clientsTable"><colgroup><col class="col-idx"><col class="col-name"><col class="col-ip"><col class="col-state"><col class="col-iso"><col class="col-traffic"><col class="col-speed"><col class="col-handshake"><col class="col-ru"><col class="col-connection"><col class="col-actions"></colgroup><thead><tr><th class="idx-head">#</th>${clientSortHead('name', 'Клиент')}${clientSortHead('ip', 'IP')}${clientSortHead('state', 'Состояние')}${clientSortHead('isolation', 'Изоляция')}${clientSortHead('traffic', 'Трафик')}${clientSortHead('speed', 'Скорость')}${clientSortHead('handshake', 'Последнее рукопожатие')}${clientSortHead('ru', 'Каскад / RU', 'Сортировать по доле RU')}${clientSortHead('connection', 'Связь')}<th style="width:190px"></th></tr></thead><tbody>${realClientRows()}</tbody></table></div>`;
}

function smoothTraffic(values, range) {
  const arr = (values || []).map(v => Number(v) || 0);
  if (!arr.length) return arr;
  // Как в старой панели: без сглаживания на 5м/1ч/3ч и лёгкое
  // скользящее среднее только на 24ч/7д, чтобы не «съедать» пики.
  const win = range === '7d' ? 21 : range === '24h' ? 15 : 0;
  if (!win) return arr;
  return arr.map((_, i) => {
    const part = arr.slice(Math.max(0, i - win + 1), i + 1);
    return part.reduce((a, b) => a + b, 0) / Math.max(1, part.length);
  });
}

function chartPath(values, max, width, height) {
  if (!values.length) return '';
  const step = width / Math.max(1, values.length - 1);
  const pts = values.map((v, i) => ({
    x: i * step,
    y: Math.max(0, Math.min(height, height - (v / max) * height))
  }));
  if (pts.length === 1) return `M${pts[0].x},${pts[0].y}`;
  let d = `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    d += ` L${pts[i].x.toFixed(1)},${pts[i].y.toFixed(1)}`;
  }
  return d;
}

function realTrafficChart() {
  const h = carbon.history || {};
  const range = carbon.chartRange || '1h';
  const labels = Array.isArray(h.labels) ? h.labels : [];
  const rx = smoothTraffic(h.rx, range);
  const tx = smoothTraffic(h.tx, range);
  const max = Math.max(1, ...rx, ...tx);
  const width = 760, height = 190;
  const rxPath = chartPath(rx, max, width, height);
  const txPath = chartPath(tx, max, width, height);
  const area = rxPath ? `${rxPath} L${width},${height} L0,${height} Z` : '';
  const names = { '5m': 'последние 5 минут', '1h': 'последний час', '3h': 'последние 3 часа', '24h': 'последние 24 часа', '7d': 'последние 7 суток' };
  const subline = labels.length ? labels[0] + ' — ' + labels[labels.length - 1] + ' · ' + panelTimezoneLabel() : names[range] + ' · ' + panelTimezoneLabel();
  const chip = (value, label) => `<button class="chip ${range === value ? 'on' : ''}" data-carbon-action="chart-range" data-range="${value}">${label}</button>`;
  return `<section class="card" id="liveChartCard" style="grid-column:span 7;position:relative"><div class="card-top"><div><div class="card-title">Трафик</div><div class="card-sub">${escHtml(subline || '')}</div></div><div class="legend"><span><i style="background:#5b8cff"></i>Rx</span><span><i style="background:var(--accent)"></i>Tx</span><div class="chips" style="margin-left:8px">${chip('5m', '5м')}${chip('1h', '1ч')}${chip('3h', '3ч')}${chip('24h', '24ч')}${chip('7d', '7д')}</div><button class="btn btn-sm timezone-btn" data-carbon-action="timezone" title="Изменить часовой пояс графиков">${icon('clock')}${escHtml(panelTimezoneLabel())}</button></div></div>${labels.length ? `<svg class="chart" viewBox="0 0 760 235" preserveAspectRatio="none" aria-label="График трафика" onmousemove="carbonChartHover(event)" onmouseleave="carbonChartLeave()"><rect x="0" y="0" width="760" height="235" fill="transparent" pointer-events="all"/><g stroke="var(--line)" stroke-width="1"><line x1="0" y1="${height / 4}" x2="${width}" y2="${height / 4}"/><line x1="0" y1="${height / 2}" x2="${width}" y2="${height / 2}"/><line x1="0" y1="${height * 0.75}" x2="${width}" y2="${height * 0.75}"/></g><path d="${area}" fill="rgba(91,140,255,.10)" stroke="none"/><path d="${txPath}" fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linejoin="round" vector-effect="non-scaling-stroke"/><path d="${rxPath}" fill="none" stroke="#5b8cff" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/><g id="chartCross" style="display:none;pointer-events:none"><line id="chartCrossLine" x1="0" y1="0" x2="0" y2="${height}" stroke="var(--text-3)" stroke-width="1" stroke-dasharray="4 4"/><circle id="chartDotRx" r="3.5" fill="#5b8cff" stroke="var(--surface-1)" stroke-width="2"/><circle id="chartDotTx" r="3.5" fill="var(--accent)" stroke="var(--surface-1)" stroke-width="2"/></g></svg><div class="mini-grid" style="grid-template-columns:repeat(4,1fr);margin-top:10px">${mini('Пик Rx', fmtBytes(Math.round(max)) + '/s', 'сглажено')}${mini('Точек', String(labels.length), 'в окне')}${mini('Rx', fmtBytes(Math.round(rx.reduce((a, b) => a + b, 0) / Math.max(1, rx.length))) + '/s', 'среднее')}${mini('Tx', fmtBytes(Math.round(tx.reduce((a, b) => a + b, 0) / Math.max(1, tx.length))) + '/s', 'среднее')}</div>` : '<div class="empty-row">Нет данных истории за этот период</div>'}<div id="chartTip" style="position:absolute;display:none;z-index:6;pointer-events:none;background:var(--surface-1);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:11px;line-height:1.55;box-shadow:0 8px 24px rgba(0,0,0,.35);white-space:nowrap"></div></section>`;
}

function carbonChartHover(event) {
  const svg = event.target && event.target.closest ? event.target.closest('svg') : null;
  const card = svg ? svg.closest('#liveChartCard') : null;
  if (!svg || !card) return;
  const h = carbon.history || {};
  const labels = Array.isArray(h.labels) ? h.labels : [];
  const range = carbon.chartRange || '1h';
  const rx = smoothTraffic(h.rx, range);
  const tx = smoothTraffic(h.tx, range);
  const n = Math.max(rx.length, tx.length, labels.length);
  if (!n) return;
  const rect = svg.getBoundingClientRect();
  const ratio = Math.max(0, Math.min(1, (event.clientX - rect.left) / Math.max(1, rect.width)));
  const i = Math.min(n - 1, Math.round(ratio * (n - 1)));
  const rxVal = Number(rx[i]) || 0;
  const txVal = Number(tx[i]) || 0;
  const max = Math.max(1, ...rx, ...tx);
  const height = 190;
  const x = ratio * 760;
  const yRx = height - (rxVal / max) * height;
  const yTx = height - (txVal / max) * height;
  const cross = card.querySelector('#chartCross');
  if (cross) cross.style.display = '';
  const line = card.querySelector('#chartCrossLine');
  if (line) { line.setAttribute('x1', x); line.setAttribute('x2', x); }
  const dotRx = card.querySelector('#chartDotRx');
  if (dotRx) { dotRx.setAttribute('cx', x); dotRx.setAttribute('cy', yRx); }
  const dotTx = card.querySelector('#chartDotTx');
  if (dotTx) { dotTx.setAttribute('cx', x); dotTx.setAttribute('cy', yTx); }
  const tip = card.querySelector('#chartTip');
  if (!tip) return;
  tip.style.display = 'block';
  tip.innerHTML = `<b>${escHtml(labels[i] || '')}</b><br>Rx: ${fmtBytes(rxVal)}/s<br>Tx: ${fmtBytes(txVal)}/s`;
  const cardRect = card.getBoundingClientRect();
  let left = event.clientX - cardRect.left + 14;
  let top = event.clientY - cardRect.top + 14;
  if (left + 160 > cardRect.width) left = Math.max(6, cardRect.width - 166);
  if (top + 76 > cardRect.height) top = Math.max(6, event.clientY - cardRect.top - 82);
  tip.style.left = left + 'px';
  tip.style.top = top + 'px';
}

function carbonChartLeave() {
  const card = document.getElementById('liveChartCard');
  if (!card) return;
  const cross = card.querySelector('#chartCross');
  if (cross) cross.style.display = 'none';
  const tip = card.querySelector('#chartTip');
  if (tip) tip.style.display = 'none';
}

function realTrafficDistribution() {
  if (!carbon.distribution) {
    return `<section class="card" id="liveDistributionCard" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Распределение трафика</div><div class="card-sub">загрузка данных…</div></div>${tag('…', 'muted')}</div><div class="empty-row" style="min-height:220px;display:flex;align-items:center;justify-content:center">Загрузка диаграммы…</div></section>`;
  }
  let d = carbon.distribution || {};
  const c2d = carbon.cascade2 || {};
  const c2role = c2d.role || '';
  const c2relay = !!(c2d.detected && c2d.detected.relay);
  const c2blocked = Number(d.blocked) || 0;
  if (c2relay && c2role === 'eu' && c2d.counters) {
    d = { role: 'eu2', tunnel: Number(c2d.counters.ruBytes) || 0, direct: Number(c2d.counters.euBytes) || 0, blocked: c2blocked, source: 'cascade2' };
  } else if (c2relay && c2role === 'ru' && c2d.counters) {
    // На RU-релее локальных клиентов нет, поэтому counters.ruBytes = 0.
    // Берём реальный объём awg1 (tunnelRaw) и RU-выход из mangle.
    const tunnel = Number(d.tunnelRaw) || Number(c2d.counters.euBytes) || 0;
    const direct = Number(d.mangle && d.mangle.direct) || Number(c2d.counters.ruBytes) || 0;
    d = { role: 'relay', tunnel, direct, blocked: c2blocked, source: 'cascade2' };
  }
  const role = d.role || 'ru';
  const isEu = role === 'eu';
  const isEu2 = role === 'eu2';
  const tunnel = Number(d.tunnel) || 0;
  const direct = Number(d.direct) || 0;
  const passed = Number(d.passed) || 0;
  const blocked = Number(d.blocked) || 0;
  const source = d.source || 'unavailable';
  const tools = carbon.toolsStatus || {};
  const ruDrop = tools.ruDrop || {};
  const geoOn = !!(ruDrop.active);
  const showBlocked = geoOn || blocked > 0;
  const total = role === 'relay' ? tunnel + (showBlocked ? blocked : 0) : isEu ? passed + (showBlocked ? blocked : 0) : isEu2 ? tunnel + direct : tunnel + direct + blocked;
  const exits = !isEu && !isEu2 && Array.isArray(d.exits) && d.exits.length ? d.exits : null;
  const exitColors = ['#5b8cff', '#8b5cf6', '#2dd4a7', '#f5b84b', '#ff6b6b', '#4dd0e1'];
  const blockedPart = { key: 'blocked', label: 'Заблокировано GeoIP', short: 'GeoIP', value: blocked, color: '#d29922' };
  const parts = role === 'relay'
    ? [{ key: 'tunnel', label: 'Вышло', short: 'вышло', value: tunnel, color: 'var(--accent)' }].concat(showBlocked ? [blockedPart] : [])
    : isEu
    ? [{ key: 'passed', label: 'Вышло', short: 'вышло', value: passed, color: '#5b8cff' }].concat(showBlocked ? [blockedPart] : [])
    : isEu2
    ? [
        { key: 'direct', label: 'Выход в EU', short: 'в EU', value: direct, color: '#5b8cff' },
        { key: 'tunnel', label: 'Ушло в RU', short: 'в RU', value: tunnel, color: 'var(--accent)' }
      ]
    : exits
      ? exits.map((e, i) => ({ key: e.id, label: e.iface || e.name || ('awg' + (i + 1)), short: e.iface || e.name || 'EU', value: Number(e.bytes) || 0, color: exitColors[i % exitColors.length] }))
        .concat([{ key: 'direct', label: 'RU выход', short: 'в RU-выходе', value: direct, color: 'var(--accent)' }])
      : [
        { key: 'tunnel', label: 'В EU-туннель', short: 'в EU-туннеле', value: tunnel, color: '#5b8cff' },
        { key: 'direct', label: 'RU выход', short: 'в RU-выходе', value: direct, color: 'var(--accent)' }
      ];
  if (role !== 'relay' && !isEu && !isEu2 && showBlocked) parts.push(blockedPart);
  const C = 2 * Math.PI * 46;
  let offset = 0;
  const rings = parts.map(p => {
    const len = total ? C * p.value / total : 0;
    const el = `<circle cx="60" cy="60" r="46" fill="none" stroke="${p.color}" stroke-width="12" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 60 60)"/>`;
    offset += len;
    return el;
  }).join('');
  const pct = v => total ? Math.round(v / total * 100) : 0;
  const main = parts.reduce((a, b) => b.value > a.value ? b : a, parts[0]);
  const mainPct = pct(main.value);
  const legend = parts.map((p, i) => `<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 0;${i < parts.length - 1 ? 'border-bottom:1px solid var(--line);' : ''}"><span style="display:flex;align-items:center;gap:8px;min-width:0"><i style="width:9px;height:9px;border-radius:50%;background:${p.color};display:inline-block;flex:0 0 auto"></i><b style="font-size:12px;font-weight:700">${p.label}</b></span><span class="mono" style="font-size:11px;color:var(--text-2);white-space:nowrap">${pct(p.value)}% · ${fmtBytes(p.value)}</span></div>`).join('');
  const tagText = total ? (source === 'cached' ? 'последние' : 'live') : 'нет данных';
  const tagTone = total ? (source === 'cached' ? 'warn' : 'good') : 'warn';
  const note = total
    ? (isEu ? 'Данные из интерфейса awg0 и правил GeoIP.' : isEu2 ? 'Данные из интерфейсов EU и туннеля в RU.' : exits ? 'Данные по каждому выходу каскада и RU-направлению.' : (source === 'mangle' ? 'Данные из счётчиков mangle (ipset ru) и awg0/awg1.' : source === 'cached' ? 'Счётчики маршрутизации пересозданы — показаны последние известные доли.' : 'Данные из счётчиков маршрутизации.'))
    : 'Нет данных: счётчики маршрутизации ещё не накоплены.';
  return `<section class="card" id="liveDistributionCard" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Распределение трафика</div><div class="card-sub">${role === 'relay' ? (showBlocked ? 'ВЫШЛО · GEOIP BLOCKED' : 'ВЫШЛО') : isEu ? (showBlocked ? 'ВЫШЛО · GEOIP BLOCKED' : 'ВЫШЛО') : isEu2 ? 'EU · напрямую / через RU' : exits ? 'RU-вход · выходы / RU' : 'RU-вход · туннель / RU выход'}${role !== 'relay' && !isEu && !isEu2 && showBlocked ? ' / GeoIP' : ''}</div></div>${tag(tagText, tagTone)}</div>
    <div style="display:flex;flex-direction:column;align-items:center;gap:6px">
      <div style="position:relative;width:196px;height:196px;flex:0 0 auto">
        <svg viewBox="0 0 120 120" style="width:100%;height:100%"><circle cx="60" cy="60" r="46" fill="none" stroke="var(--surface-3)" stroke-width="12"/>${rings}</svg>
        <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center">
          <b style="font-size:30px;line-height:1;font-weight:800;letter-spacing:-.04em">${mainPct}%</b>
          <span style="font:500 9px/1.4 var(--mono);color:var(--text-3);text-transform:uppercase;letter-spacing:.08em;margin-top:5px">${main.short}</span>
          <span style="font:500 9px/1.4 var(--mono);color:var(--text-3);margin-top:4px">${fmtBytes(total)}</span>
        </div>
      </div>
      <div style="width:100%;margin-top:10px">${legend}</div>
    </div>
    <div class="donut-note" style="margin-top:12px">${note}</div>
  </section>`;
}
function realDashboard() {
  const clients = carbon.clients;
  const online = clients.filter(clientStatus).length;
  let rx = clients.reduce((a, c) => a + (Number(c.rx) || 0), 0);
  let tx = clients.reduce((a, c) => a + (Number(c.tx) || 0), 0);
  // Каскад 2: клиентов на входе нет, трафик берём из счётчиков релея.
  const c2s = carbon.cascade2 && carbon.cascade2.state;
  if (c2s && c2s.type === 'relay' && !clients.length) {
    const c2c = carbon.cascade2.counters || {};
    rx = Number(c2c.totalRx) || Number(c2c.ruBytes) || 0;
    tx = Number(c2c.totalTx) || Number(c2c.ruBytes) || 0;
  }
  const s = carbon.server || {};
  const sys = carbon.sys || {};
  return `
    <div class="overview">
      <div class="server-id"><span class="dot"></span><div><div class="server-name">Servpanel · ${escHtml(s.country || 'сервер')}</div><div class="server-meta">${escHtml(s.ip || 'IP —')} · build ${escHtml(carbon.update ? carbon.update.version : '—')}</div></div></div>
      <div class="overview-actions"><div class="live"><span class="dot"></span><span id="liveUpdated">API подключён</span></div><button class="btn" data-carbon-action="diag-check">${icon('pulse')}Проверить всё</button><button class="btn" data-carbon-action="traffic-reset">${icon('trash')}Сбросить статистику</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button><button class="btn btn-primary" data-action="open-client-modal">${icon('plus')}Добавить клиента</button></div>
    </div>
    <div class="grid">
      ${kpi('Исходящий', `<span id="liveTx">${fmtBytes(tx)}</span>`, 'TX всего', 'upload', '')}
      ${kpi('Входящий', `<span id="liveRx">${fmtBytes(rx)}</span>`, 'RX всего', 'download', 'amber')}
      ${kpi('Клиенты', `<span id="liveClients">${clients.length}</span>`, `<span id="liveOnline">${online}</span> онлайн`, 'users', 'neutral')}
      ${kpi('Uptime', `<span id="liveUptime">${escHtml(sys.uptime || '—')}</span>`, 'с последнего запуска', 'pulse', 'neutral')}
      ${realTrafficChart()}
      ${realTrafficDistribution()}
      <section class="card chart-card" style="position:relative"><div class="card-top"><div><div class="card-title">Сервер</div><div class="card-sub">реальные данные API</div></div>${tag('live', 'good')}</div><div class="mini-grid" style="grid-template-columns:1fr 1fr;margin:0">${mini('CPU', `<span id="liveCpu">${sys.cpu || '—'}%</span>`, 'нагрузка')}${mini('RAM', `<span id="liveRam">${sys.ram || '—'}%</span>`, 'использование')}${mini('Скорость', `<span id="liveSpeed">—</span>`, 'Rx / Tx')}${mini('Интерфейсы', String(carbon.interfaces.length), 'сетевые')}${mini('Модули', String(carbon.modules.filter(m => m.installed).length) + ' / ' + carbon.modules.length, 'установлено')}${mini('Диск', sys.disk && sys.disk.total ? Math.round((sys.disk.used / sys.disk.total) * 100) + '%' : '—', sys.disk && sys.disk.total ? fmtBytes(sys.disk.free) + ' свободно' : 'нет данных')}</div></section>
      <section class="card donut-card"><div class="card-top"><div><div class="card-title">Службы</div><div class="card-sub">ключевые узлы</div></div>${tag(carbon.services.filter(x => x.state === 'active').length + ' / ' + carbon.services.length, 'good')}</div><div class="list">${carbon.services.slice(0, 6).map(s => `<div class="list-row"><b>${escHtml(s.name)}</b><span class="mono">${escHtml(s.state || s.status)}</span></div>`).join('') || '<div class="list-row"><b>Нет данных</b></div>'}</div></section>
      <section class="card table-card"><div class="card-top"><div><div class="card-title">Клиенты</div><div class="card-sub">активные подключения</div></div><button class="tag" data-tab="clients">Все ${icon('arrow', 'ico')}</button></div>${realClientsTable()}</section>
    </div>`;
}

function realClients() {
  const online = carbon.clients.filter(clientStatus).length;
  return `<div class="page-head"><div><div class="page-title">Клиенты</div><div class="page-sub">Реальный список из API. Создание, удаление и статусы.</div></div><div class="page-actions"><button class="btn" data-carbon-action="client-bulk-rename">${icon('edit')}Массовое переименование</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button><button class="btn btn-primary" data-action="open-client-modal">${icon('plus')}Добавить клиента</button></div></div>
    <div class="mini-grid">${mini('Всего клиентов', String(carbon.clients.length), 'в панели')}${mini('Онлайн', String(online), 'активные')}${mini('Трафик RX', fmtBytes(carbon.clients.reduce((a, c) => a + (Number(c.rx) || 0), 0)), 'всего')}${mini('Трафик TX', fmtBytes(carbon.clients.reduce((a, c) => a + (Number(c.tx) || 0), 0)), 'всего')}</div>
    <section class="card table-card"><div class="card-top"><div><div class="card-title">Все клиенты</div><div class="card-sub">API /api/clients</div></div><div class="legend"><span><i style="background:#5b8cff"></i>Каскад</span><span><i style="background:var(--accent)"></i>RU</span></div></div>${realClientsTable()}</section>`;
}

function realInstall() {
  const installed = carbon.modules.filter(m => m.installed).length;
  return `<div class="page-head"><div><div class="page-title">Установка</div><div class="page-sub">Реальные модули сервера. Установка и удаление через API.</div></div><div class="page-actions"><button class="btn" data-carbon-action="awg-install">${icon('download')}AWG</button><button class="btn" data-carbon-action="cascade-build">${icon('cascade')}Каскад</button><button class="btn" data-carbon-action="proxy-install">${icon('download')}Прокси</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Модулей', String(carbon.modules.length), 'всего')}${mini('Установлено', String(installed), 'активно')}${mini('Не установлено', String(carbon.modules.length - installed), 'доступно')}${mini('Версия панели', carbon.update ? escHtml(carbon.update.version) : '—', 'build')}</div>
    <div class="grid">${carbon.modules.map(m => {
      const on = !!m.installed;
      const adguard = m.id === 'adguard';
      const portText = on ? (m.port || m.httpPort || m.tlsPort || '—') : (adguard ? '3001 (мастер AdGuard)' : (m.port || '—'));
      const addr = adguard && on ? (m.url || '') : '';
      return `<section class="card" style="grid-column:span 4"><div class="card-top"><div><div class="card-title">${escHtml(m.title)}</div><div class="card-sub">${escHtml(m.description || '')}</div></div>${tag(on ? (m.running ? 'работает' : 'остановлен') : 'не установлен', on ? (m.running ? 'good' : 'warn') : '')}</div><div class="list"><div class="list-row"><b>Порт</b><span class="mono">${escHtml(String(portText))}</span></div>${addr ? `<div class="list-row"><b>Адрес</b><a class="mono" href="${escHtml(addr)}" target="_blank" rel="noopener">${escHtml(addr)}</a></div>` : ''}<div class="list-row"><b>Служба</b><span class="mono">${escHtml(m.service || '—')}</span></div><div class="list-row"><b>Конфиг</b><span class="mono">${escHtml(m.configPath || '—')}</span></div></div><div class="module-actions"><button class="btn ${on ? '' : 'btn-primary'}" data-api-action="${on ? 'uninstall-module' : 'install-module'}" data-module="${escHtml(m.id)}">${icon(on ? 'trash' : 'download')}${on ? 'Удалить' : 'Установить'}</button>${addr ? `<a class="btn" href="${escHtml(addr)}" target="_blank" rel="noopener">${icon('external')}Открыть</a>` : ''}<button class="btn" data-api-action="module-logs" data-module="${escHtml(m.id)}">${icon('terminal')}Логи</button></div></section>`;
    }).join('') || '<section class="card"><div class="empty-row">Нет данных о модулях</div></section>'}</div>`;
}

const SERVICE_STATE_RU = {
  active: 'активна',
  inactive: 'остановлена',
  failed: 'ошибка',
  activating: 'запускается',
  deactivating: 'останавливается',
  unknown: 'неизвестно'
};

function serviceStateText(s) {
  const raw = String(s.state || s.status || '').trim();
  return SERVICE_STATE_RU[raw.toLowerCase()] || raw || '—';
}

function realServices() {
  const wst = carbon.warp || {};
  const wservices = Array.isArray(wst.services) ? wst.services : [];
  const routeRows = wservices.map(s => {
    const route = s.route || (s.id === 'gemini' ? 'direct' : (s.selected ? 'warp' : 'direct'));
    return `<tr><td>${escHtml(s.label)}${s.custom ? ' <span class="tag" style="margin-left:6px">свой</span>' : (s.overridden ? ' <span class="tag" style="margin-left:6px">изменён</span>' : '')}</td><td class="mono">${route === 'warp' ? '✓' : '—'}</td><td class="mono">${route === 'direct' ? '✓' : '—'}</td><td class="mono">${route === 'off' ? '✓' : '—'}</td></tr>`;
  }).join('');
  return `<div class="page-head"><div><div class="page-title">Службы и DNS</div><div class="page-sub">Системные службы. Перезапуск через API.</div></div><div class="page-actions"><button class="btn" data-carbon-action="adguard-stats">${icon('shield')}AdGuard</button><button class="btn" data-carbon-action="adguard-config">${icon('download')}Конфиг AdGuard Home</button><button class="btn" data-carbon-action="warp-panel">${icon('globe')}WARP/Xray</button><button class="btn" data-carbon-action="dns-capture">${icon('link')}DNS-перехват</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <section class="card table-card"><div class="card-top"><div><div class="card-title">Системные службы</div><div class="card-sub">/api/services</div></div>${tag(carbon.services.filter(s => s.state === 'active').length + ' / ' + carbon.services.length, 'good')}</div><div class="table-scroll"><table class="table"><thead><tr><th>Служба</th><th>Назначение</th><th>Состояние</th><th>Автозапуск</th><th></th></tr></thead><tbody>${carbon.services.map(s => `<tr><td class="name">${escHtml(s.name)}</td><td>${escHtml(s.desc || '')}</td><td><span class="status ${s.state === 'active' ? '' : 'idle'}"><span class="dot"></span>${escHtml(serviceStateText(s))}</span></td><td class="mono">${s.enabled ? 'включён' : 'выключен'}</td><td><button class="row-action" data-api-action="restart-service" data-name="${escHtml(s.name)}" title="Перезапустить">${icon('refresh')}</button></td></tr>`).join('') || '<tr><td colspan="5">Служб нет</td></tr>'}</tbody></table></div></section>
    <section class="card" style="margin-top:16px"><div class="card-top"><div><div class="card-title">WARP + Xray: маршруты</div><div class="card-sub">Маршруты: WARP / напрямую / отключено</div></div><div class="page-actions">${tag(wst.connected ? 'WARP подключён' : (wst.installed ? 'WARP не подключён' : 'WARP не установлен'), wst.connected ? 'good' : 'warn')}<button class="btn btn-sm" data-carbon-action="warp-panel">Настроить</button></div></div><div class="table-scroll"><table class="table"><thead><tr><th>Сервис</th><th>В WARP</th><th>Напрямую</th><th>Отключено</th></tr></thead><tbody>${routeRows || '<tr><td colspan="4">Сервисы не найдены</td></tr>'}</tbody></table></div><div class="donut-note" style="margin-top:10px">Gemini сейчас напрямую с IP сервера. Маршруты и свои сервисы — в окне «Настроить».</div></section>`;
}

function geoipCard() {
  const tools = carbon.toolsStatus || {};
  const ru = tools.ruDrop || {};
  const c2 = carbon.cascade2 || {};
  const activeIfaces = Array.isArray(ru.ifaces) ? ru.ifaces : [];
  const extra = [];
  // На RU-релее фильтрация применяется к туннелю awg1, которого нет
  // в /api/interfaces (он исключён как CASCADE_IFACE). На EU — awg0.
  if (c2.role === 'ru') extra.push('awg1');
  if (c2.role === 'eu') extra.push('awg0');
  const ifaces = [...new Set([...(carbon.interfaces || []), ...activeIfaces, ...extra].filter(Boolean))];
  const ifaceChips = ifaces.map(i => `<label class="chip ${activeIfaces.includes(i) ? 'on' : ''}" style="cursor:pointer"><input type="checkbox" value="${escHtml(i)}" ${activeIfaces.includes(i) ? 'checked' : ''}> ${escHtml(i)}</label>`).join('') || '<span class="muted">Интерфейсы не найдены</span>';
  const geoActive = !!ru.active;
  return `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">GeoIP: блокировка RU</div><div class="card-sub">Правила применяются к выбранным интерфейсам целиком</div></div>${tag(geoActive ? 'активна' : 'выключена', geoActive ? 'good' : 'warn')}</div>
    <div class="form-grid"><div class="field" style="grid-column:1/-1"><span>Интерфейсы</span><div class="chips" id="carbonGeoIfaces">${ifaceChips}</div></div>
      <label class="field"><span>Расписание</span><select id="carbonGeoSchedule"><option value="weekly">Раз в неделю</option><option value="daily">Каждый день</option><option value="none">Не обновлять</option></select></label>
      <label class="field"><span>Источник списка</span><select id="carbonGeoListMode"><option value="antifilter">Antifilter / ipdeny</option><option value="opencck">OpenCCK</option><option value="custom">Свой URL</option></select></label>
      <label class="field"><span>Свой URL списка</span><input id="carbonGeoCustomUrl" placeholder="https://example.com/ru.txt"></label>
      <label class="field"><span>Порты (пусто — все)</span><input id="carbonGeoPorts" placeholder="443, 80"></label></div>
    <div class="file-row"><input id="carbonRuDropFile" type="file" accept=".txt,.list,.cidr" style="display:none" onchange="carbonFilePicked(this)"><label class="btn" for="carbonRuDropFile">${icon('upload')}Выбрать файл</label><span id="carbonRuDropFileName" class="mono file-picked">Файл не выбран</span><button class="btn" data-carbon-action="rudrop-upload">${icon('upload')}Загрузить список</button></div>
    <div class="page-actions" style="margin-top:14px"><button class="btn btn-primary" data-api-action="geoip-enable">${icon('shield')}Включить</button><button class="btn btn-danger" data-api-action="geoip-disable">${icon('stop')}Отключить</button><button class="btn" data-carbon-action="rudrop-refresh">${icon('refresh')}Обновить правила</button></div>
    <div class="donut-note">Порты не используются — блокировка только по интерфейсам, если поле портов пустое.${ru.count ? ' Сейчас в ipset: ' + ru.count + ' IP.' : ''}</div></section>`;
}

function realSecurity() {
  const sec = carbon.security || {};
  const ifaces = carbon.interfaces || [];
  const tools = carbon.toolsStatus || {};
  const ru = tools.ruDrop || {};
  const activeIfaces = Array.isArray(ru.ifaces) ? ru.ifaces : [];
  const f2b = carbon.fail2ban || {};
  const banned = Array.isArray(f2b.banned) ? f2b.banned : [];
  const ifaceChips = ifaces.map(i => `<label class="chip ${activeIfaces.includes(i) ? 'on' : ''}" style="cursor:pointer"><input type="checkbox" value="${escHtml(i)}" ${activeIfaces.includes(i) ? 'checked' : ''}> ${escHtml(i)}</label>`).join('') || '<span class="muted">Интерфейсы не найдены</span>';
  const bannedRows = banned.slice(0, 300).map(ip => `<tr><td class="mono">${escHtml(ip)}</td><td><button class="row-action" data-carbon-action="fail2ban-unban" data-name="${escHtml(ip)}" title="Разблокировать">${icon('play')}</button></td></tr>`).join('') +
    (banned.length > 300 ? `<tr><td colspan="2">Показаны первые 300 из ${banned.length}</td></tr>` : '');
  const geoActive = !!ru.active;
  const hasCascade = !!(carbon.cascade && carbon.cascade.configured) || !!(carbon.cascade2 && carbon.cascade2.detected && carbon.cascade2.detected.relay);
  return `<div class="page-head"><div><div class="page-title">Защита и GeoIP</div><div class="page-sub">Блокировка RU, GeoIP и Fail2Ban.</div></div><div class="page-actions"><button class="btn" data-carbon-action="fail2ban">${icon('shield')}Fail2Ban</button><button class="btn" data-carbon-action="fail2ban-refresh">${icon('refresh')}Обновить список IP</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Панель', sec.https ? 'HTTPS' : 'HTTP', 'порт ' + (sec.panelPublicPort || '—'))}${mini('2FA', sec.totpEnabled ? 'включена' : 'выключена', 'TOTP')}${mini('GeoIP', geoActive ? 'активна' : 'выключена', ru.count ? ru.count + ' IP' : 'правила')}${mini('Fail2Ban', f2b.installed ? (f2b.jail ? 'активен' : 'jail нет') : 'не установлен', banned.length + ' забанено')}</div>
    <div class="grid">
      ${hasCascade ? '' : geoipCard()}
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Fail2Ban</div><div class="card-sub">Заблокированные IP и статус jail servpanel</div></div><div class="page-actions"><button class="btn btn-sm" data-carbon-action="fail2ban-refresh">${icon('refresh')}Обновить список</button><button class="btn btn-sm btn-danger" data-carbon-action="ufw-f2b-clear">${icon('trash')}Разбанить все</button>${tag(f2b.installed ? (f2b.jail ? 'активен' : 'jail нет') : 'не установлен', f2b.installed && f2b.jail ? 'good' : 'warn')}</div></div>
        <div class="mini-grid" style="grid-template-columns:repeat(3,1fr);margin-bottom:12px">${mini('Jail', f2b.jail ? 'активен' : 'не найден', 'servpanel')}${mini('Сейчас', String(f2b.currentlyFailed || 0), 'неудачных')}${mini('Забанено', String(banned.length), 'IP')}</div>
        <div class="table-scroll"><table class="table"><thead><tr><th>IP</th><th></th></tr></thead><tbody>${bannedRows || '<tr><td colspan="2">Заблокированных IP нет</td></tr>'}</tbody></table></div>
      </section>
    </div>`;
}

function realUpdate() {
  const u = carbon.update || {};
  const st = u.status || {};
  const backups = u.backups || [];
  const progress = st.running ? (Number(st.progress) || 0) : (st.ok ? 100 : 0);
  const actions = `<button class="btn" data-carbon-action="update-check">${icon('search')}Проверить GitHub</button><button class="btn btn-primary" data-carbon-action="update-git">${icon('download')}Обновить с GitHub</button>`;
  return `<div class="page-head"><div><div class="page-title">Обновление</div><div class="page-sub">Только GitHub Releases: без локальных архивов и git fetch.</div></div><div class="page-actions">${actions}<button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Версия', escHtml(u.version || '—'), 'установлена')}${mini('Источник', 'GitHub', 'releases')}${mini('Бэкапы', String(backups.length), 'архивов')}${mini('Порт', String(u.port || '—'), 'панель')}</div>
    <section class="card"><div class="card-top"><div><div class="card-title">Статус обновления</div><div class="card-sub">${escHtml(st.message || 'Нет активного обновления')}</div></div>${tag(st.running ? 'выполняется' : (st.ok ? 'готово' : 'ожидание'), st.running ? 'warn' : (st.ok ? 'good' : ''))}</div><div class="progress" style="margin:4px 0 12px"><span style="width:${progress}%"></span></div><div class="list"><div class="list-row"><b>Каталог</b><span class="mono">${escHtml(u.appDir || '—')}</span></div><div class="list-row"><b>Данные</b><span class="mono">${escHtml(u.dataDir || '—')}</span></div><div class="list-row"><b>Шаг</b><span class="mono">${escHtml(st.step || '—')} · ${progress}%</span></div><div class="list-row"><b>Ошибка</b><span class="mono">${escHtml(st.error || '—')}</span></div></div><pre class="code" style="margin:12px 0 0;max-height:220px;overflow:auto;padding:10px;white-space:pre-wrap">${escHtml((st.log || []).slice(-40).join('\n') || u.logTail || 'Журнал пуст')}</pre></section>
    <div class="grid"><section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">GitHub Releases</div><div class="card-sub">Последний стабильный релиз</div></div>${tag('только GitHub', 'good')}</div><div class="list"><div class="list-row"><b>Установлено</b><span class="mono">${escHtml(u.version || '—')}</span></div><div class="list-row"><b>Проверка</b><span>кнопка «Проверить GitHub»</span></div><div class="list-row"><b>Локальные архивы</b><span>не используются</span></div></div><div class="page-actions" style="margin-top:12px">${actions}</div><div class="donut-note">Перед обновлением автоматически создаётся бэкап. При ошибке панель откатывается сама, данные и конфиги AWG не затрагиваются.</div></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Резервные копии</div><div class="card-sub">Откат к предыдущему коду</div></div>${tag(String(backups.length), 'muted')}</div><div class="list">${backups.slice(0, 6).map(b => `<div class="list-row"><b>${escHtml(b.name || b.path || '—')}</b><span class="mono">${fmtBytes(b.size || 0)}</span></div>`).join('') || '<div class="list-row"><b>Копий нет</b></div>'}</div><div class="page-actions" style="margin-top:12px"><button class="btn" data-carbon-action="update-rollback">${icon('refresh')}Откатить</button><button class="btn" data-carbon-action="backup-run">${icon('box')}Создать бэкап</button><button class="btn btn-danger" data-carbon-action="update-cleanup">${icon('trash')}Очистить старые</button><button class="btn" data-carbon-action="restore-panel">${icon('upload')}Восстановить из файла</button></div></section></div>`;
}

function carbonUfwKey(to, action) {
  return String(to || '').replace(/\s*\(v6\)\s*/gi, '').trim() + '|' + String(action || '');
}

function realNetwork() {
  const ifaces = carbon.interfaces || [];
  const ufw = carbon.ufw || {};
  const rules = Array.isArray(ufw.rules) ? ufw.rules : (Array.isArray(ufw) ? ufw : []);
  const ufwActive = ufw.active !== false;
  const f2b = ufw.fail2ban || {};
  const f2bCount = Number(f2b.count) || 0;
  const f2bIps = Array.isArray(f2b.ips) ? f2b.ips : [];
  const ip = carbon.iptables || {};
  const ipRules = Array.isArray(ip.rules) ? ip.rules : [];
  const awgText = (carbon.awgConfig && (carbon.awgConfig.content || carbon.awgConfig.text)) || '';
  const ipv6 = carbon.ipv6 || {};
  const ipv6Blocked = !!ipv6.blocked;
  const ipv6Partial = !!ipv6.sysctlBlocked && !ipv6Blocked;
  const listening = Array.isArray(ufw.ports) ? ufw.ports : [];
  const listenerFor = (to) => {
    const m = String(to || '').match(/(\d+)\/(tcp|udp)/i);
    if (!m) return null;
    const port = Number(m[1]), proto = m[2].toLowerCase();
    return listening.find(p => Number(p.port) === port && String(p.proto).toLowerCase() === proto) || null;
  };
  const procCell = (to) => {
    const l = listenerFor(to);
    if (l) return escHtml(l.proc || 'неизвестно') + (l.pid ? ' · pid ' + l.pid : '');
    return /(\d+)\/(tcp|udp)/i.test(String(to || '')) ? '<span class="tag muted">не используется</span>' : '—';
  };
  const selectedUfw = carbon.ufwSelected || new Map();
  const ufwValidKeys = new Set(rules.map(r => carbonUfwKey(r.to || r.rule || r.port, r.action || r.status)));
  for (const k of [...selectedUfw.keys()]) if (!ufwValidKeys.has(k)) selectedUfw.delete(k);
  const ufwRows = rules.map(r => {
    const to = r.to || r.rule || r.port || '';
    const act = r.action || r.status || '';
    const key = carbonUfwKey(to, act);
    return `<tr><td>${r.id != null ? `<label class="ufw-check"><input type="checkbox" data-ufw-select data-to="${escHtml(to)}" data-rule-action="${escHtml(act)}" ${selectedUfw.has(key) ? 'checked' : ''} onchange="carbonUfwSelectChange(this)"></label>` : ''}</td><td><span class="tag good">UFW</span></td><td class="mono" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(to || (typeof r === 'string' ? r : ''))}</td><td style="white-space:nowrap">${escHtml(act)}</td><td class="mono" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${procCell(to)}</td><td class="mono" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(r.from || '')}</td><td class="ufw-actions-cell">${r.id != null ? `<button class="row-action" data-carbon-action="ufw-delete" data-name="${escHtml(String(r.id))}" data-to="${escHtml(to)}" data-rule-action="${escHtml(act)}" title="Удалить">${icon('trash')}</button>` : ''}</td></tr>`;
  }).join('');
  const ipRows = ipRules.map(r => `<tr><td></td><td><span class="tag warn">iptables</span></td><td class="mono" style="white-space:normal;word-break:break-word">${escHtml(r.spec || '')}</td><td>${escHtml(r.target || '-')}</td><td>—</td><td class="mono">${escHtml(r.chain || '')}</td><td class="ufw-actions-cell">${r.deletable ? `<button class="row-action" data-carbon-action="iptables-delete" data-name="${escHtml(r.id || '')}" title="Удалить">${icon('trash')}</button>` : '<span class="tag" title="Правило управляется UFW">UFW</span>'}</td></tr>`).join('');
  const ruleRows = ufwRows + ipRows;
  return `<div class="page-head"><div><div class="page-title">Сеть и порты</div><div class="page-sub">Интерфейсы, UFW, iptables и конфиг AWG.</div></div><div class="page-actions"><button class="btn ${ipv6Blocked ? '' : 'btn-danger'}" data-carbon-action="ipv6-toggle">${icon('shield')}${ipv6Blocked ? 'Разрешить IPv6' : 'Запретить IPv6'}</button><button class="btn" data-carbon-action="ufw-add">${icon('plus')}Добавить UFW</button><button class="btn" data-carbon-action="iptables-add">${icon('plus')}Добавить iptables</button><button class="btn" data-carbon-action="awg-edit">${icon('edit')}Редактор AWG</button><button class="btn" data-carbon-action="server-name">${icon('server')}Имя сервера</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Интерфейсов', String(ifaces.length), 'системных')}${mini('UFW', !ufwActive ? 'выключен' : (rules.length ? String(rules.length) + ' правил' : 'нет правил'), !ufwActive ? 'правила не применяются' : 'firewall')}${mini('iptables', ipRules.length ? String(ipRules.length) + ' правил' : 'нет правил', 'filter')}${mini('IPv6', ipv6Blocked ? 'запрещён' : ipv6Partial ? 'UFW IPv6' : 'разрешён', ipv6Blocked ? 'UFW IPv4-only' : ipv6Partial ? 'нажмите «Запретить»' : 'UFW IPv6 ' + (ipv6.ufwIpv6 || '—'))}${mini('Fail2Ban', f2bCount ? String(f2bCount) : '0', 'правил UFW')}</div>
    <div class="grid">
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">IPv6</div><div class="card-sub">Полный запрет: правила ip6tables, UFW и sysctl</div></div>${tag(ipv6Blocked ? 'запрещён' : ipv6Partial ? 'частично' : 'разрешён', ipv6Blocked ? 'good' : ipv6Partial ? 'warn' : 'warn')}</div>
        <div class="list"><div class="list-row"><b>Состояние</b><span class="mono">${ipv6Blocked ? 'IPv6 отключён в sysctl, UFW IPv4-only' : ipv6Partial ? 'IPv6 отключён в sysctl, UFW IPv6 ещё включён' : 'IPv6 работает'}</span></div><div class="list-row"><b>UFW IPv6</b><span class="mono">${escHtml(ipv6.ufwIpv6 || '—')}</span></div><div class="list-row"><b>Новые порты</b><span class="mono">${ipv6Blocked ? 'открываются только для IPv4' : ipv6Partial ? 'UFW ещё добавит IPv6 — нажмите «Запретить IPv6»' : 'открываются для IPv4 и IPv6'}</span></div></div>
        <div class="page-actions" style="margin-top:12px"><button class="btn ${ipv6Blocked ? 'btn-primary' : 'btn-danger'}" data-carbon-action="ipv6-toggle">${icon('shield')}${ipv6Blocked ? 'Разрешить IPv6' : 'Запретить IPv6'}</button></div>
        <div class="donut-note">Запрет удаляет все правила ip6tables, ставит политики DROP, отключает IPv6 в sysctl и переводит UFW в IPv4-only. Новые порты при этом не получают IPv6-правил. Кнопка переключает состояние обратно.</div></section>      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Интерфейсы</div><div class="card-sub">/api/interfaces</div></div>${tag(String(ifaces.length), 'good')}</div><div class="iface-list">${ifaces.map(i => `<div class="iface-row"><span class="dot"></span><b>${escHtml(i)}</b><span class="mono">up</span></div>`).join('') || '<div class="empty-row">Интерфейсов нет</div>'}</div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Fail2Ban: баны</div><div class="card-sub">Вынесены из списка UFW, чтобы не засорять правила</div></div>${tag(f2bCount ? f2bCount + ' правил' : 'нет банов', f2bCount ? 'warn' : 'muted')}</div><div class="mini-grid" style="grid-template-columns:repeat(2,1fr);margin-bottom:10px">${mini('Правил UFW', String(f2bCount), 'от Fail2Ban')}${mini('Уникальных IP', String(f2bIps.length), 'забанено')}</div><div class="page-actions"><button class="btn" data-carbon-action="ufw-f2b-show">${icon('shield')}Показать IP</button><button class="btn btn-danger" data-carbon-action="ufw-f2b-clear">${icon('trash')}Разбанить и очистить</button></div><div class="donut-note">Fail2Ban добавляет REJECT-правило в UFW на каждый бан. Эти правила не показываются в основном списке. Кнопка разбанивает IP через fail2ban и удаляет оставшиеся правила. Защита: вход по SSH-ключам (<code>PasswordAuthentication no</code>), запрет root-пароля, ограничение <code>22/tcp</code> своим IP или VPN. Чтобы баны не попадали в UFW, используйте <code>banaction = iptables-multiport</code> или <code>nftables</code>.</div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Правила firewall</div><div class="card-sub">UFW и iptables · базовые цепочки INPUT / FORWARD / OUTPUT</div></div>${!ufwActive ? tag('UFW выключен', 'warn') : tag(String(rules.length + ipRules.length), rules.length + ipRules.length ? 'good' : 'warn')}</div>
        ${!ufwActive ? '<div class="donut-note" style="margin:0 0 10px">UFW выключен: сохранённые правила показаны, но сейчас не применяются. Включить: <code>sudo ufw enable</code>.</div>' : ''}
        <div class="page-actions" data-ufw-bulk-bar style="margin-bottom:8px;align-items:center"><button class="btn btn-sm btn-danger" data-carbon-action="ufw-bulk-delete" ${selectedUfw.size ? '' : 'disabled'}>${icon('trash')}Удалить выбранные (<span data-ufw-count>${selectedUfw.size}</span>)</button><span data-ufw-bulk-confirm style="display:none;gap:6px;align-items:center"><button class="btn btn-sm btn-danger" data-carbon-action="ufw-bulk-confirm">${icon('check')}Подтвердить</button><button class="btn btn-sm" data-carbon-action="ufw-bulk-cancel">Отмена</button></span></div>
        <div class="table-scroll"><table class="table" style="table-layout:fixed;width:100%;min-width:760px"><colgroup><col style="width:36px"><col style="width:90px"><col style="width:160px"><col style="width:100px"><col style="width:190px"><col style="width:170px"><col style="width:150px"></colgroup><thead><tr><th><label class="ufw-check"><input type="checkbox" data-ufw-select-all onchange="carbonUfwSelectAll(this)" title="Выбрать все"></label></th><th>Источник</th><th>Правило</th><th>Действие</th><th>Процесс</th><th>Цепочка / откуда</th><th></th></tr></thead><tbody>${ruleRows || '<tr><td colspan="7">Правил нет</td></tr>'}</tbody></table></div><div class="donut-note" style="margin-top:12px">Правила Fail2Ban вынесены в отдельный блок выше. Правила UFW защищены от удаления. Правила iptables применяются сразу; для сохранения после перезагрузки используйте netfilter-persistent.</div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Слушающие порты</div><div class="card-sub">Кто занимает порт · ss -tunlp</div></div>${tag(String(listening.length), listening.length ? 'good' : 'warn')}</div><div class="table-scroll"><table class="table" style="min-width:0"><thead><tr><th>Порт</th><th>Протокол</th><th>Адрес</th><th>Процесс</th><th>PID</th></tr></thead><tbody>${listening.slice(0, 150).map(p => `<tr><td class="mono">${p.port || '—'}</td><td>${escHtml(p.proto || '')}</td><td class="mono">${escHtml(p.addr || '')}</td><td>${escHtml(p.proc || 'неизвестно')}</td><td class="mono">${p.pid || '—'}</td></tr>`).join('') || '<tr><td colspan="5">Нет слушающих портов</td></tr>'}</tbody></table></div><div class="donut-note">В правилах UFW подпись «не используется» означает, что этот порт сейчас никто не слушает.</div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">AmneziaWG</div><div class="card-sub">/api/awg/config</div></div><div class="page-actions">${tag('advanced', 'muted')}<button class="btn btn-sm" data-carbon-action="awg-edit">${icon('edit')}Редактировать</button></div></div><pre class="code" style="margin:0;max-height:280px;overflow:auto;padding:12px;white-space:pre-wrap">${escHtml(awgText || 'Конфиг не загружен или отсутствует')}</pre></section>
    </div>`;
}

function cascade2Switch(relay) {
  return relay
    ? `<button class="btn" data-carbon-action="cascade2-classic">${icon('cascade')}Каскад v1</button><button class="btn btn-primary" data-carbon-action="cascade2-migrate">${icon('cascade')}Каскад v2</button>`
    : `<button class="btn" data-carbon-action="cascade2-migrate">${icon('cascade')}Каскад v2</button>`;
}

function realCascadeRelay() {
  const c2 = carbon.cascade2 || {};
  const s = c2.state || {};
  const c = c2.counters || {};
  const t = c2.tunnel || {};
  const isEu = c2.role === 'eu';
  const p = c2.persistence || {};
  const persistText = !p.file ? 'не создан' : p.enabled ? (p.active ? 'включён' : 'включён, не активен') : 'выключен';
  const sch = carbon.cascade2Schedule || {};
  const schSeconds = Number(sch.seconds) || 0;
  const schOptions = [[300, '5m', 'Каждые 5 минут'], [3600, '1h', 'Каждый час'], [21600, '6h', 'Каждые 6 часов'], [86400, '24h', 'Раз в сутки'], [0, 'off', 'Выключено']]
    .map(([sec, val, label]) => `<option value="${val}" ${schSeconds === sec ? 'selected' : ''}>${label}</option>`).join('');
  const schCard = sch.applicable === false ? '' : `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Обновление списка фильтров</div><div class="card-sub">Ручное обновление и автообновление ipset ru на этой стороне</div></div>${tag(sch.active ? 'авто' : 'выкл', sch.active ? 'good' : 'warn')}</div>
    <div class="form-grid" style="grid-template-columns:minmax(220px,320px)"><label class="field"><span>Автообновление</span><select id="carbonC2Schedule">${schOptions}</select></label></div>
    <div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade2-list-refresh">${icon('refresh')}Обновить список RU</button><button class="btn" data-carbon-action="cascade2-schedule-save">${icon('check')}Сохранить расписание</button></div>
    <div class="donut-note">Скрипт скачивает свежий список RU и пересобирает ipset и маршруты. На RU это список для прокси, на EU — для фильтрации российских адресов.</div></section>`;
  const ports = (s.ports || [s.ruPort || 3977]).slice().sort((a, b) => a - b);
  const mb = b => ((Number(b) || 0) / 1048576).toFixed(1);
  const dist = carbon.distribution || {};
  // На RU-релее локальных клиентов нет: c2.counters почти нулевые.
  // Для страницы берём реальные счётчики awg1/mangle из distribution.
  const ruBytesView = isEu
    ? (Number(c.ruBytes) || 0)
    : (Number(dist.mangle && dist.mangle.direct) || Number(c.ruBytes) || 0);
  const euBytesView = isEu
    ? (Number(c.euBytes) || 0)
    : (Number(dist.tunnelRaw) || Number(c.euBytes) || 0);
  const totalView = isEu ? (Number(c.totalRx) || ruBytesView + euBytesView) : (ruBytesView + euBytesView);
  const total = ruBytesView + euBytesView;
  const ruPct = total ? Math.round(ruBytesView * 100 / total) : 0;
  const euPct = total ? 100 - ruPct : 0;
  const ifaceList = (s.euIfaces && s.euIfaces.length) ? s.euIfaces : ['awg0', 'awg1'];
  return `<div class="page-head"><div><div class="page-title">${isEu ? 'Каскад v2 · EU-выход' : 'Каскад v2 · релей'}</div><div class="page-sub">${isEu ? 'Клиенты терминируются здесь, российские адреса уходят через RU.' : 'Вход RU ничего не расшифровывает. Клиенты терминируются на EU, российские адреса выходят с RU.'}</div></div><div class="page-actions">${cascade2Switch(true)}<button class="btn" data-carbon-action="cascade-cleanup">${icon('trash')}Удалить каскад</button><button class="btn" data-carbon-action="cascade2-refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Вход RU', String(s.ruPort || '—') + '/udp', 'портов: ' + ports.length)}${isEu ? mini('Прошло через EU', mb(euBytesView) + ' МБ', euPct + '% трафика') : mini('Выход с RU', mb(ruBytesView) + ' МБ', ruPct + '% трафика')}${isEu ? mini('Ушло в RU', mb(ruBytesView) + ' МБ', ruPct + '% трафика') : mini('На EU', mb(euBytesView) + ' МБ', euPct + '% трафика')}${mini('Туннель EU↔RU', t.age >= 0 ? (t.age + ' с назад') : 'нет связи', t.iface || 'awg1')}${mini('Сетей в ipset ru', String(c2.nets || 0), (s.ifaces || []).join(', ') || '—')}</div>
    <div class="grid">
      <section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">Порты входа</div><div class="card-sub">Каждый порт пробрасывается на EU без расшифровки</div></div>${tag(String(ports.length), 'muted')}</div>
        <div class="list">${ports.map(p => `<div class="list-row"><b>${p}/udp</b><span class="mono">→ ${escHtml(s.euHost || s.ruIp || '—')}:${p}</span>${ports.length > 1 ? `<button class="row-action" data-carbon-action="cascade2-port-del" data-port="${p}" title="Убрать">${icon('trash')}</button>` : ''}</div>`).join('')}</div>
        <div class="page-actions" style="margin-top:12px;align-items:flex-end;gap:10px;flex-wrap:nowrap"><label class="field" style="flex:0 1 220px;min-width:120px;margin:0"><span>Новый порт</span><input id="carbonC2Port" type="number" min="1" max="65535" placeholder="443" style="width:100%"></label><button class="btn" style="flex:0 0 auto" data-carbon-action="cascade2-port-add">${icon('plus')}Добавить порт</button></div>
        <div class="donut-note">Порты применяются к релею сразу; UFW открывается автоматически.</div></section>
      <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Выход RU</div><div class="card-sub">Туннель для российских адресов</div></div>${tag(t.age >= 0 && t.age < 180 ? 'активен' : 'нет связи', t.age >= 0 && t.age < 180 ? 'good' : 'warn')}</div>
        <div class="list"><div class="list-row"><b>RU</b><span class="mono">${escHtml(s.ruIp || '—')}</span></div><div class="list-row"><b>EU</b><span class="mono">${escHtml(s.euHost || '—')}</span></div><div class="list-row"><b>Туннель</b><span class="mono">${isEu ? 'EU-сервер, пир ru_host' : 'RU-клиент, пир eu_host'}</span></div><div class="list-row"><b>Порт туннеля</b><span class="mono">${s.ruExitPort || '—'}</span></div><div class="list-row"><b>Интерфейсы фильтрации</b><span class="mono">${escHtml((s.ifaces || []).join(', ') || '—')}</span></div><div class="list-row"><b>Пометка</b><span class="mono">ipset ru → awg1</span></div><div class="list-row"><b>Автозапуск</b><span class="mono">${escHtml(persistText)}${p.unit ? ' · ' + escHtml(p.unit) : ''}</span></div></div>
        ${isEu ? '' : `<div class="donut-note">Клиенты и их трафик — на EU${(Array.isArray(s.clients) && s.clients.length) ? ': ' + escHtml(s.clients.join(', ')) : ''}. На RU остаются вход и российский выход.</div>`}
        ${carbon.cascade2 && carbon.cascade2.role === 'ru' ? `<div class="page-actions" style="margin-top:12px;align-items:flex-end;gap:10px;flex-wrap:nowrap"><label class="field" style="flex:1;min-width:0;margin:0"><span>IP или домен каскада</span><input id="carbonC2Host" value="${escHtml(s.euHost || '')}" placeholder="eu.example.com" style="width:100%"></label><button class="btn" style="flex:0 0 auto" data-carbon-action="cascade2-host-save">${icon('check')}Сохранить IP</button></div>` : ''}
        <div class="page-actions" style="margin-top:12px">${ifaceList.map(i => `<span class="tag ${(s.ifaces || []).includes(i) ? 'good' : 'muted'}">${escHtml(i)}</span>`).join(' ')}</div></section>
      ${(carbon.cascade2 && carbon.cascade2.role === 'eu') ? `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Интерфейсы фильтрации на EU</div><div class="card-sub">На этих интерфейсах российские адреса помечаются и уходят через RU</div></div>${tag(String((s.ifaces || []).length), 'muted')}</div>
        <div class="switch-grid">${ifaceList.map(i => `<label class="switch"><input type="checkbox" data-c2-iface value="${escHtml(i)}" ${(s.ifaces || []).includes(i) ? 'checked' : ''}> ${escHtml(i)}</label>`).join('')}</div>
        <div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade2-ifaces-save">${icon('check')}Сохранить интерфейсы</button></div></section>` : ''}
      ${schCard}
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Конфиги клиентов</div><div class="card-sub">На EU клиентские профили отдаются с endpoint российского входа</div></div>${tag(c2.clientEndpoint || 'авто', 'muted')}</div>
        <div class="page-actions" style="margin-top:8px"><label class="field" style="min-width:260px"><span>Endpoint для клиентов (пусто — автоматически)</span><input id="carbonC2Endpoint" value="${escHtml(s.clientEndpoint || '')}" placeholder="${escHtml(c2.clientEndpoint || '45.0.0.1:3977')}"></label><button class="btn" data-carbon-action="cascade2-endpoint-save">${icon('check')}Сохранить</button><button class="btn" data-carbon-action="cascade2-awg1">${icon('wrench')}Конфиг awg1</button></div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Распределение трафика</div><div class="card-sub">Сколько ушло через российский выход и сколько напрямую с EU</div></div></div>
        <div class="list"><div class="list-row"><b>Выход с RU</b><span class="mono">${mb(ruBytesView)} МБ · ${ruPct}%</span></div><div class="list-row"><b>На EU</b><span class="mono">${mb(euBytesView)} МБ · ${euPct}%</span></div><div class="list-row"><b>Всего принято</b><span class="mono">${mb(totalView)} МБ</span></div></div></section>
      ${isEu ? '' : geoipCard()}
    </div>`;
}

function dnsEuCard(d) {
  const ok = !!d.plain53;
  const snippet = `  port: 53\n  bind_hosts:\n    - 127.0.0.1\n    - ${d.tunnelIp || '10.9.9.1'}`;
  return `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">DNS для каскада (EU)</div><div class="card-sub">Адрес, который нужно указать в upstream на RU</div></div>${tag(ok ? 'готово' : 'нужна настройка', ok ? 'good' : 'warn')}</div>
    <div class="list">
      <div class="list-row"><b>Туннельный адрес</b><span class="mono">${escHtml(d.upstream || '—')}</span></div>
      <div class="list-row"><b>Фактически слушает</b><span class="mono">${escHtml(d.upstreamActual || '—')}</span></div>
      <div class="list-row"><b>AdGuard Home</b><span class="mono">${d.adguard ? 'запущен' : 'не запущен'}</span></div>
      <div class="list-row"><b>Plain DNS порт</b><span class="mono">${d.dnsPort || '—'}${d.dnsPort && d.dnsPort !== 53 ? ' → нужен 53' : ''}</span></div>
      <div class="list-row"><b>Слушает</b><span class="mono">${escHtml((d.listen || []).join(', ') || '—')}</span></div>
      <div class="list-row"><b>bind_hosts</b><span class="mono">${escHtml((d.bindHosts || []).join(', ') || '—')}</span></div>
      <div class="list-row"><b>Ответная сторона RU</b><span class="mono">${escHtml(d.peer || '—')}</span></div>
    </div>
    ${d.warning ? `<div class="donut-note" style="color:var(--warn)">${escHtml(d.warning)}</div>` : ''}
    <div class="donut-note">В существующем блоке <code>dns:</code> файла AdGuardHome.yaml замените <code>port</code> на 53, а <code>bind_hosts</code> — на эти адреса (второй блок <code>dns:</code> не добавляйте):</div>
    <pre class="code" style="padding:10px;white-space:pre-wrap">${escHtml(snippet)}</pre>
    <div class="page-actions">${d.fixAvailable && d.fixNeeded ? `<button class="btn btn-sm btn-primary" data-carbon-action="adguard-dns53">Исправить</button>` : ''}${d.rollbackAvailable ? `<button class="btn btn-sm btn-danger" data-carbon-action="adguard-dns53-rollback">Откатить изменения</button>` : ''}<button class="btn btn-sm" data-carbon-action="dns-cascade-copy" data-text="${escHtml(snippet).replace(/\n/g, '&#10;')}">Копировать конфиг</button><button class="btn btn-sm" data-carbon-action="dns-cascade-copy" data-text="${escHtml(d.ufwHint || '')}">Копировать UFW</button></div>
    <div class="donut-note">UFW: <code>${escHtml(d.ufwHint || '—')}</code></div>
    <div class="donut-note">Upstream для AdGuard на EU: ${escHtml((d.dohUpstreams || []).join(', ') || '—')}</div>
  </section>`;
}

function dnsCascadeCard() {
  const d = carbon.dnsCascade;
  if (!d) {
    return `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">DNS через EU</div><div class="card-sub">Проверка туннельных адресов для AdGuard Home</div></div>${tag('нет данных', 'muted')}</div><div class="donut-note">Обновите вкладку «Каскад».</div></section>`;
  }
  if (d.role === 'eu') return dnsEuCard(d);
  const exits = Array.isArray(d.exits) ? d.exits : [];
  const rows = exits.map(e => {
    const route = e.routeOk
      ? `<span class="status"><span class="dot"></span>${escHtml(e.routeDev)}</span>`
      : `<span class="status idle"><span class="dot"></span>${escHtml(e.routeDev || 'нет')}</span>`;
    const dns = e.dnsOk === true
      ? `<span class="status"><span class="dot"></span>ok</span>`
      : e.dnsOk === false
        ? `<span class="status idle" title="${escHtml(e.error || '')}"><span class="dot"></span>таймаут</span>`
        : '<span class="muted">—</span>';
    return `<tr><td class="name">${escHtml(e.name)}</td><td class="mono">${escHtml(e.iface)}</td><td class="mono">${escHtml(e.upstream || '—')}</td><td>${route}</td><td>${dns}</td><td><button class="row-action" data-carbon-action="dns-cascade-copy" data-text="${escHtml(e.upstream || '')}" title="Копировать upstream">⧉</button></td></tr>`;
  }).join('') || '<tr><td colspan="6">Выходы не найдены</td></tr>';
  const list = (d.upstreams || []).join('\n');
  return `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">DNS через EU</div><div class="card-sub">Upstream для AdGuard Home на RU — через туннель</div></div><div class="page-actions" style="margin:0"><span class="tag ${d.routesActive ? 'good' : 'warn'}">${d.routesActive ? 'маршруты активны' : 'маршруты не применены'}</span><button class="btn btn-sm" data-carbon-action="dns-cascade-check">Проверить</button><button class="btn btn-sm" data-carbon-action="dns-cascade-routes">Применить маршруты</button></div></div>
    <div class="table-scroll"><table class="table"><thead><tr><th>Выход</th><th>Интерфейс</th><th>Upstream</th><th>Маршрут</th><th>DNS</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="donut-note">Добавьте в AdGuard Home на RU (Настройки → DNS → Upstream):</div>
    <pre class="code" style="padding:10px;white-space:pre-wrap">${escHtml(list || '—')}</pre>
    <div class="page-actions"><button class="btn btn-sm" data-carbon-action="dns-cascade-copy" data-text="${escHtml(list).replace(/\n/g, '&#10;')}">Копировать upstream</button></div>
  </section>`;
}

function realCascadeEu(c) {
  const d = carbon.distribution || {};
  const passed = Number(d.passed) || 0;
  const blocked = Number(d.blocked) || 0;
  const clients = carbon.clients || [];
  const online = clients.filter(x => clientStatus(x)).length;
  return `<div class="page-head"><div><div class="page-title">Каскад RU → EU</div><div class="page-sub">Этот сервер — EU-выход каскада. RU-трафик возвращается на RU, остальное выходит здесь.</div></div><div class="page-actions"><button class="btn btn-primary" data-carbon-action="cascade-build">${icon('cascade')}Каскад v1</button>${cascade2Switch(false)}<button class="btn" data-carbon-action="cascade-cleanup">${icon('trash')}Удалить каскад</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Роль', 'EU-выход', c.mode || 'exit')}${mini('Выход', c.active ? 'активен' : 'не активен', 'awg0')}${mini('Прошло через EU', fmtBytes(passed), 'трафик')}${mini('GeoIP blocked', fmtBytes(blocked), 'фильтры')}${mini('Клиентов', String(clients.length), online + ' онлайн')}</div>
    <div class="grid">
      <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Состояние выхода</div><div class="card-sub">/api/cascade/status</div></div>${tag(c.active ? 'активен' : 'не активен', c.active ? 'good' : 'warn')}</div>
        <div class="list"><div class="list-row"><b>Роль</b><span class="mono">${escHtml(c.role || 'eu')}</span></div><div class="list-row"><b>Режим</b><span class="mono">${escHtml(c.mode || 'exit')}</span></div><div class="list-row"><b>Клиентский интерфейс</b><span class="mono">awg0</span></div><div class="list-row"><b>Рукопожатие</b><span class="mono">${c.handshakeAgo == null ? '—' : c.handshakeAgo + ' с назад'}</span></div></div></section>
      <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Распределение</div><div class="card-sub">/api/traffic/distribution</div></div></div>
        <div class="list"><div class="list-row"><b>Прошло через EU</b><span class="mono">${fmtBytes(passed)}</span></div><div class="list-row"><b>Заблокировано</b><span class="mono">${fmtBytes(blocked)}</span></div><div class="list-row"><b>Клиентов</b><span class="mono">${clients.length} · ${online} онлайн</span></div></div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Клиенты EU-выхода</div><div class="card-sub">Терминируются на этом сервере</div></div>${tag(String(clients.length), 'muted')}</div>
        <div class="list">${clients.slice(0, 20).map(x => `<div class="list-row"><b>${escHtml(x.name)}</b><span class="mono">${escHtml(x.ip || '—')}</span><span class="mono">${clientStatus(x) ? 'в сети' : 'не в сети'}</span></div>`).join('') || '<div class="list-row"><b>Клиентов нет</b></div>'}</div></section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Починка адреса клиента каскада</div><div class="card-sub">Если рукопожатие есть, а трафик не идёт</div></div><button class="btn btn-sm" data-carbon-action="cascade-peer-address">${icon('wrench')}Исправить адрес</button></div>
        <div class="list"><div class="list-row"><b>Когда нужно</b><span>Адрес пира на EU разошёлся с адресом на RU — обычно после обновления панели.</span></div><div class="list-row"><b>Где взять адрес</b><span>На RU-панели: «Каскад» → «Изменить awg1» → строка Address, например 172.16.17.2.</span></div><div class="list-row"><b>Что делает кнопка</b><span>Меняет только AllowedIPs выбранного пира и применяет через syncconf — остальные клиенты не отключаются.</span></div></div></section>
      ${geoipCard()}
      ${dnsCascadeCard()}
    </div>`;
}

function realCascadeEmpty() {
  return `<div class="page-head"><div><div class="page-title">Каскад RU → EU</div><div class="page-sub">Каскад не настроен. Выберите схему установки.</div></div><div class="page-actions"><button class="btn btn-primary" data-carbon-action="cascade-build">${icon('cascade')}Каскад v1</button><button class="btn" data-carbon-action="cascade2-migrate">${icon('cascade')}Каскад v2</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Роль сервера', 'не определена', 'каскад не настроен')}${mini('AWG', 'проверьте раздел «Установка»', 'клиенты и пакеты')}</div>
    <div class="grid"><section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">С чего начать</div><div class="card-sub">Обе схемы настраиваются с любой панели по SSH</div></div></div>
      <div class="list"><div class="list-row"><b>Каскад 1</b><span>Клиенты входят на RU, трафик уходит через EU. Вторая сторона настраивается по SSH.</span></div><div class="list-row"><b>Каскад 2</b><span>Клиенты терминируются на EU, российские адреса выходят с RU. Мягкий перенос или полная установка.</span></div></div></section></div>`;
}

function realCascade() {
  const c2det = carbon.cascade2 && carbon.cascade2.detected;
  const _c2 = c2det && c2det.relay ? carbon.cascade2.state : null;
  const s = _c2 || {};
  if (_c2 && _c2.type === 'relay') return realCascadeRelay();
  const c = carbon.cascade || {};
  if (!c.configured) return realCascadeEmpty();
  if (c.role === 'eu') return realCascadeEu(c);
  const p = carbon.cascadeProxy || {};
  const ci = carbon.cascadeInterfaces || {};
  const ifaceList = Array.isArray(ci.available) ? ci.available : [];
  const selectedIfaces = Array.isArray(ci.selected) && ci.selected.length ? ci.selected : (c.ifaces || []);
  const cs = carbon.cascadeSchedule || {};
  const csSeconds = Number(cs.seconds) || 0;
  const csOptions = [[300, '5m', 'Каждые 5 минут'], [3600, '1h', 'Каждый час'], [21600, '6h', 'Каждые 6 часов'], [86400, '24h', 'Раз в сутки'], [0, 'off', 'Выключено']]
    .map(([sec, val, label]) => `<option value="${val}" ${csSeconds === sec ? 'selected' : ''}>${label}</option>`).join('');
  const csCard = cs.applicable === false ? '' : `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Обновление списков RU</div><div class="card-sub">Ручное обновление и автообновление ipset ru</div></div>${tag(cs.active ? 'авто' : 'выкл', cs.active ? 'good' : 'warn')}</div><div class="form-grid" style="grid-template-columns:minmax(220px,320px)"><label class="field"><span>Автообновление</span><select id="carbonCascadeSchedule">${csOptions}</select></label></div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade-list-refresh">${icon('refresh')}Обновить список RU</button><button class="btn" data-carbon-action="cascade-schedule-save">${icon('check')}Сохранить расписание</button></div><div class="donut-note">Скрипт скачивает свежий список RU и пересобирает ipset и маршруты.</div></section>`;

  const c2 = carbon.cascade2 || {};
  const c2s = c2.state || {};
  const c2c = c2.counters || {};
  const c2Tunnel = c2.tunnel || {};
  const mb = b => (Number(b) || 0) / 1048576;
  const c2Card = (s.enabled && c2s.type === 'relay')
    ? `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Каскад 2: релей без расшифровки</div><div class="card-sub">Клиенты входят на RU, туннель терминируется на EU</div></div>${tag('relay', 'good')}</div>
      <div class="mini-grid">${mini('Вход RU', String(c2s.ruPort || '—') + '/udp', 'DNAT без расшифровки')}${mini('Туннель к RU', c2Tunnel.age >= 0 ? (c2Tunnel.age + ' с назад') : '—', c2Tunnel.iface || 'awg1')}${mini('Выход с RU', mb(c2c.ruBytes).toFixed(1) + ' МБ', 'через российский выход')}${mini('На EU', mb(c2c.euBytes).toFixed(1) + ' МБ', 'напрямую с EU')}${mini('Сетей RU', String(c2.nets || 0), (c2s.ifaces || []).join(', ') || 'awg0')}</div>
      <div class="list"><div class="list-row"><b>Порты входа</b><span class="mono">${(c2s.ports || [c2s.ruPort]).join(', ')}</span></div><div class="list-row"><b>Выход RU</b><span class="mono">${c2s.euHost || '—'}:${c2s.ruExitPort || '—'}</span></div><div class="list-row"><b>Интерфейсы фильтрации</b><span class="mono">${(c2s.ifaces || []).join(', ') || '—'}</span></div></div>
      <div class="page-actions" style="margin-top:12px"><button class="btn" data-carbon-action="cascade2-install">${icon('wrench')}Переустановить</button><button class="btn btn-sm" data-carbon-action="cascade2-refresh">${icon('refresh')}Обновить</button></div></section>`
    : `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Каскад 2: релей без расшифровки</div><div class="card-sub">Новая схема: вход RU не расшифровывает трафик, клиенты живут на EU</div></div>${tag('не включён', 'warn')}</div><div class="donut-note">При включении клиенты, ключи и пиры переносятся с RU на EU. Входной порт остаётся прежним, для российского выхода используется порт на единицу выше.</div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade2-install">${icon('cascade')}Включить каскад 2</button></div></section>`;

  const balance = c.balance || {};
  const balanceMode = balance.mode === 'balance';
  const exits = Array.isArray(balance.exits) ? balance.exits : [];
  const exitCount = exits.length || 1;
  const modeCard = `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Режим каскада</div><div class="card-sub">Один выход или распределение клиентов по нескольким EU</div></div>${tag(balanceMode ? 'балансировка' : 'обычный', balanceMode ? 'good' : 'muted')}</div>
    <div class="chips"><button class="chip ${balanceMode ? '' : 'on'}" style="cursor:pointer" data-carbon-action="cascade-mode" data-mode="classic">Обычный каскад</button><button class="chip ${balanceMode ? 'on' : ''}" style="cursor:pointer" data-carbon-action="cascade-mode" data-mode="balance">Балансировка выходов</button><span class="chip" style="cursor:default">выходов: ${exitCount}</span></div>
    ${balanceMode ? `<div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(190px,1fr));margin-top:12px"><label class="field"><span>Метод балансировки</span><select id="carbonBalanceMethod"><option value="clients" ${balance.method === 'bandwidth' ? '' : 'selected'}>По клиентам</option><option value="bandwidth" ${balance.method === 'bandwidth' ? 'selected' : ''}>По ширине канала</option></select></label><label class="field"><span>Проверка доступности, сек</span><input id="carbonBalanceCheckSec" type="number" min="10" max="600" value="${Number(balance.checkSec) || 30}"></label><label class="field" style="grid-column:1/-1"><span>Адреса для проверки — по одному в строке или через запятую</span><textarea id="carbonBalancePingTargets" rows="3" spellcheck="false" placeholder="1.1.1.1, 8.8.8.8, https://web.telegram.org">${escHtml((balance.pingTargets || ['1.1.1.1', '8.8.8.8']).join('\n'))}</textarea></label><label class="field"><span>Проверка ширины канала, часов</span><input id="carbonBalanceInterval" type="number" min="1" max="168" value="${Number(balance.intervalHours) || 24}"></label></div><div class="donut-note" style="margin-top:8px">Ссылки можно вставлять целиком — схема и путь отбрасываются. Пустой список не сохраняется.</div><div class="page-actions" style="margin-top:10px"><button class="btn btn-sm" data-carbon-action="cascade-balance-settings">${icon('check')}Сохранить настройки проверки</button></div><div class="donut-note" style="margin-top:8px">Доступность проверяется активным пингом через каждый туннель; два провала подряд — выход считается заблокированным, клиенты уходят на живые. Ширина канала измеряется только внутри туннеля, ответная сторона задаётся в карточке выхода кнопкой «Ответная сторона».</div>` : ''}
    <div class="donut-note" style="margin-top:12px">${balanceMode ? 'RU-список работает как раньше, остальной трафик идёт через назначенный выход. Клиенты распределены автоматически, выход можно сменить в карточке клиента.' : 'Весь трафик, кроме RU-списка, идёт через основной awg1. Резервные серверы используются для переключения.'}</div></section>`;
  const exitCards = balanceMode ? `<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Выходы балансировки</div><div class="card-sub">Основной и резервные серверы · количество определяется автоматически</div></div><div class="page-actions" style="margin:0"><span class="tag">${exits.length} выходов</span><button class="btn btn-sm" data-carbon-action="cascade-backup-add">${icon('plus')}Добавить выход</button></div></div><div class="cascade-servers">${exits.map((e, i) => `<article class="cascade-server ${e.healthy ? 'active' : (e.active ? 'standby' : 'offline')}" data-role="${i === 0 ? 'primary' : 'backup'}"><span class="stripe"></span><div class="cascade-server-top"><span class="cascade-role">Выход ${i + 1}</span><span class="cascade-state ${e.healthy ? 'ok' : 'bad'}"><i></i>${e.healthy ? 'активен' : (e.active ? 'нет связи' : 'остановлен')}</span></div><div class="cascade-name">${escHtml(e.name || ('EU-' + (i + 1)))}</div><div class="cascade-ip">${escHtml(e.endpoint || '—')}</div><div class="cascade-meta"><span>${escHtml(e.iface || '')}</span><span>${Number(e.clients) || 0} кл.</span><span>${fmtBytes(e.traffic || 0)}</span><span title="MTU интерфейса">MTU ${e.mtu || '—'}</span><span title="Ширина канала после последнего теста">${e.capacity ? e.capacity + ' Мбит/с' : 'канал —'}</span><span title="Ответная панель для замера канала">${e.agentUrl ? 'отв. ' + escHtml(String(e.agentUrl).replace(/^https?:\/\//, '').split('/')[0]) : 'отв. —'}</span></div><div class="cascade-server-foot"><span class="cascade-note" title="${escHtml(e.healthy ? 'handshake ' + (e.handshakeAgo == null ? '—' : e.handshakeAgo + ' c') + (e.agentUrl ? ' · ответная: ' + String(e.agentUrl) : '') : 'нет рукопожатия')}">${e.healthy ? 'handshake ' + (e.handshakeAgo == null ? '—' : e.handshakeAgo + ' c') : 'нет рукопожатия'}</span><div style="display:flex;gap:4px"><button class="cascade-mini-btn" data-carbon-action="cascade-exit-capacity" data-id="${escHtml(e.id)}" title="Ширина канала">${icon('sliders')}</button><button class="cascade-mini-btn" data-carbon-action="cascade-exit-iperf" data-id="${escHtml(e.id)}" title="Ответная сторона и тест канала через туннель">${icon('pulse')}</button>${i > 0 ? `<button class="cascade-mini-btn" data-carbon-action="cascade-backup-delete" data-id="${escHtml(e.id)}" title="Удалить выход">${icon('trash')}</button>` : ''}</div></div></article>`).join('')}<button class="cascade-add-card" data-carbon-action="cascade-backup-add">${icon('plus')}<span>Добавить выход</span></button></div><div class="cascade-route-foot"><div class="cascade-legend">Трафик распределяется по клиентам. Отказ выхода переносит его клиентов на живые.</div><span class="tag good">${exits.filter(e => e.healthy).length} активно</span></div></section>` : '';

  const fo = c.failover && c.failover.applicable ? c.failover : null;
  const backups = fo ? (fo.backups || []) : [];
  const activeId = fo ? fo.active : 'primary';
  const isBackupActive = activeId !== 'primary';
  const primary = fo ? fo.primary : { name: 'Основной', endpoint: c.endpoint || '—', state: 'active' };
  const tunnelOk = !!c.active;
  const routeTone = !c.configured ? 'warn' : !tunnelOk ? 'bad' : isBackupActive ? 'blue' : 'good';
  const routeLabel = !c.configured ? 'не настроен' : !tunnelOk ? 'нет связи' : isBackupActive ? 'резерв активен' : 'основной активен';
  const order = ['primary', ...backups.map(b => b.id)];
  const activeIndex = Math.max(0, order.indexOf(activeId));
  const nextId = order[(activeIndex + 1) % order.length] || 'primary';
  const switchLabel = isBackupActive ? (nextId === 'primary' ? 'На основной' : 'Следующий') : 'На резерв';
  const handshakeText = c.handshakeAgo == null ? 'handshake —' : 'handshake ' + c.handshakeAgo + ' c';
  const foSettings = fo ? fo.settings : null;
  const checkTag = foSettings && foSettings.enabled ? 'проверка ' + foSettings.interval + ' с' : 'автопереключение выкл';
  const serverCard = (s, role, idx) => {
    const active = s.state === 'active' && tunnelOk;
    const offline = !tunnelOk;
    const cls = active ? 'active' : (offline ? 'offline' : 'standby');
    const stateText = active ? 'активен' : (offline ? 'нет связи' : 'standby');
    const stateCls = active ? (role === 'primary' ? 'ok' : 'blue') : (offline ? 'bad' : 'mute');
    const roleText = role === 'primary' ? 'Основной' : 'Резерв ' + (idx + 1);
    const meta = active
      ? `<span>${escHtml(handshakeText)}</span><span>MTU 1280</span>`
      : `<span>handshake —</span><span>${offline ? 'нет ответа' : 'готов'}</span>`;
    const actions = role === 'primary'
      ? `<button class="cascade-mini-btn" data-carbon-action="cascade-config-edit" title="Изменить awg1">${icon('edit')}</button>`
      : `<button class="cascade-mini-btn" data-carbon-action="cascade-backup-delete" data-id="${escHtml(s.id || '')}" title="Удалить резерв">${icon('trash')}</button>`;
    const clickable = role !== 'primary' || s.state !== 'active';
    const clickAttr = clickable
      ? ` data-carbon-action="cascade-failover-switch" data-target="${escHtml(s.id || 'primary')}" style="cursor:pointer"`
      : '';
    return `<article class="cascade-server ${cls}" data-role="${role}"${clickAttr}><span class="stripe"></span><div class="cascade-server-top"><span class="cascade-role">${roleText}</span><span class="cascade-state ${stateCls}"><i></i>${stateText}</span></div><div class="cascade-name">${escHtml(s.name || 'Резерв')}</div><div class="cascade-ip">${escHtml(s.endpoint || '—')}</div><div class="cascade-meta">${meta}</div><div class="cascade-server-foot"><span class="cascade-note">${active ? (role === 'primary' ? 'Основной конфиг' : 'Активный резерв') : (offline ? 'Нет ответа' : 'Готов к переключению')}</span><div style="display:flex;gap:4px">${actions}</div></div></article>`;
  };
  const classicRouteCard = `<section class="card cascade-route-card"><div class="card-top"><div><div class="card-title">Маршрут каскада</div><div class="card-sub">awg1 · активный выход и резервные конфиги</div></div><div class="page-actions" style="margin:0"><span class="tag ${routeTone}">${routeLabel}</span><button class="btn btn-sm" data-carbon-action="cascade-backup-add">${icon('plus')}Резервный сервер</button><button class="btn btn-sm" data-carbon-action="cascade-failover-settings">${icon('wrench')}Резервирование</button><button class="btn btn-sm ${isBackupActive ? 'btn-danger' : ''}" data-carbon-action="cascade-failover-switch">${icon('cascade')}${switchLabel}</button></div></div><div class="cascade-route-layout"><div class="cascade-ru"><div class="cascade-ru-kicker">RU вход</div><div class="cascade-ru-name"><span class="cascade-ru-dot"></span>Россия</div><div class="cascade-ru-ip">${escHtml(c.role === 'ru' ? 'awg0 · вход' : (c.role || '—'))}</div><div class="cascade-ru-iface">awg1 → EU</div></div><div class="cascade-flow-link"><span class="cascade-flow-label">awg1</span></div><div class="cascade-servers">${serverCard(primary, 'primary', 0)}${backups.map((b, i) => serverCard(b, 'backup', i)).join('')}<button class="cascade-add-card" data-carbon-action="cascade-backup-add">${icon('plus')}<span>Добавить резерв</span></button></div></div><div class="cascade-route-foot"><div class="cascade-legend">Красный — основной, голубой — резерв, серый — нет связи. Бегущая полоса — активное подключение.</div><div style="display:flex;gap:6px"><span class="tag blue">${backups.length} резервов</span><span class="tag ${foSettings && foSettings.enabled ? 'good' : 'warn'}">${escHtml(checkTag)}</span></div></div></section>`;
  const routeCard = balanceMode ? exitCards : classicRouteCard;
  return `<div class="page-head"><div><div class="page-title">Каскад RU → EU</div><div class="page-sub">Статус туннеля, резервирование и MTProto через EU.</div></div><div class="page-actions"><button class="btn btn-primary" data-carbon-action="cascade-build">${icon('cascade')}Каскад v1</button>${cascade2Switch(false)}<button class="btn" data-carbon-action="cascade-progress">${icon('pulse')}Прогресс</button><button class="btn" data-carbon-action="cascade-manual">${icon('edit')}Ручная настройка</button><button class="btn" data-carbon-action="cascade-config-edit">${icon('terminal')}Изменить awg1</button><button class="btn" data-carbon-action="cascade-repair">${icon('refresh')}Пересобрать</button><button class="btn" data-carbon-action="cascade-cleanup">${icon('trash')}Удалить каскад</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    ${modeCard}
    ${routeCard}
    ${dnsCascadeCard()}
    <div class="mini-grid" style="margin-top:14px">${mini('Настроен', c.configured ? 'да' : 'нет', 'awg1')}${mini('Активен', c.active ? 'да' : 'нет', 'туннель')}${mini('Endpoint', escHtml(c.endpoint || '—'), 'EU')}${mini('Handshake', c.handshakeAgo == null ? '—' : c.handshakeAgo + ' c', 'назад')}${balanceMode ? mini('Выходы', String(exitCount), exits.filter(e => e.healthy).length + ' активны') : ''}</div>
    <div class="grid"><section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">Состояние</div><div class="card-sub">/api/cascade/status</div></div>${tag(c.active ? 'активен' : 'не активен', c.active ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Роль</b><span class="mono">${escHtml(c.role || '—')}</span></div><div class="list-row"><b>Интерфейсы</b><span class="mono">${escHtml((c.ifaces || []).join(', ') || '—')}</span></div><div class="list-row"><b>Маршрут</b><span class="mono">${escHtml(c.tableRoute || '—')}</span></div><div class="list-row"><b>ipset</b><span class="mono">${escHtml(String(c.ipsetCount || 0))}</span></div></div></section>
    <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">MTProto через EU</div><div class="card-sub">/api/cascade/proxy</div></div>${tag(p.enabled ? 'включено' : 'выключено', p.enabled ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>middle_proxy_nat_ip</b><span class="mono">${escHtml(p.middleProxyNatIp || p.natIp || '—')}</span></div><div class="list-row"><b>Пользователи</b><span class="mono">${escHtml((p.users || []).join(', ') || '—')}</span></div></div></section><section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Интерфейсы каскада</div><div class="card-sub">${balanceMode ? 'ipset ru → напрямую · MARK 0x2000+ → выходы' : 'ipset ru → напрямую · MARK 0x1 → EU-туннель'}</div></div>${tag(String(selectedIfaces.length), selectedIfaces.length ? 'good' : 'warn')}</div><div class="chips">${ifaceList.map(i => `<label class="chip ${selectedIfaces.includes(i) ? 'on' : ''}" style="cursor:pointer"><input type="checkbox" data-cascade-iface value="${escHtml(i)}" ${selectedIfaces.includes(i) ? 'checked' : ''}> ${escHtml(i)}</label>`).join('') || '<span class="muted">Интерфейсы не найдены</span>'}</div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade-ifaces-save">${icon('check')}Применить интерфейсы</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div><div class="donut-note">К выбранным интерфейсам применяются правила RU-маршрутизации: RU-направления идут напрямую, остальное — ${balanceMode ? 'в назначенный выход каскада' : 'в EU-туннель'}.</div>${ci.reason && !ifaceList.length ? `<div class="donut-note">${escHtml(ci.reason)}</div>` : ''}</section>${csCard}</div>`;
}

function realObfuscation() {
  const o = carbon.obf || {};
  const profiles = (carbon.profiles && (carbon.profiles.builtin || []).concat(carbon.profiles.custom || [])) || [];
  return `<div class="page-head"><div><div class="page-title">Обфускация</div><div class="page-sub">Текущий конфиг и профили из API.</div></div><div class="page-actions"><button class="btn btn-primary" data-carbon-action="obf-generate">${icon('pulse')}Сгенерировать</button><button class="btn" data-carbon-action="obf-import">${icon('upload')}Импорт из Архитектора</button><button class="btn" data-carbon-action="obf-sync">${icon('key')}Синхронизировать HPK</button><button class="btn" data-carbon-action="download" data-url="/api/obf/export?format=conf" data-name="obfuscation.conf">${icon('download')}Экспорт .conf</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Версия', o.version || '—', 'AWG')}${mini('Оценка', o.audit && o.audit.score != null ? o.audit.score + '/100' : '—', 'DPI')}${mini('H1–H4', o.params && o.params.H1 ? 'заданы' : '—', 'header')}${mini('HPK', o.params && o.params.HeaderProtectionKey ? 'есть' : '—', 'ключ')}</div>
    <div class="grid"><section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">Текущий профиль</div><div class="card-sub">/api/obf/current</div></div>${tag(o.error ? 'нет конфига' : 'загружен', o.error ? 'warn' : 'good')}</div><pre class="code" style="margin:0;max-height:260px;overflow:auto;padding:12px;white-space:pre-wrap">${escHtml(o.error || JSON.stringify(o.params || o, null, 2))}</pre></section>
    <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Профили</div><div class="card-sub">встроенные и сохранённые</div></div>${tag(String(profiles.length), 'muted')}</div><div class="list">${profiles.slice(0, 8).map(p => `<div class="list-row"><b>${escHtml(p.title || p.name)}</b><span class="mono">${escHtml(String(p.score || ''))}</span><button class="row-action" data-api-action="obf-apply" data-profile="${escHtml(p.name)}" title="Применить">${icon('check')}</button></div>`).join('') || '<div class="list-row"><b>Нет профилей</b></div>'}</div></section></div>`;
}

let proxyEnsureInFlight = false;
function loadProxyData() {
  if (proxyEnsureInFlight) return;
  proxyEnsureInFlight = true;
  Promise.all([
    api('/api/proxy/status').catch(() => null),
    api('/api/proxy/users').catch(() => null),
    api('/api/cascade/proxy').catch(() => null)
  ]).then(([status, users, cp]) => {
    proxyEnsureInFlight = false;
    const got = !!(status || users || cp);
    if (status) carbon.proxy = status;
    if (users) carbon.proxyUsers = users;
    if (cp) carbon.cascadeProxy = cp;
    if (got && typeof state !== 'undefined' && state.tab === 'proxy') render();
  }).catch(() => { proxyEnsureInFlight = false; });
}

function ensureProxyData() {
  if (carbon.proxy && carbon.proxyUsers) return;
  loadProxyData();
}

function realProxy() {
  ensureProxyData();
  const proxyLoading = !carbon.proxy && !carbon.proxyUsers && proxyEnsureInFlight;
  const p = carbon.proxy || {};
  const raw = carbon.proxyUsers;
  const users = Array.isArray(raw) ? raw : (raw && raw.users) || [];
  const online = users.filter(u => u.enabled !== false && Number(u.current_connections) > 0).length;
  const cp = carbon.cascadeProxy || {};
  return `<div class="page-head"><div><div class="page-title">Прокси</div><div class="page-sub">Пользователи, лимиты и состояние MTProto.</div></div><div class="page-actions"><button class="btn btn-sm btn-primary" data-carbon-action="proxy-user-add">${icon('plus')}Добавить</button><button class="btn btn-sm" data-carbon-action="cascade-proxy">${icon('send')}В каскад (EU)</button><button class="btn btn-sm" data-carbon-action="proxy-settings">${icon('wrench')}Настройки</button><button class="btn btn-sm" data-carbon-action="proxy-bot">${icon('bell')}Бот</button><button class="btn btn-sm" data-carbon-action="proxy-api-key">${icon('key')}API</button><button class="btn btn-sm" data-carbon-action="proxy-fix">${icon('shield')}Фикс</button><button class="btn btn-sm" data-carbon-action="proxy-opt-apply">${icon('pulse')}Оптимизация</button><button class="btn btn-sm" data-carbon-action="proxy-diag">${icon('terminal')}Диагностика</button><button class="btn btn-sm" data-carbon-action="proxy-log">${icon('box')}Журнал</button><button class="btn btn-sm" data-api-action="refresh">${icon('refresh')}Обновить</button><button class="btn btn-sm" data-api-action="proxy-restart">${icon('refresh')}Перезапуск</button></div></div>
    <div class="mini-grid">${mini('Движок', escHtml(p.backend || '—'), 'backend')}${mini('Версия', escHtml(p.version || '—'), p.mode || 'движок')}${mini('Порт', p.port == null ? '—' : String(p.port), 'TLS')}${mini('Пользователей', String(users.length), 'всего')}${mini('Онлайн', String(online), 'сейчас')}${mini('Соединений', p.connections == null ? '—' : String(p.connections), 'всего')}${mini('Uptime', fmtUptime(p.uptime), 'без перезапуска')}${mini('API', p.limited ? 'ограничен' : 'доступен', 'управление')}</div>
    <section class="card table-card"><div class="card-top"><div><div class="card-title">Пользователи</div><div class="card-sub">/api/proxy/users</div></div>${tag(String(users.length), 'muted')}</div><div class="table-scroll"><table class="table"><thead><tr><th>Пользователь</th><th>Статус</th><th>Трафик</th><th>Соединения</th><th>Срок</th><th></th></tr></thead><tbody>${users.map(u => {
      const enabled = u.enabled !== false;
      const status = !enabled ? 'выключен' : (u.in_runtime ? 'включён' : 'не загружен');
      return `<tr><td class="name">${escHtml(u.username || u.name)}</td><td><span class="status ${enabled && u.in_runtime ? '' : 'idle'}"><span class="dot"></span>${escHtml(status)}</span></td><td class="mono">${fmtBytes(u.total_octets || u.traffic || u.total || 0)}</td><td class="mono">${u.current_connections == null ? '—' : escHtml(String(u.current_connections))}</td><td class="mono">${escHtml(u.expiration_rfc3339 ? fmtDate(u.expiration_rfc3339) : '—')}</td><td><div class="page-actions"><button class="row-action" data-carbon-action="proxy-user-edit" data-name="${escHtml(u.username || u.name)}" title="Изменить">${icon('edit')}</button><button class="row-action" data-carbon-action="proxy-user-links" data-name="${escHtml(u.username || u.name)}" title="Ссылки и QR">${icon('link')}</button><button class="row-action" data-carbon-action="proxy-user-action" data-act="${enabled ? 'disable' : 'enable'}" data-name="${escHtml(u.username || u.name)}" title="${enabled ? 'Выключить' : 'Включить'}">${icon(enabled ? 'stop' : 'play')}</button><button class="row-action" data-carbon-action="proxy-user-action" data-act="rotate-secret" data-name="${escHtml(u.username || u.name)}" title="Новый секрет">${icon('refresh')}</button><button class="row-action" data-carbon-action="proxy-user-delete" data-name="${escHtml(u.username || u.name)}" title="Удалить">${icon('trash')}</button></div></td></tr>`;
    }).join('') || `<tr><td colspan="6">${proxyLoading ? 'Загрузка данных прокси…' : 'Прокси-движок не найден или пользователей нет'}</td></tr>`}</tbody></table></div></section>
    <section class="card" style="margin-top:16px"><div class="card-top"><div><div class="card-title">Прокси через каскад</div><div class="card-sub">Исходящие соединения MTProto уходят через EU-туннель awg1</div></div>${tag(cp.enabled ? 'включено' : 'выключено', cp.enabled ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>middle_proxy_nat_ip</b><span class="mono">${escHtml(cp.middleProxyNatIp || cp.natIp || '—')}</span></div><div class="list-row"><b>Пользователи</b><span class="mono">${escHtml((cp.users || []).join(', ') || '—')}</span></div><div class="list-row"><b>Доступность</b><span class="mono">${cp.available === false ? 'Telemt/MTProxyL не найден' : 'готова'}</span></div></div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="cascade-proxy">${icon('send')}Настроить прокси через EU</button><button class="btn" data-carbon-action="cascade-proxy-test">${icon('pulse')}Проверить выход</button></div><div class="donut-note">Настройка прокси через EU находится здесь, на странице «Прокси». При изменении awg1 прокси переподключается автоматически.</div></section>`;
}

function realAppearance() {
  const mode = typeof carbonPaletteMode === 'function' ? carbonPaletteMode() : 'dark';
  const p = typeof carbonPaletteState === 'function' ? carbonPaletteState() : { preset: 'carbon', dark: {}, light: {} };
  const presetOn = name => p.preset === name ? 'on' : '';
  const value = key => typeof carbonPaletteValue === 'function' ? carbonPaletteValue(key, mode) : '#000000';
  const lockedDark = (typeof CARBON_LOCKED_ACCENTS !== 'undefined' ? CARBON_LOCKED_ACCENTS.dark : '#ff5a4e');
  const lockedLight = (typeof CARBON_LOCKED_ACCENTS !== 'undefined' ? CARBON_LOCKED_ACCENTS.light : '#d94436');
  const fields = (typeof CARBON_PALETTE_FIELDS !== 'undefined' ? CARBON_PALETTE_FIELDS : []).map(f => {
    const v = value(f.key);
    return `<label class="appearance-color"><span>${escHtml(f.label)}</span><div class="appearance-color-row"><input type="color" data-palette-key="${f.key}" value="${escHtml(v)}"><code data-palette-code="${f.key}">${escHtml(String(v).toUpperCase())}</code></div></label>`;
  }).join('');
  return `<div class="page-head"><div><div class="page-title">Визуализация</div><div class="page-sub">Цвета панели и переход в старую версию интерфейса.</div></div><div class="page-actions"><a class="btn" href="/old/">${icon('external')}Старая панель</a><button class="btn" data-carbon-action="appearance-reset">${icon('refresh')}Сбросить к Carbon</button></div></div>
    <div class="grid">
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Основные цвета темы</div><div class="card-sub">Эти два цвета закреплены — изменить нельзя</div></div>${tag('заблокировано', 'warn')}</div>
        <div class="appearance-locked">
          <div class="appearance-lock"><i style="background:${lockedDark}"></i><div><span>Тёмная тема</span><code>${escHtml(lockedDark.toUpperCase())}</code></div><b>🔒</b></div>
          <div class="appearance-lock"><i style="background:${lockedLight}"></i><div><span>Светлая тема</span><code>${escHtml(lockedLight.toUpperCase())}</code></div><b>🔒</b></div>
        </div>
        <div class="page-actions" style="margin-top:12px"><button class="btn ${mode === 'dark' ? 'btn-primary' : ''}" data-carbon-action="appearance-theme" data-theme="dark">${icon('moon')}Тёмная</button><button class="btn ${mode === 'light' ? 'btn-primary' : ''}" data-carbon-action="appearance-theme" data-theme="light">${icon('sun')}Светлая</button></div>
        <div class="donut-note">Основной акцент темы защищён от изменений. Остальные цвета можно подстроить под свой монитор.</div>
      </section>
      <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Шаблоны</div><div class="card-sub">Готовые наборы цветов</div></div>${p.preset === 'custom' ? tag('своя', 'good') : ''}</div>
        <div class="appearance-presets">
          <button class="appearance-preset ${presetOn('carbon')}" data-carbon-action="appearance-preset" data-preset="carbon"><b>Carbon</b><span>Текущий тёмный дизайн</span><div class="appearance-preview"><i style="background:#050506"></i><i style="background:#0b0b0d"></i><i style="background:${lockedDark}"></i></div></button>
          <button class="appearance-preset ${presetOn('old')}" data-carbon-action="appearance-preset" data-preset="old"><b>Старая панель</b><span>Синие панели и светлый текст</span><div class="appearance-preview"><i style="background:#070b12"></i><i style="background:#111827"></i><i style="background:#5b8cff"></i></div></button>
          <button class="appearance-preset ${p.preset === 'custom' ? 'on' : ''}" data-carbon-action="appearance-custom"><b>Свои цвета</b><span>Настроить под монитор</span><div class="appearance-preview"><i style="background:${value('--bg')}"></i><i style="background:${value('--surface')}"></i><i style="background:${lockedDark}"></i></div></button>
        </div>
      </section>
      <section class="card" id="appearanceColors" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Свои цвета · ${mode === 'dark' ? 'тёмная тема' : 'светлая тема'}</div><div class="card-sub">Изменения применяются сразу и хранятся в этом браузере</div></div></div><div class="appearance-colors">${fields}</div><div class="donut-note">Если выбран шаблон «Старая панель», цвета можно донастроить — они сохранятся как своя тема.</div></section>
    </div>`;
}

function realDomains() {
  const s = carbon.ssl || {};
  const panel = s.panel || {};
  const certs = s.certificates || [];
  const sites = s.sites || [];
  const timer = s.timer || {};
  const paths = s.paths || {};
  const timerTag = timer.active
    ? tag('включено', 'good')
    : tag('выключено', 'warn');
  const panelCert = certs.find(c => (c.domains || []).includes(panel.domain)) || certs[0] || null;
  const pathRow = (label, value) => value
    ? `<div class="list-row"><b>${escHtml(label)}</b><code class="mono" style="font-size:11px;word-break:break-all;cursor:pointer;text-align:right;color:var(--text-2)" title="Скопировать" data-carbon-action="ssl-copy" data-path="${escHtml(value)}">${escHtml(value)}</code></div>`
    : '';
  const certPathRows = [
    ['Каталог домена', panelCert && panelCert.dir ? panelCert.dir + '/' : (paths.live && panel.domain ? paths.live + '/' + panel.domain + '/' : '')],
    ['Сертификат + цепочка', panelCert && panelCert.fullchain],
    ['Приватный ключ', panelCert && panelCert.privkey],
    ['Только цепочка', panelCert && panelCert.chain],
    ['Архив (реальные файлы)', panelCert && paths.archive ? paths.archive + '/' + panelCert.name + '/' : ''],
    ['Настройки автопродления', panelCert && panelCert.renewal],
    ['Конфиг Nginx панели', paths.panelConfig]
  ].map(([label, value]) => pathRow(label, value)).join('');
  return `<div class="page-head"><div><div class="page-title">Домены и SSL</div><div class="page-sub">Сертификаты и сайты Nginx из API.</div></div><div class="page-actions"><button class="btn" data-carbon-action="ssl-deps">${icon('download')}nginx + certbot</button><button class="btn" data-carbon-action="ssl-check">${icon('shield')}Чек-лист выпуска</button><button class="btn" data-carbon-action="ssl-dryrun">${icon('check')}Проверить продление</button><button class="btn" data-carbon-action="ssl-bind">${icon('lock')}Домен панели</button><button class="btn btn-primary" data-carbon-action="ssl-site">${icon('plus')}Создать сайт</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Домен панели', escHtml(panel.domain || '—'), panel.scheme || '—')}${mini('HTTPS', panel.scheme === 'https' ? 'включён' : 'выключен', 'порт ' + (panel.publicPort || '—'))}${mini('Сертификатов', String(certs.length), 'Let\'s Encrypt')}${mini('Автопродление', timer.active ? 'включено' : 'выключено', timer.left ? 'через ' + timer.left : (timer.next || 'certbot.timer'))}</div>
    <div class="grid"><section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Автопродление сертификатов</div><div class="card-sub">Таймер certbot.timer проверяет сроки дважды в сутки</div></div>${timerTag}</div><div class="list"><div class="list-row"><b>Таймер</b><span class="mono">${escHtml(timer.next ? timer.next + (timer.left ? ' · через ' + timer.left : '') : (timer.active ? 'активен' : 'не активен'))}</span></div><div class="list-row"><b>Проверка без выпуска</b><span class="mono">certbot renew --dry-run</span><button class="row-action" data-carbon-action="ssl-dryrun" title="Проверить продление">${icon('check')}</button></div></div>${timer.active ? '' : `<div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="ssl-timer">${icon('refresh')}Включить автопродление</button></div>`}</section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Сертификаты</div><div class="card-sub">/api/ssl/status</div></div>${tag(String(certs.length), 'muted')}</div><div class="list">${certs.map(c => {
      const domains = Array.isArray(c.domains) ? c.domains : [];
      const label = c.domain || domains[0] || c.name || '—';
      const expires = c.validTo || c.notAfter || c.expires;
      const suffix = c.daysLeft != null ? ` · ${c.daysLeft} дн.` : '';
      const pathLine = (p) => p ? `<div class="mono" style="font-size:11px;word-break:break-all;color:var(--text-3);cursor:pointer" title="Скопировать" data-carbon-action="ssl-copy" data-path="${escHtml(p)}">${escHtml(p)}</div>` : '';
      return `<div class="list-row" style="align-items:flex-start"><div style="min-width:0;flex:1"><b>${escHtml(label)}</b>${pathLine(c.fullchain)}${pathLine(c.privkey)}${c.keyBytes ? `<div style="font-size:11px;color:var(--text-3)">${escHtml(String(c.keyBytes))} байт · root:root 600</div>` : ''}</div><span class="mono">${escHtml(expires ? fmtDate(expires) + suffix : '')}</span><span class="page-actions" style="gap:4px"><button class="row-action" data-carbon-action="ssl-check" data-name="${escHtml(c.name || label)}" title="Чек-лист выпуска">${icon('shield')}</button><button class="row-action" data-carbon-action="ssl-renew" data-name="${escHtml(c.name || label)}" data-days="${c.daysLeft == null ? '' : c.daysLeft}" title="Продлить">${icon('refresh')}</button></span></div>`;
    }).join('') || '<div class="list-row"><b>Сертификатов нет</b></div>'}</div></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Сайты</div><div class="card-sub">Nginx</div></div>${tag(String(sites.length), 'muted')}</div><div class="list">${sites.map(x => {
      const domains = Array.isArray(x.domains) ? x.domains : [];
      const label = x.domain || domains[0] || x.name || '—';
      return `<div class="list-row"><b>${escHtml(label)}</b><span class="mono">${x.ssl ? 'HTTPS' : 'HTTP'}${x.enabled === false ? ' · выкл' : ''}</span><button class="row-action" data-carbon-action="ssl-delete" data-name="${escHtml(x.name || label)}" title="Удалить сайт">${icon('trash')}</button></div>`;
    }).join('') || '<div class="list-row"><b>Сайтов нет</b></div>'}</div></section>
    <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Пути на сервере</div><div class="card-sub">Нажмите на путь, чтобы скопировать</div></div>${tag(panelCert ? panelCert.name : '—', 'muted')}</div><div class="list">${certPathRows || '<div class="list-row"><b>Пути появятся после выпуска сертификата</b></div>'}</div></section></div>`;
}

function realApp() {
  const a = carbon.app || {};
  const apk = a.apk || {};
  const m = a.metrics || {};
  return `<div class="page-head"><div><div class="page-title">Приложение</div><div class="page-sub">APK и порт метрик из API.</div></div><div class="page-actions"><button class="btn" data-carbon-action="app-metrics">${icon('wrench')}Метрики</button><button class="btn" data-carbon-action="app-metrics-token">${icon('key')}Новый токен</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button><button class="btn btn-primary" data-carbon-action="download" data-url="/api/app/apk" data-name="servpanel.apk">${icon('download')}Скачать APK</button></div></div>
    <div class="mini-grid">${mini('Версия APK', escHtml(apk.version || '—'), apk.source || '')}${mini('Метрики', m.enabled ? 'включены' : 'выключены', 'порт ' + (m.publicPort || '—'))}${mini('Формат', escHtml(m.format || '—'), m.path || '/metrics')}${mini('Токен', m.tokenSet ? 'задан' : 'нет', 'Bearer')}</div>
    <div class="grid"><section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">APK</div><div class="card-sub">/api/app/status</div></div>${tag(apk.available ? 'доступен' : 'нет', apk.available ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Файл</b><span class="mono">${escHtml(apk.name || '—')}</span></div><div class="list-row"><b>Размер</b><span class="mono">${apk.size ? fmtBytes(apk.size) : (apk.available ? 'не загружен локально' : '—')}</span></div><div class="list-row"><b>SHA256</b><span class="mono">${apk.sha256 ? escHtml(apk.sha256.slice(0, 16)) : (apk.available ? 'по ссылке GitHub' : '—')}</span></div></div></section>
    <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Метрики</div><div class="card-sub">/api/app/metrics</div></div>${tag(m.enabled ? 'on' : 'off', m.enabled ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Внутренний порт</b><span class="mono">${escHtml(String(m.port || '—'))}</span></div><div class="list-row"><b>Внешний порт</b><span class="mono">${escHtml(String(m.publicPort || '—'))}</span></div><div class="list-row"><b>Адрес</b><span class="mono">${escHtml(m.host || '—')}</span></div></div></section></div>`;
}

function realRustdesk() {
  const r = carbon.rustdesk || {};
  const groups = {};
  (r.clients || []).forEach(c => {
    const g = c.group || 'Другое';
    (groups[g] = groups[g] || []).push(c);
  });
  const clientCards = Object.entries(groups).map(([group, list]) => `<section class="card rustdesk-os-card" style="grid-column:span 4"><div class="card-top"><div><div class="card-title">${escHtml(group)}</div><div class="card-sub">${escHtml(r.clientVersion || '')} · ${list.length} сборок</div></div>${tag(String(list.length), 'muted')}</div><div class="page-actions" style="flex-direction:column;align-items:stretch">${list.map(c => `<button class="btn btn-sm" data-carbon-action="download" data-url="${escHtml(c.url || ('/api/rustdesk/client/' + encodeURIComponent(c.id)))}" data-name="${escHtml(c.name || c.id)}" style="justify-content:flex-start"><span style="flex:1;text-align:left">${escHtml(c.label || c.name || c.id)}</span><span class="mono" style="color:var(--text-3);font-weight:400">${fmtBytes(c.size || 0)}</span></button>`).join('')}</div></section>`).join('');
  const clientCount = (r.clients || []).length;
  return `<div class="page-head"><div><div class="page-title">RustDesk</div><div class="page-sub">Relay-сервер, сборки клиентов и подключение.</div></div><div class="page-actions"><button class="btn" data-carbon-action="rustdesk-settings">${icon('wrench')}Настройки</button><button class="btn" data-carbon-action="rustdesk-ports">${icon('globe')}Порты</button><button class="btn" data-carbon-action="rustdesk-refresh">${icon('refresh')}Проверить версии</button><button class="btn" data-carbon-action="rustdesk-job" data-act="update">${icon('refresh')}Обновить сервер</button><button class="btn btn-primary" data-carbon-action="rustdesk-job" data-act="install">${icon('download')}Установить сервер</button><button class="btn btn-danger" data-carbon-action="rustdesk-job" data-act="uninstall">${icon('trash')}Удалить</button></div></div>
    <div class="mini-grid">${mini('Сервер', r.installed ? 'установлен' : 'не установлен', r.version || '—')}${mini('Relay', escHtml(r.relay || '—'), 'hbbr')}${mini('Public key', r.publicKey ? 'получен' : '—', 'ключ')}${mini('Сборки клиентов', r.clientVersion || '—', clientCount ? clientCount + ' сборок' : 'GitHub')}</div>
    <div class="grid"><section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">Конфигурация</div><div class="card-sub">/api/rustdesk/status</div></div>${tag(r.installed ? 'сервер активен' : 'не установлен', r.installed ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Host</b><span class="mono">${escHtml(r.host || '—')}</span></div><div class="list-row"><b>Relay</b><span class="mono">${escHtml(r.relay || '—')}</span></div><div class="list-row"><b>hbbs</b><span class="mono">${escHtml(serviceStateText(r.services && r.services.hbbs || {}))}</span></div><div class="list-row"><b>hbbr</b><span class="mono">${escHtml(serviceStateText(r.services && r.services.hbbr || {}))}</span></div></div></section>
    <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Порты</div><div class="card-sub">21115–21119</div></div>${tag(String((r.ports || []).length), 'muted')}</div><div class="list">${(r.ports || []).map(p => `<div class="list-row"><b>${escHtml(String(p.port))}/${escHtml(p.proto)}</b><span class="mono">${p.open ? 'open' : 'closed'}</span></div>`).join('') || '<div class="list-row"><b>Нет данных</b></div>'}</div></section>
    ${clientCards || '<section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Сборки клиентов RustDesk</div><div class="card-sub">Скачивание прямо из панели</div></div></div><div class="empty-row">Клиенты не найдены. Проверьте доступ панели к GitHub.</div></section>'}
    <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Подключение</div><div class="card-sub">ID/Relay Server и ключ</div></div><button class="btn btn-sm" data-carbon-action="rustdesk-instructions">${icon('link')}Полная инструкция</button></div><div class="list"><div class="list-row"><b>ID Server</b><span class="mono">${escHtml(r.host || '—')}</span></div><div class="list-row"><b>Relay Server</b><span class="mono">${escHtml(r.relay || '—')}</span></div><div class="list-row"><b>Key</b><span class="mono" style="word-break:break-all;white-space:normal">${escHtml(r.publicKey || '—')}</span>${r.publicKey ? `<button class="row-action" data-copy="${escHtml(r.publicKey)}" title="Скопировать ключ">${icon('copy')}</button>` : ''}</div></div>
    ${r.publicKey ? `<div class="code" style="margin-top:10px"><div class="code-head"><span>Public key</span><button class="copy" data-copy="${escHtml(r.publicKey)}">Копировать</button></div><pre>${escHtml(r.publicKey)}</pre></div>` : ''}
    <div class="donut-note" style="margin-top:10px">1. Скачайте клиент для своей ОС. 2. Установите и откройте RustDesk. 3. Настройки → Сеть → ID/Relay Server. 4. Укажите ID Server, Relay Server и Key. 5. Подключитесь по ID. Источник: ${escHtml(r.source || 'github.com/rustdesk/rustdesk')}.${r.error ? ' ' + escHtml(r.error) : ''}</div>
    <div class="donut-note" style="margin-top:10px">Статус «Online» в клиенте RustDesk означает, что клиент подключён к своему ID-серверу. По умолчанию это публичные серверы RustDesk. Панель показывает только состояние hbbs/hbbr, а не онлайн-клиентов. Если в клиенте не указаны ваш ID Server, Relay и Key, он онлайн через публичную сеть, а не через ваш сервер.</div></section>
    </div>`;
}

function realDiagnostics() {
  const logs = [
    ['/var/log/awg_install.log', 'Установка AWG'],
    ['/var/log/mtproto_install.log', 'Установка MTProto'],
    ['/var/log/mtproxyl_install.log', 'Установка MTProxyL'],
    ['/var/log/adguard_install.log', 'Установка AdGuard'],
    ['/var/log/warp_install.log', 'Установка WARP/Xray'],
    ['/var/log/nginx/error.log', 'Nginx error'],
    ['/var/log/nginx/access.log', 'Nginx access'],
    ['/var/log/auth.log', 'Auth'],
    ['/var/log/syslog', 'Syslog']
  ];
  return `<div class="page-head"><div><div class="page-title">Диагностика</div><div class="page-sub">Ping, traceroute и журнал через API.</div></div><div class="page-actions"><button class="btn btn-primary" data-carbon-action="diag-check">${icon('pulse')}Проверить всё</button><button class="btn" data-carbon-action="diag-tc">${icon('pulse')}TCP-проверка</button><button class="btn" data-carbon-action="diag-wan">${icon('down')}Скорость WAN</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="grid"><section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Ping</div><div class="card-sub">/api/diag/ping</div></div></div><label class="field"><span>Хост</span><input id="carbonPingHost" value="1.1.1.1"></label><button class="btn btn-primary" style="margin-top:12px" data-api-action="diag-ping">Запустить</button><pre id="carbonPingOut" class="code" style="margin-top:12px;padding:10px;white-space:pre-wrap"></pre></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Traceroute</div><div class="card-sub">/api/diag/traceroute</div></div></div><label class="field"><span>Хост</span><input id="carbonTraceHost" value="1.1.1.1"></label><button class="btn btn-primary" style="margin-top:12px" data-api-action="diag-trace">Запустить</button><pre id="carbonTraceOut" class="code" style="margin-top:12px;padding:10px;white-space:pre-wrap"></pre></section>
    <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Тест канала iperf3</div><div class="card-sub">Замер между этой панелью и панелью-ответчиком</div></div>${tag('iperf3', 'muted')}</div><div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(190px,1fr))"><label class="field"><span>URL/IP панели-ответчика</span><input id="carbonIperfUrl" placeholder="https://eu.example.com:4446"></label><label class="field"><span>Логин</span><input id="carbonIperfUser" autocomplete="off" placeholder="admin"></label><label class="field"><span>Пароль</span><input id="carbonIperfPass" type="password" autocomplete="new-password" placeholder="пароль панели"></label><label class="field"><span>Секунд</span><input id="carbonIperfSeconds" type="number" min="5" max="20" value="10"></label><label class="field"><span>Порт (необязательно)</span><input id="carbonIperfPort" type="number" min="1" max="65535" placeholder="5201"></label><label class="field"><span>Способ</span><select id="carbonIperfTransport"><option value="auto">Авто</option><option value="iperf3">iperf3</option><option value="tunnel">Через туннель</option><option value="https">HTTPS</option></select></label></div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="diag-iperf">${icon('pulse')}Проверить канал</button></div><pre id="carbonIperfOut" class="code" style="margin-top:12px;padding:10px;white-space:pre-wrap;min-height:60px">Результат появится здесь</pre></section>
    <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">MTU и MSS каскада</div><div class="card-sub">Замер пути через туннель, проверка клампинга и авто-исправление</div></div><div class="page-actions" style="margin:0"><span class="tag" id="carbonMtuTag">—</span></div></div><div id="carbonMtuBox" style="margin-top:8px"><div class="muted">Читаю параметры туннелей…</div></div><div class="page-actions" style="margin-top:12px"><label class="field" style="min-width:170px"><span>Хост для замера</span><input id="carbonMtuHost" value="1.1.1.1"></label><button class="btn btn-primary" data-carbon-action="mtu-test">${icon('pulse')}Измерить MTU</button><button class="btn" data-carbon-action="mtu-apply">${icon('check')}Применить MTU и клампинг</button><button class="btn" data-carbon-action="mtu-remote">${icon('link')}Ответная панель</button><button class="btn" data-carbon-action="mtu-remote-apply">${icon('wrench')}Исправить на ответной</button><button class="btn" data-carbon-action="mtu-clients">${icon('users')}MTU клиентов</button><button class="btn btn-sm" data-carbon-action="mtu-load">${icon('refresh')}Обновить</button></div><pre id="carbonMtuOut" class="code" style="margin-top:12px;padding:10px;white-space:pre-wrap;min-height:60px">Нажмите «Измерить MTU» — панель замерит путь и предложит MTU и MSS.</pre></section><section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Мониторинг канала</div><div class="card-sub">Периодический замер iperf3 через туннель: отдача, скачивание, CPU и счётчики интерфейса</div></div><div class="page-actions" style="margin:0"><span class="tag" id="carbonMonitorTag">—</span></div></div><div id="carbonMonitorChart" style="margin-top:8px"><div class="muted">Читаю состояние…</div></div><div class="page-actions" style="margin-top:10px"><label class="field" style="min-width:120px"><span>Интервал, мин</span><input id="carbonMonitorInterval" type="number" value="5" min="1" max="1440"></label><label class="field" style="min-width:120px"><span>Часов (0 — без конца)</span><input id="carbonMonitorHours" type="number" value="20" min="0" max="720"></label><button class="btn btn-primary" data-carbon-action="monitor-start">${icon('pulse')}Запустить</button><button class="btn" data-carbon-action="monitor-stop">Остановить</button><button class="btn btn-sm" data-carbon-action="monitor-refresh">${icon('refresh')}Обновить</button><a class="btn btn-sm" href="/api/diag/monitor/csv">CSV</a></div><pre id="carbonMonitorOut" class="code" style="margin-top:10px;padding:10px;white-space:pre-wrap;min-height:60px">—</pre></section><section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Ускорение TCP (BBR)</div><div class="card-sub">Алгоритм контроля перегрузки для TCP: помогает на длинных RTT. На UDP-каскад не влияет и серверу не вредит.</div></div><div class="page-actions" style="margin:0"><span class="tag" id="carbonBbrTag">—</span></div></div><div class="page-actions" style="margin-top:8px"><button class="btn" data-carbon-action="bbr-toggle">Переключить</button><button class="btn btn-sm" data-carbon-action="bbr-load">${icon('refresh')}Обновить</button></div><pre id="carbonBbrOut" class="code" style="margin-top:10px;padding:10px;white-space:pre-wrap;min-height:40px">—</pre></section>
    <section class="card" style="grid-column:span 12"><div class="card-top"><div><div class="card-title">Журнал</div><div class="card-sub">/api/diag/log</div></div><div class="page-actions"><label class="field" style="min-width:240px"><span>Журнал</span><select id="carbonLogFile">${logs.map(([v, l]) => `<option value="${escHtml(v)}">${escHtml(l)}</option>`).join('')}</select></label><button class="btn btn-sm" data-api-action="diag-log">${icon('refresh')}Обновить</button></div></div><pre id="carbonLogOut" class="code" style="margin:0;padding:10px;white-space:pre-wrap;color:var(--text);min-height:220px;max-height:460px;overflow:auto">Выберите журнал и нажмите «Обновить»</pre></section></div>`;
}

function realAdmin() {
  const rawUsers = (carbon.users && carbon.users.users) || [];
  const users = rawUsers.some(u => u.username === 'admin')
    ? rawUsers
    : [{ username: 'admin', role: 'admin', createdAt: null, totpEnabled: false, builtin: true }, ...rawUsers];
  const audit = (carbon.audit && carbon.audit.entries) || [];
  const b = carbon.backup || {};
  const n = carbon.notify || {};
  const bc = b.config || {};
  const archives = b.archives || [];
  const sec = carbon.security || {};
  return `<div class="page-head"><div><div class="page-title">Администрирование</div><div class="page-sub">Пользователи, 2FA, аудит, бэкапы и Telegram.</div></div><div class="page-actions"><button class="btn" data-carbon-action="user-add">${icon('plus')}Пользователь</button><button class="btn" data-carbon-action="2fa-setup">${icon('shield')}Настроить 2FA</button><button class="btn" data-carbon-action="backup-save">${icon('box')}Автобэкап</button><button class="btn" data-carbon-action="notify-save">${icon('bell')}Telegram</button><button class="btn" data-api-action="refresh">${icon('refresh')}Обновить</button></div></div>
    <div class="mini-grid">${mini('Пользователей', String(users.length), 'панели')}${mini('2FA', sec.totpEnabled ? 'включена' : 'выключена', 'текущий вход')}${mini('Аудит', String(audit.length), 'записей')}${mini('Автобэкап', bc.enabled ? 'включён' : 'выключен', bc.time || '—')}${mini('Telegram', n.enabled ? 'включён' : 'выключен', n.chatId || '—')}${mini('Архивов', String(archives.length), 'бэкапов')}</div>
    <div class="grid"><section class="card" style="grid-column:span 7"><div class="card-top"><div><div class="card-title">Пользователи</div><div class="card-sub">/api/users</div></div>${tag(String(users.length), 'muted')}</div><div class="table-scroll"><table class="table"><thead><tr><th>Логин</th><th>Роль</th><th>2FA</th><th>Создан</th><th></th></tr></thead><tbody>${users.map(u => `<tr><td class="name">${escHtml(u.username)}</td><td>${escHtml(u.role === 'admin' ? 'администратор' : u.role)}</td><td>${u.totpEnabled ? 'вкл' : 'выкл'}</td><td class="mono">${escHtml(u.builtin ? 'встроенный' : (u.createdAt ? fmtDate(u.createdAt) : (u.created || '—')))}</td><td>${u.builtin ? '' : `<button class="row-action" data-carbon-action="user-delete" data-name="${escHtml(u.username)}" title="Удалить">${icon('trash')}</button>`}</td></tr>`).join('') || '<tr><td colspan="5">Пользователей нет</td></tr>'}</tbody></table></div></section>
    <section class="card" style="grid-column:span 5"><div class="card-top"><div><div class="card-title">Аудит</div><div class="card-sub">последние действия</div></div>${tag('live', 'good')}</div><div class="list">${audit.slice(0, 10).map(e => `<div class="list-row"><b>${escHtml(e.user || '—')}</b><span class="mono">${escHtml(e.action || '')}</span></div>`).join('') || '<div class="list-row"><b>Нет записей</b></div>'}</div></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">2FA</div><div class="card-sub">TOTP для текущего пользователя</div></div>${tag(sec.totpEnabled ? 'включена' : 'выключена', sec.totpEnabled ? 'good' : 'warn')}</div><div class="page-actions" style="margin-top:12px"><button class="btn btn-primary" data-carbon-action="2fa-setup">${icon('shield')}Настроить</button><button class="btn btn-danger" data-carbon-action="2fa-disable">${icon('stop')}Отключить</button></div></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Автобэкап</div><div class="card-sub">${bc.schedule || 'daily'} · ${bc.time || '—'} · хранить ${bc.keep || 7}</div></div>${tag(bc.enabled ? 'включён' : 'выключен', bc.enabled ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Шифрование</b><span class="mono">${bc.encrypt !== false ? 'AES-256' : 'нет'}</span></div><div class="list-row"><b>Пароль</b><span class="mono">${b.passwordSet ? 'задан' : 'не задан'}</span></div><div class="list-row"><b>Таймер</b><span class="mono">${b.timerActive ? 'активен' : 'неактивен'}</span></div>${archives.slice(0, 3).map(a => `<div class="list-row"><b><button class="download-link" data-carbon-action="download" data-url="/api/backup/archive/${encodeURIComponent(a.name)}" data-name="${escHtml(a.name || 'backup.tar.gz')}">${escHtml(a.name || '—')}</button></b><span class="mono">${fmtBytes(a.size || 0)}</span></div>`).join('')}</div><div class="page-actions" style="margin-top:12px"><button class="btn" data-carbon-action="backup-run">${icon('box')}Создать сейчас</button><button class="btn" data-carbon-action="backup-password">${icon('key')}Пароль</button></div></section>
    <section class="card" style="grid-column:span 6"><div class="card-top"><div><div class="card-title">Telegram</div><div class="card-sub">${n.chatId ? 'chat ' + escHtml(n.chatId) : 'не настроен'}</div></div>${tag(n.enabled ? 'включён' : 'выключен', n.enabled ? 'good' : 'warn')}</div><div class="list"><div class="list-row"><b>Токен</b><span class="mono">${n.hasToken ? 'сохранён' : 'не задан'}</span></div><div class="list-row"><b>Последний алерт</b><span class="mono">${n.lastAlertAt ? fmtDate(n.lastAlertAt) : '—'}</span></div></div><div class="page-actions" style="margin-top:12px"><button class="btn" data-carbon-action="notify-save">${icon('wrench')}Настроить</button><button class="btn" data-carbon-action="notify-test">${icon('bell')}Тест</button></div></section></div>`;
}

function bindRealData() {
  tabs.dashboard = realDashboard;
  tabs.appearance = realAppearance;
  tabs.clients = realClients;
  tabs.install = realInstall;
  tabs.services = realServices;
  tabs.security = realSecurity;
  tabs.update = realUpdate;
  tabs.network = realNetwork;
  tabs.cascade = realCascade;
  tabs.obfuscation = realObfuscation;
  tabs.proxy = realProxy;
  tabs.domains = realDomains;
  tabs.app = realApp;
  tabs.rustdesk = realRustdesk;
  tabs.diagnostics = realDiagnostics;
  tabs.admin = realAdmin;
}

document.addEventListener('click', async event => {
  const logout = event.target.closest('[data-action="logout"]');
  if (logout) {
    event.preventDefault();
    event.stopImmediatePropagation();
    await carbonLogout();
    return;
  }
  const pwd = event.target.closest('[data-action="change-password"]');
  if (pwd) {
    event.preventDefault();
    event.stopImmediatePropagation();
    const next = document.getElementById('pwdNew')?.value || '';
    const repeat = document.getElementById('pwdRepeat')?.value || '';
    if (next.length < 12) { showToast('Новый пароль — минимум 12 символов'); return; }
    if (next !== repeat) { showToast('Пароли не совпадают'); return; }
    try {
      await api('/api/users/' + encodeURIComponent(carbon.user || 'admin') + '/password', { method: 'POST', body: { password: next } });
      const modal = document.getElementById('passwordModal');
      if (modal) modal.hidden = true;
      ['pwdNew', 'pwdRepeat'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
      showToast('Пароль изменён');
    } catch (e) { showToast(e.message || 'Ошибка смены пароля'); }
    return;
  }
  const create = event.target.closest('[data-action="create-client"]');
  if (create) {
    event.preventDefault();
    event.stopImmediatePropagation();
    const name = document.getElementById('newClientName')?.value.trim();
    if (!name) { showToast('Укажите имя клиента'); return; }
    const days = Number(document.getElementById('newClientDays')?.value) || 0;
    const expires = days > 0 ? Math.floor(days) + 'd' : '';
    const count = Math.max(1, Math.min(100, parseInt(document.getElementById('newClientCount')?.value, 10) || 1));
    const epType = document.getElementById('newClientEndpoint')?.value === 'domain' ? 'domain' : 'ip';
    const domain = epType === 'domain' ? (document.getElementById('newClientDomain')?.value.trim() || '') : '';
    if (epType === 'domain' && !domain) { showToast('Укажите домен для endpoint'); return; }
    try {
      if (count > 1) {
        const data = await api('/api/create-bulk', { method: 'POST', body: { prefix: name, count, expires, endpointType: epType, domain } });
        const names = (data.configs || []).map(c => c.name);
        if (!names.length) throw new Error('Конфиги не сгенерировались');
        const file = await downloadRequest('/api/download-bulk', { names });
        saveBlob(file.blob, file.filename || 'servpanel-configs.zip');
        closeClientModal();
        await loadCarbonData();
        render();
        showToast('Создано клиентов: ' + names.length);
      } else {
        const file = await downloadRequest('/api/create', { name, expires, endpointType: epType, domain });
        saveBlob(file.blob, file.filename || (name + '.conf'));
        closeClientModal();
        await loadCarbonData();
        render();
        showToast('Клиент создан: ' + name);
      }
    } catch (e) { showToast(e.message || 'Ошибка создания клиента'); }
    return;
  }
  const btn = event.target.closest('[data-api-action]');
  if (!btn) return;
  event.preventDefault();
  event.stopImmediatePropagation();
  const action = btn.dataset.apiAction;
  const finishBusy = typeof carbonBusyStart === 'function' ? carbonBusyStart(btn) : () => {};
  try {
    if (action === 'refresh') {
      btn.disabled = true;
      await loadCarbonData();
      if (typeof state !== 'undefined') await reloadTabData(state.tab);
      render();
      showToast('Данные обновлены');
    } else if (action === 'delete-client') {
      if (!confirm(`Удалить клиента ${btn.dataset.name}?`)) return;
      await api('/api/delete/' + encodeURIComponent(btn.dataset.name), { method: 'DELETE' });
      await loadCarbonData();
      render();
      showToast('Клиент удалён');
    } else if (action === 'install-module') {
      const module = btn.dataset.module;
      if (module === 'adguard') { await carbonAdguardInstall(); return; }
      if (!confirm(`Установить ${module}?`)) return;
      const body = { module };
      if (module === 'mtproto') body.kind = 'telemt';
      const d = await api('/api/install/module', { method: 'POST', body });
      if (typeof carbonWatchInstall === 'function') await carbonWatchInstall(d && d.logFile, 'Установка ' + module);
      else showToast('Установка запущена: ' + module);
    } else if (action === 'uninstall-module') {
      const module = btn.dataset.module;
      const check = prompt(`Удалить ${module}? Введите DELETE`);
      if (check !== 'DELETE') return;
      await api('/api/modules/uninstall', { method: 'POST', body: { module } });
      await loadCarbonData();
      render();
      showToast('Модуль удалён');
    } else if (action === 'restart-service') {
      await api('/api/services/restart', { method: 'POST', body: { name: btn.dataset.name } });
      showToast('Служба перезапущена: ' + btn.dataset.name);
    } else if (action === 'geoip-enable') {
      const box = document.getElementById('carbonGeoIfaces');
      const ifaces = box ? [...box.querySelectorAll('input[type=checkbox]:checked')].map(x => x.value) : [];
      const schedule = document.getElementById('carbonGeoSchedule')?.value || 'weekly';
      const listMode = document.getElementById('carbonGeoListMode')?.value || 'antifilter';
      const customUrl = document.getElementById('carbonGeoCustomUrl')?.value.trim() || '';
      const ports = document.getElementById('carbonGeoPorts')?.value.trim() || '';
      await api('/api/tools/rudrop', { method: 'POST', body: { ifaces, schedule, enable: true, listMode, customUrl, ports } });
      showToast('GeoIP-блокировка включена');
    } else if (action === 'geoip-disable') {
      await api('/api/tools/rudrop', { method: 'POST', body: { enable: false } });
      showToast('GeoIP-блокировка отключена');
    } else if (action === 'backup-run') {
      await api('/api/backup/run', { method: 'POST' });
      showToast('Бэкап создаётся');
    } else if (action === 'module-logs') {
      const st = await api('/api/install/state').catch(() => null);
      let text = 'Журнал установки пока пуст.';
      if (st && st.logFile) {
        try {
          text = await api('/api/install/log?file=' + encodeURIComponent(st.logFile));
        } catch (e) {
          text = e.message || 'Не удалось прочитать журнал';
        }
      }
      showCarbonLog('Журнал установки', typeof text === 'string' ? text : JSON.stringify(text, null, 2));
    } else if (action === 'cascade-teardown') {
      if (prompt('Удалить каскад? Введите DELETE') !== 'DELETE') return;
      await api('/api/cascade/teardown', { method: 'POST' });
      await loadCarbonData(); render(); showToast('Каскад удалён');
    } else if (action === 'obf-apply') {
      await api('/api/obf/profiles/' + encodeURIComponent(btn.dataset.profile) + '/apply', { method: 'POST' });
      await loadCarbonData(); render(); showToast('Профиль применён');
    } else if (action === 'proxy-restart') {
      await api('/api/proxy/restart', { method: 'POST' });
      showToast('Прокси перезапущен');
    } else if (action === 'proxy-user-delete') {
      if (!confirm('Удалить пользователя ' + btn.dataset.name + '?')) return;
      await api('/api/proxy/users/' + encodeURIComponent(btn.dataset.name), { method: 'DELETE' });
      await loadCarbonData(); render(); showToast('Пользователь удалён');
    } else if (action === 'rustdesk-install') {
      await api('/api/rustdesk/install', { method: 'POST' });
      showToast('Установка RustDesk запущена');
    } else if (action === 'rustdesk-uninstall') {
      if (prompt('Удалить RustDesk? Введите DELETE') !== 'DELETE') return;
      await api('/api/rustdesk/uninstall', { method: 'POST' });
      showToast('Удаление RustDesk запущено');
    } else if (action === 'diag-ping') {
      const data = await api('/api/diag/ping', { method: 'POST', body: { host: document.getElementById('carbonPingHost').value, count: 4 } });
      document.getElementById('carbonPingOut').textContent = JSON.stringify(data, null, 2);
    } else if (action === 'diag-trace') {
      const data = await api('/api/diag/traceroute', { method: 'POST', body: { host: document.getElementById('carbonTraceHost').value } });
      document.getElementById('carbonTraceOut').textContent = JSON.stringify(data, null, 2);
    } else if (action === 'diag-log') {
      const file = document.getElementById('carbonLogFile')?.value || '/var/log/warp_install.log';
      const data = await api('/api/diag/log?file=' + encodeURIComponent(file));
      document.getElementById('carbonLogOut').textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
    } else if (action === 'user-delete') {
      if (!confirm('Удалить пользователя ' + btn.dataset.name + '?')) return;
      await api('/api/users/' + encodeURIComponent(btn.dataset.name), { method: 'DELETE' });
      await loadCarbonData(); render(); showToast('Пользователь удалён');
    }
  } catch (e) {
    showToast(e.message || 'Ошибка');
  } finally {
    btn.disabled = false;
    finishBusy();
  }
}, true);

let carbonFastTimer = null;
let carbonStatsTimer = null;
let carbonFastBusy = false;
let carbonStatsBusy = false;
let carbonDistTick = 0;
let carbonLastStatsAt = 0;

function setLiveText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
}

function updateDashboardClients() {
  const clients = carbon.clients || [];
  const online = clients.filter(clientStatus).length;
  const rx = clients.reduce((a, c) => a + (Number(c.rx) || 0), 0);
  const tx = clients.reduce((a, c) => a + (Number(c.tx) || 0), 0);
  setLiveText('liveTx', fmtBytes(tx));
  setLiveText('liveRx', fmtBytes(rx));
  setLiveText('liveClients', String(clients.length));
  setLiveText('liveOnline', String(online));
  const tbody = document.querySelector('#view #clientsTable tbody');
  if (tbody) tbody.innerHTML = realClientRows();
  if (typeof filterClientRows === 'function') filterClientRows();
}

function updateDashboardSystem() {
  const system = carbon.sys || {};
  setLiveText('liveUptime', system.uptime || '—');
  setLiveText('liveCpu', (system.cpu || '—') + '%');
  setLiveText('liveRam', (system.ram || '—') + '%');
  setLiveText('liveUpdated', 'обновлено ' + panelTimeText());
  const hRx = (carbon.history && carbon.history.rx) || [];
  const hTx = (carbon.history && carbon.history.tx) || [];
  const lastRx = hRx.length ? hRx[hRx.length - 1] : 0;
  const lastTx = hTx.length ? hTx[hTx.length - 1] : 0;
  setLiveText('liveSpeed', '↓ ' + fmtBytes(lastRx) + '/s · ↑ ' + fmtBytes(lastTx) + '/s');
  const chart = document.getElementById('liveChartCard');
  if (chart && !chart.matches(':hover')) chart.outerHTML = realTrafficChart();
}

function updateDashboardDonut() {
  const donut = document.getElementById('liveDistributionCard');
  if (donut && !donut.matches(':hover')) donut.outerHTML = realTrafficDistribution();
}

async function refreshDashboardFast() {
  if (document.hidden || carbonFastBusy) return;
  if (!document.getElementById('liveTx')) return;
  if (typeof carbon === 'undefined' || !carbon.loaded) return;
  carbonFastBusy = true;
  try {
    // CPU/RAM/uptime и скорость — быстрый опрос каждые 2.5 с.
    // Диаграмму распределения обновляем реже, чтобы не грузить сервер.
    carbonDistTick++;
    const wantDist = carbonDistTick % 2 === 0;
    const [sys, hist, dist] = await Promise.all([
      api('/api/sysinfo').catch(() => null),
      api('/api/history?range=' + encodeURIComponent(carbon.chartRange) + '&view=global').catch(() => null),
      wantDist ? api('/api/traffic/distribution').catch(() => null) : Promise.resolve(null)
    ]);
    if (sys && !sys.error) carbon.sys = sys;
    if (hist && !hist.error) carbon.history = hist;
    if (dist && !dist.error) carbon.distribution = dist;
    updateDashboardSystem();
    if (dist && !dist.error) updateDashboardDonut();
  } catch (e) {
    /* тихо ждём следующего тика */
  } finally {
    carbonFastBusy = false;
  }
}

async function refreshDashboardStats() {
  if (document.hidden || carbonStatsBusy) return;
  if (!document.getElementById('liveTx') && !document.getElementById('clientsTable')) return;
  if (typeof carbon === 'undefined' || !carbon.loaded) return;
  carbonStatsBusy = true;
  try {
    // manage stats на медленных VPS идёт 2-4 с — отдельный редкий опрос.
    const stats = await api('/api/stats').catch(() => null);
    if (Array.isArray(stats)) {
      carbon.clients = mergeClientData(carbon.clients, stats);
      carbonLastStatsAt = Date.now();
      updateDashboardClients();
      applyShellData();
    }
  } catch (e) {
    /* тихо ждём следующего тика */
  } finally {
    carbonStatsBusy = false;
  }
}

function startDashboardLive() {
  if (!carbonFastTimer) {
    carbonFastTimer = setInterval(refreshDashboardFast, 2500);
    carbonStatsTimer = setInterval(refreshDashboardStats, 8000);
  }
  // Первый тик сразу, чтобы после входа/переключения вкладки виджет не ждал.
  bindDashboardLiveVisibility();
  refreshDashboardFast();
  refreshDashboardStats();
}

let dashboardLiveVisibilityBound = false;
function bindDashboardLiveVisibility() {
  if (dashboardLiveVisibilityBound) return;
  dashboardLiveVisibilityBound = true;
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !document.getElementById('liveTx')) return;
    refreshDashboardFast();
    refreshDashboardStats();
  });
}

function renderCarbonLoading() {
  const view = document.getElementById('view');
  if (view) view.innerHTML = '<div class="carbon-loading">Загрузка данных…</div>';
}

async function initCarbon() {
  bindRealData();
  bindGlobalSearch();
  bindMobileMenu();
  renderCarbonLoading();
  try {
    const sec = await api('/api/security/status');
    if (sec && sec.user) {
      carbon.user = sec.user;
      carbon.role = sec.role || carbon.role;
    }
  } catch (e) {
    if (String(e.message).includes('Unauthorized') || String(e.message).includes('401')) {
      showCarbonLogin();
      return;
    }
  }
  try {
    await loadCarbonData();
    document.getElementById('carbonLogin')?.remove();
    render();
  } catch (e) {
    render();
    showToast(e.message || 'Ошибка загрузки');
  }
  startDashboardLive();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => { initCarbon(); });
} else {
  initCarbon();
}
