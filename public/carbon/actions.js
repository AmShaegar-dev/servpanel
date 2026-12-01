'use strict';

/* Carbon actions: real API operations without the legacy panel. */

function carbonSleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function carbonRefresh(message) {
  try {
    const clients = await api('/api/clients');
    if (Array.isArray(clients)) carbon.clients = mergeClientData(carbon.clients, clients);
  } catch (e) { /* обновим из /api/stats ниже */ }
  await loadCarbonData();
  if (typeof reloadTabData === 'function' && typeof state !== 'undefined') {
    await reloadTabData(state.tab);
  }
  render();
  if (message) showToast(message);
}

function showCarbonForm(opts) {
  const modal = document.createElement('div');
  modal.className = 'modal';
  const fields = opts.fields || [];
  const fieldHtml = fields.map(f => {
    const name = escHtml(f.name);
    const value = f.value == null ? '' : String(f.value);
    const show = f.showWhen ? ` data-show-when-field="${escHtml(f.showWhen.field)}" data-show-when-value="${escHtml(f.showWhen.value)}"` : '';
    if (f.type === 'checkbox') {
      return `<label class="switch" style="margin:6px 0"${show}><input type="checkbox" data-field="${name}" ${f.value ? 'checked' : ''}> ${escHtml(f.label)}</label>`;
    }
    if (f.type === 'select') {
      const options = (f.options || []).map(o => {
        const val = typeof o === 'string' ? o : o.value;
        const label = typeof o === 'string' ? o : o.label;
        return `<option value="${escHtml(val)}" ${String(val) === value ? 'selected' : ''}>${escHtml(label)}</option>`;
      }).join('');
      return `<label class="field"${show}><span>${escHtml(f.label)}</span><select data-field="${name}">${options}</select></label>`;
    }
    if (f.type === 'checkboxes') {
      const selected = new Set((Array.isArray(f.value) ? f.value : []).map(String));
      const opts = (f.options || []).map(o => {
        const val = typeof o === 'string' ? o : o.value;
        const label = typeof o === 'string' ? o : o.label;
        return `<label class="switch"><input type="checkbox" data-field="${name}" value="${escHtml(val)}" ${selected.has(String(val)) ? 'checked' : ''}> ${escHtml(label)}</label>`;
      }).join('');
      return `<div class="field check-field"${show}><span>${escHtml(f.label)}</span><div class="switch-grid">${opts || '<span class="muted">Нет других клиентов</span>'}</div></div>`;
    }
    if (f.type === 'textarea') {
      return `<label class="field"${show}><span>${escHtml(f.label)}</span><textarea name="carbon-${name}" data-field="${name}" rows="${f.rows || 8}" spellcheck="false" autocomplete="off" placeholder="${escHtml(f.placeholder || '')}">${escHtml(value)}</textarea></label>`;
    }
    if (f.type === 'file') {
      return `<label class="field file-field"${show}><span>${escHtml(f.label)}</span><input type="file" data-field="${name}" accept="${escHtml(f.accept || '')}" onchange="carbonFilePicked(this)"><div class="file-picked">Файл не выбран</div></label>`;
    }
    return `<label class="field"${show}><span>${escHtml(f.label)}</span><input type="${escHtml(f.type || 'text')}" name="carbon-${name}" data-field="${name}" value="${escHtml(value)}" autocomplete="${f.type === 'password' ? 'new-password' : 'off'}" placeholder="${escHtml(f.placeholder || '')}" ${f.min != null ? `min="${escHtml(f.min)}"` : ''} ${f.max != null ? `max="${escHtml(f.max)}"` : ''} ${f.step != null ? `step="${escHtml(f.step)}"` : ''}></label>`;
  }).join('');
  modal.innerHTML = `<div class="modal-card modal-wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><div class="modal-title">${escHtml(opts.title || 'Действие')}</div><div class="modal-sub">${escHtml(opts.sub || '')}</div></div><button class="icon-btn" data-form-close aria-label="Закрыть">✕</button></div>
    <div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(220px,1fr))">${fieldHtml}</div>
    <div data-form-error style="color:var(--bad);font-size:12px;margin-top:10px;display:none"></div>
    <div class="modal-actions"><button class="btn" data-form-close>Отмена</button><button class="btn ${opts.danger ? 'btn-danger' : 'btn-primary'}" data-form-submit>${escHtml(opts.submitText || 'Сохранить')}</button></div>
  </div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  modal.querySelectorAll('[data-show-when-field]').forEach(el => {
    const ctrl = modal.querySelector(`[data-field="${el.dataset.showWhenField}"]`);
    if (!ctrl) return;
    const apply = () => { el.style.display = ctrl.value === el.dataset.showWhenValue ? '' : 'none'; };
    ctrl.addEventListener('change', apply);
    apply();
  });
  const close = () => modal.remove();
  modal.querySelectorAll('[data-form-close]').forEach(b => b.addEventListener('click', close));
  const err = modal.querySelector('[data-form-error]');
  const submit = modal.querySelector('[data-form-submit]');
  submit.addEventListener('click', async () => {
    err.style.display = 'none';
    submit.disabled = true;
    const finishBusy = carbonBusyStart(submit);
    const values = {};
    let chosenFile = null;
    try {
      for (const f of fields) {
        const el = modal.querySelector(`[data-field="${f.name}"]`);
        if (!el) continue;
        if (f.type === 'checkbox') values[f.name] = el.checked;
        else if (f.type === 'checkboxes') values[f.name] = [...modal.querySelectorAll(`[data-field="${f.name}"]`)].filter(x => x.checked).map(x => x.value);
        else if (f.type === 'file') values[f.name] = el.files && el.files[0] ? el.files[0] : null;
        else values[f.name] = el.value;
      }
      chosenFile = fields.filter(f => f.type === 'file').map(f => values[f.name]).find(Boolean) || null;
      if (chosenFile) {
        carbonUploadPanel(chosenFile.name);
        carbonUploadState(5, 'Файл выбран · обработка…');
      }
      await opts.onSubmit(values, (msg) => { err.textContent = msg; err.style.display = 'block'; });
      if (chosenFile) carbonUploadDone('Готово');
      close();
    } catch (e) {
      if (chosenFile) carbonUploadFail(e.message || 'Ошибка загрузки');
      err.textContent = e.message || 'Ошибка';
      err.style.display = 'block';
    } finally {
      submit.disabled = false;
      finishBusy();
    }
  });
  return modal;
}

function showCarbonTextModal(title, text) {
  let modal = document.getElementById('carbonTextModal');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonTextModal';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title"></div><div class="modal-sub"></div></div><button class="icon-btn" data-text-close aria-label="Закрыть">✕</button></div><pre class="code" style="margin:0;max-height:60vh;overflow:auto;padding:12px;white-space:pre-wrap"></pre></div>`;
    document.body.appendChild(modal);
    modal.querySelector('[data-text-close]').addEventListener('click', () => { modal.remove(); });
  }
  modal.querySelector('.modal-title').textContent = title || '';
  modal.querySelector('.modal-sub').textContent = '';
  modal.querySelector('pre').textContent = text || 'Пусто';
  modal.hidden = false;
}

// ---- Чек-лист сборки каскада (как в старой панели) --------------------
const CARBON_CASCADE_CHECKLIST = [
  { id: 'ssh', title: 'SSH до второй стороны', phase: 'SSH', match: s => s.title === 'SSH' && /Вторая сторона доступна/.test(s.text) },
  { id: 'eu-install', title: 'AmneziaWG на EU', phase: 'EU', match: s => s.title === 'EU' && /AmneziaWG готов/.test(s.text) },
  { id: 'eu-obf', title: 'Обфускация EU', phase: 'EU', optional: true, match: s => s.title === 'EU' && /Обфускация применена/.test(s.text) },
  { id: 'ru-host', title: 'Клиент ru_host', phase: 'EU', match: s => /Конфиг ru_host получен/.test(s.text) },
  { id: 'ru-install', title: 'AmneziaWG на RU', phase: 'RU', match: s => s.title === 'RU' && /AmneziaWG готов/.test(s.text) },
  { id: 'ru-obf', title: 'Обфускация RU', phase: 'RU', optional: true, match: s => s.title === 'RU' && /Обфускация применена/.test(s.text) },
  { id: 'awg1', title: 'awg1.conf', phase: 'RU', match: s => /awg1\.conf/i.test(s.text) },
  { id: 'tunnel', title: 'Туннель awg1', phase: 'RU', match: s => /Туннель awg1 поднят/i.test(s.text) },
  { id: 'routing', title: 'Маршруты и ipset', phase: 'RU', match: s => /Маршруты и фильтрация применены/i.test(s.text) },
  { id: 'verify', title: 'Рукопожатие', phase: 'Проверка', match: s => s.title === 'Проверка' && /сек\. назад|нет рукопожатия/i.test(s.text) },
  { id: 'traffic', title: 'Трафик', phase: 'Трафик', match: s => s.title === 'Трафик' }
];

function carbonCascadePhaseText(steps, item) {
  const titles = String(item.phase || '').split('|').filter(Boolean);
  for (let i = steps.length - 1; i >= 0; i--) {
    const s = steps[i];
    if (!titles.length || titles.includes(s.title)) return String(s.text || '');
  }
  return '';
}

function carbonCascadeChecklistHtml(job) {
  const steps = (job && job.steps) || [];
  const obfOn = !(job && job.obf === false);
  const found = new Map();
  for (const item of CARBON_CASCADE_CHECKLIST) {
    const s = steps.find(x => item.match(x));
    if (s) found.set(item.id, s);
  }
  let current = -1;
  for (let i = 0; i < CARBON_CASCADE_CHECKLIST.length; i++) {
    const item = CARBON_CASCADE_CHECKLIST[i];
    if (found.has(item.id)) continue;
    if (item.optional && !obfOn) continue;
    if (item.optional && job && job.done && !job.error) continue;
    current = i;
    break;
  }
  return CARBON_CASCADE_CHECKLIST.map((item, i) => {
    const s = found.get(item.id);
    let cls = 'checklist-muted', ico = '○', desc = '';
    if (s) {
      cls = 'checklist-ok'; ico = '✓';
      desc = '';
    } else if (item.optional && !obfOn) {
      cls = 'checklist-muted'; ico = '—'; desc = 'не требуется';
    } else if (item.optional && job && job.done && !job.error) {
      cls = 'checklist-muted'; ico = '—'; desc = 'не выполнялась';
    } else if (i === current) {
      if (job && job.error && !job.running) { cls = 'checklist-err'; ico = '✗'; desc = job.error; }
      else if (job && job.running) {
        cls = 'checklist-run'; ico = '◌';
        const live = carbonCascadePhaseText(steps, item);
        desc = (live ? live.slice(-220) + ' · ' : '') + 'выполняется…';
      }
    }
    return `<div class="checklist-item"><span class="checklist-ico ${cls}">${ico}</span><div><b class="${cls}">${escHtml(item.title)}</b>${desc ? `<div class="checklist-desc">${escHtml(desc)}</div>` : ''}</div></div>`;
  }).join('');
}

function carbonProgressLogText(job) {
  const steps = (job && job.steps) || [];
  return steps.map(s => {
    let t = '';
    if (s.at) {
      try { t = new Date(s.at).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + ' '; } catch (e) {}
    }
    return t + '[' + s.title + '] ' + (s.text || '');
  }).join('\n');
}

function carbonProgressModal(title, sub) {
  let modal = document.getElementById('carbonProgressModal');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonProgressModal';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide progress-modal"><div class="modal-head"><div><div class="modal-title"></div><div class="modal-sub"></div></div><button class="icon-btn" data-progress-close aria-label="Закрыть">✕</button></div><div class="progress-split"><div class="progress-log"><div class="progress-col-title">Журнал выполнения</div><pre class="code"></pre></div><div class="progress-side"><div class="progress-col-title">Чек-лист <span class="tag" data-progress-badge>ожидание</span></div><div class="checklist" data-progress-checklist></div></div></div></div>`;
    document.body.appendChild(modal);
    modal.querySelector('[data-progress-close]').addEventListener('click', () => { modal.hidden = true; });
  }
  modal.hidden = false;
  modal.querySelector('.modal-title').textContent = title || 'Прогресс';
  modal.querySelector('.modal-sub').textContent = sub || '';
  return modal;
}

function carbonProgressFill(job) {
  const modal = document.getElementById('carbonProgressModal');
  if (!modal) return;
  const pre = modal.querySelector('pre');
  const text = carbonProgressLogText(job) || (job && job.error ? job.error : 'Ожидание шагов…');
  const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
  if (pre.textContent !== text) {
    pre.textContent = text;
    if (atBottom) pre.scrollTop = pre.scrollHeight;
  }
  modal.querySelector('[data-progress-checklist]').innerHTML = carbonCascadeChecklistHtml(job);
  const badge = modal.querySelector('[data-progress-badge]');
  if (badge) {
    if (job && job.error) { badge.className = 'tag bad'; badge.textContent = 'ошибка'; }
    else if (job && job.running) { badge.className = 'tag warn'; badge.textContent = 'идёт'; }
    else if (job && job.done) { badge.className = 'tag good'; badge.textContent = 'готово'; }
    else { badge.className = 'tag muted'; badge.textContent = 'ожидание'; }
  }
}

function carbonProgressStatus(text) {
  const modal = document.getElementById('carbonProgressModal');
  if (!modal) return;
  const pre = modal.querySelector('pre');
  pre.textContent = text;
}

let carbonCascadeTimer = null;
async function carbonWatchCascadeJob(openModal) {
  if (openModal) carbonProgressModal('Сборка каскада', 'Журнал и чек-лист обновляются автоматически');
  const tick = async () => {
    let job = null;
    try { job = await api('/api/cascade/ssh-progress'); }
    catch (e) { carbonProgressStatus('Панель перезагружается, ждём…'); return; }
    carbonProgressFill(job);
    if (job && job.running === false && job.done) {
      if (carbonCascadeTimer) { clearInterval(carbonCascadeTimer); carbonCascadeTimer = null; }
      if (job.error) showToast('Каскад не собрался: ' + job.error);
      else {
        showToast('Каскад настроен');
        try { await carbonRefresh('Каскад настроен'); } catch (e) {}
      }
    }
  };
  if (!carbonCascadeTimer) carbonCascadeTimer = setInterval(tick, 2500);
  await tick();
}

async function carbonCascadeProgress() {
  let job = null;
  try { job = await api('/api/cascade/ssh-progress'); } catch (e) {}
  carbonProgressModal('Сборка каскада', 'Журнал и чек-лист обновляются автоматически');
  if (job) carbonProgressFill(job);
  else carbonProgressStatus('Не удалось получить состояние сборки');
  if (job && job.running) carbonWatchCascadeJob(false);
}

// ---- Прогресс установки модулей: журнал + чек-лист --------------------
let carbonInstallProgressTimer = null;
function carbonInstallModal(title) {
  let modal = document.getElementById('carbonInstallProgress');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonInstallProgress';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide progress-modal"><div class="modal-head"><div><div class="modal-title"></div><div class="modal-sub">Журнал и чек-лист обновляются автоматически</div></div><button class="icon-btn" data-install-close aria-label="Закрыть">✕</button></div><div class="progress-split"><div class="progress-log"><div class="progress-col-title">Журнал установки</div><pre class="code"></pre></div><div class="progress-side"><div class="progress-col-title">Чек-лист <span class="tag" data-install-badge>ожидание</span></div><div class="checklist" data-install-checklist></div><div class="install-progress"><div><span data-install-bar></span></div><b data-install-pct>0%</b></div></div></div></div>`;
    document.body.appendChild(modal);
    modal.querySelector('[data-install-close]').addEventListener('click', () => { modal.hidden = true; });
  }
  modal.hidden = false;
  modal.querySelector('.modal-title').textContent = title || 'Установка';
  return modal;
}

function carbonInstallRender(data) {
  const modal = document.getElementById('carbonInstallProgress');
  if (!modal) return;
  const d = data || {};
  const pre = modal.querySelector('pre');
  const text = String(d.text || 'Ожидание старта установки…');
  const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
  if (pre.textContent !== text) {
    pre.textContent = text;
    if (atBottom) pre.scrollTop = pre.scrollHeight;
  }
  const steps = Array.isArray(d.steps) ? d.steps : [];
  modal.querySelector('[data-install-checklist]').innerHTML = steps.map(s => {
    const done = !!s.done;
    return `<div class="checklist-item"><span class="checklist-ico ${done ? 'checklist-ok' : 'checklist-muted'}">${done ? '✓' : '○'}</span><div><b class="${done ? 'checklist-ok' : 'checklist-muted'}">${escHtml(s.title || s.key || '')}</b>${done ? '' : '<div class="checklist-desc">ожидает</div>'}</div></div>`;
  }).join('') || '<div class="checklist-item checklist-muted"><span class="checklist-ico">○</span><div>Шаги появятся после старта</div></div>';
  const badge = modal.querySelector('[data-install-badge]');
  const status = String(d.status || 'running');
  badge.className = 'tag ' + (status === 'error' ? 'bad' : status === 'done' ? 'good' : 'warn');
  badge.textContent = status === 'done' ? 'готово' : status === 'error' ? 'ошибка' : status === 'waiting' ? 'ожидание' : 'идёт';
  const pct = Math.max(0, Math.min(100, Number(d.progress) || 0));
  modal.querySelector('[data-install-bar]').style.width = pct + '%';
  modal.querySelector('[data-install-pct]').textContent = pct + '%';
}

async function carbonWatchInstall(logFile, title) {
  let file = String(logFile || '');
  if (!file) {
    try { const st = await api('/api/install/state'); file = String((st && st.logFile) || ''); } catch (e) { /* ignore */ }
  }
  const label = title || 'Установка';
  if (!file) {
    showCarbonTextModal(label, 'Установка запущена, но файл журнала ещё не создан. Откройте «Логи» позже.');
    return;
  }
  carbonInstallModal(label);
  if (carbonInstallProgressTimer) clearInterval(carbonInstallProgressTimer);
  const tick = async () => {
    let d = null;
    try { d = await api('/api/install/progress?file=' + encodeURIComponent(file)); }
    catch (e) {
      carbonInstallRender({ text: 'Панель перезагружается, ждём…', steps: [], status: 'running', progress: 0 });
      return;
    }
    carbonInstallRender(d);
    if (d && (d.status === 'done' || d.status === 'error')) {
      clearInterval(carbonInstallProgressTimer);
      carbonInstallProgressTimer = null;
      showToast(d.status === 'done' ? label + ' завершена' : label + ': ошибка, смотрите журнал');
      try { await carbonRefresh(); } catch (e) { /* ignore */ }
    }
  };
  carbonInstallProgressTimer = setInterval(tick, 2000);
  await tick();
}

function fileToBase64(file) {
  return fileToBase64Tracked(file);
}

// ---- Индикация загрузки файлов ---------------------------------------
let carbonUploadHideTimer = null;
function carbonUploadPanel(name) {
  let el = document.getElementById('carbonUploadPanel');
  if (!el) {
    el = document.createElement('div');
    el.id = 'carbonUploadPanel';
    el.className = 'upload-panel';
    el.innerHTML = `<div class="upload-head"><span class="upload-name"></span><span class="upload-pct"></span></div><div class="upload-bar"><span></span></div><div class="upload-status"></div>`;
    document.body.appendChild(el);
  }
  clearTimeout(carbonUploadHideTimer);
  el.hidden = false;
  el.classList.remove('is-ok', 'is-err');
  el.querySelector('.upload-name').textContent = name || 'Файл';
  el.querySelector('.upload-pct').textContent = '';
  el.querySelector('.upload-bar span').style.width = '0%';
  el.querySelector('.upload-status').textContent = 'Подготовка…';
  return el;
}

function carbonUploadState(pct, text, tone) {
  const el = document.getElementById('carbonUploadPanel');
  if (!el) return;
  const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  el.hidden = false;
  el.classList.toggle('is-ok', tone === 'ok');
  el.classList.toggle('is-err', tone === 'err');
  el.querySelector('.upload-bar span').style.width = p + '%';
  el.querySelector('.upload-pct').textContent = p + '%';
  if (text) el.querySelector('.upload-status').textContent = text;
}

function carbonUploadDone(text) {
  carbonUploadState(100, text || 'Готово', 'ok');
  carbonUploadHideTimer = setTimeout(() => {
    const el = document.getElementById('carbonUploadPanel');
    if (el) el.hidden = true;
  }, 3200);
}

function carbonUploadFail(text) {
  carbonUploadState(100, text || 'Ошибка загрузки', 'err');
  carbonUploadHideTimer = setTimeout(() => {
    const el = document.getElementById('carbonUploadPanel');
    if (el) el.hidden = true;
  }, 6000);
}

function fileToBase64Tracked(file, onPct) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onprogress = e => {
      if (e.lengthComputable && onPct) onPct(Math.round((e.loaded / e.total) * 100));
    };
    reader.onerror = () => reject(new Error('Не удалось прочитать файл'));
    reader.onload = () => {
      const s = String(reader.result || '');
      resolve(s.split(',')[1] || '');
    };
    reader.readAsDataURL(file);
  });
}

// JSON-запрос с реальным прогрессом отправки (fetch не умеет progress).
function apiUploadTracked(path, body, onPct) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', path, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.upload.onprogress = e => {
      if (e.lengthComputable && onPct) onPct(Math.round((e.loaded / e.total) * 100));
    };
    xhr.onerror = () => reject(new Error('Сетевая ошибка при загрузке файла'));
    xhr.ontimeout = () => reject(new Error('Истекло время загрузки файла'));
    xhr.onload = () => {
      const type = xhr.getResponseHeader('content-type') || '';
      let data = xhr.responseText || '';
      if (type.includes('application/json')) {
        try { data = JSON.parse(data); } catch (e) { data = {}; }
      }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(data);
      if (xhr.status === 401 && typeof showCarbonLogin === 'function') showCarbonLogin();
      const raw = (data && data.error) || (typeof data === 'string' ? data : 'Ошибка загрузки');
      reject(new Error(String(raw).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 240) || 'Ошибка загрузки'));
    };
    xhr.send(JSON.stringify(body || {}));
  });
}

// Показывает имя и размер выбранного файла сразу после выбора.
function carbonFilePicked(input) {
  const f = input && input.files && input.files[0];
  const byId = input && input.id ? document.getElementById(input.id + 'Name') : null;
  const label = byId || (input && input.closest('.field') ? input.closest('.field').querySelector('.file-picked') : null);
  if (label) {
    label.textContent = f ? f.name + ' · ' + fmtBytes(f.size) : 'Файл не выбран';
    label.classList.toggle('has-file', !!f);
  }
  if (f) showToast('Выбран файл: ' + f.name + ' (' + fmtBytes(f.size) + ')');
}

function carbonUpdateModal() {
  let modal = document.getElementById('carbonUpdateProgress');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'carbonUpdateProgress';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title">Обновление панели</div><div class="modal-sub" data-upd-msg>Запуск обновления…</div></div></div>
      <div class="progress" style="margin:4px 0 12px"><span data-upd-bar style="width:0%"></span></div>
      <div class="list"><div class="list-row"><b>Шаг</b><span class="mono" data-upd-step>—</span></div><div class="list-row"><b>Статус</b><span class="tag" data-upd-state>ожидание</span></div></div>
      <pre class="code" data-upd-log style="margin:12px 0 0;max-height:45vh;overflow:auto;padding:10px;white-space:pre-wrap">Журнал пуст</pre>
      <div data-upd-error style="display:none;margin-top:10px;color:var(--bad);font-size:12px"></div>
      <div class="modal-actions"><button class="btn" data-upd-close disabled>Закрыть</button></div></div>`;
    document.body.appendChild(modal);
    modal.hidden = false;
    modal.querySelector('[data-upd-close]').addEventListener('click', () => modal.remove());
  }
  return modal;
}

function renderUpdateProgress(d) {
  const modal = carbonUpdateModal();
  if (!modal) return;
  const running = !!d.running;
  const ok = !!d.ok;
  const progress = running ? (Number(d.progress) || 0) : (ok ? 100 : (Number(d.progress) || 0));
  const msg = modal.querySelector('[data-upd-msg]');
  const bar = modal.querySelector('[data-upd-bar]');
  const step = modal.querySelector('[data-upd-step]');
  const state = modal.querySelector('[data-upd-state]');
  const log = modal.querySelector('[data-upd-log]');
  const err = modal.querySelector('[data-upd-error]');
  const close = modal.querySelector('[data-upd-close]');
  if (msg) msg.textContent = d.message || (running ? 'Обновление выполняется…' : ok ? 'Готово' : 'Ожидание');
  if (bar) bar.style.width = Math.max(0, Math.min(100, progress)) + '%';
  if (step) step.textContent = d.step || '—';
  if (state) {
    state.textContent = running ? 'выполняется' : ok ? 'готово' : (d.error ? 'ошибка' : 'ожидание');
    state.className = 'tag ' + (running ? 'warn' : ok ? 'good' : d.error ? 'bad' : 'muted');
  }
  if (log) log.textContent = (Array.isArray(d.log) && d.log.length ? d.log.slice(-60).join('\n') : (d.logTail || 'Журнал пуст'));
  if (err) {
    err.textContent = d.error || '';
    err.style.display = d.error ? 'block' : 'none';
  }
  if (close) close.disabled = running;
}

async function pollUpdate() {
  renderUpdateProgress({ running: true, progress: 0, message: 'Запуск обновления…', step: 'подготовка', log: [] });
  let error = '';
  for (let i = 0; i < 600; i++) {
    await carbonSleep(1000);
    try {
      const d = await api('/api/update/status');
      renderUpdateProgress(d);
      if (!d.running) {
        if (d.ok) {
          showToast('Панель обновлена, перезагрузка…');
          await carbonSleep(2000);
          location.reload();
          return;
        }
        error = d.error || d.message || 'Обновление завершилось с ошибкой';
        break;
      }
    } catch (e) {
      const modal = carbonUpdateModal();
      const msg = modal && modal.querySelector('[data-upd-msg]');
      const state = modal && modal.querySelector('[data-upd-state]');
      if (msg) msg.textContent = 'Панель перезапускается, ждём ответа…';
      if (state) { state.textContent = 'перезапуск'; state.className = 'tag warn'; }
    }
  }
  showToast(error || 'Не дождались завершения обновления');
}

async function carbonUpdateCheck() {
  const d = await api('/api/update/check-git');
  let text = '';
  if (d.mode === 'release') {
    if (d.upToDate) {
      text = 'Установлена последняя версия: ' + (d.current || '—') + '.\nИсточник: GitHub Releases.';
    } else {
      text = 'Доступно обновление из GitHub Releases.\n' +
        'Установлено: ' + (d.current || '—') + '\n' +
        'Последний релиз: ' + (d.latest || '—') + '\n' +
        (d.releaseUrl ? 'Релиз: ' + d.releaseUrl : '');
    }
  } else if (d.upToDate) text = 'Установлена последняя версия из GitHub.\nКоммит: ' + (d.commit || d.current || '—');
  else if (d.dirty && d.dirty.length) text = 'Доступно обновление (' + d.behind + ' коммит(ов)), но есть локальные изменения.\nМожно выполнить «Сбросить и обновить».';
  else text = 'Доступно обновление: ' + d.behind + ' коммит(ов).\nПоследний: ' + (d.commit || '—');
  showCarbonTextModal('Проверка GitHub', text);
}

async function carbonUpdateUpload(file) {
  if (!file) throw new Error('Выберите .tar.gz');
  if (file.size > 10 * 1024 * 1024) throw new Error('Файл больше 10 МБ');
  carbonUploadPanel(file.name);
  try {
    const data = await fileToBase64Tracked(file, p => carbonUploadState(Math.round(p * 0.45), 'Чтение файла · ' + p + '%'));
    carbonUploadState(48, 'Отправка архива на сервер…');
    await apiUploadTracked('/api/update/upload', { name: file.name, data },
      p => carbonUploadState(48 + Math.round(p * 0.52), 'Отправка архива · ' + p + '%'));
    carbonUploadDone('Архив загружен, установка запущена');
    pollUpdate();
  } catch (e) {
    carbonUploadFail(e.message || 'Не удалось загрузить архив');
    throw e;
  }
}

async function carbonUpdateFromUrl() {
  showCarbonForm({
    title: 'Обновление по URL',
    sub: 'Ссылка на servpanel-*.tar.gz',
    fields: [{ name: 'url', label: 'URL архива', placeholder: 'https://example.com/servpanel-3.1.0.tar.gz' }],
    submitText: 'Скачать и установить',
    onSubmit: async v => {
      if (!/^https?:\/\//i.test(v.url)) throw new Error('URL должен начинаться с http:// или https://');
      await api('/api/update/url', { method: 'POST', body: { url: v.url.trim() } });
      pollUpdate();
    }
  });
}

async function carbonUpdateCleanup() {
  if (!confirm('Удалить старые pre-update бэкапы и временные каталоги обновлений?\n\nОстанутся два последних бэкапа для отката.')) return;
  const d = await api('/api/update/cleanup', { method: 'POST', body: {} });
  await carbonRefresh('Очищено: ' + (d.removed || 0) + ', свободно ' + fmtBytes(d.free || 0));
  showToast('Очистка завершена: удалено ' + (d.removed || 0));
}

async function carbonUpdateRollback() {
  const backups = (carbon.update && carbon.update.backups) || [];
  if (!backups.length) throw new Error('Резервных копий нет');
  showCarbonForm({
    title: 'Откат панели',
    sub: 'Будет установлен код из выбранной резервной копии',
    fields: [{ name: 'backup', label: 'Резервная копия', type: 'select', options: backups.map(b => ({ value: b.path || b.name, label: b.name })) }],
    submitText: 'Откатить',
    danger: true,
    onSubmit: async v => {
      await api('/api/update/rollback', { method: 'POST', body: { backup: v.backup } });
      pollUpdate();
    }
  });
}

async function carbonSslDeps() {
  if (!confirm('Установить nginx, certbot и python3-certbot-nginx?')) return;
  await api('/api/ssl/install-deps', { method: 'POST' });
  await carbonRefresh('Компоненты установлены');
}

async function carbonSslSite(mode) {
  showCarbonForm({
    title: mode === 'panel' ? 'Привязать домен к панели' : 'Создать сайт',
    sub: mode === 'panel' ? 'Nginx и Let\'s Encrypt для панели' : 'Nginx и Let\'s Encrypt для сайта',
    fields: [
      { name: 'domain', label: 'Домен', placeholder: mode === 'panel' ? 'panel.example.com' : 'site.example.com' },
      { name: 'email', label: 'Email для Let\'s Encrypt', placeholder: 'admin@example.com' },
      ...(mode === 'panel'
        ? [{ name: 'useForVpn', label: 'Использовать домен в новых VPN-конфигах', type: 'checkbox', value: true }]
        : [{ name: 'www', label: 'Добавить www', type: 'checkbox', value: false }])
    ],
    submitText: mode === 'panel' ? 'Привязать и выпустить' : 'Создать сайт',
    onSubmit: async v => {
      const body = { domain: v.domain.trim(), email: v.email.trim(), mode };
      if (mode === 'panel') body.useForVpn = !!v.useForVpn; else body.www = !!v.www;
      const d = await api('/api/ssl/site', { method: 'POST', body });
      await carbonRefresh('Готово: ' + (d.url || v.domain));
    }
  });
}

async function carbonSslTimer() {
  if (!confirm('Включить автопродление сертификатов (certbot.timer)?')) return;
  const r = await api('/api/ssl/certbot', { method: 'POST', body: { action: 'enable' } });
  const t = r && r.timer;
  await carbonRefresh(t && t.active ? 'Автопродление включено' : 'Таймер не запустился');
}

async function carbonSslDryRun() {
  if (!confirm('Проверить продление всех сертификатов без выпуска (certbot renew --dry-run)?')) return;
  const start = await api('/api/ssl/renew', { method: 'POST', body: { dryRun: true } });
  if (start.demo) { showToast('Демо-режим: проверка не выполняется'); return; }
  if (!start.running) { await carbonRefresh('Проверка не запущена'); return; }
  showToast('Проверка продления запущена, ждём…');
  for (let i = 0; i < 120; i++) {
    await carbonSleep(2000);
    const s = await api('/api/ssl/renew/status').catch(() => null);
    if (s && s.job && !s.job.running) {
      if (s.job.error) { showToast('Ошибка: ' + s.job.error); return; }
      showToast('Проверка пройдена: продление выполнится автоматически');
      await carbonRefresh();
      return;
    }
  }
  showToast('Проверка всё ещё идёт — смотрите статус позже');
}

async function carbonSslRenew(name, daysLeft) {
  let force = false;
  if (daysLeft != null && daysLeft > 30) {
    if (!confirm(`Сертификату осталось ${daysLeft} дн. Продлить принудительно?`)) return;
    force = true;
  } else if (!confirm(`Продлить сертификат ${name}?`)) return;
  const start = await api('/api/ssl/renew', { method: 'POST', body: { name, force } });
  if (start.demo) { showToast('Демо-режим: продление не выполняется'); return; }
  if (start.job && start.job.running) {
    showToast('Продление запущено, ждём…');
    for (let i = 0; i < 300; i++) {
      await carbonSleep(2000);
      const s = await api('/api/ssl/renew/status?name=' + encodeURIComponent(name)).catch(() => null);
      if (s && s.job && !s.job.running) {
        if (s.job.error) {
          showToast('Ошибка: ' + s.job.error);
          await carbonSslCheck(name);
          return;
        }
        if (s.job.notDue) { showToast('Продление не требуется'); return; }
        await carbonRefresh('Сертификат обновлён');
        return;
      }
    }
  }
  await carbonRefresh('Продление запущено');
}

function carbonSslCheckStyles(status) {
  if (status === 'ok') return ['checklist-ok', '✓'];
  if (status === 'fail') return ['checklist-err', '✗'];
  if (status === 'warn') return ['checklist-run', '!'];
  return ['checklist-muted', '—'];
}

function carbonSslCheckModal(data) {
  let modal = document.getElementById('carbonSslCheckModal');
  if (modal) modal.remove();
  modal = document.createElement('div');
  modal.id = 'carbonSslCheckModal';
  modal.className = 'modal';
  const steps = (data && data.steps) || [];
  const rows = steps.map(s => {
    const [cls, ico] = carbonSslCheckStyles(s.status);
    return `<div class="checklist-item"><span class="checklist-ico ${cls}">${ico}</span><div><b class="${cls}">${escHtml(s.title)}</b>${s.detail ? `<div class="checklist-desc">${escHtml(s.detail)}</div>` : ''}</div></div>`;
  }).join('');
  const log = (data && data.logTail || []).map(x => escHtml(x)).join('\n');
  const summary = data
    ? (data.ok ? 'Всё готово к выпуску и продлению' : (data.failures || 0) + ' проблем(ы) — смотрите отметки ✗')
    : '';
  modal.innerHTML = `<div class="modal-card modal-wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><div class="modal-title">Чек-лист сертификата</div><div class="modal-sub">${escHtml((data && data.domain) || '')} · ${escHtml(summary)}</div></div><button class="icon-btn" data-check-close aria-label="Закрыть">✕</button></div>
    <div style="max-height:54vh;overflow:auto;padding-right:4px">${rows || '<div class="list-row"><b>Нет данных проверки</b></div>'}</div>
    ${log ? `<details style="margin-top:10px"><summary style="cursor:pointer;color:var(--muted);font-size:12px">Последние ошибки certbot</summary><pre class="code" style="margin:8px 0 0;max-height:160px;overflow:auto;white-space:pre-wrap;padding:10px">${log}</pre></details>` : ''}
    <div class="modal-actions" style="justify-content:space-between;flex-wrap:wrap">
      <div class="page-actions"><button class="btn" data-check-rerun>Проверить снова</button>${data && data.repairable ? '<button class="btn btn-primary" data-check-repair>Исправить</button>' : ''}</div>
      <button class="btn" data-check-close>Закрыть</button>
    </div>
  </div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  const close = () => modal.remove();
  modal.querySelectorAll('[data-check-close]').forEach(b => b.addEventListener('click', close));
  modal.querySelectorAll('[data-check-rerun]').forEach(b => b.addEventListener('click', async () => {
    const fresh = await api('/api/ssl/check', { method: 'POST', body: { name: (data && data.name) || '', domain: (data && data.domain) || '' } }).catch(() => null);
    if (fresh) carbonSslCheckModal({ ...fresh, repairable: fresh.repairable });
  }));
  modal.querySelectorAll('[data-check-repair]').forEach(b => b.addEventListener('click', async () => {
    const busy = carbonBusyStart(b);
    try {
      const r = await api('/api/ssl/repair', { method: 'POST', body: { name: (data && data.name) || '' } });
      if (r.demo) { showToast('Демо-режим: исправление не выполняется'); return; }
      const changes = (r.changes || []);
      showToast(changes.length ? ('Исправлено: ' + changes.join('; ')) : 'Исправлять нечего — уже настроено');
      const fresh = await api('/api/ssl/check', { method: 'POST', body: { name: (data && data.name) || '', domain: (data && data.domain) || '' } }).catch(() => null);
      if (fresh) carbonSslCheckModal({ ...fresh, repairable: fresh.repairable });
    } finally { busy(); }
  }));
}

async function carbonSslCheck(name) {
  const body = { name: name || '' };
  if (!name) body.domain = (carbon.ssl && carbon.ssl.panel && carbon.ssl.panel.domain) || '';
  const data = await api('/api/ssl/check', { method: 'POST', body }).catch(e => {
    showToast('Проверка не удалась: ' + (e && e.message || e));
    return null;
  });
  if (data) carbonSslCheckModal(data);
}

async function carbonSslDelete(name) {
  if (!confirm(`Удалить сайт ${name}? Сертификат останется на диске.`)) return;
  await api('/api/ssl/site/' + encodeURIComponent(name), { method: 'DELETE' });
  await carbonRefresh('Сайт удалён');
}

async function carbonUserAdd() {
  showCarbonForm({
    title: 'Новый пользователь панели',
    fields: [
      { name: 'username', label: 'Логин', placeholder: 'operator' },
      { name: 'password', label: 'Пароль', type: 'password' },
      { name: 'role', label: 'Роль', type: 'select', options: [{ value: 'admin', label: 'Администратор' }, { value: 'viewer', label: 'Только просмотр' }] }
    ],
    submitText: 'Создать',
    onSubmit: async v => {
      if (!v.username.trim() || !v.password) throw new Error('Укажите логин и пароль');
      await api('/api/users', { method: 'POST', body: { username: v.username.trim(), password: v.password, role: v.role } });
      await carbonRefresh('Пользователь создан');
    }
  });
}

async function carbon2faSetup() {
  const d = await api('/api/2fa/setup', { method: 'POST' });
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `<div class="modal-card"><div class="modal-head"><div><div class="modal-title">Настройка 2FA</div><div class="modal-sub">Отсканируйте QR и введите код</div></div><button class="icon-btn" data-2fa-close>✕</button></div>
    ${d.qr ? `<img src="${escHtml(d.qr)}" alt="QR" style="width:220px;height:220px;background:#fff;padding:8px;border-radius:10px;display:block;margin:0 auto 12px">` : ''}
    <label class="field"><span>Секрет</span><input readonly value="${escHtml(d.secret || '')}"></label>
    <label class="field" style="margin-top:10px"><span>Код из приложения</span><input data-2fa-code inputmode="numeric" autocomplete="one-time-code"></label>
    <div data-2fa-error style="color:var(--bad);font-size:12px;margin-top:8px;display:none"></div>
    <div class="modal-actions"><button class="btn" data-2fa-close>Отмена</button><button class="btn btn-primary" data-2fa-enable>Включить</button></div></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  const close = () => modal.remove();
  modal.querySelectorAll('[data-2fa-close]').forEach(b => b.addEventListener('click', close));
  modal.querySelector('[data-2fa-enable]').addEventListener('click', async () => {
    const err = modal.querySelector('[data-2fa-error]');
    try {
      const res = await api('/api/2fa/enable', { method: 'POST', body: { code: modal.querySelector('[data-2fa-code]').value.trim() } });
      close();
      const codes = (res.recoveryCodes || []).join('\n');
      showCarbonTextModal('2FA включена', codes ? 'Сохраните резервные коды:\n\n' + codes : '2FA включена');
      await carbonRefresh();
    } catch (e) { err.textContent = e.message; err.style.display = 'block'; }
  });
}

async function carbon2faDisable() {
  showCarbonForm({
    title: 'Отключить 2FA',
    fields: [{ name: 'password', label: 'Пароль', type: 'password' }],
    submitText: 'Отключить',
    danger: true,
    onSubmit: async v => {
      await api('/api/2fa/disable', { method: 'POST', body: { password: v.password } });
      await carbonRefresh('2FA отключена');
    }
  });
}

async function carbonBackupSave() {
  const b = carbon.backup || {};
  const c = b.config || {};
  showCarbonForm({
    title: 'Автоматические бэкапы',
    fields: [
      { name: 'enabled', label: 'Включить автобэкап', type: 'checkbox', value: !!c.enabled },
      { name: 'schedule', label: 'Расписание', type: 'select', value: c.schedule || 'daily', options: [{ value: 'daily', label: 'Ежедневно' }, { value: 'weekly', label: 'Еженедельно' }] },
      { name: 'time', label: 'Время', value: c.time || '04:30' },
      { name: 'keep', label: 'Хранить копий', type: 'number', value: c.keep || 7, min: 1, max: 100 },
      { name: 'encrypt', label: 'Шифровать AES-256', type: 'checkbox', value: c.encrypt !== false }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      await api('/api/backup/auto', { method: 'POST', body: { enabled: !!v.enabled, schedule: v.schedule, time: v.time, keep: Number(v.keep) || 7, encrypt: !!v.encrypt } });
      await carbonRefresh('Настройки бэкапа сохранены');
    }
  });
}

async function carbonBackupPassword() {
  const d = await api('/api/backup/password');
  if (!d.password) throw new Error('Пароль не задан');
  showCarbonTextModal('Пароль архивов', d.password);
}

async function carbonNotifySave() {
  const n = carbon.notify || {};
  showCarbonForm({
    title: 'Telegram-уведомления',
    fields: [
      { name: 'enabled', label: 'Включить уведомления', type: 'checkbox', value: !!n.enabled },
      { name: 'token', label: 'Токен бота', type: 'password', placeholder: n.hasToken ? 'Сохранён — оставьте пустым' : '123456789:AA…' },
      { name: 'chatId', label: 'Chat ID', value: n.chatId || '' }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      const body = { enabled: !!v.enabled, chatId: v.chatId.trim() };
      if (v.token.trim()) body.token = v.token.trim();
      await api('/api/notify/telegram', { method: 'POST', body });
      await carbonRefresh('Настройки уведомлений сохранены');
    }
  });
}

async function carbonClientKey(name) {
  const d = await api('/api/clients/' + encodeURIComponent(name) + '/key');
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `<div class="modal-card"><div class="modal-head"><div><div class="modal-title">Ключ: ${escHtml(name)}</div><div class="modal-sub">Импорт по ссылке или QR</div></div><button class="icon-btn" data-key-close>✕</button></div>
    ${d.qr ? `<img src="${escHtml(d.qr)}" alt="QR" style="width:220px;height:220px;background:#fff;padding:8px;border-radius:10px;display:block;margin:0 auto 12px">` : ''}
    <textarea readonly rows="5" style="width:100%;box-sizing:border-box;font-family:monospace;font-size:11px">${escHtml(d.uri || '')}</textarea>
    <div class="modal-actions" style="justify-content:space-between;flex-wrap:wrap"><div class="page-actions"><button class="btn" data-key-copy>Скопировать vpn://</button></div><div class="page-actions"><button class="btn" data-carbon-action="download" data-url="/api/download/${encodeURIComponent(name)}" data-name="${escHtml(name)}.conf">Скачать .conf</button><button class="btn" data-carbon-action="download" data-url="/api/clients/${encodeURIComponent(name)}/export" data-name="${escHtml(name)}-instruction.txt">Инструкция</button></div></div></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  const close = () => modal.remove();
  modal.querySelector('[data-key-close]').addEventListener('click', close);
  modal.querySelector('[data-key-copy]').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(d.uri || ''); showToast('Скопировано'); } catch (e) { showToast('Не удалось скопировать'); }
  });
}

async function carbonClientUrl(name) {
  let d;
  try {
    d = await api('/api/clients/' + encodeURIComponent(name) + '/key');
  } catch (e) {
    showToast(e.message || 'URL недоступен');
    return;
  }
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `<div class="modal-card"><div class="modal-head"><div><div class="modal-title">URL для подключения</div><div class="modal-sub">${escHtml(name)} · AmneziaVPN</div></div><button class="icon-btn" data-url-close>✕</button></div>
    ${d.qr ? `<img src="${escHtml(d.qr)}" alt="QR" style="width:220px;height:220px;background:#fff;padding:8px;border-radius:10px;display:block;margin:0 auto 12px">` : ''}
    <label class="field"><span>Ссылка vpn://</span><textarea readonly rows="5" style="width:100%;box-sizing:border-box;font-family:monospace;font-size:11px">${escHtml(d.uri || '')}</textarea></label>
    <div class="modal-actions"><button class="btn btn-primary" data-url-copy>${icon('copy')}Скопировать URL</button></div></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  const close = () => modal.remove();
  modal.querySelector('[data-url-close]').addEventListener('click', close);
  modal.querySelector('[data-url-copy]').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(d.uri || '');
      showToast('Скопировано');
    } catch (e) {
      showToast('Не удалось скопировать');
    }
  });
}

async function carbonClientRename(name) {
  let lim = {};
  try { lim = await api('/api/clients/' + encodeURIComponent(name) + '/limits'); } catch (e) { lim = {}; }
  let iso = {};
  try { iso = await api('/api/clients/' + encodeURIComponent(name) + '/isolation'); } catch (e) { iso = {}; }
  let mtuInfo = {};
  try { mtuInfo = await api('/api/clients/' + encodeURIComponent(name) + '/mtu'); } catch (e) { mtuInfo = {}; }
  let blockRu = {};
  try { blockRu = await api('/api/clients/' + encodeURIComponent(name) + '/rublock'); } catch (e) { blockRu = {}; }
  let cascade = null;
  try { cascade = await api('/api/cascade/status'); } catch (e) { cascade = null; }
  const client = (carbon.clients || []).find(c => c && c.name === name) || {};
  const balance = cascade && cascade.balance;
  const balanceMode = !!(balance && balance.mode === 'balance');
  const effectiveExit = balance && balance.assignments && balance.assignments[client.ip];
  const effectiveName = ((balance && balance.exits) || []).find(e => e.id === effectiveExit);
  const exitOptions = balanceMode
    ? [{ value: 'balance', label: 'Балансировка (авто)' + (effectiveName ? ' — сейчас ' + (effectiveName.name || effectiveName.id) : '') }].concat((balance.exits || []).map(e => ({
      value: e.id,
      label: (e.name || e.id) + (e.healthy ? '' : ' · нет связи')
    })))
    : [];
  const exitValue = (balance && balance.manual && balance.manual[client.ip]) || 'balance';
  const used = Number(lim.used_bytes) || 0;
  const quota = Number(lim.quota_bytes) || 0;
  const isoText = iso.mode === 'isolated' ? ' · изолирован' : iso.mode === 'open-plus' ? ' · Открытый+' : iso.mode === 'open' ? ' · Открытый' : '';
  const gbValue = n => n ? String(Math.round((n / (1024 ** 3)) * 100) / 100) : '0';
  const peerOptions = (carbon.clients || [])
    .filter(c => c && c.name !== name && c.ip)
    .sort((a, b) => String(a.name).localeCompare(String(b.name)))
    .map(c => ({ value: c.ip, label: c.name + ' — ' + c.ip }));
  const selectedPeers = Array.isArray(iso.peers) ? iso.peers : [];
  showCarbonForm({
    title: 'Редактировать клиента',
    sub: `Использовано: ${fmtBytes(used)}${quota ? ' из ' + fmtBytes(quota) : ' · лимит не задан'}${lim.blocked ? ' · лимит исчерпан' : ''}${isoText} · MTU ${mtuInfo.mtu || '—'}${mtuInfo.ok === false ? ' · ' + mtuInfo.advice : ''}`,
    fields: [
      { name: 'newName', label: 'Имя клиента', value: name },
      { name: 'rate', label: 'Скорость, Мбит/с (0 — без лимита)', type: 'number', value: Number(lim.rate) || 0, min: 0, step: 1 },
      { name: 'quota', label: 'Лимит трафика, ГБ (0 — без лимита)', type: 'number', value: gbValue(quota), min: 0, step: 0.1 },
      { name: 'mtu', label: 'MTU клиента (рекомендуется ' + (mtuInfo.suggested || '—') + ', 0 — как в установщике)', type: 'number', value: mtuInfo.mtu || mtuInfo.suggested || 0, min: 576, max: 1500 },
      { name: 'isolation', label: 'Изоляция от других клиентов', type: 'select', value: iso.mode || 'default', options: [
        { value: 'default', label: 'Как на сервере (по умолчанию)' },
        { value: 'isolated', label: 'Изолировать от других клиентов' },
        { value: 'open', label: 'Открытый — разрешить всем' },
        { value: 'open-plus', label: 'Открытый+ — только выбранным' }
      ] },
      { name: 'peers', label: 'Кому разрешить (для «Открытый+»)', type: 'checkboxes', value: selectedPeers, options: peerOptions, showWhen: { field: 'isolation', value: 'open-plus' } },
      { name: 'blockRu', label: 'Блокировать RU-адреса (российский трафик отбрасывать)', type: 'checkbox', value: !!(blockRu && blockRu.enabled) },
      { name: 'disabled', label: 'Клиент выключен (доступ закрыт, профиль сохраняется)', type: 'checkbox', value: !!client.disabled },
      ...(balanceMode ? [{ name: 'exitId', label: 'Выход каскада', type: 'select', value: exitValue, options: exitOptions }] : []),
      { name: 'reset', label: 'Сбросить использованный трафик', type: 'checkbox', value: false }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      if (!/^[A-Za-z0-9_-]{1,63}$/.test(v.newName)) throw new Error('Разрешены буквы, цифры, _ и -, до 63 символов');
      const mode = ['isolated', 'open', 'open-plus'].includes(v.isolation) ? v.isolation : 'default';
      const peers = mode === 'open-plus' && Array.isArray(v.peers) ? v.peers : [];
      if (mode === 'open-plus' && !peers.length) throw new Error('Для «Открытый+» выберите хотя бы одного клиента');
      // Выключенного клиента на интерфейсе нет. Чтобы применить остальные
      // настройки, временно возвращаем пир, а в конце выключаем снова.
      const wasDisabled = !!client.disabled;
      const wantDisabled = !!v.disabled;
      if (wasDisabled) {
        await api('/api/clients/' + encodeURIComponent(name) + '/disabled', { method: 'POST', body: { disabled: false } });
      }
      const isoRes = await api('/api/clients/' + encodeURIComponent(name) + '/isolation', { method: 'POST', body: { mode, peers } });
      if (v.newName !== name) {
        await api('/api/clients/' + encodeURIComponent(name) + '/rename', { method: 'POST', body: { newName: v.newName } });
      }
      if (wantDisabled) {
        await api('/api/clients/' + encodeURIComponent(v.newName) + '/disabled', { method: 'POST', body: { disabled: true } });
      }
      if (!!v.blockRu !== !!(blockRu && blockRu.enabled)) {
        await api('/api/clients/' + encodeURIComponent(v.newName) + '/rublock', { method: 'POST', body: { enabled: !!v.blockRu } });
      }
      if (v.exitId && client.ip) {
        const current = await api('/api/cascade/status');
        if (!current.balance || current.balance.mode !== 'balance') {
          throw new Error('Балансировка выходов выключена — выход клиента недоступен');
        }
        await api('/api/cascade/balance/client', { method: 'POST', body: { ip: client.ip, exitId: v.exitId } });
      }
      const wantMtu = Number(v.mtu) || 0;
      if (wantMtu !== (Number(mtuInfo.mtu) || 0)) {
        await api('/api/clients/' + encodeURIComponent(v.newName) + '/mtu', { method: 'POST', body: { mtu: wantMtu } });
      }
      const quotaBytes = v.quota === '' ? 0 : Math.round(Number(v.quota) * (1024 ** 3));
      const d = await api('/api/clients/' + encodeURIComponent(v.newName) + '/limits', {
        method: 'POST',
        body: {
          rate: Number(v.rate) || 0,
          quota_bytes: quotaBytes,
          reset: !!v.reset
        }
      });
      await carbonRefresh(isoRes.warning || d.warning || 'Клиент обновлён');
    }
  });
}

async function carbonClientBulkRename() {
  showCarbonForm({
    title: 'Массовое переименование',
    fields: [
      { name: 'search', label: 'Найти в имени', placeholder: 'old-' },
      { name: 'replace', label: 'Заменить на', placeholder: 'new-' }
    ],
    submitText: 'Переименовать',
    onSubmit: async v => {
      if (!v.search) throw new Error('Укажите, что искать');
      const d = await api('/api/clients/rename-bulk', { method: 'POST', body: { search: v.search, replace: v.replace } });
      await carbonRefresh(`Переименовано: ${(d.renamed || []).length}, пропущено: ${(d.skipped || []).length}`);
    }
  });
}

function carbonProxyUserForm(name) {
  const u = name ? ((carbon.proxyUsers && (Array.isArray(carbon.proxyUsers) ? carbon.proxyUsers : carbon.proxyUsers.users)) || []).find(x => x.username === name) || {} : {};
  const mbps = bps => bps == null ? '' : String(Math.round(Number(bps) / 1000000 * 10) / 10);
  const gb = b => b == null ? '' : String(Math.round(Number(b) / (1024 ** 3) * 10) / 10);
  showCarbonForm({
    title: name ? 'Пользователь ' + name : 'Новый пользователь прокси',
    fields: [
      ...(name ? [] : [{ name: 'username', label: 'Имя', placeholder: 'client-01' }]),
      { name: 'secret', label: 'Секрет (32 hex)', placeholder: 'Необязательно' },
      { name: 'conns', label: 'TCP-соединений', type: 'number', value: u.max_tcp_conns == null ? '' : u.max_tcp_conns, min: 0 },
      { name: 'ips', label: 'Уникальных IP', type: 'number', value: u.max_unique_ips == null ? '' : u.max_unique_ips, min: 0 },
      { name: 'quota', label: 'Квота, ГБ', type: 'number', value: gb(u.data_quota_bytes), min: 0, step: '0.1' },
      { name: 'up', label: 'Скорость отдачи, Мбит/с', type: 'number', value: mbps(u.rate_limit_up_bps), min: 0, step: '0.1' },
      { name: 'down', label: 'Скорость загрузки, Мбит/с', type: 'number', value: mbps(u.rate_limit_down_bps), min: 0, step: '0.1' },
      { name: 'expiry', label: 'Действует до', type: 'date', value: u.expiration_rfc3339 ? String(u.expiration_rfc3339).slice(0, 10) : '' },
      { name: 'tag', label: 'ad_tag (32 hex)', value: u.user_ad_tag || '' },
      { name: 'notes', label: 'Заметка', value: u.notes || '' },
      { name: 'enabled', label: 'Пользователь включён', type: 'checkbox', value: u.enabled !== false }
    ],
    submitText: name ? 'Сохранить' : 'Создать',
    onSubmit: async v => {
      const payload = {};
      if (!name) {
        if (!/^[A-Za-z0-9_.-]{1,64}$/.test(v.username)) throw new Error('Имя: A-Z, a-z, 0-9, _, ., - до 64 символов');
        payload.username = v.username;
      }
      if (v.secret) {
        if (!/^[0-9a-fA-F]{32}$/.test(v.secret)) throw new Error('Секрет — 32 hex-символа');
        payload.secret = v.secret.toLowerCase();
      }
      const num = x => x === '' ? null : Number(x);
      payload.max_tcp_conns = num(v.conns);
      payload.max_unique_ips = num(v.ips);
      payload.data_quota_bytes = v.quota === '' ? null : Math.round(Number(v.quota) * (1024 ** 3));
      payload.rate_limit_up_bps = v.up === '' ? null : Math.round(Number(v.up) * 1000000);
      payload.rate_limit_down_bps = v.down === '' ? null : Math.round(Number(v.down) * 1000000);
      payload.expiration_rfc3339 = v.expiry ? new Date(v.expiry + 'T23:59:59Z').toISOString().replace(/\.\d{3}Z$/, '+00:00') : null;
      if (v.tag && !/^[0-9a-fA-F]{32}$/.test(v.tag)) throw new Error('ad_tag — 32 hex-символа');
      payload.user_ad_tag = v.tag ? v.tag.toLowerCase() : null;
      payload.notes = v.notes || null;
      payload.enabled = !!v.enabled;
      if (name) await api('/api/proxy/users/' + encodeURIComponent(name), { method: 'PATCH', body: payload });
      else await api('/api/proxy/users', { method: 'POST', body: payload });
      await carbonRefresh(name ? 'Пользователь обновлён' : 'Пользователь создан');
    }
  });
}

async function carbonProxyUserAction(name, action) {
  const labels = { enable: 'включён', disable: 'выключен', 'rotate-secret': 'секрет обновлён', 'reset-quota': 'квота сброшена', 'reset-traffic': 'трафик сброшен' };
  if (action === 'rotate-secret' && !confirm(`Выдать новый секрет для «${name}»? Старые ссылки перестанут работать.`)) return;
  const d = await api('/api/proxy/users/' + encodeURIComponent(name) + '/' + action, { method: 'POST', body: {} });
  if (action === 'rotate-secret') {
    const secret = (d && (d.secret || (d.user && d.user.secret))) || '';
    if (secret) showCarbonTextModal('Новый секрет · ' + name, secret);
  }
  await carbonRefresh('Пользователь ' + (labels[action] || 'обновлён'));
}

async function carbonProxyLinks(name) {
  const d = await api('/api/proxy/users/' + encodeURIComponent(name) + '/links');
  const links = Array.isArray(d.links) ? d.links : [];
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `<div class="modal-card"><div class="modal-head"><div><div class="modal-title">Ссылки: ${escHtml(name)}</div><div class="modal-sub">tg:// для Telegram</div></div><button class="icon-btn" data-links-close>✕</button></div>
    ${links.map(l => `<label class="field" style="margin-bottom:8px"><span>Ссылка</span><input readonly value="${escHtml(l)}"></label>`).join('') || '<p>Ссылок нет. Проверьте, что пользователь включён, а движок запущен.</p>'}
    ${d.qr ? `<img src="${escHtml(d.qr)}" alt="QR" style="width:200px;height:200px;background:#fff;padding:8px;border-radius:10px;display:block;margin:12px auto 0">` : ''}
    <div class="modal-actions"><button class="btn" data-links-close>Закрыть</button></div></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  modal.querySelectorAll('[data-links-close]').forEach(b => b.addEventListener('click', () => modal.remove()));
}

async function carbonProxySettings() {
  let s = {};
  try { s = await api('/api/proxy/settings'); } catch (e) {}
  showCarbonForm({
    title: 'Настройки прокси',
    fields: [
      { name: 'hostType', label: 'Адрес в ссылках', type: 'select', value: s.hostType || 'ip', options: [{ value: 'ip', label: 'IP сервера' }, { value: 'domain', label: 'Домен' }] },
      { name: 'domain', label: 'Домен', value: s.domain || s.detectedDomain || '' },
      { name: 'port', label: 'Порт', type: 'number', value: s.port || 443, min: 1, max: 65535 },
      { name: 'sni', label: 'SNI', value: s.sni || '', placeholder: 'vimeo.com' }
    ],
    submitText: 'Применить',
    onSubmit: async v => {
      const body = { hostType: v.hostType, domain: v.hostType === 'domain' ? v.domain.trim() : '' };
      if (Number(v.port) && Number(v.port) !== Number(s.port)) body.port = Number(v.port);
      if (v.sni.trim() && v.sni.trim() !== String(s.sni || '')) body.sni = v.sni.trim();
      await api('/api/proxy/settings', { method: 'POST', body });
      await carbonRefresh('Настройки прокси применены');
    }
  });
}

async function carbonProxyFix() {
  const d = await api('/api/proxy/fix');
  showCarbonForm({
    title: 'Фикс прокси',
    sub: d.installed ? 'Установлен: ' + (d.type || '') : 'Фикс не установлен',
    fields: [
      { name: 'type', label: 'Тип', type: 'select', value: d.type || 'v3', options: [{ value: 'v3', label: 'v3 iptables' }, { value: 'v2', label: 'v2 iptables' }, { value: 'nft', label: 'v3 nftables' }, { value: 'v4', label: 'v4 Zapret2' }] },
      { name: 'port', label: 'Порт', type: 'number', value: d.port || 443, min: 1, max: 65535 }
    ],
    submitText: 'Установить фикс',
    danger: true,
    onSubmit: async v => {
      const r = await api('/api/proxy/fix', { method: 'POST', body: { type: v.type, port: Number(v.port) } });
      showCarbonTextModal('Фикс прокси', r.output || 'Готово');
      await carbonRefresh('Фикс установлен');
    }
  });
}

async function carbonProxyOptimization(action) {
  if (!confirm(action === 'apply' ? 'Применить оптимизацию? Служба будет перезапущена.' : 'Откатить оптимизацию?')) return;
  const d = await api('/api/proxy/optimization', { method: 'POST', body: { action } });
  showCarbonTextModal('Оптимизация прокси', d.output || 'Готово');
  await carbonRefresh(action === 'apply' ? 'Оптимизация применена' : 'Оптимизация откатана');
}

async function carbonProxyApiKey() {
  if (!confirm('Перевыпустить API-ключ MTProxyL? Старый перестанет работать.')) return;
  const d = await api('/api/proxy/api-key', { method: 'POST', body: {} });
  showCarbonTextModal('API-ключ MTProxyL', typeof d === 'string' ? d : JSON.stringify(d, null, 2));
}

async function carbonProxyBot() {
  let s = {};
  try { s = await api('/api/proxy/bot'); } catch (e) {}
  showCarbonForm({
    title: 'Telegram-бот прокси',
    fields: [
      { name: 'enabled', label: 'Включить бота', type: 'checkbox', value: !!s.enabled },
      { name: 'autoClaim', label: 'Автоопределение админа по /start', type: 'checkbox', value: s.autoClaim !== false },
      { name: 'token', label: 'Токен', type: 'password', placeholder: s.tokenSet ? 'Сохранён — оставьте пустым' : '123456789:AA…' },
      { name: 'admins', label: 'Админы (ID через запятую)', value: (s.admins || []).join(', ') }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      const body = { enabled: !!v.enabled, autoClaim: !!v.autoClaim, admins: String(v.admins || '').split(/[,\s;]+/).filter(Boolean) };
      if (v.token.trim()) body.token = v.token.trim();
      await api('/api/proxy/bot', { method: 'POST', body });
      await carbonRefresh('Настройки бота сохранены');
    }
  });
}

async function carbonProxyDiag() {
  const d = await api('/api/proxy/diag');
  const text = (d.checks || []).map(c => (c.ok ? '✓ ' : '✗ ') + c.name + (c.detail ? ': ' + c.detail : '')).join('\n');
  showCarbonTextModal('Диагностика прокси', text || 'Проверки не выполнены');
}

async function carbonProxyLog() {
  const d = await api('/api/proxy/log');
  const text = typeof d === 'string' ? d : (d.log || d.text || JSON.stringify(d, null, 2));
  showCarbonTextModal('Журнал прокси', text);
}

async function carbonIpv6Toggle() {
  let st = null;
  try { st = await api('/api/ipv6/status'); carbon.ipv6 = st; } catch (e) { st = carbon.ipv6 || {}; }
  const blocked = !!st.blocked;
  const msg = blocked
    ? 'Разрешить IPv6? Вернутся IPv6-правила UFW, sysctl снова включит IPv6.'
    : 'Запретить IPv6? Будут удалены все правила ip6tables, UFW перейдёт в IPv4-only и новые порты не будут открываться для IPv6.';
  if (!confirm(msg)) return;
  showToast(blocked ? 'Разрешаю IPv6…' : 'Запрещаю IPv6…');
  const d = await api(blocked ? '/api/ipv6/unblock' : '/api/ipv6/block', { method: 'POST', body: {} });
  if (d && d.error) throw new Error(d.error);
  await carbonRefresh(blocked ? 'IPv6 разрешён' : 'IPv6 запрещён');
}

function carbonUfwSelectChange(el) {
  if (!carbon.ufwSelected) carbon.ufwSelected = new Map();
  const key = carbonUfwKey(el.dataset.to, el.dataset.ruleAction);
  if (el.checked) carbon.ufwSelected.set(key, { to: el.dataset.to, action: el.dataset.ruleAction });
  else carbon.ufwSelected.delete(key);
  carbonUfwUpdateBulkBar();
}

function carbonUfwSelectAll(el) {
  if (!carbon.ufwSelected) carbon.ufwSelected = new Map();
  document.querySelectorAll('[data-ufw-select]').forEach(box => {
    box.checked = !!el.checked;
    const key = carbonUfwKey(box.dataset.to, box.dataset.ruleAction);
    if (el.checked) carbon.ufwSelected.set(key, { to: box.dataset.to, action: box.dataset.ruleAction });
    else carbon.ufwSelected.delete(key);
  });
  carbonUfwUpdateBulkBar();
}

function carbonUfwUpdateBulkBar() {
  const bar = document.querySelector('[data-ufw-bulk-bar]');
  if (!bar) return;
  const n = carbon.ufwSelected ? carbon.ufwSelected.size : 0;
  const count = bar.querySelector('[data-ufw-count]');
  if (count) count.textContent = String(n);
  const del = bar.querySelector('[data-carbon-action="ufw-bulk-delete"]');
  if (del) { del.disabled = n === 0; del.style.display = ''; }
  const conf = bar.querySelector('[data-ufw-bulk-confirm]');
  if (conf && n === 0) conf.style.display = 'none';
}

function carbonUfwShowBulkConfirm() {
  const bar = document.querySelector('[data-ufw-bulk-bar]');
  if (!bar) return;
  const del = bar.querySelector('[data-carbon-action="ufw-bulk-delete"]');
  const conf = bar.querySelector('[data-ufw-bulk-confirm]');
  if (del) del.style.display = 'none';
  if (conf) conf.style.display = 'inline-flex';
}

function carbonUfwHideBulkConfirm() {
  const bar = document.querySelector('[data-ufw-bulk-bar]');
  if (!bar) return;
  const del = bar.querySelector('[data-carbon-action="ufw-bulk-delete"]');
  const conf = bar.querySelector('[data-ufw-bulk-confirm]');
  if (conf) conf.style.display = 'none';
  if (del) { del.style.display = ''; del.disabled = !(carbon.ufwSelected && carbon.ufwSelected.size); }
}

function carbonUfwShowConfirm(btn) {
  const td = btn.closest('td');
  if (!td) return;
  td.querySelectorAll('[data-ufw-inline-confirm]').forEach(x => x.remove());
  btn.disabled = true;
  const span = document.createElement('span');
  span.setAttribute('data-ufw-inline-confirm', '');
  span.className = 'ufw-confirm-pop';
  span.innerHTML = `<button class="btn btn-sm btn-danger" data-carbon-action="ufw-delete-confirm" data-name="${escHtml(btn.dataset.name || '')}" data-to="${escHtml(btn.dataset.to || '')}" data-rule-action="${escHtml(btn.dataset.ruleAction || '')}">${icon('check')}Подтвердить</button><button class="btn btn-sm" data-carbon-action="ufw-delete-cancel">Отмена</button>`;
  btn.insertAdjacentElement('afterend', span);
}

function carbonUfwCancelConfirm(btn) {
  const td = btn.closest('td');
  if (!td) return;
  const span = td.querySelector('[data-ufw-inline-confirm]');
  if (span) span.remove();
  const trash = td.querySelector('[data-carbon-action="ufw-delete"]');
  if (trash) trash.disabled = false;
}

async function carbonUfwDeleteConfirm(btn) {
  const to = btn.dataset.to || '';
  const ruleAction = btn.dataset.ruleAction || '';
  const id = btn.dataset.name || '';
  const q = '?to=' + encodeURIComponent(to) + '&action=' + encodeURIComponent(ruleAction);
  try {
    await api('/api/ufw/' + encodeURIComponent(id) + q, { method: 'DELETE' });
  } catch (e) {
    showToast((e && e.message) || 'Правило уже удалено');
  }
  await carbonRefresh('Правило удалено');
}

async function carbonUfwBulkDelete() {
  const rules = carbon.ufwSelected ? [...carbon.ufwSelected.values()] : [];
  if (!rules.length) return;
  try {
    await api('/api/ufw/bulk-delete', { method: 'POST', body: { rules } });
  } catch (e) {
    showToast((e && e.message) || 'Не удалось удалить правила');
  }
  carbon.ufwSelected = new Map();
  await carbonRefresh('Выбранные правила удалены');
}

async function carbonUfwFail2banShow() {
  const f2b = (carbon.ufw && carbon.ufw.fail2ban) || {};
  const ips = Array.isArray(f2b.ips) ? f2b.ips : [];
  showCarbonTextModal('Fail2Ban: забаненные IP',
    ips.length
      ? ips.join('\n') + '\n\nВсего: ' + ips.length
      : 'Активных банов Fail2Ban нет.');
}

async function carbonUfwFail2banClear() {
  if (!confirm('Разбанить все IP Fail2Ban и удалить оставшиеся UFW-правила?\n\n' +
    'Доступ к серверу не изменится, но забаненные сейчас адреса снова смогут подключаться.')) return;
  const d = await api('/api/fail2ban/unban-all', { method: 'POST', body: {} });
  await carbonRefresh('Fail2Ban: разбанено ' + (d.unbanned || 0) + ', удалено правил ' + (d.removedRules || 0));
  showToast('Fail2Ban очищен: разбанено ' + (d.unbanned || 0) + ', правил ' + (d.removedRules || 0));
}

async function carbonUfwAdd() {
  showCarbonForm({
    title: 'Открыть порт UFW',
    fields: [
      { name: 'port', label: 'Порт', placeholder: '443' },
      { name: 'proto', label: 'Протокол', type: 'select', options: [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }] },
      { name: 'iface', label: 'Интерфейс', type: 'select', options: [{ value: '', label: 'Все' }, ...(carbon.interfaces || []).map(i => ({ value: i, label: i }))] }
    ],
    submitText: 'Добавить',
    onSubmit: async v => {
      if (!v.port) throw new Error('Укажите порт');
      await api('/api/ufw', { method: 'POST', body: { port: v.port, proto: v.proto, iface: v.iface } });
      await carbonRefresh('Правило UFW добавлено');
    }
  });
}

async function carbonIptablesAdd() {
  showCarbonForm({
    title: 'Добавить правило iptables',
    sub: 'Цепочка filter, вставка в начало',
    fields: [
      { name: 'chain', label: 'Цепочка', type: 'select', options: ['INPUT', 'FORWARD', 'OUTPUT'].map(x => ({ value: x, label: x })) },
      { name: 'proto', label: 'Протокол', type: 'select', options: [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }, { value: 'icmp', label: 'ICMP' }, { value: 'any', label: 'Любой' }] },
      { name: 'port', label: 'Порт', placeholder: '443' },
      { name: 'src', label: 'Источник (IP/CIDR)', placeholder: '0.0.0.0/0' },
      { name: 'dst', label: 'Назначение (IP/CIDR)', placeholder: '0.0.0.0/0' },
      { name: 'action', label: 'Действие', type: 'select', options: ['ACCEPT', 'DROP', 'REJECT'].map(x => ({ value: x, label: x })) },
      { name: 'comment', label: 'Комментарий', placeholder: 'servpanel' },
      { name: 'insert', label: 'Вставить в начало цепочки', type: 'checkbox', value: true }
    ],
    submitText: 'Добавить',
    onSubmit: async v => {
      await api('/api/iptables', { method: 'POST', body: v });
      await carbonRefresh('Правило iptables добавлено');
    }
  });
}

async function carbonAwgEdit() {
  const a = carbon.awgConfig || {};
  showCarbonForm({
    title: 'Редактор AWG',
    sub: a.file || 'awg0.conf',
    fields: [{ name: 'content', label: 'Конфигурация', type: 'textarea', rows: 18, value: a.content || a.text || '' }],
    submitText: 'Сохранить и перезапустить',
    danger: true,
    onSubmit: async v => {
      if (!v.content.trim()) throw new Error('Пустой конфиг');
      await api('/api/awg/config', { method: 'POST', body: { content: v.content, file: a.file } });
      await carbonRefresh('Конфиг сохранён, AWG перезапущен');
    }
  });
}

async function carbonServerName() {
  let s = {};
  try { s = await api('/api/awg/server-name'); } catch (e) {}
  showCarbonForm({
    title: 'Имя сервера',
    sub: 'Используется в именах конфигов',
    fields: [{ name: 'name', label: 'Имя', value: s.name || '' }],
    submitText: 'Сохранить',
    onSubmit: async v => {
      await api('/api/awg/server-name', { method: 'POST', body: { name: v.name.trim() } });
      await carbonRefresh('Имя сервера сохранено');
    }
  });
}

async function carbonInstallMtproxyl() {
  if (!confirm('Установить MTProxyL? Это отдельный движок прокси.')) return;
  const d = await api('/api/install/module', { method: 'POST', body: { module: 'mtproxyl' } });
  await carbonWatchInstall(d && d.logFile, 'Установка MTProxyL');
  await carbonRefresh();
}

async function carbonCascade2Install() {
  const st = (carbon.cascade2 && carbon.cascade2.state) || {};
  showCarbonForm({
    title: 'Каскад 2 (релей)',
    sub: 'Клиенты и ключи переезжают с RU на EU. Входной порт остаётся, выходной RU — на единицу выше.',
    fields: [
      { name: 'euHost', label: 'Адрес панели EU', placeholder: 'https://eu.example.com:4446', value: st.euHost || '' },
      { name: 'ruPort', label: 'Входной порт RU', type: 'number', value: st.ruPort || 3977, min: 1, max: 65535 },
      { name: 'ports', label: 'Дополнительные порты (через запятую)', placeholder: '443, 8443', value: ((st.ports || []).filter(p => p !== (st.ruPort || 3977))).join(', ') },
      { name: 'ruExitPort', label: 'Порт туннеля к RU', type: 'number', value: st.ruExitPort || ((st.ruPort || 3977) + 1), min: 1, max: 65535 },
      { name: 'ifaces', label: 'Интерфейсы фильтрации на EU', type: 'checkboxes', value: st.ifaces || ['awg0'], options: (st.euIfaces && st.euIfaces.length ? st.euIfaces : ['awg0', 'awg1']) },
      { name: 'panelUser', label: 'Логин панели EU', value: '', placeholder: 'admin' },
      { name: 'panelPass', label: 'Пароль панели EU', type: 'password', value: '' }
    ],
    submitText: 'Включить',
    onSubmit: async v => {
      const ports = [Number(v.ruPort) || 3977].concat(String(v.ports || '').split(',').map(x => Number(x.trim())).filter(n => n > 0 && n < 65536));
      await api('/api/cascade2/install', { method: 'POST', body: {
        euHost: v.euHost, ruPort: Number(v.ruPort) || 3977, ports,
        ruExitPort: Number(v.ruExitPort) || 0,
        ifaces: Array.isArray(v.ifaces) ? v.ifaces : String(v.ifaces || 'awg0').split(',').map(x => x.trim()).filter(Boolean),
        panelUser: v.panelUser, panelPass: v.panelPass
      } });
      await carbonRefresh('Каскад 2 включён');
    }
  });
}

async function carbonCascade2Migrate() {
  const st = (carbon.cascade2 && carbon.cascade2.state) || {};
  const classicRole = (carbon.cascade && carbon.cascade.role) || '';
  const defRole = classicRole === 'eu' ? 'eu' : classicRole === 'ru' ? 'ru' : 'ru';
  showCarbonForm({
    title: 'Каскад 2 · установка',
    sub: 'Мягкий перенос сохраняет клиентов, ключи и обфускацию. «Использовать установленный AWG» не делает purge и ставит/достраивает каскад поверх уже установленных пакетов. «Полная очистка» удаляет AWG и клиентов на обоих серверах. По умолчанию для новых установок берётся AWG 2.0; 3.1 включает I1–I5 и требует поддержки на клиенте.',
    fields: [
      { name: 'mode', label: 'Режим', type: 'select', value: 'soft', options: [
        { value: 'soft', label: 'Мягкий перенос (клиенты сохраняются)' },
        { value: 'reuse', label: 'Использовать установленный AWG / пакеты (без purge)' },
        { value: 'clean', label: 'Полная очистка и установка AWG заново' }
      ] },
      { name: 'role', label: 'Роль этой панели', type: 'select', options: [{ value: 'ru', label: 'Вход (RU)' }, { value: 'eu', label: 'Выход (EU)' }], value: defRole },
      { name: 'peerHost', label: 'IP второй стороны', placeholder: 'IP второй стороны' },
      { name: 'peerPort', label: 'SSH-порт', value: '22' },
      { name: 'peerUser', label: 'SSH-пользователь', value: 'root' },
      { name: 'peerPass', label: 'Пароль root', type: 'password' },
      { name: 'tunnelPort', label: 'Порт туннеля RU → EU (по умолчанию вход + 1)', type: 'number', value: (() => { const p = Number(st.ruPort) || Number((st.ports || [])[0]) || 3889; return p >= 65535 ? 4600 : p + 1; })(), min: 1, max: 65535 },
      { name: 'ifaces', label: 'Интерфейсы фильтрации на EU', value: ((st.ifaces && st.ifaces.length ? st.ifaces : ['awg0'])).join(', ') },
      { name: 'version', label: 'Версия AWG (полная установка; для reuse — 2.0 по умолчанию)', type: 'select', value: '2.0', options: ['3.1', '2.0', '1.5'], showWhen: { field: 'mode', value: 'clean' } },
      { name: 'port', label: 'UDP-порт AWG на EU (полная установка)', type: 'number', value: '3977', min: 1, max: 65535, showWhen: { field: 'mode', value: 'clean' } },
      { name: 'obfMode', label: 'Обфускация (полная установка)', type: 'select', value: 'architect', options: [{ value: 'installer', label: 'Как у установщика' }, { value: 'architect', label: 'Архитектор' }, { value: 'custom', label: 'Свои параметры' }], showWhen: { field: 'mode', value: 'clean' } },
      { name: 'obfProfile', label: 'Профиль мимикрии', type: 'select', value: 'quic', options: [
        { value: 'quic', label: 'QUIC' }, { value: 'tls', label: 'TLS 1.3' }, { value: 'dtls', label: 'DTLS 1.2' },
        { value: 'dtls13', label: 'DTLS 1.3' }, { value: 'sip', label: 'SIP' }, { value: 'dns', label: 'DNS' }, { value: 'noise', label: 'Noise' }
      ], showWhen: { field: 'mode', value: 'clean' } },
      { name: 'obfIntensity', label: 'Интенсивность', type: 'select', value: 'medium', options: [{ value: 'low', label: 'Низкая' }, { value: 'medium', label: 'Средняя' }, { value: 'high', label: 'Высокая' }], showWhen: { field: 'mode', value: 'clean' } },
      { name: 'obfSni', label: 'SNI для TLS-мимикрии', placeholder: 'ozon.ru', showWhen: { field: 'mode', value: 'clean' } },
      { name: 'clientName', label: 'Создать клиента на EU (необязательно)', placeholder: 'my_laptop', showWhen: { field: 'mode', value: 'clean' } }
    ],
    submitText: 'Начать',
    danger: true,
    onSubmit: async v => {
      const peerHost = String(v.peerHost || '').trim();
      if (!peerHost) throw new Error('Укажите IP второй стороны');
      if (!v.peerPass) throw new Error('Укажите пароль root второй стороны');
      const mode = v.mode === 'clean' ? 'clean' : 'soft';
      if (mode === 'clean' && !confirm('Полная установка удалит AWG, правила и клиентов на ОБОИХ серверах, затем поставит AWG заново. Продолжить?')) return;
      const d = await api('/api/cascade2/migrate-ssh', { method: 'POST', body: {
        mode, role: v.role, peerHost, peerPort: v.peerPort || '22', peerUser: v.peerUser || 'root',
        peerPass: v.peerPass,
        tunnelPort: Number(v.tunnelPort) || 0,
        ifaces: String(v.ifaces || '').split(',').map(x => x.trim()).filter(Boolean),
        version: v.version, port: Number(v.port) || 3977,
        obfMode: v.obfMode, obfProfile: v.obfProfile, obfIntensity: v.obfIntensity || 'medium',
        obfSni: String(v.obfSni || '').trim(), createClient: String(v.clientName || '').trim()
      } });
      if (d.success) await carbonWatchC2Migrate();
    }
  });
}

async function carbonWatchC2Migrate() {
  let modal = document.getElementById('c2MigrateModal');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'c2MigrateModal';
    modal.className = 'modal';
    modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title">Каскад 2 · перенос</div><div class="modal-sub">Шаги установки и журнал</div></div><button class="icon-btn" data-c2m-close>✕</button></div><div class="checklist" style="max-height:38vh;overflow:auto"></div><pre class="code" style="margin:10px 0 0;max-height:30vh;overflow:auto;white-space:pre-wrap;padding:10px"></pre><div class="modal-actions"><button class="btn" data-c2m-close>Закрыть</button></div></div>`;
    document.body.appendChild(modal);
    modal.querySelectorAll('[data-c2m-close]').forEach(b => b.addEventListener('click', () => modal.remove()));
  }
  modal.hidden = false;
  const list = modal.querySelector('.checklist');
  const pre = modal.querySelector('pre');
  const paint = job => {
    const steps = (job && job.steps) || [];
    list.innerHTML = steps.map(s => `<div class="checklist-item"><span class="checklist-ico checklist-ok">✓</span><div><b class="checklist-ok">${escHtml(s.title)}</b><div class="checklist-desc">${escHtml(s.text)}</div></div></div>`).join('') || '<div class="checklist-item"><span class="checklist-ico checklist-run">◌</span><div><b>Ожидание…</b></div></div>';
    pre.textContent = (job && job.log) || 'Журнал пуст';
  };
  for (let i = 0; i < 600; i++) {
    await carbonSleep(1500);
    const d = await api('/api/cascade2/migrate-ssh/status').catch(() => null);
    const job = d && d.job;
    if (!job) continue;
    paint(job);
    if (!job.running) {
      if (job.ok) { showToast('Перенос завершён'); await carbonRefresh(); }
      else showToast('Ошибка переноса: ' + (job.error || 'см. журнал'));
      return;
    }
  }
}

async function carbonCascade2Refresh() {
  try {
    const d = await api('/api/cascade2/status');
    carbon.cascade2 = d;
    await carbonRefresh('Каскад 2 обновлён');
  } catch (e) { showToast(e.message || 'Не удалось обновить'); }
}

async function carbonCascadeMode(mode) {
  const balance = mode === 'balance';
  const message = balance
    ? 'Включить балансировку выходов? Резервные серверы будут подняты как отдельные EU-выходы, клиенты распределятся автоматически.'
    : 'Вернуть обычный каскад? Дополнительные выходы будут остановлены, клиенты снова пойдут через основной awg1.';
  if (!confirm(message)) return;
  showToast(balance ? 'Включаю балансировку…' : 'Возвращаю обычный каскад…');
  const d = await api('/api/cascade/balance/mode', { method: 'POST', body: { mode } });
  if (carbon.cascade) carbon.cascade.balance = d;
  await carbonRefresh(balance ? 'Балансировка включена' : 'Обычный каскад включён');
}

async function carbonAdguardDns53() {
  if (!confirm('Остановить AdGuard Home, перевести plain DNS на порт 53, сделать AdGuard системным резолвером и запустить? Изменения можно откатить.')) return;
  try {
    await api('/api/adguard/dns53', { method: 'POST', body: {} });
    await carbonRefresh('AdGuard переведён на 53');
  } catch (e) {
    showToast(e.message || 'Не удалось перевести AdGuard на 53');
  }
}

async function carbonAdguardDns53Rollback() {
  if (!confirm('Откатить изменения: вернуть прежний порт AdGuard, конфиг и системный резолвер?')) return;
  try {
    await api('/api/adguard/dns53/rollback', { method: 'POST', body: {} });
    await carbonRefresh('Изменения откатаны');
  } catch (e) {
    showToast(e.message || 'Не удалось откатить изменения');
  }
}

async function carbonDnsCascadeCheck() {
  try {
    const d = await api('/api/dns/cascade/check', { method: 'POST', body: {} });
    carbon.dnsCascade = d;
    render();
    showToast('DNS через EU проверен');
  } catch (e) {
    showToast(e.message || 'Не удалось проверить DNS');
  }
}

async function carbonDnsCascadeRoutes() {
  try {
    const d = await api('/api/dns/cascade/routes', { method: 'POST', body: {} });
    carbon.dnsCascade = d;
    render();
    showToast('Маршруты DNS через EU применены');
  } catch (e) {
    showToast(e.message || 'Не удалось применить маршруты');
  }
}

async function carbonDnsCascadeCopy(text) {
  try {
    await navigator.clipboard.writeText(String(text || ''));
    showToast('Скопировано');
  } catch (e) {
    showToast('Не удалось скопировать');
  }
}

async function carbonBalanceSettings() {
  const method = document.getElementById('carbonBalanceMethod')?.value === 'bandwidth' ? 'bandwidth' : 'clients';
  const intervalHours = Number(document.getElementById('carbonBalanceInterval')?.value) || 24;
  const checkSec = Number(document.getElementById('carbonBalanceCheckSec')?.value) || 30;
  const pingTargets = String(document.getElementById('carbonBalancePingTargets')?.value || '').trim();
  const d = await api('/api/cascade/balance/settings', { method: 'POST', body: { method, intervalHours, checkSec, pingTargets } });
  if (carbon.cascade) carbon.cascade.balance = d;
  await carbonRefresh('Настройки проверки сохранены');
}

async function carbonCascadeExitCapacity(id) {
  const st = await api('/api/cascade/status');
  const exit = ((st.balance && st.balance.exits) || []).find(e => e.id === id);
  if (!exit) throw new Error('Выход не найден');
  showCarbonForm({
    title: 'Ширина канала · ' + (exit.iface || exit.name),
    sub: 'Сколько Мбит/с реально даёт этот выход. 0 — не задано.',
    fields: [{ name: 'mbps', label: 'Мбит/с', type: 'number', min: 0, step: 0.1, value: Number(exit.capacity) || 0 }],
    submitText: 'Сохранить',
    onSubmit: async v => {
      await api('/api/cascade/balance/capacity', { method: 'POST', body: { id, mbps: Number(v.mbps) || 0 } });
      await carbonRefresh('Ширина канала сохранена');
    }
  });
}

async function carbonCascadeExitIperf(id) {
  showCarbonForm({
    title: 'Тест канала iperf3',
    sub: 'Если ключ уже сохранён, URL и логин можно не заполнять.',
    fields: [
      { name: 'panelUrl', label: 'URL панели-ответчика', placeholder: 'https://eu.example.com:4446' },
      { name: 'panelUser', label: 'Логин панели', placeholder: 'admin' },
      { name: 'panelPass', label: 'Пароль панели', type: 'password' },
      { name: 'seconds', label: 'Секунд', type: 'number', min: 5, max: 20, value: 10 },
      { name: 'preferPort', label: 'Порт iperf3 (необязательно)', type: 'number', min: 1, max: 65535, placeholder: '5201' },
      { name: 'transport', label: 'Способ', type: 'select', value: 'tunnel', options: [
        { value: 'tunnel', label: 'Только через туннель (рекомендуется)' },
        { value: 'auto', label: 'Авто (iperf3, иначе HTTPS)' },
        { value: 'iperf3', label: 'Только iperf3' },
        { value: 'https', label: 'Только HTTPS' }
      ] }
    ],
    submitText: 'Проверить',
    onSubmit: async v => {
      showToast('Запускаю замер…');
      const d = await api('/api/diag/iperf', {
        method: 'POST',
        body: { exitId: id, panelUrl: v.panelUrl, panelUser: v.panelUser, panelPass: v.panelPass, seconds: Number(v.seconds) || 10, preferPort: Number(v.preferPort) || 0, transport: v.transport || 'tunnel' }
      });
      await carbonRefresh('Канал ' + (d.capacity || 0) + ' Мбит/с' + (d.via === 'https' ? ' (по HTTPS)' : ''));
    }
  });
}

async function carbonDiagIperf() {
  const out = document.getElementById('carbonIperfOut');
  const body = {
    panelUrl: document.getElementById('carbonIperfUrl')?.value.trim() || '',
    panelUser: document.getElementById('carbonIperfUser')?.value.trim() || '',
    panelPass: document.getElementById('carbonIperfPass')?.value || '',
    seconds: Number(document.getElementById('carbonIperfSeconds')?.value) || 10,
    preferPort: Number(document.getElementById('carbonIperfPort')?.value) || 0,
    transport: document.getElementById('carbonIperfTransport')?.value || 'auto'
  };
  if (out) out.textContent = 'Запускаю iperf3… Это может занять до минуты.';
  try {
    const d = await api('/api/diag/iperf', { method: 'POST', body });
    const via = d.via === 'https' ? 'HTTPS через порт панели' : d.via === 'tunnel' ? 'через туннель (awg)' : 'iperf3, порт ' + d.port;
    if (out) out.textContent = `Канал: ${d.capacity} Мбит/с\nОтдача: ${d.upMbps} Мбит/с\nЗагрузка: ${d.downMbps} Мбит/с\nСпособ: ${via}\nСервер: ${d.target}`;
    showToast('Тест канала завершён');
  } catch (e) {
    if (out) out.textContent = e.message || 'Ошибка iperf3';
    throw e;
  }
}

let carbonMtuLast = null;

function carbonMtuRows(items) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return '<div class="muted">Каскадные интерфейсы не найдены.</div>';
  const color = l => l === 'ok' ? 'var(--good)' : l === 'warn' ? 'var(--warn)' : 'var(--bad)';
  const rulesText = it => (it.rules && it.rules.length)
    ? it.rules.map(r => (r.clamp ? 'PMTU' : 'MSS ' + r.mss) + (r.global ? ' (общий)' : ' (' + (r.dir === 'out' ? '→' : r.dir === 'in' ? '←' : '↔') + ')')).join(' · ')
    : 'нет правил';
  return `<div class="list">${list.map(it => `<div class="list-row" style="display:block">
      <div style="display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline">
        <b>${escHtml(it.name || it.iface || '')}</b>
        <span class="muted mono">${escHtml(it.iface || '')}</span>
        <span class="mono">MTU ${it.mtu || '—'}</span>
        <span class="mono muted">${escHtml(rulesText(it))}</span>
      </div>
      <div style="margin-top:5px;font-size:12.5px;line-height:1.45;color:${color(it.level)}">${escHtml(it.advice || '')}</div>
    </div>`).join('')}</div>`;
}

function carbonMtuPaint(items) {
  const box = document.getElementById('carbonMtuBox');
  if (box) box.innerHTML = carbonMtuRows(items);
  const tagEl = document.getElementById('carbonMtuTag');
  if (tagEl) {
    const bad = (items || []).filter(i => !i.ok).length;
    tagEl.textContent = bad ? 'проблем: ' + bad : 'в порядке';
    tagEl.className = 'tag ' + (bad ? 'warn' : 'good');
  }
}

// ---------------------------------------------------------------------------
// Мониторинг канала: график отдачи/скачивания через туннель.
// ---------------------------------------------------------------------------
function carbonMonitorPaint(d) {
  const tag = document.getElementById('carbonMonitorTag');
  const out = document.getElementById('carbonMonitorOut');
  const chart = document.getElementById('carbonMonitorChart');
  const pts = (d && d.points) || [];
  if (tag) tag.textContent = d && d.running ? ('идёт · каждые ' + d.intervalMin + ' мин') : 'остановлен';
  if (chart) {
    const last = pts.slice(-120);
    if (last.length < 2) {
      chart.innerHTML = '<div class="muted">Пока нет данных — запустите мониторинг.</div>';
    } else {
      const w = 600, h = 120, pad = 6;
      const max = Math.max(10, ...last.map(p => Math.max(Number(p.up) || 0, Number(p.down) || 0)));
      const x = i => pad + i * (w - pad * 2) / (last.length - 1);
      const y = v => h - pad - (Math.max(0, Number(v) || 0) / max) * (h - pad * 2);
      const line = k => last.map((p, i) => `${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(' ');
      chart.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:120px;background:var(--surface-2);border-radius:8px"><polyline fill="none" stroke="#5b8cff" stroke-width="2" points="${line('up')}"/><polyline fill="none" stroke="#2dd4a7" stroke-width="2" points="${line('down')}"/></svg>` +
        `<div class="muted" style="margin-top:4px">синий — отдача, зелёный — скачивание · максимум ${max.toFixed(1)} Мбит/с · точек ${last.length}</div>`;
    }
  }
  if (out) {
    const last = pts.slice(-8).reverse();
    out.textContent = last.length
      ? last.map(p => `${new Date(p.t).toLocaleString()} · ↑ ${Number(p.up).toFixed(1)} · ↓ ${Number(p.down).toFixed(1)} Мбит/с · CPU ${p.cpu}%${p.ok ? '' : ' · ' + (p.error || 'ошибка')}`).join('\n')
      : 'Данных пока нет.';
  }
}

async function carbonMonitorLoad() {
  try { carbonMonitorPaint(await api('/api/diag/monitor')); } catch (e) { /* тихо */ }
}

async function carbonMonitorStart() {
  const intervalMin = Number(document.getElementById('carbonMonitorInterval')?.value) || 5;
  const hours = Number(document.getElementById('carbonMonitorHours')?.value) || 0;
  try {
    const d = await api('/api/diag/monitor/start', { method: 'POST', body: { intervalMin, hours, seconds: 10, exitId: 'primary', iface: 'awg1' } });
    carbonMonitorPaint(d);
    showToast('Мониторинг запущен: каждые ' + d.intervalMin + ' мин');
  } catch (e) { showToast(e.message || 'Не удалось запустить'); }
}

async function carbonMonitorStop() {
  try {
    const d = await api('/api/diag/monitor/stop', { method: 'POST', body: {} });
    carbonMonitorPaint(d);
    showToast('Мониторинг остановлен');
  } catch (e) { showToast(e.message || 'Не удалось остановить'); }
}

async function carbonBbrLoad() {
  try {
    const d = await api('/api/system/bbr');
    const tag = document.getElementById('carbonBbrTag');
    const out = document.getElementById('carbonBbrOut');
    if (tag) tag.textContent = d.enabled ? 'BBR включён' : 'BBR выключен';
    if (out) out.textContent = `Алгоритм: ${d.current}\nОчередь: ${d.qdisc}\nДоступно: ${d.available}`;
  } catch (e) { /* тихо */ }
}

async function carbonBbrToggle() {
  try {
    const cur = await api('/api/system/bbr');
    const d = await api('/api/system/bbr', { method: 'POST', body: { enabled: !cur.enabled } });
    await carbonBbrLoad();
    showToast(d.enabled ? 'BBR включён' : 'BBR выключен');
  } catch (e) { showToast(e.message || 'Не удалось переключить BBR'); }
}

async function carbonMtuLoad() {
  const box = document.getElementById('carbonMtuBox');
  try {
    const d = await api('/api/cascade/mtu');
    carbonMtuPaint(d.items || []);
  } catch (e) {
    if (box) box.innerHTML = `<div class="muted">${escHtml(e.message || 'Не удалось прочитать MTU')}</div>`;
  }
}

async function carbonMtuTest() {
  const out = document.getElementById('carbonMtuOut');
  const host = document.getElementById('carbonMtuHost')?.value.trim() || '1.1.1.1';
  if (out) out.textContent = 'Измеряю PMTU через туннель (ping с DF), это несколько секунд…';
  try {
    const d = await api('/api/cascade/mtu/test', { method: 'POST', body: { host } });
    carbonMtuLast = d.items || [];
    carbonMtuPaint(d.items || []);
    const lines = (d.items || []).map(i => {
      const head = `${i.iface}: PMTU ${i.pmtu || '—'}${i.mtu ? ' (интерфейс ' + i.mtu + ')' : ''} · рекомендуется MSS ${i.recommendedMss || '—'}`;
      return head + '\n  ' + (i.suggestion || '');
    });
    if (out) out.textContent = lines.join('\n\n') || 'Нет данных';
    showToast('Замер MTU готов — панель предлагает параметры');
  } catch (e) {
    if (out) out.textContent = e.message || 'Ошибка замера MTU';
  }
}

function carbonMtuApply() {
  const first = (carbonMtuLast && carbonMtuLast[0]) || {};
  const prefMtu = first.recommendedMtu || first.pmtu || '';
  const prefMss = first.recommendedMss || '';
  showCarbonForm({
    title: 'Применить MTU и клампинг',
    sub: 'MTU меняется в конфиге туннеля и перезапускает интерфейс. Клампинг ставится в обе стороны и сохраняется в systemd.',
    fields: [
      { name: 'mtu', label: 'MTU (пусто — не менять)', type: 'number', min: 576, max: 1500, placeholder: String(prefMtu || '') },
      { name: 'mode', label: 'Клампинг', type: 'select', value: 'clamp', options: [
        { value: 'clamp', label: 'По PMTU (рекомендуется)' },
        { value: 'set', label: 'Явный MSS' }
      ] },
      { name: 'mss', label: 'MSS (для явного режима)', type: 'number', min: 536, max: 1460, placeholder: String(prefMss || '') }
    ],
    submitText: 'Применить',
    onSubmit: async v => {
      const body = { mode: v.mode === 'set' ? 'set' : 'clamp' };
      const mtu = Number(v.mtu) || 0;
      if (mtu) body.mtu = mtu;
      if (body.mode === 'set' && Number(v.mss)) body.mss = Number(v.mss);
      const d = await api('/api/cascade/mtu/apply', { method: 'POST', body });
      carbonMtuLast = d.items || null;
      carbonMtuPaint(d.items || []);
      const out = document.getElementById('carbonMtuOut');
      if (out) out.textContent = (d.applied || []).map(a => `${a.iface}: MTU ${a.mtu}, MSS ${a.mode === 'set' ? a.mss : 'по PMTU'}, снято старых правил ${a.removed}${a.confPatched ? ', PostUp обновлён' : ''}`).join('\n');
      await carbonRefresh('MTU и клампинг обновлены');
    }
  });
}

async function carbonMtuClients() {
  let d = {};
  try {
    d = await api('/api/cascade/mtu/clients');
  } catch (e) {
    showToast(e.message || 'Не удалось прочитать MTU клиентов');
    return;
  }
  const bad = d.mismatched || [];
  const names = bad.slice(0, 5).map(c => c.name + ' (' + (c.mtu || 'без MTU') + ')').join(', ');
  showCarbonForm({
    title: 'MTU клиентских конфигов',
    sub: `Путь держит ${d.suggested || '—'} байт · конфигов ${d.total || 0}${bad.length ? ' · расходятся ' + bad.length + (names ? ': ' + names + (bad.length > 5 ? '…' : '') : '') : ' · все совпадают'}. Значение хранится в панели и возвращается после перегенерации конфигов.`,
    fields: [
      { name: 'mtu', label: 'MTU для всех клиентов', type: 'number', value: d.suggested || d.default || 1200, min: 576, max: 1500 }
    ],
    submitText: 'Применить всем',
    onSubmit: async v => {
      const mtu = Number(v.mtu) || 0;
      if (!mtu) throw new Error('Укажите MTU 576…1500');
      const r = await api('/api/cascade/mtu/clients', { method: 'POST', body: { mtu } });
      const out = document.getElementById('carbonMtuOut');
      if (out) {
        out.textContent = `MTU клиентских конфигов: ${r.mtu}\nОбновлено: ${r.applied} из ${r.total}`
          + ((r.failed || []).length ? '\nОшибки: ' + r.failed.map(f => f.name + ': ' + f.error).join('; ') : '')
          + '\nКлиенты должны переимпортировать профиль, иначе останется старый MTU.';
      }
      await carbonRefresh('MTU клиентов обновлён: ' + r.mtu);
    }
  });
}

function carbonMtuCreds() {
  return {
    panelUrl: document.getElementById('carbonIperfUrl')?.value.trim() || '',
    panelUser: document.getElementById('carbonIperfUser')?.value.trim() || '',
    panelPass: document.getElementById('carbonIperfPass')?.value || ''
  };
}

async function carbonMtuRemote(apply) {
  const out = document.getElementById('carbonMtuOut');
  const box = document.getElementById('carbonMtuBox');
  const creds = carbonMtuCreds();
  if (!creds.panelUrl || !creds.panelUser || !creds.panelPass) {
    if (out) out.textContent = 'Заполните URL, логин и пароль панели-ответчика в блоке «Тест канала iperf3» выше — эти же данные используются для проверки и правки MTU на второй стороне.';
    return;
  }
  if (out) out.textContent = apply ? 'Применяю клампинг на ответной панели…' : 'Читаю MTU с ответной панели…';
  try {
    if (apply) {
      const d = await api('/api/cascade/mtu/remote-apply', { method: 'POST', body: { ...creds, mode: 'clamp' } });
      const applied = (d.result && d.result.applied) || [];
      const persist = d.result && d.result.persist;
      if (out) {
        out.textContent = `Ответная панель ${d.url}\n` + applied.map(a => `${a.iface}: MSS ${a.mode === 'set' ? a.mss : 'по PMTU'}, снято старых правил ${a.removed}${a.confPatched ? ', PostUp обновлён' : ''}`).join('\n')
          + (persist ? `\nСохранение: ${persist.unit} ${persist.enabled ? 'включён' : 'не включён'}${persist.active ? ', активен' : ''}` : '');
      }
      const remoteItems = (d.result && d.result.items) || [];
      if (box && remoteItems.length) box.innerHTML = `<div class="muted" style="margin-bottom:6px">Ответная панель ${escHtml(d.url)}</div>` + carbonMtuRows(remoteItems);
      showToast('Клампинг на ответной панели обновлён');
      return;
    }
    const d = await api('/api/cascade/mtu/remote', { method: 'POST', body: creds });
    const items = (d.remote && d.remote.items) || [];
    if (out) {
      out.textContent = `Ответная панель ${d.url}${d.via === 'agent' ? ' (по ключу iperf)' : ''}\n\n` + (items.length
        ? items.map(i => `${i.iface}: MTU ${i.mtu || '—'} · MSS ${i.expectedMss || '—'}\n  ${i.advice}`).join('\n')
        : 'Панель не вернула каскадных интерфейсов.');
    }
    if (box && items.length) box.innerHTML = `<div class="muted" style="margin-bottom:6px">Ответная панель ${escHtml(d.url)}</div>` + carbonMtuRows(items);
  } catch (e) {
    if (out) out.textContent = e.message || 'Ошибка';
  }
}

async function carbonCascadeIfacesSave() {
  const ifaces = [...document.querySelectorAll('[data-cascade-iface]:checked')].map(x => x.value);
  if (!ifaces.length) throw new Error('Выберите хотя бы один интерфейс');
  // Запоминаем выбор сразу: он нужен форме сборки, даже если маршруты
  // ещё не созданы или скрипт старого формата.
  carbon.cascadeInterfaces = { ...(carbon.cascadeInterfaces || {}), selected: ifaces };
  carbon.storeClientIfaces = ifaces;
  try {
    await api('/api/cascade/interfaces', { method: 'POST', body: { interfaces: ifaces } });
    await carbonRefresh('Интерфейсы каскада: ' + ifaces.join(', '));
  } catch (e) {
    showToast('Интерфейсы выбраны: ' + ifaces.join(', ') + '. Применятся после установки каскада.');
  }
}

async function carbonCascadeBuild() {
  const localRole = (carbon.cascade && carbon.cascade.role)
    || (carbon.cascade2 && carbon.cascade2.role)
    || 'ru';
  showCarbonForm({
    title: 'Построить каскад RU → EU',
    sub: 'Панель по SSH настроит вторую сторону. На панели EU мастер сам настроит RU-вход. Это может занять 5–15 минут. Профиль мимикрии и SNI используются в режиме «Архитектор».',
    fields: [
      { name: 'role', label: 'Роль этого сервера', type: 'select', options: [{ value: 'ru', label: 'Вход (RU)' }, { value: 'eu', label: 'Выход (EU)' }], value: localRole === 'eu' ? 'eu' : 'ru' },
      { name: 'version', label: 'Версия AWG', type: 'select', options: ['3.1', '2.0', '1.5'] },
      { name: 'port', label: 'UDP-порт AWG (обе стороны)', value: '3977', type: 'number', min: 1, max: 65535 },
      { name: 'peerHost', label: 'IP второй стороны', placeholder: '203.0.113.20' },
      { name: 'peerPort', label: 'SSH-порт', value: '22' },
      { name: 'peerUser', label: 'SSH-пользователь', value: 'root' },
      { name: 'peerPass', label: 'Пароль root', type: 'password' },
      { name: 'obfMode', label: 'Обфускация', type: 'select', value: 'architect', options: [{ value: 'installer', label: 'Как у установщика' }, { value: 'architect', label: 'Архитектор' }, { value: 'custom', label: 'Свои параметры' }] },
      { name: 'obfProfile', label: 'Профиль мимикрии', type: 'select', value: 'quic', options: [
        { value: 'quic', label: 'QUIC' },
        { value: 'tls', label: 'TLS 1.3' },
        { value: 'dtls', label: 'DTLS 1.2' },
        { value: 'dtls13', label: 'DTLS 1.3' },
        { value: 'sip', label: 'SIP' },
        { value: 'dns', label: 'DNS' },
        { value: 'noise', label: 'Noise' }
      ] },
      { name: 'obfIntensity', label: 'Интенсивность', type: 'select', value: 'medium', options: [
        { value: 'low', label: 'Низкая' },
        { value: 'medium', label: 'Средняя' },
        { value: 'high', label: 'Высокая' }
      ] },
      { name: 'obfSni', label: 'SNI для TLS-мимикрии (необязательно)', placeholder: 'ozon.ru' },
      { name: 'keepPackages', label: 'Установка без очистки системы (сохранить пакеты)', type: 'checkbox', value: true },
      { name: 'ifaces', label: 'Клиентские интерфейсы', value: (carbon.cascadeInterfaces && carbon.cascadeInterfaces.selected && carbon.cascadeInterfaces.selected.length ? carbon.cascadeInterfaces.selected : ['awg0']).join(', ') },
      { name: 'extraRuNets', label: 'Доп. сети RU', placeholder: '10.0.0.0/8, 192.168.0.0/16' }
    ],
    submitText: 'Построить каскад',
    danger: true,
    onSubmit: async v => {
      if (!v.peerHost || !v.peerPass) throw new Error('Укажите IP второй стороны и пароль root');
      const port = Number(v.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('UDP-порт AWG: нужен 1–65535');
      // Проверяем SSH до запуска: понятная ошибка вместо долгой сборки.
      const check = await api('/api/cascade/ssh-check', {
        method: 'POST',
        body: { peerHost: v.peerHost.trim(), peerPort: v.peerPort || '22', peerUser: v.peerUser || 'root', peerPass: v.peerPass }
      });
      if (!check.ok) throw new Error('SSH: ' + (check.reason || 'нет доступа ко второй стороне'));
      const body = {
        role: v.role, version: v.version, peerHost: v.peerHost.trim(), peerPort: v.peerPort || '22',
        peerUser: v.peerUser || 'root', peerPass: v.peerPass,
        port, keepPackages: v.keepPackages !== false,
        obfMode: v.obfMode, obfProfile: v.obfProfile, obfIntensity: v.obfIntensity || 'medium',
        obfSni: String(v.obfSni || '').trim(),
        obfSource: '', ifaces: String(v.ifaces || '').split(/[\s,]+/).filter(Boolean),
        extraRuNets: String(v.extraRuNets || '').split(/[\s,]+/).filter(Boolean)
      };
      await api('/api/cascade/ssh-install', { method: 'POST', body });
      showToast('Сборка каскада запущена');
      carbonWatchCascadeJob(true);
    }
  });
}

async function carbonCascadeManual() {
  showCarbonForm({
    title: 'Каскад вручную',
    sub: 'Вставьте конфиг второй стороны и выберите интерфейсы',
    fields: [
      { name: 'config', label: 'Конфиг клиента EU', type: 'textarea', rows: 10 },
      { name: 'ifaces', label: 'Клиентские интерфейсы', value: (carbon.cascadeInterfaces && carbon.cascadeInterfaces.selected && carbon.cascadeInterfaces.selected.length ? carbon.cascadeInterfaces.selected : ['awg0']).join(', ') },
      { name: 'extraRuNets', label: 'Доп. сети RU', placeholder: '10.0.0.0/8' },
      { name: 'peerHost', label: 'IP второй стороны', placeholder: 'Необязательно' },
      { name: 'peerUser', label: 'SSH-пользователь', value: 'root' },
      { name: 'peerPass', label: 'Пароль root', type: 'password' },
      { name: 'peerClient', label: 'Имя клиента', value: 'ru_host' }
    ],
    submitText: 'Настроить каскад',
    danger: true,
    onSubmit: async v => {
      if (!v.config.trim() && !(v.peerHost.trim() && v.peerUser.trim())) throw new Error('Вставьте конфиг или заполните данные второй стороны');
      const d = await api('/api/cascade/setup', {
        method: 'POST',
        body: {
          config: v.config, ifaces: String(v.ifaces || '').split(/[\s,]+/).filter(Boolean),
          extraRuNets: v.extraRuNets, peerHost: v.peerHost.trim(), peerUser: v.peerUser.trim(),
          peerPass: v.peerPass, peerClient: v.peerClient.trim()
        }
      });
      await carbonRefresh('Каскад настроен: ' + (d.role === 'ru' ? 'RU' : 'EU') + ' · ' + (d.endpoint || '—'));
    }
  });
}

function showCarbonCleanupChecklist(host, mode) {
  const full = mode === 'full';
  const keep = mode === 'keep-awg';
  const modal = document.createElement('div');
  modal.className = 'modal';
  const peerLabel = host ? 'Вторая сторона ' + host : 'Вторая сторона';
  modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title">Удаление каскада</div><div class="modal-sub">${host ? 'Очищаю этот сервер и ' + escHtml(host) : 'Очищаю этот сервер'}</div></div><button class="icon-btn" data-cleanup-close aria-label="Закрыть">✕</button></div><div class="checklist" data-cleanup-list style="max-height:45vh;overflow:auto"></div><div class="modal-actions"><button class="btn" data-cleanup-close>Закрыть</button></div></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  modal.querySelectorAll('[data-cleanup-close]').forEach(b => b.addEventListener('click', () => modal.remove()));
  const list = modal.querySelector('[data-cleanup-list]');
  const paint = items => {
    list.innerHTML = items.map(s => {
      const ico = s.run ? '◌' : s.ok ? '✓' : '✕';
      const cls = s.run ? 'checklist-run' : s.ok ? 'checklist-ok' : 'checklist-err';
      return `<div class="checklist-item"><span class="checklist-ico ${cls}">${ico}</span><div><b class="${cls}">${escHtml(s.title)}</b><div class="checklist-desc">${escHtml(s.text)}</div></div></div>`;
    }).join('');
  };
  paint([
    { title: 'Этот сервер', text: full ? 'Останавливаю службы, удаляю правила, клиентов и AWG' : keep ? 'Останавливаю службы, удаляю правила, клиентов, обфускацию и порты; AWG остаётся' : 'Останавливаю службы и удаляю только каскад', run: true },
    host
      ? { title: peerLabel, text: full ? 'Подключаюсь по SSH, удаляю каскад, клиентов и AWG' : keep ? 'Подключаюсь по SSH, удаляю каскад, клиентов, обфускацию и порты; AWG остаётся' : 'Подключаюсь по SSH и удаляю только каскад', run: true }
      : { title: peerLabel, text: 'Не указана — очистится только этот сервер', ok: false }
  ]);
  return {
    done(steps) {
      const items = steps && steps.length ? steps : [{ title: 'Готово', text: 'Каскад удалён', ok: true }];
      const failed = items.some(s => s.ok === false);
      paint(items.map(s => ({ title: s.title, text: s.text, ok: s.ok !== false })));
      if (failed) {
        list.insertAdjacentHTML('beforeend', '<div class="notice warn" style="margin-top:10px">Где-то очистка не завершилась. Проверьте красный пункт; локальная часть уже очищена.</div>');
      }
    },
    fail(msg) {
      paint([{ title: 'Ошибка удаления', text: String(msg || 'неизвестно'), ok: false }]);
    }
  };
}

async function carbonCascadeCleanup() {
  showCarbonForm({
    title: 'Удалить каскад',
    sub: 'Удаляет каскад 1 и 2: правила DNAT, пометки, ipset, туннель awg1, скрипты, состояние. Режим можно выбрать: оставить AWG, удалить всё или снять только каскад.',
    fields: [
      { name: 'mode', label: 'Что удалить', type: 'select', value: 'keep-awg', options: [
        { value: 'keep-awg', label: 'Каскад + клиенты + обфускация + порты, AWG оставить' },
        { value: 'full', label: 'Полностью, включая AWG' },
        { value: 'cascade', label: 'Только каскад (клиенты и AWG остаются)' }
      ] },
      { name: 'peerHost', label: 'IP второй стороны', placeholder: 'Необязательно' },
      { name: 'peerPort', label: 'SSH-порт', value: '22' },
      { name: 'peerUser', label: 'SSH-пользователь', value: 'root' },
      { name: 'peerPass', label: 'Пароль root второй стороны', type: 'password' }
    ],
    submitText: 'Удалить каскад',
    danger: true,
    onSubmit: async v => {
      const peerHost = String(v.peerHost || '').trim();
      if (peerHost && !v.peerPass) throw new Error('Укажите пароль root второй стороны или очистите поле IP');
      const mode = v.mode === 'full' ? 'full' : v.mode === 'cascade' ? 'cascade' : 'keep-awg';
      const progress = showCarbonCleanupChecklist(peerHost, mode);
      try {
        const d = await api('/api/cascade/cleanup', {
          method: 'POST',
          body: {
            peerHost, peerPort: v.peerPort || '22', peerUser: v.peerUser || 'root',
            peerPass: v.peerPass || '', peerClient: 'ru_host', mode
          }
        });
        progress.done(d.steps || []);
        await carbonRefresh('Каскад удалён');
      } catch (e) {
        progress.fail((e && e.message) || 'Не удалось удалить каскад');
      }
    }
  });
}

async function carbonAdguardConfig() {
  let st = {};
  try { st = await api('/api/warp/status'); carbon.warp = st; } catch (e) { st = carbon.warp || {}; }
  const isIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(v || '').trim()) && String(v).split('.').every(x => Number(x) <= 255);
  let defaultIp = carbon.server && carbon.server.ip;
  if (!isIp(defaultIp)) {
    try {
      const info = await api('/api/server-info');
      carbon.server = { ...(carbon.server || {}), ...(info || {}) };
      defaultIp = info && info.ip;
    } catch (e) { /* ignore */ }
  }
  if (!isIp(defaultIp)) defaultIp = location.hostname || '';
  const services = (Array.isArray(st.services) ? st.services : []).filter(s => Array.isArray(s.domains) && s.domains.length);
  const selectedIds = new Set(services.filter(s => s.route === 'warp' || (s.route == null && s.selected)).map(s => s.id));
  const chips = services.map(s => `<label class="chip ${selectedIds.has(s.id) ? 'on' : ''}" style="cursor:pointer"><input type="checkbox" data-adg-service value="${escHtml(s.id)}" ${selectedIds.has(s.id) ? 'checked' : ''} onchange="this.closest('label').classList.toggle('on',this.checked)"> ${escHtml(s.label)}</label>`).join('');
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title">Конфиг для AdGuard Home</div><div class="modal-sub">Пользовательские правила: домены выбранных сервисов → IP сервера</div></div><button class="icon-btn" data-adg-close>✕</button></div>
    <label class="field"><span>IP для A-записи</span><input id="carbonAdgIp" value="${escHtml(defaultIp)}" placeholder="203.0.113.10"></label>
    <div class="card-sub" style="margin:14px 0 8px">Сервисы</div>
    <div class="chips" id="carbonAdgServices">${chips || '<span class="muted">Сервисы не найдены</span>'}</div>
    <div class="page-actions" style="margin-top:12px"><button class="btn btn-sm" data-adg-all>Все</button><button class="btn btn-sm" data-adg-none>Снять все</button><button class="btn btn-primary" data-adg-build>Сформировать</button><button class="btn" data-adg-copy>${icon('copy')}Копировать</button><button class="btn" data-adg-download>${icon('download')}Скачать .txt</button></div>
    <pre class="code" data-adg-out style="margin-top:14px;padding:12px;white-space:pre-wrap;max-height:45vh;overflow:auto">Нажмите «Сформировать»</pre></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  modal.querySelector('[data-adg-close]').addEventListener('click', () => modal.remove());
  const ipInput = modal.querySelector('#carbonAdgIp');
  const out = modal.querySelector('[data-adg-out]');
  const boxes = [...modal.querySelectorAll('[data-adg-service]')];
  const build = () => {
    const ip = ipInput.value.trim() || defaultIp;
    const ids = new Set(boxes.filter(x => x.checked).map(x => x.value));
    const names = services.filter(s => ids.has(s.id)).map(s => s.label);
    const domains = [...new Set(services.filter(s => ids.has(s.id)).flatMap(s => s.domains || [])
      .map(d => String(d).trim().replace(/^www\d*\./i, ''))
      .filter(Boolean))];
    if (!domains.length) { out.textContent = 'Выберите хотя бы один сервис'; return ''; }
    const text = `# AdGuard Home — пользовательские правила\n# IP: ${ip}\n# Сервисы: ${names.join(', ')}\n\n` + domains.map(d => `||${d}^$dnsrewrite=NOERROR;A;${ip}`).join('\n') + '\n';
    out.textContent = text;
    return text;
  };
  modal.querySelector('[data-adg-all]').addEventListener('click', () => { boxes.forEach(x => { x.checked = true; x.closest('label').classList.add('on'); }); build(); });
  modal.querySelector('[data-adg-none]').addEventListener('click', () => { boxes.forEach(x => { x.checked = false; x.closest('label').classList.remove('on'); }); build(); });
  boxes.forEach(x => x.addEventListener('change', build));
  modal.querySelector('[data-adg-build]').addEventListener('click', build);
  modal.querySelector('[data-adg-copy]').addEventListener('click', () => { const t = build(); if (t) copyText(t); });
  modal.querySelector('[data-adg-download]').addEventListener('click', () => {
    const t = build();
    if (!t) return;
    const blob = new Blob([t], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'adguard-home-rules.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    showToast('Файл adguard-home-rules.txt скачан');
  });
  build();
}

async function carbonAdguardStats() {
  let auto = null;
  try { auto = await api('/api/adguard/autodetect'); } catch (e) {}
  showCarbonForm({
    title: 'AdGuard Home',
    sub: auto && auto.found ? 'Найден: ' + auto.url : 'Укажите адрес API',
    fields: [
      { name: 'url', label: 'URL API', value: auto && auto.url ? auto.url : '', placeholder: 'http://127.0.0.1:3001' },
      { name: 'user', label: 'Логин', value: auto && auto.user ? auto.user : '' },
      { name: 'pass', label: 'Пароль', type: 'password' }
    ],
    submitText: 'Проверить',
    onSubmit: async v => {
      const d = await api('/api/adguard/stats', { method: 'POST', body: { url: v.url.trim(), user: v.user.trim(), pass: v.pass } });
      showCarbonTextModal('AdGuard: статистика', 'Запросов: ' + (d.num_dns_queries ?? '—') + '\nЗаблокировано: ' + (d.num_blocked_filtering ?? '—') + '\nSafebrowsing: ' + (d.num_replaced_safebrowsing ?? '—'));
    }
  });
}

async function carbonWarpServicesSave() {
  const services = [...document.querySelectorAll('#carbonWarpServices input[data-warp-service]:checked')].map(x => x.value);
  await api('/api/warp/services', { method: 'POST', body: { services } });
  try { carbon.warp = await api('/api/warp/status'); } catch (e) { /* ignore */ }
  render();
  showToast('Сервисы WARP сохранены: ' + services.length);
}

function carbonWarpServicesSelect(mode) {
  document.querySelectorAll('#carbonWarpServices label.chip').forEach(label => {
    const input = label.querySelector('input[data-warp-service]');
    if (!input) return;
    if (mode === 'ai' && String(label.dataset.warpGroup || '').toLowerCase() === 'ai') input.checked = true;
    if (mode === 'none') input.checked = false;
    label.classList.toggle('on', input.checked);
  });
}

async function carbonWarpPanel() {
  let st = {};
  try { st = await api('/api/warp/status'); } catch (e) {}
  const modal = document.createElement('div');
  modal.className = 'modal';
  const summary = st.installed
    ? `Xray: ${st.xrayActive ? 'активен' : 'остановлен'} (${st.listenIp || '—'}:${st.listenPort || '—'}) · WARP: ${st.connected ? 'подключён' : 'не подключён'} · SOCKS: ${st.socksPort || '—'}`
    : 'WARP не установлен.';
  const rows = (st.services || []).map(s => {
    const route = s.route || 'warp';
    const radio = (value, label) => `<label class="warp-radio" title="${label}"><input type="radio" name="warp-route-${escHtml(s.id)}" data-warp-route data-service-id="${escHtml(s.id)}" value="${value}" ${route === value ? 'checked' : ''}><span>${label}</span></label>`;
    return `<div class="warp-route-row"><span class="warp-service-name"><b>${escHtml(s.label)}</b>${s.overridden ? '<span class="tag">изменён</span>' : ''}<button class="row-action" data-warp-custom-edit="${escHtml(s.id)}" title="Редактировать сервис">${icon('edit')}</button>${s.overridden ? `<button class="row-action" data-warp-custom-reset="${escHtml(s.id)}" title="Сбросить к стандартным">${icon('refresh')}</button>` : ''}${s.custom ? `<button class="row-action" data-warp-custom-delete="${escHtml(s.id)}" title="Удалить сервис">${icon('trash')}</button>` : ''}</span>${radio('warp', 'В WARP')}${radio('direct', 'Напрямую')}${radio('off', 'Отключено')}</div>`;
  }).join('');
  modal.innerHTML = `<div class="modal-card modal-wide"><div class="modal-head"><div><div class="modal-title">WARP + Xray</div><div class="modal-sub">${escHtml(summary)}</div></div><button class="icon-btn" data-warp-close>✕</button></div>
    <div class="page-actions" style="flex-wrap:wrap"><button class="btn btn-primary" data-warp-action="power-on">Включить</button><button class="btn" data-warp-action="power-off">Остановить</button><button class="btn" data-warp-action="test">Проверить WARP</button><button class="btn" data-warp-custom>Сервисы</button></div>
    <div class="donut-note" style="margin-top:12px">Слева — через WARP. В центре — напрямую с IP сервера (только если Google считает этот IP «своим» регионом). Справа — сервис отключён. Кнопка «Проверить WARP» показывает выходной IP и регион, которым видит Google.</div>
    <div class="page-actions" style="margin-top:12px"><button class="btn btn-sm" data-warp-preset="all-warp">Все в WARP</button><button class="btn btn-sm" data-warp-preset="v2">Всё AI в WARP</button><button class="btn btn-sm" data-warp-preset="all-direct">Все напрямую</button><button class="btn btn-sm" data-warp-preset="all-off">Все отключить</button></div>
    <div class="warp-route-table" style="margin-top:12px"><div class="warp-route-row head"><span>Сервис</span><span>В WARP</span><span>Напрямую</span><span>Отключено</span></div>${rows || '<div class="empty-row">Сервисы не найдены</div>'}</div>
    <div class="page-actions" style="margin-top:14px"><button class="btn btn-primary" data-warp-apply>Применить</button></div>
    <pre class="code" data-warp-out style="margin-top:14px;padding:12px;white-space:pre-wrap;max-height:36vh;overflow:auto">Готово</pre></div>`;
  document.body.appendChild(modal);
  modal.hidden = false;
  modal.querySelector('[data-warp-close]').addEventListener('click', () => modal.remove());
  const out = modal.querySelector('[data-warp-out]');
  const radios = [...modal.querySelectorAll('[data-warp-route]')];
  modal.querySelectorAll('[data-warp-preset]').forEach(b => b.addEventListener('click', () => {
    const mode = b.dataset.warpPreset;
    radios.forEach(x => {
      if (mode === 'all-warp') x.checked = x.value === 'warp';
      else if (mode === 'all-direct') x.checked = x.value === 'direct';
      else if (mode === 'all-off') x.checked = x.value === 'off';
      else if (mode === 'v2') x.checked = x.value === 'warp';
    });
  }));
  modal.querySelector('[data-warp-custom]').addEventListener('click', () => {
    showCarbonForm({
      title: 'Свой сервис',
      sub: 'Название и домены через запятую или с новой строки',
      fields: [
        { name: 'label', label: 'Название', placeholder: 'Например, My AI' },
        { name: 'domains', label: 'Домены', type: 'textarea', rows: 6, placeholder: 'example.com\napi.example.com' }
      ],
      submitText: 'Добавить',
      onSubmit: async v => {
        if (!v.label.trim()) throw new Error('Укажите название');
        await api('/api/warp/custom', { method: 'POST', body: { label: v.label.trim(), domains: v.domains } });
        modal.remove();
        await carbonWarpPanel();
      }
    });
  });
  modal.querySelectorAll('[data-warp-custom-edit]').forEach(b => b.addEventListener('click', () => {
    const id = b.dataset.warpCustomEdit;
    const svc = (st.services || []).find(x => x.id === id);
    if (!svc) return;
    showCarbonForm({
      title: 'Редактировать сервис',
      sub: 'Название и домены через запятую или с новой строки',
      fields: [
        { name: 'label', label: 'Название', value: svc.label },
        { name: 'domains', label: 'Домены', type: 'textarea', rows: 6, value: (svc.domains || []).join('\n') }
      ],
      submitText: 'Сохранить',
      onSubmit: async v => {
        if (!v.label.trim()) throw new Error('Укажите название');
        await api('/api/warp/custom', { method: 'POST', body: { id, label: v.label.trim(), domains: v.domains } });
        modal.remove();
        await carbonWarpPanel();
      }
    });
  }));
  modal.querySelectorAll('[data-warp-custom-reset]').forEach(b => b.addEventListener('click', async () => {
    const id = b.dataset.warpCustomReset;
    if (!confirm('Сбросить домены сервиса к стандартным?')) return;
    try {
      await api('/api/warp/override/' + encodeURIComponent(id), { method: 'DELETE' });
      modal.remove();
      await carbonWarpPanel();
    } catch (e) { out.textContent = e.message; }
  }));
  modal.querySelectorAll('[data-warp-custom-delete]').forEach(b => b.addEventListener('click', async () => {
    const id = b.dataset.warpCustomDelete;
    if (!confirm('Удалить свой сервис?')) return;
    try {
      await api('/api/warp/custom/' + encodeURIComponent(id), { method: 'DELETE' });
      modal.remove();
      await carbonWarpPanel();
    } catch (e) { out.textContent = e.message; }
  }));
  modal.querySelector('[data-warp-apply]').addEventListener('click', async () => {
    try {
      const routes = {};
      radios.forEach(x => { if (x.checked) routes[x.dataset.serviceId] = x.value; });
      if (!confirm('Маршруты будут применены: WARP, напрямую и отключённые. Продолжить?')) return;
      await api('/api/warp/routes', { method: 'POST', body: { routes } });
      const d = await api('/api/install/module', { method: 'POST', body: { module: 'warp', warpMode: 'v2', listenIp: '0.0.0.0', listenPort: '443', socksPort: st.socksPort || '40000' } });
      await carbonWatchInstall(d && d.logFile, 'Установка WARP/Xray');
      carbon.warp = await api('/api/warp/status').catch(() => null);
      render();
      out.textContent = d.logFile ? 'Маршруты сохранены, установка запущена. Журнал: ' + d.logFile : 'Маршруты сохранены, установка запущена';
    } catch (e) { out.textContent = e.message; }
  });
  modal.querySelectorAll('[data-warp-action]').forEach(b => b.addEventListener('click', async () => {
    const a = b.dataset.warpAction;
    try {
      if (a === 'power-on' || a === 'power-off') {
        const d = await api('/api/warp/power', { method: 'POST', body: { enable: a === 'power-on' } });
        out.textContent = JSON.stringify(d, null, 2);
      } else if (a === 'test') {
        const d = await api('/api/warp/test', { method: 'POST', body: { socksPort: st.socksPort || '40000' } });
        if (!d || d.ok === false) {
          out.textContent = 'Ошибка: ' + ((d && d.error) || 'нет ответа');
        } else {
          out.textContent = [
            'IP выхода WARP: ' + (d.ip || '?'),
            'GeoIP: ' + ([d.country, d.city].filter(Boolean).join(', ') || '?') + (d.org ? ' (' + d.org + ')' : ''),
            'Регион Google: ' + (d.googleCountry || 'не определён'),
            '',
            d.message || '',
            d.geminiRisk ? 'Подсказка: переподключите WARP (Службы и DNS → WARP → Выключить/Включить) — выходной IP сменится.' : ''
          ].filter(Boolean).join('\n');
        }
      }
    } catch (e) { out.textContent = e.message; }
  }));
}

async function carbonDnsCapture() {
  let status = {};
  try { status = await api('/api/tools/status'); } catch (e) {}
  const dns = status.dns || {};
  showCarbonForm({
    title: 'DNS-перехват',
    fields: [
      { name: 'enable', label: 'Включить перехват', type: 'checkbox', value: !!(dns.enabled) },
      { name: 'ifaces', label: 'Интерфейсы', value: (dns.ifaces || carbon.interfaces || []).join(', ') },
      { name: 'target', label: 'DNS-сервер', value: dns.target || '10.8.0.1' }
    ],
    submitText: 'Применить',
    onSubmit: async v => {
      const body = {
        enable: !!v.enable,
        ifaces: String(v.ifaces || '').split(/[\s,]+/).filter(Boolean),
        target: v.target.trim(),
        oldIfaces: dns.ifaces || [],
        oldTarget: dns.target || ''
      };
      await api('/api/tools/dns', { method: 'POST', body });
      await carbonRefresh('Правила DNS обновлены');
    }
  });
}

async function carbonAppMetrics() {
  const m = (carbon.app && carbon.app.metrics) || {};
  showCarbonForm({
    title: 'Метрики приложения',
    fields: [
      { name: 'enabled', label: 'Включить метрики', type: 'checkbox', value: !!m.enabled },
      { name: 'host', label: 'Адрес', value: m.host || '127.0.0.1' },
      { name: 'port', label: 'Внутренний порт', type: 'number', value: m.port || 9101, min: 1, max: 65535 },
      { name: 'publicPort', label: 'Внешний порт', type: 'number', value: m.publicPort || 9101, min: 1, max: 65535 },
      { name: 'format', label: 'Формат', type: 'select', value: m.format || 'json', options: [{ value: 'json', label: 'JSON' }, { value: 'prometheus', label: 'Prometheus' }] },
      { name: 'token', label: 'Токен (пусто — не менять)', type: 'password', placeholder: m.tokenSet ? 'Сохранён' : '' }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      const body = { enabled: !!v.enabled, host: v.host.trim(), port: Number(v.port), publicPort: Number(v.publicPort), format: v.format, token: v.token.trim() };
      const d = await api('/api/app/metrics', { method: 'POST', body });
      await carbonRefresh(d.generatedToken ? 'Метрики включены, токен создан' : 'Метрики сохранены');
    }
  });
}

async function carbonAppMetricsToken() {
  if (!confirm('Сгенерировать новый токен метрик? Старый перестанет работать.')) return;
  const d = await api('/api/app/metrics/token', { method: 'POST' });
  const token = (d.status && d.status.metrics && d.status.metrics.token) || d.token || '';
  showCarbonTextModal('Новый токен метрик', token || 'Токен создан');
  await carbonRefresh();
}

async function carbonRustdeskInstructions() {
  const text = await api('/api/rustdesk/instructions?format=txt');
  showCarbonTextModal('Инструкция RustDesk', typeof text === 'string' ? text : JSON.stringify(text, null, 2));
}

async function carbonRustdeskRefresh() {
  const d = await api('/api/rustdesk/status?refresh=1');
  carbon.rustdesk = d;
  render();
  showToast('Версии RustDesk обновлены');
}

async function carbonRustdeskSettings() {
  const r = carbon.rustdesk || {};
  showCarbonForm({
    title: 'Настройки RustDesk',
    fields: [
      { name: 'hostType', label: 'Адрес', type: 'select', value: r.hostType || 'domain', options: [{ value: 'domain', label: 'Домен' }, { value: 'ip', label: 'IP' }] },
      { name: 'domain', label: 'Домен', value: r.domain || r.host || '' },
      { name: 'openPorts', label: 'Открыть порты UFW', type: 'checkbox', value: true },
      { name: 'webClient', label: 'Web-клиент', type: 'checkbox', value: !!(r.settings && r.settings.webClient) }
    ],
    submitText: 'Сохранить',
    onSubmit: async v => {
      await api('/api/rustdesk/settings', { method: 'POST', body: { hostType: v.hostType, domain: v.domain.trim(), openPorts: !!v.openPorts, webClient: !!v.webClient } });
      await carbonRefresh('Настройки RustDesk сохранены');
    }
  });
}

async function carbonRustdeskJob(action) {
  const msg = action === 'uninstall' ? 'Полностью удалить RustDesk Server?' : action === 'install' ? 'Установить RustDesk Server?' : 'Обновить RustDesk Server с GitHub?';
  if (!confirm(msg)) return;
  await api('/api/rustdesk/' + action, { method: 'POST', body: {} });
  showCarbonTextModal('RustDesk', 'Выполняется…');
  for (let i = 0; i < 300; i++) {
    await carbonSleep(2000);
    let d = null;
    try { d = await api('/api/rustdesk/job'); } catch (e) { continue; }
    const job = d && d.job;
    if (!job) continue;
    showCarbonTextModal('RustDesk: ' + action, (job.log || []).join('\n') || (job.running ? 'Выполняется…' : 'Готово'));
    if (!job.running) {
      await carbonRefresh(job.ok ? 'RustDesk: готово' : 'RustDesk: ошибка');
      return;
    }
  }
}

async function carbonFail2banRefresh() {
  const d = await api('/api/fail2ban/status');
  carbon.fail2ban = d;
  render();
  showToast('Список Fail2Ban обновлён');
}

async function carbonFail2banUnban(ip) {
  if (!ip) throw new Error('Не указан IP');
  await api('/api/fail2ban/unban', { method: 'POST', body: { ip } });
  await carbonFail2banRefresh();
  showToast('IP разблокирован: ' + ip);
}

async function carbonFail2ban() {
  let d = {};
  try { d = await api('/api/fail2ban/status'); } catch (e) {}
  const banned = Array.isArray(d.banned) ? d.banned : [];
  const jailText = (d.jails || []).map(j => j.name + ': ' + (j.banned || []).length).join(', ');
  const text = d.installed
    ? 'Jail: ' + (d.jail ? 'активен' : 'не найден') + '\nНеудачных попыток: ' + (d.currentlyFailed || 0) + ' / всего ' + (d.totalFailed || 0) + '\nЗабанено: ' + banned.length + (jailText ? ' (' + jailText + ')' : '') + '\n' + (banned.slice(0, 50).join(', ') || '—') + (banned.length > 50 ? '\n… и ещё ' + (banned.length - 50) : '') + '\nЛог: ' + (d.log || '—')
    : 'fail2ban не установлен.';
  showCarbonForm({
    title: 'Fail2Ban',
    sub: 'Статус и разблокировка IP',
    fields: [{ name: 'status', label: 'Статус', type: 'textarea', rows: 6, value: text }, { name: 'ip', label: 'Разблокировать IP', placeholder: '198.51.100.7' }],
    submitText: 'Разблокировать',
    onSubmit: async v => {
      if (!v.ip.trim()) return;
      await api('/api/fail2ban/unban', { method: 'POST', body: { ip: v.ip.trim() } });
      await carbonRefresh('IP разблокирован');
    }
  });
}

async function carbonTrafficReset() {
  if (!confirm('Сбросить статистику трафика? График, счётчики клиентов и распределение начнутся с нуля. Туннели, клиенты и маршруты не изменятся.')) return;
  try {
    await api('/api/traffic/reset', { method: 'POST', body: {} });
    await carbonRefresh('Статистика трафика сброшена');
  } catch (e) {
    showToast(e.message || 'Не удалось сбросить статистику');
  }
}

async function carbonDiagCheck() {
  const services = carbon.services || [];
  const active = services.filter(s => s.state === 'active').length;
  const c = carbon.cascade || {};
  const p = carbon.proxy || {};
  const s = carbon.ssl || {};
  const mods = carbon.modules || [];
  const inst = mods.filter(m => m.installed).length;
  const sec = carbon.security || {};
  const lines = [
    'Службы: ' + active + ' / ' + services.length + ' активны',
    'Каскад: ' + (c.active ? 'активен' : 'не активен') + (c.endpoint ? ' · ' + c.endpoint : ''),
    'Прокси: ' + (p.running === false ? 'остановлен' : 'доступен') + (p.backend ? ' · ' + p.backend : ''),
    'Модули: ' + inst + ' / ' + mods.length + ' установлены',
    'HTTPS: ' + (sec.https ? 'включён' : 'выключен') + ' · сертификатов: ' + ((s.certificates || []).length),
    '2FA: ' + (sec.totpEnabled ? 'включена' : 'выключена'),
    'Версия: ' + ((carbon.update && carbon.update.version) || '—')
  ];
  showCarbonTextModal('Проверка сервера', lines.join('\n'));
}

async function carbonObfGenerate() {
  const profiles = (carbon.profiles && (carbon.profiles.builtin || []).concat(carbon.profiles.custom || [])) || [];
  showCarbonForm({
    title: 'Сгенерировать обфускацию',
    sub: 'Новые H1–H4, S1–S4, Jc/Jmin/Jmax и HPK',
    fields: [
      { name: 'preset', label: 'Профиль', type: 'select', options: profiles.map(p => ({ value: p.name, label: p.title || p.name })) },
      { name: 'sni', label: 'SNI', placeholder: 'ozon.ru' },
      { name: 'regen', label: 'Перегенерировать клиентов', type: 'checkbox', value: true }
    ],
    submitText: 'Сгенерировать и применить',
    danger: true,
    onSubmit: async v => {
      const preview = await api('/api/obf/generate', { method: 'POST', body: { preset: v.preset, sni: v.sni.trim() } });
      await api('/api/obf/apply', { method: 'POST', body: { params: preview.params, regenClients: !!v.regen, removeMissing: true } });
      await carbonRefresh('Обфускация применена');
    }
  });
}

async function carbonObfSync() {
  if (!confirm('Синхронизировать server_hpk.key с клиентскими конфигами?')) return;
  await api('/api/obf/sync-hpk', { method: 'POST', body: {} });
  await carbonRefresh('HPK синхронизирован');
}

async function carbonRuDropUpload() {
  const input = document.getElementById('carbonRuDropFile');
  const file = input && input.files && input.files[0];
  if (!file) throw new Error('Выберите файл со списком');
  if (file.size > 10 * 1024 * 1024) throw new Error('Файл больше 10 МБ');
  carbonUploadPanel(file.name);
  try {
    const data = await fileToBase64Tracked(file, p => carbonUploadState(Math.round(p * 0.45), 'Чтение списка · ' + p + '%'));
    carbonUploadState(48, 'Отправка списка на сервер…');
    const d = await apiUploadTracked('/api/tools/rudrop/upload', { name: file.name, data },
      p => carbonUploadState(48 + Math.round(p * 0.52), 'Отправка списка · ' + p + '%'));
    carbonUploadDone('Загружено адресов: ' + (d.count || 0));
    showToast('Загружено адресов: ' + (d.count || 0));
  } catch (e) {
    carbonUploadFail(e.message || 'Не удалось загрузить список');
    throw e;
  }
}

async function carbonObfImport() {
  showCarbonForm({
    title: 'Импорт из Архитектора',
    sub: 'Вставьте .conf, JSON или vpn:// — панель проверит и применит параметры',
    fields: [
      { name: 'source', label: 'Источник', type: 'textarea', rows: 12, placeholder: '[Interface] … или JSON' },
      { name: 'regen', label: 'Перегенерировать клиентов', type: 'checkbox', value: true },
      { name: 'removeMissing', label: 'Удалить отсутствующие параметры', type: 'checkbox', value: true }
    ],
    submitText: 'Проверить и применить',
    danger: true,
    onSubmit: async v => {
      if (!v.source.trim()) throw new Error('Вставьте конфиг, JSON или vpn://');
      const analysis = await api('/api/obf/analyze', { method: 'POST', body: { source: v.source } });
      const score = analysis.audit ? analysis.audit.score : '—';
      if (!confirm(`Применить параметры (AWG ${analysis.version || '—'}, оценка ${score}/100)?`)) return;
      const d = await api('/api/obf/apply', { method: 'POST', body: { source: v.source, regenClients: !!v.regen, removeMissing: !!v.removeMissing } });
      await carbonRefresh('Применено параметров: ' + (d.applied || 0));
    }
  });
}

async function carbonCascadeProxy() {
  let d = {};
  try { d = await api('/api/cascade/proxy'); } catch (e) {}
  showCarbonForm({
    title: 'MTProto через EU',
    sub: d.available === false ? 'Telemt/MTProxyL не найден' : 'Исходящие соединения прокси через EU',
    fields: [{ name: 'enabled', label: 'Пустить прокси через EU', type: 'checkbox', value: !!d.enabled }],
    submitText: 'Применить',
    danger: true,
    onSubmit: async v => {
      const r = await api('/api/cascade/proxy', { method: 'POST', body: { enabled: !!v.enabled } });
      carbon.cascadeProxy = { ...(carbon.cascadeProxy || {}), enabled: !!v.enabled };
      await carbonRefresh(r.output || (v.enabled ? 'Прокси пущен через EU' : 'Прокси возвращён напрямую'));
    }
  });
}

async function carbonCascadeProxyTest() {
  const d = await api('/api/cascade/proxy/test');
  showCarbonTextModal('Проверка выхода прокси', JSON.stringify(d, null, 2));
}

async function carbonAdguardInstall() {
  if (!confirm('Установить AdGuard Home? Панель только установит его и откроет порт. Дальше — мастер настройки самого AdGuard.')) return;
  const d = await api('/api/install/module', { method: 'POST', body: { module: 'adguard' } });
  await carbonWatchInstall(d && d.logFile, 'Установка AdGuard Home');
  await carbonRefresh('AdGuard Home установлен');
}

async function carbonAwgInstall() {
  showCarbonForm({
    title: 'Установка AmneziaWG',
    sub: 'Параметры установщика',
    fields: [
      { name: 'version', label: 'Версия AWG', type: 'select', options: ['3.1', '2.0', '1.5'] },
      { name: 'port', label: 'UDP-порт AWG', value: '443', type: 'number', min: 1, max: 65535 },
      { name: 'keepPackages', label: 'Установка без очистки системы (сохранить пакеты)', type: 'checkbox', value: true },
      { name: 'route', label: 'Маршрут', type: 'select', options: [{ value: 'all', label: 'Весь трафик' }, { value: 'custom', label: 'Свои сети' }] },
      { name: 'awgMode', label: 'Режим', type: 'select', options: [{ value: 'single', label: 'Один сервер' }, { value: 'cascade', label: 'Каскад' }] },
      { name: 'cascadeRole', label: 'Роль в каскаде', type: 'select', options: [{ value: 'ru', label: 'RU-вход' }, { value: 'eu', label: 'EU-выход' }] },
      { name: 'remoteIp', label: 'IP второй стороны', placeholder: 'Только для каскада' },
      { name: 'remotePort', label: 'SSH-порт второй стороны', value: '22' },
      { name: 'remotePass', label: 'Пароль root второй стороны', type: 'password' },
      { name: 'domain', label: 'Домен для конфигов', placeholder: 'Необязательно' }
    ],
    submitText: 'Установить AWG',
    danger: true,
    onSubmit: async v => {
      const port = Number(v.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('UDP-порт AWG: нужен 1–65535');
      const body = {
        module: 'awg', version: v.version, route: v.route, customRoute: '', ipv6: 'disallow', port,
        isolation: true, keepPackages: v.keepPackages !== false, noTweaks: false, awgMode: v.awgMode, cascadeRole: v.cascadeRole,
        remoteIp: v.remoteIp, remotePort: v.remotePort, remotePass: v.remotePass, domain: v.domain
      };
      const d = await api('/api/install/module', { method: 'POST', body });
      await carbonWatchInstall(d && d.logFile, 'Установка AWG');
      await carbonRefresh();
    }
  });
}

async function carbonProxyInstall() {
  showCarbonForm({
    title: 'Установка прокси',
    sub: 'Движок, SNI и порт. Дальше — параметры выбранного движка.',
    fields: [
      { name: 'kind', label: 'Движок', type: 'select', options: [
        { value: 'telemt', label: 'Telemt (рекомендуется)' },
        { value: 'zig', label: 'MTProto.zig' },
        { value: 'mtproxyl', label: 'MTProxyL (Telemt + API)' },
        { value: 'fix', label: 'Только фикс MEKO' }
      ] },
      { name: 'domain', label: 'SNI-домен', value: 'ozon.ru' },
      { name: 'port', label: 'Порт', value: '443' }
    ],
    submitText: 'Далее',
    onSubmit: async v => {
      if (v.kind === 'mtproxyl') return carbonProxyInstallMpl(v);
      return carbonProxyInstallMt(v);
    }
  });
}

async function carbonProxyInstallMt(v) {
  const label = { telemt: 'Telemt', zig: 'MTProto.zig', fix: 'MEKO FIX' }[v.kind] || v.kind;
  showCarbonForm({
    title: 'MTProto: ' + label,
    sub: 'SNI: ' + (v.domain || 'ozon.ru') + ' · порт ' + (v.port || '443'),
    fields: [
      { name: 'version', label: 'Версия Telemt', placeholder: 'пусто — последняя' },
      { name: 'fix', label: 'Установить MEKO FIX', type: 'checkbox', value: true },
      { name: 'fixType', label: 'Тип фикса', type: 'select', options: [{ value: 'v3', label: 'v3 — рекомендуется' }, { value: 'v2', label: 'v2 — TTL + Length' }, { value: 'v4', label: 'v4 — Zapret2' }, { value: 'nft', label: 'nft — Docker' }] },
      { name: 'fixPort', label: 'Порт фикса', placeholder: 'как порт прокси' },
      { name: 'adTag', label: 'ad_tag', placeholder: '32 hex-символа' },
      { name: 'mtUser', label: 'Первый пользователь', placeholder: 'необязательно' },
      { name: 'mtUserSecret', label: 'Секрет пользователя', placeholder: 'пусто — сгенерировать' },
      { name: 'publicHost', label: 'Публичный адрес', placeholder: 'пусто — определить' },
      { name: 'web', label: 'WEB-режим (Telemt)', type: 'checkbox', value: false },
      { name: 'webHost', label: 'Домен WEB', placeholder: 'web.example.com' },
      { name: 'webUser', label: 'WEB-пользователь', value: 'webuser' },
      { name: 'webSecret', label: 'WEB-секрет', placeholder: 'пусто — сгенерировать' }
    ],
    submitText: 'Установить',
    danger: true,
    onSubmit: async d => {
      const body = {
        module: 'mtproto',
        kind: v.kind,
        mtDomain: v.domain || 'ozon.ru',
        mtPort: v.port || '443',
        mtVersion: d.version || '',
        fixType: d.fixType || 'v3',
        fixPort: d.fixPort || '',
        noFix: v.kind === 'fix' ? false : !d.fix,
        adTag: d.adTag || '',
        mtUser: d.web ? '' : (d.mtUser || ''),
        mtUserSecret: d.web ? '' : (d.mtUserSecret || ''),
        publicHost: d.publicHost || '',
        web: v.kind === 'telemt' && !!d.web,
        webHost: v.kind === 'telemt' ? (d.webHost || '') : '',
        webUser: d.webUser || 'webuser',
        webSecret: d.webSecret || '',
        nginx: true
      };
      const r = await api('/api/install/module', { method: 'POST', body });
      await carbonWatchInstall(r && r.logFile, 'Установка ' + label);
      await carbonRefresh('Установка прокси запущена');
    }
  });
}

async function carbonProxyInstallMpl(v) {
  showCarbonForm({
    title: 'Установка MTProxyL',
    sub: 'Telemt + менеджер MTProxyL · порт ' + (v.port || '443'),
    fields: [
      { name: 'mplMode', label: 'Режим', type: 'select', options: [{ value: 'manager', label: 'Manager — новый прокси' }, { value: 'reanimator', label: 'Reanimator — реанимация' }] },
      { name: 'mplEngine', label: 'Движок', type: 'select', options: [{ value: 'binary', label: 'Бинарник (systemd)' }, { value: 'docker', label: 'Docker' }] },
      { name: 'mplProxyMode', label: 'Режим прокси', type: 'select', options: [{ value: 'mtproto', label: 'MTProto' }, { value: 'web', label: 'WEB' }, { value: 'combined', label: 'MTProto + WEB' }] },
      { name: 'mplPort', label: 'Порт', value: v.port || '443' },
      { name: 'mplSni', label: 'SNI', value: v.domain || 'autoscout24.ru' },
      { name: 'mplHost', label: 'Публичный адрес', placeholder: 'пусто — определить' },
      { name: 'mplZapret2', label: 'Zapret2 MTProto fix', type: 'checkbox', value: false },
      { name: 'mplSynLimiter', label: 'NFT SYN limiter', type: 'select', options: [{ value: 'meko', label: 'meko — рекомендуется' }, { value: 'classic', label: 'classic' }, { value: 'off', label: 'off' }] },
      { name: 'mplMeko', label: 'Обходы By-MEKO', type: 'checkbox', value: false },
      { name: 'mplUser', label: 'Первый пользователь', placeholder: 'необязательно' },
      { name: 'mplUserSecret', label: 'Секрет пользователя', placeholder: 'пусто — сгенерировать' },
      { name: 'mplSecret', label: 'Основной секрет', placeholder: '32 hex-символа' },
      { name: 'mplAdTag', label: 'ad_tag', placeholder: '32 hex-символа' },
      { name: 'mplSelfmask', label: 'Домен Selfmask', placeholder: 'пусто — не устанавливать' },
      { name: 'mplSelfmaskCert', label: 'Сертификат Selfmask', type: 'select', options: [{ value: 'letsencrypt', label: "Let's Encrypt" }, { value: 'selfsigned', label: 'Самоподписанный' }] },
      { name: 'mplSelfmaskEmail', label: "E-mail для Let's Encrypt", placeholder: 'admin@example.com' },
      { name: 'mplWeb', label: 'WEB Proxy', type: 'checkbox', value: false },
      { name: 'mplWebDomain', label: 'Домен WEB Proxy', placeholder: 'web.example.com' },
      { name: 'mplWebCarrier', label: 'Carrier', type: 'select', options: [{ value: 'https', label: 'https' }, { value: 'http', label: 'http' }] },
      { name: 'mplApi', label: 'API MTProxyL', type: 'checkbox', value: true },
      { name: 'mplApiListen', label: 'API listen', value: '127.0.0.1:9190' },
      { name: 'mplTgbotToken', label: 'Telegram-бот: токен', placeholder: 'необязательно' },
      { name: 'mplTgbotAdmin', label: 'Telegram-бот: admin ID', placeholder: 'необязательно' },
      { name: 'mplForce', label: 'Переустановить принудительно', type: 'checkbox', value: false }
    ],
    submitText: 'Установить MTProxyL',
    danger: true,
    onSubmit: async d => {
      const body = {
        module: 'mtproxyl',
        mplMode: d.mplMode || 'manager',
        mplEngine: d.mplEngine || 'binary',
        mplProxyMode: d.mplProxyMode || 'mtproto',
        mplPort: d.mplPort || '443',
        mplSni: d.mplSni || 'autoscout24.ru',
        mplHost: d.mplHost || '',
        mplZapret2: !!d.mplZapret2,
        mplSynLimiter: d.mplSynLimiter || 'meko',
        mplMeko: !!d.mplMeko,
        mplUser: d.mplUser || '',
        mplUserSecret: d.mplUserSecret || '',
        mplSecret: d.mplSecret || '',
        mplAdTag: d.mplAdTag || '',
        mplSelfmask: d.mplSelfmask || '',
        mplSelfmaskCert: d.mplSelfmaskCert || 'letsencrypt',
        mplSelfmaskEmail: d.mplSelfmaskEmail || '',
        mplWeb: !!d.mplWeb,
        mplWebDomain: d.mplWebDomain || '',
        mplWebCarrier: d.mplWebCarrier || 'https',
        mplApi: !!d.mplApi,
        mplApiListen: d.mplApiListen || '127.0.0.1:9190',
        mplTgbotToken: d.mplTgbotToken || '',
        mplTgbotAdmin: d.mplTgbotAdmin || '',
        mplForce: !!d.mplForce
      };
      const r = await api('/api/install/module', { method: 'POST', body });
      await carbonWatchInstall(r && r.logFile, 'Установка MTProxyL');
      await carbonRefresh('Установка MTProxyL запущена');
    }
  });
}

async function carbonMtproxylInstall() {
  showCarbonForm({
    title: 'Установка MTProxyL',
    sub: 'Движок Telemt и менеджер MTProxyL',
    fields: [
      { name: 'mplPort', label: 'Порт', value: '443' },
      { name: 'mplSni', label: 'SNI', value: 'autoscout24.ru' },
      { name: 'mplProxyMode', label: 'Режим', type: 'select', options: [{ value: 'mtproto', label: 'MTProto' }, { value: 'socks5', label: 'SOCKS5' }] },
      { name: 'mplAdTag', label: 'ad_tag', placeholder: 'Необязательно' },
      { name: 'mplApi', label: 'API менеджера', type: 'checkbox', value: true },
      { name: 'mplWeb', label: 'Web-интерфейс', type: 'checkbox', value: false },
      { name: 'mplForce', label: 'Переустановить принудительно', type: 'checkbox', value: false }
    ],
    submitText: 'Установить MTProxyL',
    danger: true,
    onSubmit: async v => {
      const body = {
        module: 'mtproxyl', mplMode: 'manager', mplEngine: 'binary', mplProxyMode: v.mplProxyMode,
        mplPort: v.mplPort, mplSni: v.mplSni, mplAdTag: v.mplAdTag, mplApi: !!v.mplApi,
        mplApiListen: '127.0.0.1:9190', mplWeb: !!v.mplWeb, mplForce: !!v.mplForce
      };
      const d = await api('/api/install/module', { method: 'POST', body });
      await carbonWatchInstall(d && d.logFile, 'Установка MTProxyL');
      await carbonRefresh();
    }
  });
}

async function carbonRestorePanel() {
  showCarbonForm({
    title: 'Восстановление панели',
    sub: 'Архив бэкапа панели',
    fields: [{ name: 'file', label: 'Файл .tar.gz', type: 'file', accept: '.tar.gz,.tgz,application/gzip' }],
    submitText: 'Восстановить',
    danger: true,
    onSubmit: async v => {
      if (!v.file) throw new Error('Выберите файл бэкапа');
      carbonUploadPanel(v.file.name);
      const data = await fileToBase64Tracked(v.file, p => carbonUploadState(Math.round(p * 0.5), 'Чтение архива · ' + p + '%'));
      carbonUploadState(52, 'Отправка архива на сервер…');
      await apiUploadTracked('/api/restore', { fileData: data },
        p => carbonUploadState(52 + Math.round(p * 0.46), 'Отправка архива · ' + p + '%'));
      showToast('Восстановление запущено');
    }
  });
}

async function carbonCascadeConfigEdit() {
  let d = null;
  try { d = await api('/api/cascade/config'); }
  catch (e) { throw new Error('Конфиг awg1 не найден — сначала постройте каскад'); }
  showCarbonForm({
    title: 'Редактирование awg1.conf',
    sub: 'После сохранения туннель перезапустится. Если MTProto через EU включён, прокси переподключится автоматически.',
    fields: [{ name: 'content', label: 'awg1.conf', type: 'textarea', rows: 18, value: d.content || '' }],
    submitText: 'Сохранить и перезапустить',
    danger: true,
    onSubmit: async v => {
      if (!String(v.content || '').trim()) throw new Error('Конфиг пустой');
      const r = await api('/api/cascade/config', { method: 'POST', body: { content: v.content } });
      const msg = r.proxyReconnected
        ? 'awg1 сохранён, MTProto переподключён через EU' + (r.exitIp ? ': ' + r.exitIp : '')
        : r.warning || r.proxyError || 'awg1 сохранён, туннель перезапущен';
      await carbonRefresh(msg);
      if (r.proxyReconnected) showToast('MTProto через EU переподключён' + (r.exitIp ? ': ' + r.exitIp : ''));
    }
  });
}

async function carbonCascadePeerAddress(presetName) {
  let list = [];
  try {
    const d = await api('/api/clients');
    list = Array.isArray(d) ? d : ((d && d.clients) || []);
  } catch (e) {
    list = (typeof carbon !== 'undefined' && carbon.clients) ? carbon.clients : [];
  }
  const options = list.filter(x => x && x.name).map(x => ({
    value: x.name,
    label: x.name + (x.ip ? ' — ' + x.ip : '')
  }));
  if (!options.length) options.push({ value: 'ru_host', label: 'ru_host' });
  const preferred = presetName && options.some(o => o.value === presetName)
    ? presetName
    : (options.some(o => o.value === 'ru_host') ? 'ru_host' : options[0].value);
  showCarbonForm({
    title: 'Исправить адрес клиента каскада',
    sub: 'Нужен адрес с RU-стороны: панель RU → «Каскад» → «Изменить awg1» → строка Address. На EU адрес пира должен совпадать с ним.',
    fields: [
      { name: 'name', label: 'Клиент каскада на EU', type: 'select', value: preferred, options },
      { name: 'address', label: 'Адрес с RU (Address)', placeholder: '172.16.17.2' }
    ],
    submitText: 'Исправить адрес',
    onSubmit: async v => {
      const res = await api('/api/cascade/peer/address', {
        method: 'POST',
        body: { name: v.name, address: v.address }
      });
      const msg = 'Адрес «' + res.name + '» исправлен: ' + res.address;
      if (res.warning) showToast(res.warning);
      else await carbonRefresh(msg);
    }
  });
}

async function carbonCascadeBackupAdd() {
  const f = carbon.cascade && carbon.cascade.failover;
  if (f && f.applicable === false) throw new Error(f.reason || 'Резервирование недоступно');
  showCarbonForm({
    title: 'Резервный сервер',
    sub: 'Вставьте конфиг AmneziaWG второй стороны. Он сохранится зашифрованным.',
    fields: [
      { name: 'name', label: 'Название', placeholder: 'Германия' },
      { name: 'config', label: 'Конфиг AWG', type: 'textarea', rows: 14, placeholder: '[Interface]\nPrivateKey = ...\nAddress = 10.9.9.5/32\n\n[Peer]\nPublicKey = ...\nEndpoint = 185.x.x.x:3977\nAllowedIPs = 0.0.0.0/0, ::/0' }
    ],
    submitText: 'Сохранить резерв',
    onSubmit: async v => {
      if (!v.name.trim()) throw new Error('Укажите название резерва');
      if (!v.config.trim()) throw new Error('Вставьте конфиг AWG');
      await api('/api/cascade/backups', { method: 'POST', body: { name: v.name.trim(), config: v.config } });
      await carbonRefresh('Резерв добавлен: ' + v.name.trim());
    }
  });
}

async function carbonCascadeBackupDelete(id) {
  if (!id) return;
  if (!confirm('Удалить резервный сервер? Его конфиг будет удалён.')) return;
  await api('/api/cascade/backups/' + encodeURIComponent(id), { method: 'DELETE' });
  await carbonRefresh('Резервный сервер удалён');
}

async function carbonCascadeFailoverSettings() {
  let f = carbon.cascade && carbon.cascade.failover;
  if (!f || !f.applicable) {
    try { const s = await api('/api/cascade/status'); carbon.cascade = s; f = s.failover; } catch (e) {}
  }
  if (!f || !f.applicable) throw new Error((f && f.reason) || 'Сначала постройте каскад');
  const s = f.settings || {};
  const domains = Array.isArray(s.domains) && s.domains.length ? s.domains.join('\n') : 'youtube.com\ntelegram.org\ngithub.com\ncloudflare.com';
  showCarbonForm({
    title: 'Резервирование каскада',
    sub: 'Автопереключение, домены проверки и порог срабатывания',
    fields: [
      { name: 'enabled', label: 'Автопереключение на резерв', type: 'checkbox', value: !!s.enabled },
      { name: 'domains', label: 'Зарубежные домены для проверки (по одному в строке)', type: 'textarea', rows: 5, value: domains },
      { name: 'interval', label: 'Интервал проверки', type: 'select', value: String(s.interval || 60), options: [
        { value: '30', label: 'каждые 30 секунд' },
        { value: '60', label: 'каждые 60 секунд' },
        { value: '120', label: 'каждые 2 минуты' },
        { value: '300', label: 'каждые 5 минут' }
      ] },
      { name: 'timeout', label: 'Таймаут проверки', type: 'select', value: String(s.timeout || 5), options: [
        { value: '5', label: '5 секунд' }, { value: '10', label: '10 секунд' }, { value: '15', label: '15 секунд' }
      ] },
      { name: 'failures', label: 'Неудач подряд до переключения', type: 'select', value: String(s.failures || 3), options: [
        { value: '2', label: '2' }, { value: '3', label: '3' }, { value: '5', label: '5' }
      ] }
    ],
    submitText: 'Сохранить настройки',
    danger: true,
    onSubmit: async v => {
      const list = String(v.domains || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
      if (!list.length) throw new Error('Укажите хотя бы один домен');
      await api('/api/cascade/failover/settings', { method: 'POST', body: {
        enabled: !!v.enabled, domains: list, interval: v.interval, timeout: v.timeout, failures: v.failures
      } });
      await carbonRefresh(v.enabled ? 'Автопереключение включено' : 'Автопереключение выключено');
    }
  });
}

async function carbonCascadeFailoverSwitch(btn) {
  const f = carbon.cascade && carbon.cascade.failover;
  if (!f || !f.applicable) throw new Error((f && f.reason) || 'Сначала постройте каскад');
  if (!(f.backups || []).length) throw new Error('Сначала добавьте резервный сервер');
  const order = ['primary', ...(f.backups || []).map(b => b.id)];
  const idx = Math.max(0, order.indexOf(f.active));
  const fallback = order[(idx + 1) % order.length] || 'primary';
  const target = (btn && btn.dataset && btn.dataset.target) || fallback;
  if (!target) throw new Error('Сначала добавьте резервный сервер');
  if (target === f.active) { showToast('Этот сервер уже активен'); return; }
  const label = target === 'primary' ? 'основной сервер' : ((f.backups.find(b => b.id === target) || {}).name || 'резерв');
  if (!confirm('Переключить каскад на ' + label + '? Туннель перезапустится на 2–3 секунды.')) return;
  const r = await api('/api/cascade/failover/switch', { method: 'POST', body: { target } });
  await carbonRefresh('Каскад переключён: ' + label);
  if (r && r.trafficOk === false) showToast(r.warning || 'Сервер активен, но проверка сервисов через него не прошла');
  else if (r && r.proxyReconnected) showToast('MTProto через EU переподключён');
}

async function carbonCascadeRepair() {
  if (!confirm('Пересобрать каскад? Туннель awg1 перезапустится на несколько секунд.')) return;
  const d = await api('/api/cascade/repair', { method: 'POST', body: {} });
  await carbonRefresh('Каскад пересобран: ' + (d.endpoint || '—'));
}

async function carbonDiagTc() {
  const d = await api('/api/diag/tc');
  showCarbonTextModal('TCP-проверка', JSON.stringify(d, null, 2));
}

async function carbonDiagWan() {
  showToast('Проверка скорости WAN…');
  const d = await api('/api/diag/wan-speed');
  showCarbonTextModal('Скорость WAN', JSON.stringify(d, null, 2));
}

async function carbonChartRange(range) {
  carbon.chartRange = range;
  try { carbon.history = await api('/api/history?range=' + encodeURIComponent(range) + '&view=global'); }
  catch (e) { carbon.history = null; }
  render();
}

async function carbonCascadeListRefresh() {
  const d = await api('/api/cascade/refresh', { method: 'POST', body: {} });
  const count = Number(d && d.count) || 0;
  const added = Number(d && d.added) || 0;
  const removed = Number(d && d.removed) || 0;
  const zoneLines = Number(d && d.zoneLines) || 0;
  const lines = [
    count > 0 ? 'Список RU обновлён.' : 'Список RU не обновлён: в ipset ru 0 правил.',
    `Правил в списке сейчас: ${count}`,
    `Добавлено: ${added}`,
    removed > 0 ? `Удалено: ${removed}` : '',
    zoneLines > 0 ? `Строк в загруженном списке: ${zoneLines}` : ''
  ].filter(Boolean).join('\n');
  showCarbonTextModal(count > 0 ? 'Обновление списка RU' : 'Список RU не обновлён', lines);
  await carbonRefresh(`Список RU: ${count} правил (+${added})`);
}

async function carbonCascadeScheduleSave() {
  const sel = document.getElementById('carbonCascadeSchedule');
  const interval = sel ? sel.value : '5m';
  await api('/api/cascade/schedule', { method: 'POST', body: { interval } });
  await carbonRefresh('Расписание обновления списков сохранено');
}

async function carbonCascade2ScheduleSave() {
  const sel = document.getElementById('carbonC2Schedule');
  const interval = sel ? sel.value : '24h';
  const d = await api('/api/cascade2/schedule', { method: 'POST', body: { interval } });
  await carbonRefresh(d && d.active ? 'Автообновление списка каскада 2 включено' : 'Автообновление списка каскада 2 выключено');
}

async function carbonCascade2ListRefresh() {
  const d = await api('/api/cascade2/refresh', { method: 'POST', body: {} });
  const count = Number(d && d.count) || 0;
  const added = Number(d && d.added) || 0;
  const removed = Number(d && d.removed) || 0;
  const zoneLines = Number(d && d.zoneLines) || 0;
  const lines = [
    count > 0 ? 'Список RU обновлён.' : 'Список RU не обновлён: в ipset ru 0 правил.',
    `Правил в списке сейчас: ${count}`,
    `Добавлено: ${added}`,
    removed > 0 ? `Удалено: ${removed}` : '',
    zoneLines > 0 ? `Строк в загруженном списке: ${zoneLines}` : ''
  ].filter(Boolean).join('\n');
  showCarbonTextModal(count > 0 ? 'Обновление списка RU' : 'Список RU не обновлён', lines);
  await carbonRefresh(`Список RU: ${count} правил (+${added})`);
}

async function carbonRuDropRefresh() {
  const box = document.getElementById('carbonGeoIfaces');
  const ifaces = box ? [...box.querySelectorAll('input[type=checkbox]:checked')].map(x => x.value) : [];
  if (!ifaces.length) throw new Error('Выберите хотя бы один интерфейс');
  const body = {
    enable: true,
    ifaces,
    schedule: document.getElementById('carbonGeoSchedule')?.value || 'weekly',
    listMode: document.getElementById('carbonGeoListMode')?.value || 'antifilter',
    customUrl: document.getElementById('carbonGeoCustomUrl')?.value.trim() || '',
    ports: document.getElementById('carbonGeoPorts')?.value.trim() || ''
  };
  const d = await api('/api/tools/rudrop', { method: 'POST', body });
  const count = Number(d && d.count) || 0;
  const added = Number(d && d.added) || 0;
  await carbonRefresh(`GeoIP: ${count} адресов (+${added})` + (d && d.warning ? '. ' + d.warning : ''));
}

let carbonBusyCount = 0;
function carbonBusyPill(show) {
  let el = document.getElementById('carbonBusyPill');
  if (!el) {
    el = document.createElement('div');
    el.id = 'carbonBusyPill';
    el.className = 'busy-pill';
    el.innerHTML = '<span class="busy-ring"></span><span>Применение…</span>';
    document.body.appendChild(el);
  }
  el.classList.toggle('show', show);
}

function carbonBusyStart(btn) {
  if (!btn || btn.dataset.carbonBusy === '1') return () => {};
  btn.dataset.carbonBusy = '1';
  btn.classList.add('is-busy');
  btn.setAttribute('aria-busy', 'true');
  carbonBusyCount++;
  carbonBusyPill(true);
  return () => {
    btn.dataset.carbonBusy = '';
    btn.classList.remove('is-busy');
    btn.removeAttribute('aria-busy');
    carbonBusyCount = Math.max(0, carbonBusyCount - 1);
    if (!carbonBusyCount) carbonBusyPill(false);
  };
}

function carbonActionName(btn) { return btn && btn.dataset ? btn.dataset.carbonAction : ''; }

document.addEventListener('click', async event => {
  const btn = event.target.closest('[data-carbon-action]');
  if (!btn) return;
  event.preventDefault();
  event.stopImmediatePropagation();
  const action = carbonActionName(btn);
  const name = btn.dataset.name || '';
  const finishBusy = carbonBusyStart(btn);
  try {
    if (action === 'download') await carbonDownload(btn.dataset.url, { filename: btn.dataset.name || '' });
    else if (action === 'update-check') await carbonUpdateCheck();
    else if (action === 'update-git') { if (confirm('Обновить панель из последнего GitHub Release? Перед обновлением создаётся бэкап.')) { await api('/api/update/git', { method: 'POST', body: {} }); pollUpdate(); } }
    else if (action === 'update-cleanup') await carbonUpdateCleanup();
    else if (action === 'update-git-force') { if (confirm('Сбросить локальные изменения кода и обновить с GitHub?')) { await api('/api/update/git-force', { method: 'POST', body: {} }); pollUpdate(); } }
    else if (action === 'update-url') await carbonUpdateFromUrl();
    else if (action === 'update-upload') {
      const input = document.getElementById('carbonUpdateFile');
      await carbonUpdateUpload(input && input.files && input.files[0]);
    }
    else if (action === 'update-rollback') await carbonUpdateRollback();
    else if (action === 'ssl-deps') await carbonSslDeps();
    else if (action === 'ssl-timer') await carbonSslTimer();
    else if (action === 'ssl-dryrun') await carbonSslDryRun();
    else if (action === 'ssl-bind') await carbonSslSite('panel');
    else if (action === 'ssl-site') await carbonSslSite('site');
    else if (action === 'ssl-renew') await carbonSslRenew(name, btn.dataset.days == null ? null : Number(btn.dataset.days));
    else if (action === 'ssl-check') await carbonSslCheck(name);
    else if (action === 'ssl-copy') await copyText(btn.dataset.path || '');
    else if (action === 'ssl-delete') await carbonSslDelete(name);
    else if (action === 'user-add') await carbonUserAdd();
    else if (action === 'user-delete') { if (confirm('Удалить пользователя ' + name + '?')) { await api('/api/users/' + encodeURIComponent(name), { method: 'DELETE' }); await carbonRefresh('Пользователь удалён'); } }
    else if (action === '2fa-setup') await carbon2faSetup();
    else if (action === '2fa-disable') await carbon2faDisable();
    else if (action === 'backup-save') await carbonBackupSave();
    else if (action === 'backup-run') { if (confirm('Создать резервную копию сейчас?')) { await api('/api/backup/run', { method: 'POST' }); await carbonRefresh('Бэкап создаётся'); } }
    else if (action === 'backup-password') await carbonBackupPassword();
    else if (action === 'notify-save') await carbonNotifySave();
    else if (action === 'notify-test') { await api('/api/notify/test', { method: 'POST' }); showToast('Тестовое сообщение отправлено'); }
    else if (action === 'client-key') await carbonClientKey(name);
    else if (action === 'client-sort') carbonClientSort(btn.dataset.key || 'name');
    else if (action === 'client-url') await carbonClientUrl(name);
    else if (action === 'client-rename') await carbonClientRename(name);
    else if (action === 'client-bulk-rename') await carbonClientBulkRename();
    else if (action === 'client-delete') { if (confirm('Удалить клиента ' + name + '?')) { await api('/api/delete/' + encodeURIComponent(name), { method: 'DELETE' }); await carbonRefresh('Клиент удалён'); } }
    else if (action === 'proxy-user-add') carbonProxyUserForm(null);
    else if (action === 'proxy-user-edit') carbonProxyUserForm(name);
    else if (action === 'proxy-user-delete') { if (confirm('Удалить пользователя ' + name + '?')) { await api('/api/proxy/users/' + encodeURIComponent(name), { method: 'DELETE' }); await carbonRefresh('Пользователь удалён'); } }
    else if (action === 'proxy-user-action') await carbonProxyUserAction(name, btn.dataset.act || '');
    else if (action === 'proxy-user-links') await carbonProxyLinks(name);
    else if (action === 'proxy-settings') await carbonProxySettings();
    else if (action === 'proxy-fix') await carbonProxyFix();
    else if (action === 'proxy-opt-apply') await carbonProxyOptimization('apply');
    else if (action === 'proxy-opt-rollback') await carbonProxyOptimization('rollback');
    else if (action === 'proxy-bot') await carbonProxyBot();
    else if (action === 'proxy-api-key') await carbonProxyApiKey();
    else if (action === 'proxy-bot-test') { await api('/api/proxy/bot/test', { method: 'POST', body: {} }); showToast('Тест отправлен'); }
    else if (action === 'proxy-diag') await carbonProxyDiag();
    else if (action === 'proxy-log') await carbonProxyLog();
    else if (action === 'ufw-add') await carbonUfwAdd();
    else if (action === 'ufw-f2b-show') await carbonUfwFail2banShow();
    else if (action === 'ufw-f2b-clear') await carbonUfwFail2banClear();
    else if (action === 'ipv6-toggle') await carbonIpv6Toggle();
    else if (action === 'ufw-delete') carbonUfwShowConfirm(btn);
    else if (action === 'ufw-delete-cancel') carbonUfwCancelConfirm(btn);
    else if (action === 'ufw-delete-confirm') await carbonUfwDeleteConfirm(btn);
    else if (action === 'ufw-bulk-delete') carbonUfwShowBulkConfirm();
    else if (action === 'ufw-bulk-cancel') carbonUfwHideBulkConfirm();
    else if (action === 'ufw-bulk-confirm') await carbonUfwBulkDelete();
    else if (action === 'iptables-add') await carbonIptablesAdd();
    else if (action === 'iptables-delete') { if (confirm('Удалить правило iptables?')) { await api('/api/iptables/' + encodeURIComponent(name), { method: 'DELETE' }); await carbonRefresh('Правило iptables удалено'); } }
    else if (action === 'awg-edit') await carbonAwgEdit();
    else if (action === 'server-name') await carbonServerName();
    else if (action === 'proxy-install') await carbonProxyInstall();
    else if (action === 'install-mtproxyl' || action === 'mtproxyl-install') await carbonMtproxylInstall();
    else if (action === 'awg-install') await carbonAwgInstall();
    else if (action === 'cascade-build') await carbonCascadeBuild();
    else if (action === 'cascade-mode') await carbonCascadeMode(btn.dataset.mode || 'classic');
    else if (action === 'cascade2-install') await carbonCascade2Install();
    else if (action === 'cascade2-migrate') await carbonCascade2Migrate();
    else if (action === 'cascade2-refresh') await carbonCascade2Refresh();
    else if (action === 'cascade2-port-add') await carbonCascade2PortAdd();
    else if (action === 'cascade2-ifaces-save') await carbonCascade2IfacesSave();
    else if (action === 'cascade2-classic') await carbonCascade2Disable();
    else if (action === 'cascade2-port-del') await carbonCascade2PortDel(Number(btn.dataset.port) || 0);
    else if (action === 'cascade2-host-save') await carbonCascade2HostSave();
    else if (action === 'cascade2-endpoint-save') await carbonCascade2EndpointSave();
    else if (action === 'cascade2-awg1') await carbonCascade2Awg1();
    else if (action === 'cascade-balance-settings') await carbonBalanceSettings();
    else if (action === 'dns-cascade-check') await carbonDnsCascadeCheck();
    else if (action === 'dns-cascade-routes') await carbonDnsCascadeRoutes();
    else if (action === 'dns-cascade-copy') await carbonDnsCascadeCopy(btn.dataset.text);
    else if (action === 'adguard-dns53') await carbonAdguardDns53();
    else if (action === 'adguard-dns53-rollback') await carbonAdguardDns53Rollback();
    else if (action === 'cascade-exit-capacity') await carbonCascadeExitCapacity(btn.dataset.id);
    else if (action === 'cascade-exit-iperf') await carbonCascadeExitIperf(btn.dataset.id);
    else if (action === 'diag-iperf') await carbonDiagIperf();
    else if (action === 'mtu-load') await carbonMtuLoad();
    else if (action === 'mtu-test') await carbonMtuTest();
    else if (action === 'mtu-apply') await carbonMtuApply();
    else if (action === 'mtu-remote') await carbonMtuRemote(false);
    else if (action === 'mtu-remote-apply') await carbonMtuRemote(true);
    else if (action === 'mtu-clients') await carbonMtuClients();
    else if (action === 'monitor-start') await carbonMonitorStart();
    else if (action === 'monitor-stop') await carbonMonitorStop();
    else if (action === 'monitor-refresh') await carbonMonitorLoad();
    else if (action === 'bbr-load') await carbonBbrLoad();
    else if (action === 'bbr-toggle') await carbonBbrToggle();
    else if (action === 'appearance-preset') { carbonSetPalettePreset(btn.dataset.preset); render(); showToast('Шаблон применён'); }
    else if (action === 'appearance-custom') { document.getElementById('appearanceColors')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
    else if (action === 'appearance-theme') { setTheme(btn.dataset.theme); render(); }
    else if (action === 'appearance-reset') { carbonResetPalette(); setTheme(state.theme); render(); showToast('Цвета сброшены к Carbon'); }
    else if (action === 'cascade-backup-add') await carbonCascadeBackupAdd();
    else if (action === 'cascade-backup-delete') await carbonCascadeBackupDelete(btn.dataset.id);
    else if (action === 'cascade-failover-settings') await carbonCascadeFailoverSettings();
    else if (action === 'cascade-failover-switch') await carbonCascadeFailoverSwitch(btn);
    else if (action === 'cascade-progress') await carbonCascadeProgress();
    else if (action === 'cascade-manual') await carbonCascadeManual();
    else if (action === 'cascade-config-edit') await carbonCascadeConfigEdit();
    else if (action === 'cascade-peer-address') await carbonCascadePeerAddress(btn.dataset.name || '');
    else if (action === 'cascade-ifaces-save') await carbonCascadeIfacesSave();
    else if (action === 'cascade-list-refresh') await carbonCascadeListRefresh();
    else if (action === 'cascade-schedule-save') await carbonCascadeScheduleSave();
    else if (action === 'cascade2-schedule-save') await carbonCascade2ScheduleSave();
    else if (action === 'cascade2-list-refresh') await carbonCascade2ListRefresh();
    else if (action === 'cascade-repair') await carbonCascadeRepair();
    else if (action === 'cascade-proxy') await carbonCascadeProxy();
    else if (action === 'cascade-proxy-test') await carbonCascadeProxyTest();
    else if (action === 'cascade-cleanup') await carbonCascadeCleanup();
    else if (action === 'adguard-stats') await carbonAdguardStats();
    else if (action === 'adguard-config') await carbonAdguardConfig();
    else if (action === 'warp-panel') await carbonWarpPanel();
    else if (action === 'warp-services-save') await carbonWarpServicesSave();
    else if (action === 'warp-services-ai') carbonWarpServicesSelect('ai');
    else if (action === 'warp-services-none') carbonWarpServicesSelect('none');
    else if (action === 'dns-capture') await carbonDnsCapture();
    else if (action === 'app-metrics') await carbonAppMetrics();
    else if (action === 'app-metrics-token') await carbonAppMetricsToken();
    else if (action === 'rustdesk-settings') await carbonRustdeskSettings();
    else if (action === 'rustdesk-instructions') await carbonRustdeskInstructions();
    else if (action === 'rustdesk-refresh') await carbonRustdeskRefresh();
    else if (action === 'rustdesk-ports') { await api('/api/rustdesk/ports', { method: 'POST', body: {} }); await carbonRefresh('Порты RustDesk открыты'); }
    else if (action === 'rustdesk-job') await carbonRustdeskJob(btn.dataset.act || 'update');
    else if (action === 'fail2ban') await carbonFail2ban();
    else if (action === 'fail2ban-refresh') await carbonFail2banRefresh();
    else if (action === 'fail2ban-unban') await carbonFail2banUnban(name);
    else if (action === 'diag-check') await carbonDiagCheck();
    else if (action === 'traffic-reset') await carbonTrafficReset();
    else if (action === 'diag-tc') await carbonDiagTc();
    else if (action === 'diag-wan') await carbonDiagWan();
    else if (action === 'chart-range') await carbonChartRange(btn.dataset.range || '1h');
    else if (action === 'timezone') openDashboardTimezone();
    else if (action === 'keenetic-add') keeneticAdd();
    else if (action === 'keenetic-open') keeneticOpen(btn.dataset.id);
    else if (action === 'keenetic-back') keeneticBack();
    else if (action === 'keenetic-detail-tab') keeneticDetailTab(btn.dataset.tab);
    else if (action === 'keenetic-test') await keeneticTest(btn.dataset.id);
    else if (action === 'keenetic-edit') keeneticEdit(btn.dataset.id);
    else if (action === 'keenetic-delete') await keeneticDelete(btn.dataset.id);
    else if (action === 'keenetic-tunnel-toggle') await keeneticTunnelToggle(btn.dataset.id, btn.dataset.name, btn.dataset.up === '1', btn);
    else if (action === 'keenetic-tunnel-restart') await keeneticTunnelRestart(btn.dataset.id, btn.dataset.name);
    else if (action === 'keenetic-tunnel-edit') keeneticTunnelEdit(btn.dataset.id, btn.dataset.name, btn.dataset.description);
    else if (action === 'keenetic-tunnel-delete') await keeneticTunnelDelete(btn.dataset.id, btn.dataset.name);
    else if (action === 'keenetic-tunnel-up') await keeneticMoveTunnel(btn.dataset.id, btn.dataset.name, -1);
    else if (action === 'keenetic-tunnel-down') await keeneticMoveTunnel(btn.dataset.id, btn.dataset.name, 1);
    else if (action === 'keenetic-health-check') await keeneticHealthCheck(btn.dataset.id);
    else if (action === 'keenetic-health-settings') keeneticHealthSettings(btn.dataset.id);
    else if (action === 'keenetic-import') keeneticImport();
    else if (action === 'keenetic-dns-reload') { keeneticState().dns = null; keeneticDnsLoad(keeneticState().selected); }
    else if (action === 'keenetic-dns-add-list') keeneticDnsListForm('');
    else if (action === 'keenetic-dns-edit-list') keeneticDnsListForm(btn.dataset.name);
  else if (action === 'keenetic-dns-add-server') keeneticDnsServerForm();
  else if (action === 'keenetic-dns-edit-server') keeneticDnsServerForm({ type: btn.dataset.type, address: btn.dataset.address, interface: btn.dataset.interface, domain: btn.dataset.domain });
  else if (action === 'keenetic-dns-del-server') await keeneticDnsDeleteServer(btn.dataset.type, btn.dataset.address, btn.dataset.interface);
    else if (action === 'keenetic-dns-delete-list') await keeneticDnsDeleteList(btn.dataset.name, btn.dataset.description);
    else if (action === 'keenetic-dns-add-rule') keeneticDnsRuleForm('');
    else if (action === 'keenetic-dns-toggle-rule') await keeneticDnsToggleRule(btn.dataset.index, btn.dataset.enabled !== '1');
    else if (action === 'keenetic-dns-edit-rule') keeneticDnsEditRule(btn);
    else if (action === 'keenetic-dns-delete-rule') await keeneticDnsDeleteRule(btn.dataset.index, btn.dataset.group, btn.dataset.interface);
    else if (action === 'keenetic-dns-export') await keeneticDnsExport(btn);
    else if (action === 'keenetic-dns-import') keeneticDnsImport(btn);
    else if (action === 'keenetic-failover') keeneticFailover();
    else if (action === 'keenetic-refresh') await keeneticLoad('Обновлено');
    else if (action === 'obf-generate') await carbonObfGenerate();
    else if (action === 'obf-import') await carbonObfImport();
    else if (action === 'obf-sync') await carbonObfSync();
    else if (action === 'restore-panel') await carbonRestorePanel();
    else if (action === 'rudrop-upload') await carbonRuDropUpload();
    else if (action === 'rudrop-refresh') await carbonRuDropRefresh();
  } catch (e) {
    if (!e || !e.silent) showToast(e.message || 'Ошибка');
  } finally {
    finishBusy();
  }
}, true);

// Хук после отрисовки вкладки: автоматически подтягиваем MTU каскада.
window.carbonAfterRender = function (tab) {
  if (tab === 'diagnostics') {
    carbonMtuLoad().catch(function () {});
    carbonMonitorLoad().catch(function () {});
    carbonBbrLoad().catch(function () {});
  }
};

async function carbonCascade2Refresh() {
  try {
    const d = await api('/api/cascade2/status');
    carbon.cascade2 = d;
    await carbonRefresh('Каскад 2 обновлён');
  } catch (e) { showToast(e.message || 'Не удалось обновить'); }
}

async function carbonCascade2PortAdd() {
  const el = document.getElementById('carbonC2Port');
  const port = Number(el && el.value);
  if (!port || port < 1 || port > 65535) { showToast('Порт 1–65535'); return; }
  const st = (carbon.cascade2 && carbon.cascade2.state) || {};
  const ports = Array.from(new Set([].concat(st.ports || [st.ruPort || 3977], [port]))).sort((a, b) => a - b);
  try {
    const d = await api('/api/cascade2/config', { method: 'POST', body: { ports } });
    carbon.cascade2 = Object.assign({}, carbon.cascade2, { state: d.state });
    await carbonRefresh('Порт ' + port + ' добавлен');
  } catch (e) { showToast(e.message || 'Не удалось добавить порт'); }
}

async function carbonCascade2PortDel(port) {
  if (!port) return;
  const st = (carbon.cascade2 && carbon.cascade2.state) || {};
  const ports = (st.ports || []).filter(p => Number(p) !== Number(port));
  if (!ports.length) { showToast('Нужен хотя бы один порт'); return; }
  try {
    const d = await api('/api/cascade2/config', { method: 'POST', body: { ports } });
    carbon.cascade2 = Object.assign({}, carbon.cascade2, { state: d.state });
    await carbonRefresh('Порт ' + port + ' убран');
  } catch (e) { showToast(e.message || 'Не удалось убрать порт'); }
}

async function carbonCascade2HostSave() {
  const el = document.getElementById('carbonC2Host');
  const host = String((el && el.value) || '').trim().replace(/^https?:\/\//, '').replace(/:\d+$/, '');
  if (!host) { showToast('Укажите IP или домен каскада'); return; }
  try {
    const d = await api('/api/cascade2/config', { method: 'POST', body: { euHost: host } });
    carbon.cascade2 = Object.assign({}, carbon.cascade2, { state: d.state });
    await carbonRefresh('IP каскада сохранён');
  } catch (e) { showToast(e.message || 'Не удалось сохранить IP'); }
}

async function carbonCascade2IfacesSave() {
  const boxes = Array.from(document.querySelectorAll('[data-c2-iface]'));
  const ifaces = boxes.filter(b => b.checked).map(b => b.value);
  if (!ifaces.length) { showToast('Выберите хотя бы один интерфейс'); return; }
  try {
    const d = await api('/api/cascade2/config', { method: 'POST', body: { ifaces } });
    carbon.cascade2 = Object.assign({}, carbon.cascade2, { state: d.state });
    await carbonRefresh('Интерфейсы сохранены');
  } catch (e) { showToast(e.message || 'Не удалось сохранить'); }
}

async function carbonCascade2Disable() {
  if (!confirm('Выключить каскад 2 и вернуться к обычному каскаду? Правила релея будут сняты.')) return;
  try {
    await api('/api/cascade2/disable', { method: 'POST', body: {} });
    await carbonRefresh('Каскад 2 выключен');
  } catch (e) { showToast(e.message || 'Не удалось выключить'); }
}

async function carbonCascade2EndpointSave() {
  const el = document.getElementById('carbonC2Endpoint');
  const val = String((el && el.value) || '').trim();
  try {
    const d = await api('/api/cascade2/config', { method: 'POST', body: { clientEndpoint: val } });
    carbon.cascade2 = Object.assign({}, carbon.cascade2, { state: d.state, clientEndpoint: val });
    await carbonRefresh(val ? 'Endpoint клиентов: ' + val : 'Endpoint клиентов: автоматически');
  } catch (e) { showToast(e.message || 'Не удалось сохранить endpoint'); }
}

async function carbonCascade2Awg1() {
  let content = '';
  try {
    const d = await api('/api/cascade2/awg1');
    content = d.content || '';
  } catch (e) { showToast(e.message || 'Не удалось прочитать awg1'); return; }
  showCarbonForm({
    title: 'Конфиг awg1',
    sub: 'Туннель релея. После сохранения интерфейс перезапускается.',
    fields: [{ name: 'content', label: 'awg1.conf', type: 'textarea', rows: 16, value: content }],
    submitText: 'Сохранить и перезапустить',
    onSubmit: async v => {
      await api('/api/cascade2/awg1', { method: 'POST', body: { content: v.content } });
      await carbonRefresh('awg1 обновлён');
    }
  });
}
