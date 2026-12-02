'use strict';

/*
 * Servpanel / FileManager 4.0 — backend
 * Управление AmneziaWG, каскадом (RU -> EU), AdGuard Home, UFW и DNS.
 *
 * Что переработано:
 *  - убран process.env.NODE_TLS_REJECT_UNAUTHORIZED
 *  - секрет сессии генерируется случайно (.secrets.json, 0600)
 *  - все внешние команды вызываются через execFile/execFileSync (без shell-инъекций)
 *  - валидация ВСЕХ пользовательских данных (интерфейсы, IP, порты, имена, URL, id)
 *  - whitelist путей для конфигов AWG, логов и восстановления из архива
 *  - защита от подбора пароля, SameSite-cookie, CSRF-проверка Origin, Security-headers
 *  - переименование клиентов, показ vpn://, импорт/экспорт обфускации (Архитектор),
 *    настройка каскада по CASCADE.md, прогресс установки, расширенный AdGuard.
 */

const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const { exec, execFile, execFileSync, spawn, spawnSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');
const zlib = require('zlib');
const dns = require('dns');
const net = require('net');
const tlsModule = require('tls');
const { Readable } = require('stream');
const { pipeline } = require('stream/promises');
const updater = require('./lib/updater');
const proxyUsers = require('./lib/proxy-users');
const { Panel } = require('./lib/cascade-setup');
const sshBuild = require('./lib/cascade-ssh-build');
const awgArchitect = require('./lib/awg-architect');
const sshRunner = require('./lib/cascade-ssh');
const cascade2Migrate = require('./lib/cascade2-migrate');
const sshAccess = require('./lib/ssh-access');
const { createKeenetic } = require('./lib/keenetic');
const { ensureAwg } = require('./lib/cascade-remote');
const { createProxyBot } = require('./lib/proxy-bot');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const APP_DIR = __dirname;
// Каталог для изменяемых данных (секреты, сессии, пользователи, профили).
// По умолчанию — каталог панели; в тестах переопределяется переменной окружения.
const DATA_DIR = process.env.SERVEPANEL_DATA_DIR
    ? path.resolve(process.env.SERVEPANEL_DATA_DIR)
    : APP_DIR;
const TEST_MODE = process.env.SERVEPANEL_TEST === '1';
// Демонстрационный режим: панель работает с локальным файлом-макетом и не
// трогает systemd/AmneziaWG. Нужен только для скриншотов и локального показа.
const DEMO_MODE = (process.env.SERVEPANEL_DEMO === '1' || process.env.SERVPANEL_DEMO === '1');
const AWG_DIR = '/root/awg';
const AWG_SERVER_NAME_FILE = path.join(DATA_DIR, '.awg_server_name');
const MANAGE = path.join(AWG_DIR, 'manage_amneziawg.sh');
const AWG_CONF_DIR = '/etc/amnezia/amneziawg';
const ROUTING_SCRIPT = path.join(AWG_DIR, 'awg-routing.sh');
const AUDIT_LOG = process.env.SERVEPANEL_AUDIT_LOG
    || (process.platform === 'win32' ? path.join(DATA_DIR, 'awg_audit.log') : '/var/log/awg_audit.log');
// Журнал попыток входа в формате, который понимает fail2ban
const AUTH_LOG = process.env.SERVEPANEL_AUTH_LOG
    || (process.platform === 'win32' ? path.join(DATA_DIR, 'servpanel_auth.log') : '/var/log/servpanel_auth.log');
const SESSIONS_DIR = path.join(DATA_DIR, '.sessions');
const USERS_FILE = path.join(DATA_DIR, '.users.json');
const OBF_PROFILES_FILE = path.join(DATA_DIR, '.obf_profiles.json');
const NOTIFY_FILE = path.join(DATA_DIR, '.notify.json');
const BACKUP_CONFIG_FILE = path.join(DATA_DIR, '.backup.json');
const BACKUP_DIR = process.env.SERVEPANEL_BACKUP_DIR || '/root/backups';
const BACKUP_SCRIPT = path.join(AWG_DIR, 'panel-backup.sh');
const BACKUP_PASS_FILE = path.join(DATA_DIR, '.backup_pass');
// Имя pm2-процесса и журнал обновлений. Можно переопределить переменными
// окружения, если панель развёрнута под другим именем.
const PM2_NAME = process.env.SERVEPANEL_PM2_NAME || 'awg-admin';
const UPDATE_LOG = process.env.SERVEPANEL_UPDATE_LOG
    || (process.platform === 'win32' ? path.join(DATA_DIR, 'panel_update.log') : '/var/log/servpanel_update.log');

const AWG_CONF_PATHS = [
    path.join(AWG_CONF_DIR, 'amn0.conf'),
    path.join(AWG_CONF_DIR, 'awg0.conf'),
    '/etc/wireguard/wg0.conf',
    path.join(AWG_CONF_DIR, 'awg1.conf'),
    path.join(AWG_CONF_DIR, 'awg-eu.conf')
];
const EDITABLE_CONF = new Set(AWG_CONF_PATHS);
const CASCADE_CONF = path.join(AWG_CONF_DIR, 'awg1.conf');          // по CASCADE.md
const CASCADE_CONF_LEGACY = path.join(AWG_CONF_DIR, 'awg-eu.conf'); // старый путь панели
const RENAME_SCRIPT = path.join(AWG_DIR, '.panel-rename.sh');
const INSTALL_STATE = path.join(DATA_DIR, '.install_state.json');

// Настройки мобильного приложения и метрик. Лежат в DATA_DIR, поэтому
// переживают обновление панели и не попадают в релизный архив.
const APP_SETTINGS_FILE = path.join(DATA_DIR, '.app_settings.json');
const APP_APK_DIR = path.join(DATA_DIR, '.app');

// Настройки самой панели (часовой пояс графиков). Лежат рядом с данными,
// поэтому переживают обновление и не попадают в релизный архив.
const PANEL_SETTINGS_FILE = path.join(DATA_DIR, '.panel_settings.json');
const DEFAULT_PANEL_TIMEZONE = (() => {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; }
    catch (e) { return 'UTC'; }
})();
function isValidTimeZone(value) {
    if (typeof value !== 'string' || !value.trim() || value.length > 64) return false;
    try {
        new Intl.DateTimeFormat('en-US', { timeZone: value }).format(new Date());
        return true;
    } catch (e) { return false; }
}
let panelSettingsCache = null;
function readPanelSettings() {
    if (panelSettingsCache) return panelSettingsCache;
    const raw = readJson(PANEL_SETTINGS_FILE, null) || {};
    const timezone = isValidTimeZone(raw.timezone) ? raw.timezone : DEFAULT_PANEL_TIMEZONE;
    panelSettingsCache = { timezone };
    return panelSettingsCache;
}
function writePanelSettings(settings) {
    const timezone = isValidTimeZone(settings && settings.timezone) ? settings.timezone : DEFAULT_PANEL_TIMEZONE;
    panelSettingsCache = { timezone };
    try { ensureDir(DATA_DIR); writeJson(PANEL_SETTINGS_FILE, panelSettingsCache, 0o600); }
    catch (e) { /* ignore */ }
    return panelSettingsCache;
}

// RustDesk: настройки модуля, кэш клиентских сборок и данные сервера.
// Кэш лежит вне каталога панели, чтобы обновление панели его не трогало.
const RUSTDESK_SETTINGS_FILE = path.join(DATA_DIR, '.rustdesk.json');
const RUSTDESK_CACHE_DIR = process.env.SERVEPANEL_RUSTDESK_CACHE
    || (process.platform === 'win32' ? path.join(DATA_DIR, 'rustdesk-cache') : '/var/cache/servpanel-rustdesk');
const RUSTDESK_DATA_DIR = '/var/lib/rustdesk-server';
const RUSTDESK_SERVER_REPO = 'rustdesk/rustdesk-server';
const RUSTDESK_CLIENT_REPO = 'rustdesk/rustdesk';
const PANEL_VERSION = (() => {
    try { return String(JSON.parse(fs.readFileSync(path.join(APP_DIR, 'package.json'), 'utf8')).version || ''); }
    catch (e) { return ''; }
})();
const GITHUB_REPO = process.env.PANEL_GITHUB_REPO || 'AmShaegar-dev/servpanel';

// APK публикуется в отдельном репозитории приложения. Панель не хранит файл
// у себя: она показывает версию последнего релиза и отдаёт ссылку на него.
const APP_REPO = process.env.PANEL_APK_REPO || 'AmShaegar-dev/servpanel-android';
const DEFAULT_APK_URL = `https://github.com/${APP_REPO}/releases/latest/download/servpanel-mobile.apk`;
const APP_VERSION_TTL_MS = 10 * 60 * 1000;
let appVersionCache = { at: 0, value: '', error: '' };

// Ссылки на прежний аккаунт GitHub и на старый APK из релиза панели могли
// сохраниться в настройках прошлых версий (.app_settings.json). Переписываем
// их на актуальный адрес, иначе вкладка «Приложение» показывает и скачивает
// устаревшую сборку.
const LEGACY_GITHUB_REPO_RE = /makar19977v-glitch[\/:]servpanel/gi;
const LEGACY_APK_URL_RE = /^https?:\/\/github\.com\/AmShaegar-dev\/servpanel\/releases\/(?:latest\/download|download\/[^/]+)\/servpanel\.apk$/i;
function migrateLegacyGithubUrl(value) {
    const fixed = String(value || '').replace(LEGACY_GITHUB_REPO_RE, 'AmShaegar-dev/servpanel');
    return LEGACY_APK_URL_RE.test(fixed) ? DEFAULT_APK_URL : fixed;
}

// Опциональный WARP + Xray для AdGuard Home. Ничего не ставится автоматически:
// компонент запускается только по кнопке на вкладке «Службы и DNS».
const WARP_INSTALLER = path.join(APP_DIR, 'install_warp_xray.sh');
const WARP_ENV_FILE = '/root/awg/warp.env';
const WARP_STATE_FILE = '/root/awg/warp-adguard.json';
const WARP_LOG = '/var/log/warp_install.log';
const WARP_DOMAINS_FILE = path.join(APP_DIR, 'warp-domains.txt');
const WARP_SERVICES_FILE = path.join(DATA_DIR, '.warp_services.json');
const WARP_ROUTES_FILE = path.join(DATA_DIR, '.warp_routes.json');
const WARP_SERVICE_CATALOG = [
    {
        id: 'chatgpt', group: 'AI', label: 'ChatGPT / OpenAI',
        domains: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com',
            'api.openai.com', 'auth.openai.com', 'auth0.openai.com', 'platform.openai.com',
            'android.chat.openai.com', 'ios.chat.openai.com', 'tcr9i.chat.openai.com',
            'webrtc.chatgpt.com', 'operator.chatgpt.com', 'ab.chatgpt.com', 'cdn.oaistatic.com',
            'files.oaiusercontent.com', 'videos.openai.com', 'sora.chatgpt.com']
    },
    {
        id: 'claude', group: 'AI', label: 'Claude / Anthropic',
        domains: ['anthropic.com', 'claude.ai', 'api.anthropic.com', 'api.claude.ai',
            'api.console.anthropic.com', 'console.anthropic.com', 'platform.claude.com',
            'auth.anthropic.com', 'support.anthropic.com', 'status.anthropic.com',
            'statsig.anthropic.com', 'cdn.anthropic.com', 'a-cdn.anthropic.com', 's-cdn.anthropic.com',
            'a.claude.ai', 'a-api.anthropic.com', 'workos.imgix.net']
    },
    {
        id: 'gemini', group: 'AI', label: 'Gemini / Google AI',
        domains: ['gemini.google.com', 'gemini.google', 'ai.google.dev', 'aistudio.google.com',
            'generativelanguage.googleapis.com', 'deepmind.google', 'deepmind.com', 'labs.google',
            'notebooklm.google.com', 'notebooklm.google', 'notebook.google', 'bard.google.com',
            'google.com', 'google.ru', 'services.google.com', 'googleapis.com', 'gstatic.com',
            'googleusercontent.com', 'gvt1.com', 'google-analytics.com', 'googletagmanager.com',
            'apis.google.com', 'play.google.com', 'play.googleapis.com', 'play-fe.googleapis.com',
            'android.clients.google.com', 'android.googleapis.com', 'connectivitycheck.gstatic.com',
            'clients3.google.com', 'clients1.google.com', 'update.googleapis.com', 'dl.google.com',
            'o.pki.goog', 'mdp-appconf-ru.heytapdl.com', 'aitestkitchen.withgoogle.com',
            'aisandbox-pa.googleapis.com', 'webchannel-alkalimakersuite-pa.clients6.google.com',
            'alkalimakersuite-pa.clients6.google.com', 'alkalicore-pa.clients6.google.com',
            'assistant-s3-pa.googleapis.com', 'proactivebackend-pa.googleapis.com',
            'daily-cloudcode-pa.googleapis.com', 'developerprofiles-pa.googleapis.com',
            'fitbit-pa.googleapis.com', 'fitbitvestibuleshim-pa.googleapis.com',
            'geller-pa.googleapis.com', 'generativeai.google']
    },
    {
        id: 'grok', group: 'AI', label: 'Grok / xAI',
        domains: ['x.ai', 'grok.com', 'api.x.ai', 'assets.x.ai', 'accounts.x.ai', 'grok.x.ai',
            'assets.grok.com']
    },
    {
        id: 'copilot', group: 'AI', label: 'Copilot / Microsoft',
        domains: ['copilot.microsoft.com', 'sydney.bing.com', 'edgeservices.bing.com',
            'rewards.bing.com', 'designer.microsoft.com', 'ecs.office.com',
            'xboxdesignlab.xbox.com', 'xgpuweb.gssv-play-prod.xboxlive.com',
            'xgpuwebf2p.gssv-play-prod.xboxlive.com', 'xsts.auth.xboxlive.com']
    },
    {
        id: 'githubcopilot', group: 'AI', label: 'GitHub Copilot',
        domains: ['api.github.com', 'api.individual.githubcopilot.com', 'proxy.individual.githubcopilot.com']
    },
    {
        id: 'elevenlabs', group: 'AI', label: 'ElevenLabs',
        domains: ['elevenlabs.io', 'api.elevenlabs.io', 'api.us.elevenlabs.io',
            'eleven-public-cdn.elevenlabs.io', 'elevenreader.io', 'help.elevenlabs.io',
            'payload.elevenlabs.io', 'try.elevenlabs.io']
    },
    {
        id: 'codeium', group: 'AI', label: 'Codeium / Windsurf',
        domains: ['codeium.com', 'codeiumdata.com', 'inference.codeium.com', 'marketplace.windsurf.com',
            'server.codeium.com', 'unleash.codeium.com', 'web-backend.codeium.com', 'windsurf.com',
            'windsurf-stable.codeium.com', 'windsurf-telemetry.codeium.com']
    },
    {
        id: 'deepl', group: 'AI', label: 'DeepL',
        domains: ['deepl.com', 'api.deepl.com', 'api-free.deepl.com', 'auth.deepl.com',
            'backend.deepl.com', 'checkout.www.deepl.com', 'clearance.deepl.com',
            'community-auth.deepl.com', 'developers.deepl.com', 'dict.deepl.com', 'dict-audio.deepl.com',
            'errortracking.deepl.com', 'experimentation.deepl.com', 'experimentation-grpc.deepl.com',
            'gtm.deepl.com', 'home.deepl.com', 'hs.deepl.com', 'ita-free.app.deepl.com',
            'ita-free.www.deepl.com', 'login-wall.deepl.com', 'oneshot-free.www.deepl.com',
            'ott.deepl.com', 's.deepl.com', 'shield.deepl.com', 'sl.deepl.com', 'static.deepl.com',
            'support.deepl.com', 'w.deepl.com', 'write-free.www.deepl.com']
    },
    {
        id: 'trae', group: 'AI', label: 'Trae',
        domains: ['api.trae.ai', 'api-sg-central.trae.ai', 'api16-normal-alisg.mchost.guru',
            'trae-api-sg.mchost.guru']
    },
    {
        id: 'jetbrains', group: 'AI', label: 'JetBrains AI',
        domains: ['account.jetbrains.com', 'api.jetbrains.ai', 'datalore.jetbrains.com',
            'jetbrains.com', 'jetbrains.space', 'myjetbrains.com', 'plugins.jetbrains.com']
    },
    {
        id: 'deepseek', group: 'AI', label: 'DeepSeek',
        domains: ['deepseek.com', 'chat.deepseek.com', 'api.deepseek.com', 'cdn.deepseek.com']
    },
    {
        id: 'perplexity', group: 'AI', label: 'Perplexity',
        domains: ['perplexity.ai', 'api.perplexity.ai']
    }
];

function existingCascadeConf() {
    if (fs.existsSync(CASCADE_CONF)) return CASCADE_CONF;
    if (fs.existsSync(CASCADE_CONF_LEGACY)) return CASCADE_CONF_LEGACY;
    return null;
}
function demoConfPath() {
    const p = path.join(DATA_DIR, 'demo-awg0.conf');
    if (!fs.existsSync(p)) {
        try {
            fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
            fs.writeFileSync(p, [
                '[Interface]',
                'PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                'Address = 10.8.0.1/24',
                'ListenPort = 51820',
                'Jc = 4',
                'Jmin = 40',
                'Jmax = 70',
                'S1 = 50',
                'S2 = 100',
                'H1 = 1',
                'H2 = 2',
                'H3 = 3',
                'H4 = 4',
                '',
                '[Peer]',
                'PublicKey = BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                'AllowedIPs = 10.8.0.2/32',
                ''
            ].join('\n'), { mode: 0o600 });
        } catch (e) { /* ignore */ }
    }
    return p;
}

// Демо-клиенты: дают живые цифры и позволяют пройти мастер создания клиента
// без sudo/AmneziaWG. В обычном режиме этот массив не используется.
const demoClients = [
    { name: 'client-01', ip: '10.8.1.2', status: 'Активен', status_code: 'active', rx: 734003200, tx: 183500800, last_handshake: Math.floor(Date.now() / 1000) - 35 },
    { name: 'client-02', ip: '10.8.1.3', status: 'Активен', status_code: 'active', rx: 418381824, tx: 96468992, last_handshake: Math.floor(Date.now() / 1000) - 90 },
    { name: 'android-carol', ip: '10.8.1.4', status: 'Недавно', status_code: 'recent', rx: 157286400, tx: 41943040, last_handshake: Math.floor(Date.now() / 1000) - 540 },
    { name: 'router-home', ip: '10.8.1.5', status: 'Неактивен', status_code: 'inactive', rx: 17825792, tx: 6291456, last_handshake: Math.floor(Date.now() / 1000) - 86400 }
];
function demoClientConf(name, ip) {
    return [
        '[Interface]',
        'PrivateKey = Q09NTUVOVEFWQU5aRU1JQVdHREVNT0NMSUVOVEtFWTEyMzQ1Ng==',
        `Address = ${ip}/32`,
        'DNS = 10.8.1.1',
        'Jc = 7',
        'Jmin = 48',
        'Jmax = 97',
        'S1 = 73',
        'S2 = 119',
        'S3 = 41',
        'S4 = 12',
        'H1 = 1938475621',
        'H2 = 2847561930',
        'H3 = 3756192847',
        'H4 = 4661938572',
        'HeaderProtectionKey = 7f3a9c2e5b8d1f4a6c0e9b3d7a2f5c8e1b4d6a9f0c3e5b8d2a7f4c1e9b6d3a5f',
        'RandomTrailers = true',
        '',
        '[Peer]',
        'PublicKey = Q09NTUVOVEFWQU5aRU1JQVdHREVNT1NFUlZFUlBVQkxJQ0tFWTEyMzQ1Ng==',
        'PresharedKey = U0hBUkVEX0RFTU9fUFJFU0hBUkVEX0tFWV8xMjM0NTY3ODkwMTI=',
        'Endpoint = 127.0.0.1:51820',
        'AllowedIPs = 0.0.0.0/0',
        'PersistentKeepalive = 25',
        ''
    ].join('\n');
}
function serverConfPath() {
    if (DEMO_MODE) return demoConfPath();
    return AWG_CONF_PATHS.find(p => fs.existsSync(p)) || null;
}

// ---------------------------------------------------------------------------
// Обёртки запуска процессов. Только execFile — аргументы передаются массивом,
// поэтому shell-инъекции невозможны в принципе.
// ---------------------------------------------------------------------------
function sh(cmd, args = [], opts = {}) {
    return execFileSync(cmd, args, {
        encoding: 'utf8',
        timeout: 60000,
        maxBuffer: 32 * 1024 * 1024,
        ...opts
    });
}
function shTry(cmd, args = [], opts = {}) {
    try { return sh(cmd, args, opts); }
    catch (e) { return String(e.stdout || ''); }
}
// Асинхронный запуск тяжёлых скриптов (awg-routing: десятки iptables-вызовов,
// десятки секунд). Синхронный execFileSync блокировал event loop — панель
// «висла»: HTTP-запросы не обслуживались, пока скрипт не закончит.
function runScriptAsync(cmd, args = [], opts = {}) {
    return new Promise(resolve => {
        execFile(cmd, args, {
            encoding: 'utf8',
            timeout: 180000,
            maxBuffer: 64 * 1024 * 1024,
            ...opts
        }, (error, stdout, stderr) => {
            resolve({
                ok: !error,
                code: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
                out: String(stdout || '') + String(stderr || ''),
                error: error ? String(error.message || '') : ''
            });
        });
    });
}
// Панель обычно работает от root через pm2. Если sudo не установлен или
// настроен с паролем, вызовы через sudo ломают даже простые операции.
const IS_ROOT = typeof process.getuid === 'function' && process.getuid() === 0;
function rootSh(cmd, args = [], opts = {}) {
    return IS_ROOT ? sh(cmd, args, opts) : sh('sudo', [cmd, ...args], opts);
}
function rootShTry(cmd, args = [], opts = {}) {
    try { return rootSh(cmd, args, opts); }
    catch (e) { return String(e.stdout || ''); }
}
function rootExecFile(cmd, args = [], opts = {}, cb) {
    return IS_ROOT ? execFile(cmd, args, opts, cb) : execFile('sudo', [cmd, ...args], opts, cb);
}
function isActive(unit) {
    try { return sh('systemctl', ['is-active', unit]).trim(); }
    catch (e) { return String(e.stdout || 'inactive').trim() || 'inactive'; }
}
function isEnabled(unit) {
    try { return sh('systemctl', ['is-enabled', unit]).trim(); }
    catch (e) { return String(e.stdout || 'disabled').trim() || 'disabled'; }
}
function manage(args, opts) { return sh('sudo', ['bash', MANAGE, ...args], opts); }
function manageJson(args) { return JSON.parse(manage([...args, '--json'])); }
function writeRootFile(target, content, mode = '0644') {
    if (DEMO_MODE) {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, content, { mode: parseInt(mode, 8) || 0o600 });
        return;
    }
    const tmp = path.join(os.tmpdir(), 'panel-' + crypto.randomBytes(8).toString('hex') + '.tmp');
    fs.writeFileSync(tmp, content, { mode: 0o600 });
    try {
        // На минимальных VPS каталога /root/awg может не быть: создаём его
        // заранее, иначе install падает и GeoIP показывает «Ошибка установки».
        rootSh('mkdir', ['-p', path.dirname(target)], { timeout: 15000 });
        rootSh('install', ['-m', mode, '-o', 'root', '-g', 'root', tmp, target]);
    } finally {
        try { fs.unlinkSync(tmp); } catch (e) { /* ignore */ }
    }
}
async function fetchWithTimeout(url, opts = {}, ms = 8000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), ms);
    try { return await fetch(url, { ...opts, signal: ctrl.signal }); }
    finally { clearTimeout(timer); }
}

// AdGuard Home по HTTPS обычно использует самоподписанный сертификат, который
// встроенный fetch отвергает («fetch failed»). Для локальных запросов к
// AdGuard это не имеет значения: сертификат всё равно не проверить, поэтому
// ходим через http/https с rejectUnauthorized: false.
function fetchInsecure(url, opts = {}, ms = 8000) {
    return new Promise((resolve, reject) => {
        let u;
        try { u = new URL(url); } catch (e) { reject(e); return; }
        const mod = u.protocol === 'https:' ? require('https') : require('http');
        const body = opts.body === undefined ? null : Buffer.from(String(opts.body));
        const headers = { ...(opts.headers || {}) };
        if (body) headers['Content-Length'] = body.length;
        const req = mod.request({
            hostname: u.hostname,
            port: u.port || (u.protocol === 'https:' ? 443 : 80),
            path: u.pathname + u.search,
            method: opts.method || 'GET',
            headers,
            rejectUnauthorized: false,
            timeout: ms
        }, (res) => {
            const chunks = [];
            res.on('data', d => chunks.push(d));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                resolve({
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                    status: res.statusCode,
                    headers: res.headers,
                    text: async () => text,
                    json: async () => JSON.parse(text)
                });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(new Error('timeout')); });
        if (body) req.write(body);
        req.end();
    });
}

// ---------------------------------------------------------------------------
// Валидация
// ---------------------------------------------------------------------------
const NAME_RE = /^[A-Za-z0-9_-]{1,63}$/;
const IFACE_RE = /^[A-Za-z0-9_.:@-]{1,32}$/;
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;

function normalizeWarpDomain(d) {
    return String(d || '').trim().toLowerCase().replace(/^www\d*\./, '');
}

function normalizeWarpDomains(list) {
    return [...new Set((Array.isArray(list) ? list : [])
        .map(normalizeWarpDomain)
        .filter(d => d && HOST_RE.test(d)))];
}
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const CIDR_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/(3[0-2]|[12]?\d)$/;
const SERVICE_RE = /^[A-Za-z0-9@_.-]{1,64}$/;

function isPort(v) { const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= 65535; }
function isIpOrHost(v) { return IPV4_RE.test(v) || HOST_RE.test(v); }
function isDnsTarget(v) {
    if (typeof v !== 'string') return false;
    const parts = v.split(':');
    if (parts.length > 2) return false;
    if (!IPV4_RE.test(parts[0])) return false;
    return parts[1] === undefined || isPort(parts[1]);
}
// Служебные интерфейсы каскада не годятся как клиентские.
const CASCADE_IFACE_RE = /^(awg[1-9][0-9]*|amn[1-9][0-9]*|awg-eu)$/;
function existingIfaces() {
    return Object.keys(os.networkInterfaces()).filter(name => !CASCADE_IFACE_RE.test(name));
}
function validIfaces(arr) {
    return Array.isArray(arr) && arr.length > 0 &&
        arr.every(i => typeof i === 'string' && IFACE_RE.test(i) && existingIfaces().includes(i));
}

// Для GeoIP разрешаем и туннельные awg/amn-интерфейсы: на RU-релее
// фильтровать нужно awg1, которого нет в existingIfaces().
function validGeoIfaces(arr) {
    return Array.isArray(arr) && arr.length > 0 &&
        arr.every(i => typeof i === 'string' && IFACE_RE.test(i) &&
            (existingIfaces().includes(i) || /^(awg|amn)[0-9]+$/.test(i)));
}

// Источники списка RU-адресов для GeoIP-блокировки.
// OpenCCK отдаёт обычный text/cidr4 — его можно парсить тем же скриптом.
const RU_GEOIP_SOURCES = {
    opencck: 'https://russia.iplist.opencck.org/?format=text&data=cidr4',
    antifilter: 'https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone'
};

// Достаём IPv4/CIDR из произвольного текста: txt, csv, json, html,
// списков вида "1.2.3.0/24, 5.6.7.8" или ipset "ipset=/1.2.3.0/24/name".
// JSON-формат OpenCCK экранирует слэш как \/, поэтому сначала нормализуем.
function parseIpList(text) {
    const raw = String(text == null ? '' : text).replace(/\\\//g, '/');
    const re = /(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:\/(?:3[0-2]|[12]?\d))?(?![\d.]|\/\d)/g;
    const seen = new Set();
    let m;
    while ((m = re.exec(raw)) !== null) {
        const value = m[0];
        if (!IPV4_RE.test(value) && !CIDR_RE.test(value)) continue;
        seen.add(value);
        if (seen.size > 2000000) break;
    }
    return [...seen];
}

// URL списка GeoIP. OpenCCK умеет длинные ссылки с десятками site=...,
// поэтому старый лимит в 300 символов здесь не подходит.
function validGeoUrl(value) {
    const s = String(value == null ? '' : value).trim();
    if (s.length < 10 || s.length > 8192) return false;
    if (/\s/.test(s)) return false;
    // URL подставляется в bash-массив в двойных кавычках; $, `, \, " запрещены.
    if (!/^https:\/\/[A-Za-z0-9._~:/?#\[\]@!&'()*+,;=%-]+$/.test(s)) return false;
    try {
        const u = new URL(s);
        return u.protocol === 'https:' && !!u.hostname && !u.username && !u.password;
    } catch (e) {
        return false;
    }
}

// --- WARP + Xray: конфигурация и список доменов для AdGuard -----------------
function readKeyValueFile(file) {
    const out = {};
    try {
        for (const line of fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/)) {
            const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
            if (m) out[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
        }
    } catch (e) { /* файла ещё нет */ }
    return out;
}

function readTextSafe(file, limit = 1024 * 1024) {
    try {
        const st = fs.statSync(file);
        if (!st.isFile() || st.size > limit) return '';
        return fs.readFileSync(file, 'utf8');
    } catch (e) { return ''; }
}

function fileExists(p) {
    try { return fs.existsSync(p); } catch (e) { return false; }
}

const XRAY_CONFIG = '/usr/local/etc/xray/config.json';

// Входящий порт Xray нашего формата (dokodemo-door с исходящим тегом "warp").
// Чужой конфиг не трогаем: если тега нет — возвращаем null.
function xrayInbound() {
    let cfg;
    try { cfg = JSON.parse(readTextSafe(XRAY_CONFIG)); } catch (e) { return null; }
    const outs = Array.isArray(cfg.outbounds) ? cfg.outbounds : [];
    // Свой конфиг узнаём по структуре из инструкции: outbound SOCKS на
    // 127.0.0.1. Служебных тегов в нём нет, поэтому тег не используем.
    const socks = outs.find(o => o && o.protocol === 'socks' &&
        Array.isArray(o.settings && o.settings.servers) &&
        o.settings.servers.some(s => s && String(s.address) === '127.0.0.1'));
    if (!socks) return null;
    const inb = (Array.isArray(cfg.inbounds) ? cfg.inbounds : []).find(i => i && i.port);
    if (!inb) return null;
    // Без listen Xray слушает все интерфейсы — так в инструкции.
    return { listen: String(inb.listen || '0.0.0.0'), port: String(inb.port) };
}

// WARP могли поставить вручную (пакетом Cloudflare или из snap) — тогда
// /root/awg/warp.env отсутствует. Поэтому наличие компонента определяем не
// только по флагу установщика, но и по бинарнику/юниту systemd.
function warpBinaryPresent() {
    const bins = ['/usr/bin/warp-cli', '/usr/local/bin/warp-cli', '/bin/warp-cli', '/snap/bin/warp-cli'];
    const units = [
        '/lib/systemd/system/warp-svc.service',
        '/usr/lib/systemd/system/warp-svc.service',
        '/etc/systemd/system/warp-svc.service'
    ];
    const exists = p => { try { return fs.existsSync(p); } catch (e) { return false; } };
    return bins.some(exists) || units.some(exists);
}

function warpConfig() {
    const env = readKeyValueFile(WARP_ENV_FILE);
    // Если warp.env нет (WARP ставили вручную), берём порт из нашего Xray.
    const xray = xrayInbound();
    return {
        installed: env.WARP_INSTALLED === '1' || warpBinaryPresent(),
        mode: env.WARP_MODE === 'v1' ? 'v1' : 'v2',
        listenIp: IPV4_RE.test(env.WARP_LISTEN_IP || '') ? env.WARP_LISTEN_IP
            : (xray && IPV4_RE.test(xray.listen) ? xray.listen : '0.0.0.0'),
        listenPort: isPort(env.WARP_LISTEN_PORT) ? String(Number(env.WARP_LISTEN_PORT))
            : (xray && isPort(xray.port) ? String(Number(xray.port)) : '443'),
        socksPort: isPort(env.WARP_SOCKS_PORT) ? String(Number(env.WARP_SOCKS_PORT)) : '40000',
        installedAt: env.WARP_INSTALLED_AT || ''
    };
}

function warpDomainList() {
    try {
        return [...new Set(fs.readFileSync(WARP_DOMAINS_FILE, 'utf8')
            .replace(/^\uFEFF/, '')
            .split(/\r?\n/)
            .map(d => normalizeWarpDomain(d))
            .filter(s => s && !s.startsWith('#') && HOST_RE.test(s)))];
    } catch (e) { return []; }
}

function warpOverrides() {
    try {
        const raw = JSON.parse(fs.readFileSync(WARP_ROUTES_FILE, 'utf8').replace(/^\uFEFF/, ''));
        const src = raw && raw.overrides && typeof raw.overrides === 'object' ? raw.overrides : {};
        const out = {};
        for (const [id, v] of Object.entries(src)) {
            if (!WARP_SERVICE_CATALOG.some(s => s.id === id)) continue;
            const label = String(v && v.label || '').slice(0, 80);
            const domains = normalizeWarpDomains(v && v.domains);
            if (label && domains.length) out[id] = { label, domains };
        }
        return out;
    } catch (e) { return {}; }
}

function warpCustomCatalog() {
    try {
        const raw = JSON.parse(fs.readFileSync(WARP_ROUTES_FILE, 'utf8').replace(/^\uFEFF/, ''));
        if (!Array.isArray(raw.custom)) return [];
        return raw.custom
            .filter(c => c && typeof c.id === 'string' && typeof c.label === 'string' && Array.isArray(c.domains))
            .map(c => ({
                id: c.id,
                label: String(c.label).slice(0, 80),
                group: 'Свои',
                custom: true,
                domains: normalizeWarpDomains(c.domains)
            }))
            .filter(c => c.domains.length);
    } catch (e) { return []; }
}

function warpCatalog() {
    const overrides = warpOverrides();
    const builtins = WARP_SERVICE_CATALOG.map(s => {
        const o = overrides[s.id];
        const domains = normalizeWarpDomains(o ? o.domains : s.domains);
        return o ? { ...s, label: o.label, domains, overridden: true } : { ...s, domains };
    });
    return [...builtins, ...warpCustomCatalog()];
}

function warpRoutes() {
    const catalog = warpCatalog();
    const defaults = {};
    for (const s of WARP_SERVICE_CATALOG) defaults[s.id] = s.group === 'AI' ? 'warp' : 'direct';
    for (const s of warpCustomCatalog()) defaults[s.id] = 'direct';
    const applySelected = selected => {
        const picked = new Set((selected || []).map(String));
        const out = {};
        for (const s of catalog) out[s.id] = picked.has(s.id) ? 'warp' : 'direct';
        return out;
    };
    try {
        const raw = JSON.parse(fs.readFileSync(WARP_ROUTES_FILE, 'utf8').replace(/^\uFEFF/, ''));
        if (raw && raw.routes && typeof raw.routes === 'object') {
            const out = {};
            for (const s of catalog) {
                const v = raw.routes[s.id];
                out[s.id] = ['warp', 'direct', 'off'].includes(v) ? v : defaults[s.id];
            }
            return out;
        }
        if (raw && Array.isArray(raw.services)) return applySelected(raw.services);
    } catch (e) { /* ignore */ }
    try {
        const raw = JSON.parse(fs.readFileSync(WARP_SERVICES_FILE, 'utf8').replace(/^\uFEFF/, ''));
        if (Array.isArray(raw.services)) return applySelected(raw.services);
    } catch (e) { /* ignore */ }
    return defaults;
}

function writeWarpRoutes(routes) {
    const catalog = warpCatalog();
    const clean = {};
    for (const s of catalog) {
        const v = routes && routes[s.id];
        clean[s.id] = ['warp', 'direct', 'off'].includes(v) ? v : 'direct';
    }
    writeJson(WARP_ROUTES_FILE, { routes: clean, custom: warpCustomCatalog().map(c => ({ id: c.id, label: c.label, domains: c.domains })), overrides: warpOverrides(), updatedAt: new Date().toISOString() }, 0o600);
    return clean;
}

function warpServiceIds() {
    const routes = warpRoutes();
    return Object.keys(routes).filter(id => routes[id] === 'warp');
}

function writeWarpServiceIds(ids) {
    const selected = new Set((Array.isArray(ids) ? ids : []).map(String));
    const routes = warpRoutes();
    for (const id of Object.keys(routes)) routes[id] = selected.has(id) ? 'warp' : 'direct';
    const saved = writeWarpRoutes(routes);
    return Object.keys(saved).filter(id => saved[id] === 'warp');
}

function warpSelectedDomains() {
    const routes = warpRoutes();
    const out = [];
    for (const svc of warpCatalog()) {
        if (routes[svc.id] !== 'warp') continue;
        for (const d of svc.domains) if (HOST_RE.test(d)) out.push(d);
    }
    return [...new Set(out)];
}

function warpBlockedDomains() {
    const routes = warpRoutes();
    const out = [];
    for (const svc of warpCatalog()) {
        if (routes[svc.id] !== 'off') continue;
        for (const d of svc.domains) if (HOST_RE.test(d)) out.push(d);
    }
    return [...new Set(out)];
}

function warpAdguardState() {
    try { return JSON.parse(fs.readFileSync(WARP_STATE_FILE, 'utf8').replace(/^\uFEFF/, '')); }
    catch (e) { return null; }
}
function parseCidrList(str) {
    const out = [];
    for (const raw of String(str || '').split(/[\s,;]+/)) {
        const v = raw.trim();
        if (!v) continue;
        if (!CIDR_RE.test(v) && !IPV4_RE.test(v)) return null;
        out.push(v);
    }
    return out;
}
function safeEqual(a, b) {
    const ha = crypto.createHash('sha256').update(String(a)).digest();
    const hb = crypto.createHash('sha256').update(String(b)).digest();
    try { return crypto.timingSafeEqual(ha, hb); } catch (e) { return false; }
}

// ---------------------------------------------------------------------------
// Пароль и секреты
// ---------------------------------------------------------------------------
const PASS_FILE = path.join(DATA_DIR, 'admin_pass.txt');
const SECRETS_FILE = path.join(DATA_DIR, '.secrets.json');

function loadPassword() {
    if (process.env.ADMIN_PASSWORD) return String(process.env.ADMIN_PASSWORD).trim();
    try {
        const p = fs.readFileSync(PASS_FILE, 'utf8').trim();
        if (p) return p;
    } catch (e) { /* нет файла */ }
    // Файла нет — сохраняем совместимость со старыми установками,
    // но интерфейс покажет предупреждение и попросит сменить пароль.
    return 'admin123';
}
let ADMIN_PASSWORD = loadPassword();

function ensureDir(dir, mode = 0o700) {
    try { fs.mkdirSync(dir, { recursive: true, mode }); } catch (e) { /* ignore */ }
}
function readJson(file, def) {
    try {
        const j = JSON.parse(fs.readFileSync(file, 'utf8'));
        return j && typeof j === 'object' ? j : def;
    } catch (e) { return def; }
}
function writeJson(file, obj, mode = 0o600) {
    const tmp = file + '.' + process.pid + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode });
    fs.renameSync(tmp, file);
}

function loadSecrets() {
    const j = readJson(SECRETS_FILE, null);
    if (j && j.sessionSecret) return j;
    const s = { sessionSecret: crypto.randomBytes(32).toString('hex'), createdAt: new Date().toISOString() };
    try {
        ensureDir(DATA_DIR);
        writeJson(SECRETS_FILE, s, 0o600);
    } catch (e) { /* ignore */ }
    return s;
}
const SECRETS = loadSecrets();
function saveSecrets() {
    try { writeJson(SECRETS_FILE, SECRETS, 0o600); } catch (e) { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Журнал действий (с ротацией)
// ---------------------------------------------------------------------------
function auditLog(req, action) {
    // clientIp() учитывает X-Forwarded-For только от локального прокси,
    // иначе клиент мог бы подделать IP в журнале.
    let ip = '';
    try { ip = clientIp(req); } catch (e) { ip = ''; }
    if (!ip) ip = String(req.headers['x-forwarded-for'] || req.ip || (req.socket && req.socket.remoteAddress) || '').split(',')[0].trim();
    const date = new Date().toISOString().replace('T', ' ').slice(0, 19);
    const user = (req.session && req.session.user) || '-';
    const line = `[${date}] IP: ${ip} | USER: ${user} | ACTION: ${String(action).replace(/[\r\n]+/g, ' ')}\n`;
    try {
        if (fs.existsSync(AUDIT_LOG) && fs.statSync(AUDIT_LOG).size > 5 * 1024 * 1024) {
            fs.renameSync(AUDIT_LOG, AUDIT_LOG + '.1');
        }
        fs.appendFileSync(AUDIT_LOG, line);
    } catch (e) { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
app.use(express.json({ limit: '16mb' }));

app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    // Ответы API содержат ключи, конфиги и данные клиентов — их нельзя
    // кэшировать в браузере или промежуточных прокси.
    if (isApiRequest(req)) res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; " +
        "font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    next();
});

// Простейшая CSRF-защита: для изменяющих запросов Origin (если передан) должен
// совпадать с Host панели.
app.use((req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
        const origin = req.headers.origin;
        if (origin) {
            try {
                if (new URL(origin).host !== req.headers.host) {
                    return res.status(403).json({ error: 'Запрос с чужого Origin отклонён' });
                }
            } catch (e) {
                return res.status(403).json({ error: 'Некорректный Origin' });
            }
        }
    }
    next();
});

// ---------------------------------------------------------------------------
// Файловое хранилище сессий: вход в панель переживает перезапуск процесса
// ---------------------------------------------------------------------------
class FileSessionStore extends session.Store {
    constructor(dir) {
        super();
        this.dir = dir;
        ensureDir(dir, 0o700);
        this.sweepTimer = setInterval(() => this.sweep(), 15 * 60 * 1000);
        if (this.sweepTimer.unref) this.sweepTimer.unref();
        this.writeQueues = new Map();
        this.sweep();
    }
    fileFor(sid) {
        return path.join(this.dir, crypto.createHash('sha256').update(String(sid)).digest('hex') + '.json');
    }
    get(sid, cb) {
        fs.readFile(this.fileFor(sid), 'utf8', (err, txt) => {
            if (err) return cb(null, null);
            let s;
            try { s = JSON.parse(txt); } catch (e) { return cb(null, null); }
            const exp = s && s.cookie && s.cookie.expires;
            if (exp && new Date(exp).getTime() <= Date.now()) {
                return this.destroy(sid, () => cb(null, null));
            }
            cb(null, s);
        });
    }
    set(sid, sess, cb) {
        const key = String(sid);
        const previous = this.writeQueues.get(key) || Promise.resolve();
        const task = previous.catch(() => {}).then(() => new Promise((resolve, reject) => {
            const finalPath = this.fileFor(sid);
            const tmpPath = finalPath + '.' + process.pid + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
            const fail = err => {
                try { fs.unlink(tmpPath, () => {}); } catch (e) { /* ignore */ }
                reject(err);
            };
            fs.writeFile(tmpPath, JSON.stringify(sess), { mode: 0o600 }, err => {
                if (err) return fail(err);
                let attempts = 0;
                const move = () => {
                    fs.rename(tmpPath, finalPath, err2 => {
                        if (!err2) return resolve();
                        if (attempts++ < 5 && ['EPERM', 'EBUSY', 'EACCES'].includes(err2.code)) {
                            return setTimeout(move, 15);
                        }
                        fail(err2);
                    });
                };
                move();
            });
        }));
        this.writeQueues.set(key, task);
        task.then(() => {
            if (this.writeQueues.get(key) === task) this.writeQueues.delete(key);
            if (cb) cb(null);
        }, err => {
            if (this.writeQueues.get(key) === task) this.writeQueues.delete(key);
            if (cb) cb(err);
        });
    }
    touch(sid, sess, cb) { this.set(sid, sess, cb); }
    destroy(sid, cb) { fs.unlink(this.fileFor(sid), () => { if (cb) cb(null); }); }
    sweep() {
        fs.readdir(this.dir, (err, files) => {
            if (err || !files) return;
            const now = Date.now();
            for (const f of files) {
                if (!f.endsWith('.json')) continue;
                const p = path.join(this.dir, f);
                fs.stat(p, (e, st) => {
                    if (!e && now - st.mtimeMs > 24 * 60 * 60 * 1000) fs.unlink(p, () => { /* ignore */ });
                });
            }
        });
    }
}

app.use(session({
    name: 'panel.sid',
    secret: SECRETS.sessionSecret,
    store: new FileSessionStore(SESSIONS_DIR),
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: 'auto',
        maxAge: 12 * 60 * 60 * 1000
    }
}));

// PANEL_WEB=0 выключает веб-интерфейс: статика не раздаётся, все не-API
// маршруты отвечают 404. API (/api/*) продолжает работать как обычно.
const WEB_ENABLED = process.env.PANEL_WEB !== '0';

// Строгая проверка «это запрос к API»: отсекает /api/../index.html и
// двойное кодирование, чтобы через API-порт нельзя было достать статику.
function isApiRequest(req) {
    let p;
    try {
        p = decodeURIComponent(req.path || '');
    } catch (e) {
        return false;
    }
    if (p.includes('..') || p.includes('\\') || p.includes('%') || p.includes('\0')) return false;
    return p === '/api' || p.startsWith('/api/');
}

// ---------------------------------------------------------------------------
// Мобильное приложение: APK, метрики и настройки доступа
// ---------------------------------------------------------------------------
// Все настройки лежат в DATA_DIR: обновление панели их не перезаписывает.
// Переменные окружения задают значения по умолчанию для первого запуска,
// дальше приоритет у файла .app_settings.json (как у .panel_port).
let lastClientsSnapshot = [];
const TRAFFIC_SPLIT_FILE = path.join(DATA_DIR, '.traffic_split.json');
const CLIENT_LIMITS_FILE = path.join(DATA_DIR, '.client_limits.json');
const CLIENT_ISOLATION_FILE = path.join(DATA_DIR, '.client_isolation.json');
const CLIENT_DISABLED_FILE = path.join(DATA_DIR, '.client_disabled.json');
// MTU клиентских конфигов: { default: 1200, clients: { имя: 1200 } }.
// Хранится отдельно, чтобы переживать regen/rename конфигов установщиком.
const CLIENT_MTU_FILE = path.join(DATA_DIR, '.client_mtu.json');
let lastTrafficSplit = (() => {
    try {
        const j = JSON.parse(fs.readFileSync(TRAFFIC_SPLIT_FILE, 'utf8'));
        if (j && Number(j.total) > 0) return j;
    } catch (e) { /* кэша ещё нет */ }
    return null;
})();
let trafficSplitSavedAt = 0;
function resetTrafficSplitCache() {
    lastTrafficSplit = null;
    try { fs.unlinkSync(TRAFFIC_SPLIT_FILE); } catch (e) { /* кэша нет */ }
}
function saveTrafficSplitCache() {
    if (!lastTrafficSplit || !lastTrafficSplit.total) return;
    const now = Date.now();
    if (now - trafficSplitSavedAt < 30000) return;
    trafficSplitSavedAt = now;
    try {
        fs.writeFileSync(TRAFFIC_SPLIT_FILE, JSON.stringify({ ...lastTrafficSplit, at: now }), 'utf8');
    } catch (e) { /* ignore */ }
}
let metricsServer = null;
let metricsSettings = null;
let metricsRuntime = { running: false, port: null, tls: false, error: '' };
let apkHashCache = { key: '', value: '' };

function envPort(name) {
    const n = parseInt(process.env[name], 10);
    return Number.isInteger(n) && n > 0 && n < 65536 ? n : 0;
}
function isBindHost(v) {
    return v === '0.0.0.0' || v === '::' || v === '::1' || isIpOrHost(String(v || ''));
}
function isHttpUrl(v) {
    try {
        const u = new URL(String(v));
        return u.protocol === 'http:' || u.protocol === 'https:';
    } catch (e) { return false; }
}
function isLoopbackHost(host) {
    const h = String(host || '');
    return h === 'localhost' || h === '::1' || h === '127.0.0.1' || h.startsWith('127.');
}
function newMetricsToken() {
    return crypto.randomBytes(32).toString('hex');
}
function defaultAppSettings() {
    const port = envPort('PANEL_METRICS_PORT') || 9101;
    return {
        metrics: {
            enabled: process.env.PANEL_METRICS_ENABLED === '1' || !!envPort('PANEL_METRICS_PORT'),
            host: process.env.PANEL_METRICS_HOST || '127.0.0.1',
            port,
            publicPort: envPort('PANEL_METRICS_PUBLIC_PORT') || port,
            format: process.env.PANEL_METRICS_FORMAT === 'prometheus' ? 'prometheus' : 'json',
            token: String(process.env.PANEL_METRICS_TOKEN || ''),
            tls: process.env.PANEL_METRICS_TLS === '0' ? false : 'auto'
        },
        apk: {
            url: String(process.env.PANEL_APK_URL || DEFAULT_APK_URL),
            version: String(process.env.PANEL_APK_VERSION || '')
        }
    };
}
function normalizeMetricsSettings(input, opts = {}) {
    const strict = !!opts.strict;
    const base = opts.base || defaultAppSettings().metrics;
    const src = input && typeof input === 'object' ? input : {};
    const minPort = TEST_MODE ? 0 : 1;
    const portOf = (key, fallback, label) => {
        if (src[key] === undefined || src[key] === '') return fallback;
        const n = Number(src[key]);
        if (!Number.isInteger(n) || n < minPort || n > 65535) {
            if (strict) throw new Error(`Некорректный ${label}: ${src[key]} (нужно ${minPort === 0 ? 0 : 1}–65535)`);
            return fallback;
        }
        return n;
    };
    const host = typeof src.host === 'string' && src.host.trim() ? src.host.trim() : base.host;
    if (!isBindHost(host)) {
        if (strict) throw new Error('Некорректный адрес метрик: укажите IP или имя хоста');
    }
    const token = typeof src.token === 'string' ? src.token.trim() : String(base.token || '');
    if (token && !/^[A-Za-z0-9._~+/=-]{8,256}$/.test(token)) {
        if (strict) throw new Error('Токен метрик: допустимы латиница, цифры и символы . _ ~ + / = - (8–256)');
    }
    return {
        enabled: src.enabled === undefined ? !!base.enabled : !!src.enabled,
        host,
        port: portOf('port', base.port, 'внутренний порт метрик'),
        publicPort: portOf('publicPort', portOf('port', base.port, 'порт метрик'), 'внешний порт метрик'),
        format: src.format === 'prometheus' ? 'prometheus' : 'json',
        token,
        tls: src.tls === false || src.tls === '0' ? false : src.tls === true ? true : 'auto',
        path: '/metrics'
    };
}
function readAppSettings() {
    const def = defaultAppSettings();
    const raw = readJson(APP_SETTINGS_FILE, null);
    const rawMetrics = raw && raw.metrics && typeof raw.metrics === 'object' ? raw.metrics : {};
    const metrics = normalizeMetricsSettings({ ...def.metrics, ...rawMetrics }, { base: def.metrics });
    const apk = { ...def.apk };
    if (raw && raw.apk && typeof raw.apk === 'object') {
        if (typeof raw.apk.url === 'string' && (!raw.apk.url || isHttpUrl(raw.apk.url))) {
            apk.url = migrateLegacyGithubUrl(raw.apk.url);
        }
        if (typeof raw.apk.version === 'string') apk.version = raw.apk.version.slice(0, 32);
    }
    return { metrics, apk };
}
function writeAppSettings(settings) {
    writeJson(APP_SETTINGS_FILE, settings, 0o600);
}

// Приводим сохранённые настройки к новому адресу репозитория один раз при
// старте: файл переживает обновления панели, поэтому сам не обновится.
function migrateLegacySettings() {
    try {
        const raw = readJson(APP_SETTINGS_FILE, null);
        if (!raw || !raw.apk || typeof raw.apk.url !== 'string') return false;
        const fixed = migrateLegacyGithubUrl(raw.apk.url);
        if (fixed === raw.apk.url) return false;
        raw.apk.url = fixed;
        writeJson(APP_SETTINGS_FILE, raw, 0o600);
        console.log(`Настройки приложения: ссылка на APK переведена на ${fixed}`);
        return true;
    } catch (e) {
        return false;
    }
}

function apkCandidatePaths() {
    return [
        path.join(APP_APK_DIR, 'servpanel.apk'),
        path.join(APP_DIR, 'app', 'servpanel.apk'),
        path.join(APP_DIR, 'public', 'downloads', 'servpanel.apk'),
        path.join(APP_DIR, 'servpanel.apk')
    ];
}
function resolveApkFile() {
    for (const p of apkCandidatePaths()) {
        try {
            const st = fs.statSync(p);
            if (st.isFile() && st.size > 0) return { path: p, stat: st };
        } catch (e) { /* нет файла */ }
    }
    return null;
}
function apkSha256(file, st) {
    const key = `${file}:${st.size}:${st.mtimeMs}`;
    if (apkHashCache.key === key) return apkHashCache.value;
    const value = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    apkHashCache = { key, value };
    return value;
}
function appVersionOverride() {
    const v = String(process.env.PANEL_APK_VERSION || '').trim();
    return /^[0-9A-Za-z._-]{1,32}$/.test(v) ? v : '';
}
function normalizeAppVersion(value) {
    const v = String(value || '').trim().replace(/^v/i, '');
    return /^[0-9A-Za-z._-]{1,32}$/.test(v) ? v : '';
}
function apkVersionFromFile() {
    try {
        const v = fs.readFileSync(path.join(APP_DIR, 'app', 'version.txt'), 'utf8').trim();
        if (/^[0-9A-Za-z._-]{1,32}$/.test(v)) return v;
    } catch (e) { /* нет файла */ }
    return '';
}
function apkVersionFromDisk(settings) {
    if (settings.apk.version) return settings.apk.version;
    return apkVersionFromFile();
}

// Версию APK берём из последнего релиза приложения, а не из файла в панели:
// иначе после обновления приложения панель продолжает показывать старую
// версию (кнопка «Обновить» перечитывала тот же устаревший version.txt).
// Результат кешируется на 10 минут; ?refresh=1 обновляет его принудительно.
async function fetchLatestAppVersion(force = false) {
    const override = appVersionOverride();
    if (override) return override;
    const fallback = apkVersionFromFile();
    if (TEST_MODE) return fallback;
    if (!force && appVersionCache.value && Date.now() - appVersionCache.at < APP_VERSION_TTL_MS) {
        return appVersionCache.value;
    }
    try {
        const res = await fetch(`https://api.github.com/repos/${APP_REPO}/releases/latest`, {
            headers: { 'User-Agent': 'servpanel', Accept: 'application/vnd.github+json' },
            signal: AbortSignal.timeout(5000)
        });
        if (!res.ok) throw new Error('GitHub ответил ' + res.status);
        const data = await res.json();
        const version = normalizeAppVersion(data && (data.tag_name || data.name));
        if (!version) throw new Error('в последнем релизе нет номера версии');
        appVersionCache = { at: Date.now(), value: version, error: '' };
        return version;
    } catch (e) {
        appVersionCache = {
            at: Date.now(),
            value: appVersionCache.value || '',
            error: e && e.message ? e.message : 'ошибка запроса'
        };
        return appVersionCache.value || fallback;
    }
}

function apkInfo(settings, opts = {}) {
    const cfg = settings || readAppSettings();
    const local = resolveApkFile();
    const override = appVersionOverride();
    const latest = opts.remoteVersion || appVersionCache.value || '';
    const fileVersion = apkVersionFromFile();
    const diskVersion = apkVersionFromDisk(cfg);
    const versionSource = override ? 'env' : (latest ? 'github' : (fileVersion ? 'file' : ''));
    if (cfg.apk.url) {
        return {
            available: true,
            source: 'remote',
            name: 'servpanel-mobile.apk',
            size: null,
            modified: '',
            sha256: '',
            version: override || latest || fileVersion,
            versionSource,
            latestVersion: latest,
            versionError: appVersionCache.error || '',
            downloadUrl: '/api/app/apk',
            externalUrl: cfg.apk.url
        };
    }
    if (local) {
        return {
            available: true,
            source: 'local',
            name: 'servpanel.apk',
            size: local.stat.size,
            modified: local.stat.mtime.toISOString(),
            sha256: apkSha256(local.path, local.stat),
            version: override || diskVersion,
            versionSource: override ? 'env' : (diskVersion ? 'file' : ''),
            latestVersion: latest,
            versionError: appVersionCache.error || '',
            downloadUrl: '/api/app/apk'
        };
    }
    return {
        available: false,
        source: 'none',
        name: 'servpanel-mobile.apk',
        size: null,
        version: override || fileVersion,
        versionSource: override ? 'env' : (fileVersion ? 'file' : ''),
        latestVersion: latest,
        downloadUrl: ''
    };
}

function diskUsageCached() {
    const now = Date.now();
    if (diskUsageCached.at && now - diskUsageCached.at < 5000) return diskUsageCached.value;
    let disk = { total: 0, used: 0, free: 0, percent: '0%' };
    try {
        const dfStr = sh('bash', ['-c', 'df -B1 --output=size,used,avail,pcent / | tail -1']).trim();
        const df = dfStr.split(/\s+/);
        const parsed = {
            total: parseInt(df[0], 10) || 0,
            used: parseInt(df[1], 10) || 0,
            free: parseInt(df[2], 10) || 0,
            percent: df[3] || '0%'
        };
        if (parsed.total > 0) disk = parsed;
    } catch (e) { /* не Linux */ }
    diskUsageCached.at = now;
    diskUsageCached.value = disk;
    return disk;
}
diskUsageCached.at = 0;
diskUsageCached.value = null;

// Счётчики интерфейсов из /sys/class/net: не требуют root и дают
// честные байты по eth0/awg0/awg1, а не только сумму по клиентам.
function ifaceCounters() {
    const out = [];
    let names = [];
    try { names = fs.readdirSync('/sys/class/net'); } catch (e) { names = []; }
    for (const name of names) {
        if (name === 'lo') continue;
        try {
            const rx = Number(readTextSafe(`/sys/class/net/${name}/statistics/rx_bytes`).trim()) || 0;
            const tx = Number(readTextSafe(`/sys/class/net/${name}/statistics/tx_bytes`).trim()) || 0;
            out.push({ iface: name, rx, tx });
        } catch (e) { /* пропускаем */ }
    }
    return out.sort((a, b) => a.iface.localeCompare(b.iface));
}

function metricsSnapshot() {
    const mem = memoryUsage();
    const disk = diskUsageCached();
    const clients = DEMO_MODE
        ? demoClients.map(c => ({ status_code: c.status_code, rx: c.rx, tx: c.tx }))
        : lastClientsSnapshot;
    const online = clients.filter(c => c && c.status_code === 'active').length;
    const g = historyData.global && historyData.global.short && historyData.global.short.length
        ? historyData.global.short[historyData.global.short.length - 1]
        : null;
    let totalRx = clients.reduce((s, c) => s + (Number(c && c.rx) || 0), 0);
    let totalTx = clients.reduce((s, c) => s + (Number(c && c.tx) || 0), 0);
    // Каскад 2 на входе: клиентов нет, трафик виден только в DNAT-счётчиках.
    if (!totalRx && !totalTx && cascade2Detect().relay) {
        const cc = cascade2Counters('awg0');
        totalRx = cc.totalRx;
        totalTx = cc.totalTx || cc.totalRx;
    }
    const memPercent = mem.total > 0 ? Number(((mem.used / mem.total) * 100).toFixed(1)) : 0;
    return {
        ok: true,
        schema: 1,
        timestamp: new Date().toISOString(),
        uptimeSeconds: Math.round(os.uptime()),
        host: {
            hostname: os.hostname(),
            platform: os.platform(),
            arch: os.arch(),
            node: process.version
        },
        panel: {
            version: PANEL_VERSION,
            internalPort: PANEL_PORT,
            publicPort: PANEL_PUBLIC_PORT,
            webEnabled: WEB_ENABLED,
            tls: !!PANEL_TLS_PORT
        },
        cpu: {
            percent: Number(cpuUsagePercent().toFixed(1)),
            cores: os.cpus().length || 1,
            load1: Number((os.loadavg()[0] || 0).toFixed(2)),
            load5: Number((os.loadavg()[1] || 0).toFixed(2)),
            load15: Number((os.loadavg()[2] || 0).toFixed(2))
        },
        memory: {
            total: mem.total,
            used: mem.used,
            free: mem.free,
            percent: memPercent
        },
        disk,
        clients: { online, total: clients.length },
        traffic: {
            rx: g ? Math.round(g.rx) : 0,
            tx: g ? Math.round(g.tx) : 0,
            totalRx,
            totalTx
        },
        net: ifaceCounters(),
        interfaces: existingIfaces()
    };
}

function prometheusMetrics(s) {
    const lines = [];
    const esc = v => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const metric = (name, help, type, value, labels) => {
        lines.push(`# HELP ${name} ${help}`);
        lines.push(`# TYPE ${name} ${type}`);
        const l = labels ? `{${Object.entries(labels).map(([k, v]) => `${k}="${esc(v)}"`).join(',')}}` : '';
        lines.push(`${name}${l} ${value}`);
    };
    metric('servpanel_up', 'Panel is responding to metrics requests', 'gauge', 1);
    metric('servpanel_info', 'Panel build information', 'gauge', 1, { version: s.panel.version || 'unknown' });
    metric('servpanel_uptime_seconds', 'Host uptime in seconds', 'gauge', s.uptimeSeconds);
    metric('servpanel_cpu_percent', 'CPU usage percent', 'gauge', s.cpu.percent);
    metric('servpanel_cpu_cores', 'CPU cores', 'gauge', s.cpu.cores);
    metric('servpanel_load1', '1 minute load average', 'gauge', s.cpu.load1);
    metric('servpanel_load5', '5 minute load average', 'gauge', s.cpu.load5);
    metric('servpanel_load15', '15 minute load average', 'gauge', s.cpu.load15);
    metric('servpanel_memory_bytes', 'Memory in bytes', 'gauge', s.memory.total, { kind: 'total' });
    metric('servpanel_memory_bytes', 'Memory in bytes', 'gauge', s.memory.used, { kind: 'used' });
    metric('servpanel_memory_bytes', 'Memory in bytes', 'gauge', s.memory.free, { kind: 'free' });
    metric('servpanel_memory_percent', 'Memory usage percent', 'gauge', s.memory.percent);
    metric('servpanel_disk_bytes', 'Root filesystem in bytes', 'gauge', s.disk.total, { kind: 'total' });
    metric('servpanel_disk_bytes', 'Root filesystem in bytes', 'gauge', s.disk.used, { kind: 'used' });
    metric('servpanel_disk_bytes', 'Root filesystem in bytes', 'gauge', s.disk.free, { kind: 'free' });
    metric('servpanel_clients_online', 'VPN clients online', 'gauge', s.clients.online);
    metric('servpanel_clients_total', 'VPN clients total', 'gauge', s.clients.total);
    metric('servpanel_traffic_rx_bytes_per_second', 'Current RX speed', 'gauge', s.traffic.rx);
    metric('servpanel_traffic_tx_bytes_per_second', 'Current TX speed', 'gauge', s.traffic.tx);
    metric('servpanel_traffic_rx_bytes_total', 'Cumulative RX bytes', 'counter', s.traffic.totalRx);
    metric('servpanel_traffic_tx_bytes_total', 'Cumulative TX bytes', 'counter', s.traffic.totalTx);
    for (const n of (s.net || [])) {
        metric('servpanel_iface_rx_bytes_total', 'Interface received bytes', 'counter', n.rx, { iface: n.iface });
        metric('servpanel_iface_tx_bytes_total', 'Interface transmitted bytes', 'counter', n.tx, { iface: n.iface });
    }
    return lines.join('\n') + '\n';
}

function metricsTokenMatches(req, token) {
    const auth = String(req.headers.authorization || '');
    const bearer = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
    const supplied = bearer || String(req.headers['x-metrics-token'] || '') || String((req.query && req.query.token) || '');
    return !!supplied && safeEqual(supplied, token);
}
function metricsRequestHandler(settings) {
    return (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        let pathname = '/';
        try { pathname = new URL(req.url, 'http://metrics.local').pathname; } catch (e) { /* ignore */ }
        if (pathname === '/health' || pathname === '/healthz') {
            return res.json({ ok: true, running: true, timestamp: new Date().toISOString() });
        }
        const allowed = ['/', '/metrics', '/metrics/', '/api/metrics', '/api/metrics/', '/metrics.prom'];
        if (!allowed.includes(pathname)) return res.status(404).json({ error: 'Not found' });
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            res.setHeader('Allow', 'GET, HEAD');
            return res.status(405).json({ error: 'Method not allowed' });
        }
        if (settings.token) {
            if (!metricsTokenMatches(req, settings.token)) {
                res.setHeader('WWW-Authenticate', 'Bearer realm="servpanel-metrics"');
                return res.status(401).json({ error: 'Unauthorized' });
            }
        } else if (!isLoopbackHost(settings.host)) {
            return res.status(403).json({
                error: 'Токен метрик не задан. Порт открыт наружу — задайте токен в панели.'
            });
        }
        const snapshot = metricsSnapshot();
        const wantsProm = settings.format === 'prometheus' ||
            pathname === '/metrics.prom' ||
            /text\/plain/.test(String(req.headers.accept || ''));
        if (wantsProm) {
            res.type('text/plain; version=0.0.4; charset=utf-8').send(prometheusMetrics(snapshot));
        } else {
            res.json(snapshot);
        }
    };
}
function stopMetricsServer() {
    if (metricsServer) {
        try {
            // keep-alive соединения не должны держать процесс после выключения.
            if (typeof metricsServer.closeAllConnections === 'function') metricsServer.closeAllConnections();
            else if (typeof metricsServer.closeIdleConnections === 'function') metricsServer.closeIdleConnections();
        } catch (e) { /* ignore */ }
        try { metricsServer.close(); } catch (e) { /* ignore */ }
        metricsServer = null;
    }
    metricsRuntime = { running: false, port: null, tls: false, error: '' };
}
function startMetricsServer(settings) {
    stopMetricsServer();
    const cfg = settings || readAppSettings().metrics;
    metricsSettings = cfg;
    if (!cfg.enabled) return metricsRuntime;
    const handler = metricsRequestHandler(cfg);
    let creds = null;
    if (cfg.tls !== false) {
        try { creds = loadTlsCredentials(); } catch (e) {
            metricsRuntime = { running: false, port: null, tls: false, error: e.message };
            console.error('Метрики: не удалось прочитать TLS-сертификат:', e.message);
            if (cfg.tls === true) return metricsRuntime;
        }
    }
    if (cfg.tls === true && !creds) {
        metricsRuntime = { running: false, port: null, tls: false, error: 'TLS включён, но сертификат не найден' };
        console.error('Метрики: TLS включён, но PANEL_TLS_CERT/PANEL_TLS_KEY не найдены.');
        return metricsRuntime;
    }
    const http = require('http');
    const https = require('https');
    const metricsApp = express();
    metricsApp.disable('x-powered-by');
    metricsApp.use(handler);
    const srv = creds ? https.createServer(creds, metricsApp) : http.createServer(metricsApp);
    srv.on('error', err => {
        metricsRuntime = { running: false, port: null, tls: !!creds, error: err.message };
        console.error('Метрики: не удалось открыть порт', cfg.port, '-', err.message);
    });
    srv.listen(cfg.port, cfg.host, () => {
        const actual = srv.address();
        metricsRuntime = {
            running: true,
            port: actual && typeof actual === 'object' ? actual.port : cfg.port,
            tls: !!creds,
            error: ''
        };
        console.log(`Servpanel metrics: ${creds ? 'https' : 'http'}://${cfg.host}:${metricsRuntime.port}${cfg.path}`);
    });
    metricsServer = srv;
    return metricsRuntime;
}
// Ждём фактического открытия порта: listen() асинхронный, а ответ API
// должен уже содержать running/error, иначе интерфейс покажет «ошибка».
function waitForMetrics(timeoutMs = 2000) {
    return new Promise(resolve => {
        const started = Date.now();
        const tick = () => {
            if (metricsRuntime.running || metricsRuntime.error) return resolve(metricsRuntime);
            if (Date.now() - started >= timeoutMs) return resolve(metricsRuntime);
            setTimeout(tick, 25);
        };
        tick();
    });
}
function metricsUrl(settings, host, port, tls) {
    const scheme = tls ? 'https' : 'http';
    const defaultPort = tls ? 443 : 80;
    const h = host || '127.0.0.1';
    return `${scheme}://${h}${port === defaultPort ? '' : ':' + port}${settings.path || '/metrics'}`;
}
function metricsRuntimeInfo(settings, requestHost) {
    const externalHost = panelDomain() || requestHost || '<домен-или-IP>';
    return {
        enabled: !!settings.enabled,
        running: !!metricsRuntime.running,
        host: settings.host,
        port: settings.port,
        actualPort: metricsRuntime.port,
        publicPort: settings.publicPort,
        format: settings.format,
        tls: !!metricsRuntime.tls,
        internalUrl: metricsUrl(settings, settings.host, metricsRuntime.port || settings.port, metricsRuntime.tls),
        externalUrl: metricsUrl(settings, externalHost, settings.publicPort, metricsRuntime.tls),
        error: metricsRuntime.error || ''
    };
}

function resolveTlsCredentials() {
    const cert = process.env.PANEL_TLS_CERT || '';
    const key = process.env.PANEL_TLS_KEY || '';
    if (cert && key) return { cert, key, source: 'env' };
    try {
        const info = panelCertificateInfo(panelDomain());
        if (info && info.fullchain && info.privkey &&
            fs.existsSync(info.fullchain) && fs.existsSync(info.privkey)) {
            return { cert: info.fullchain, key: info.privkey, source: 'panel' };
        }
    } catch (e) { /* ignore */ }
    return null;
}
function loadTlsCredentials() {
    const files = resolveTlsCredentials();
    if (!files) return null;
    return {
        cert: fs.readFileSync(files.cert),
        key: fs.readFileSync(files.key),
        source: files.source,
        certPath: files.cert,
        keyPath: files.key
    };
}

function appUrlSuggestion(req) {
    const domain = panelDomain();
    const reqHost = String((req && req.hostname) || '').replace(/^\[|\]$/g, '');
    const usable = h => !!h && h !== '0.0.0.0' && h !== '::' && h !== '::0';
    // Домен панели — самый надёжный адрес; иначе берём хост, по которому
    // пришёл запрос (он точно рабочий), и только потом адрес bind.
    const pick = bind => (domain || (usable(reqHost) ? reqHost : '') || (usable(bind) ? bind : '127.0.0.1'));
    if (PANEL_TLS_PORT) {
        const host = pick(PANEL_TLS_HOST);
        return `https://${host}${PANEL_TLS_PORT === 443 ? '' : ':' + PANEL_TLS_PORT}`;
    }
    if (PANEL_API_PORT) {
        const host = pick(PANEL_API_HOST);
        return `${resolveTlsCredentials() ? 'https' : 'http'}://${host}:${PANEL_API_PORT}`;
    }
    const host = pick(PANEL_HOST);
    return `${resolveTlsCredentials() ? 'https' : 'http'}://${host}${PANEL_PUBLIC_PORT === 443 || PANEL_PUBLIC_PORT === 80 ? '' : ':' + PANEL_PUBLIC_PORT}`;
}
function appStatusPayload(req, remoteVersion) {
    const settings = readAppSettings();
    const isAdmin = ((req.session && req.session.role) || 'admin') === 'admin';
    const reqHost = String((req && req.hostname) || '').replace(/^\[|\]$/g, '');
    const metrics = {
        ...settings.metrics,
        token: isAdmin ? settings.metrics.token : '',
        tokenSet: !!settings.metrics.token,
        runtime: metricsRuntimeInfo(settings.metrics, reqHost)
    };
    const warnings = [];
    if (settings.metrics.enabled) {
        if (!settings.metrics.token && !isLoopbackHost(settings.metrics.host)) {
            warnings.push('Метрики открыты наружу без токена: любой, кто знает порт, увидит нагрузку и число клиентов.');
        }
        if (!metricsRuntimeInfo(settings.metrics, reqHost).tls && !isLoopbackHost(settings.metrics.host)) {
            warnings.push('Метрики отдаются по HTTP: токен и данные видны по пути. Используйте HTTPS или VPN.');
        }
    }
    if (!WEB_ENABLED && !resolveTlsCredentials()) {
        warnings.push('Веб-интерфейс выключен, но HTTPS не настроен: сессия panel.sid ходит по HTTP и может быть перехвачена.');
    }
    return {
        apk: apkInfo(settings, { remoteVersion }),
        metrics,
        api: {
            version: PANEL_VERSION,
            webEnabled: WEB_ENABLED,
            httpEnabled: HTTP_ENABLED,
            panelPort: PANEL_PORT,
            publicPort: PANEL_PUBLIC_PORT,
            tlsPort: PANEL_TLS_PORT,
            tlsHost: PANEL_TLS_HOST,
            apiPort: PANEL_API_PORT,
            apiHost: PANEL_API_HOST,
            tlsConfigured: !!resolveTlsCredentials(),
            appUrl: appUrlSuggestion(req)
        },
        warnings
    };
}

if (WEB_ENABLED) {
    app.use(express.static(path.join(APP_DIR, 'public'), { index: false }));
    // Carbon — основной интерфейс. Старая панель остаётся на /old/.
    // Корень отдаёт Carbon сразу (200), а не редирект: так проверка
    // панели после обновления видит версию и не откатывает сборку.
    app.get('/', (req, res) => {
        try {
            let html = fs.readFileSync(path.join(APP_DIR, 'public', 'carbon', 'index.html'), 'utf8');
            if (!/<base\s/i.test(html)) html = html.replace(/<head([^>]*)>/i, '<head$1><base href="/carbon/">');
            res.type('html').send(html);
        } catch (e) {
            res.redirect(302, '/carbon/');
        }
    });
    app.get('/index.html', (req, res) => res.redirect(302, '/old/'));
    app.get(['/carbon', '/carbon/'], (req, res) => {
        res.sendFile(path.join(APP_DIR, 'public', 'carbon', 'index.html'));
    });
    app.get(['/old', '/old/'], (req, res) => {
        try {
            let html = fs.readFileSync(path.join(APP_DIR, 'public', 'index.html'), 'utf8');
            if (!/<base\s/i.test(html)) html = html.replace(/<head([^>]*)>/i, '<head$1><base href="/">');
            res.type('html').send(html);
        } catch (e) {
            res.status(500).type('text/plain').send('Старая панель недоступна');
        }
    });
} else {
    app.use((req, res, next) => {
        if (isApiRequest(req)) return next();
        return res.status(404).type('text/plain').send('Web UI disabled');
    });
}

// ---------------------------------------------------------------------------
// Ограничение частоты запросов ко всем /api/* (защита от перебора и флуда)
// ---------------------------------------------------------------------------
const RATE_WINDOWS = {
    login: { max: 30, ms: 60 * 1000 },
    heavy: { max: 20, ms: 60 * 1000 },
    api: { max: 300, ms: 60 * 1000 }
};
const rateBuckets = new Map();

function clientIp(req) {
    const peer = String((req.socket && req.socket.remoteAddress) || '');
    const loopback = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
    const xff = req.headers['x-forwarded-for'];
    if (loopback && xff) {
        // nginx добавляет реальный IP последним; доверяем только локальному прокси,
        // иначе клиент мог бы подделать заголовок и обойти лимиты/fail2ban.
        const parts = String(xff).split(',').map(s => s.trim()).filter(Boolean);
        if (parts.length) return parts[parts.length - 1];
    }
    return peer || String(req.ip || '?').replace(/^::ffff:/, '');
}
function rateClass(apiPath) {
    if (apiPath === '/login' || apiPath === '/logout' || apiPath.startsWith('/2fa/')) return 'login';
    if (/^\/(backup|restore|diag|install|update|restart|services|obf\/apply)/.test(apiPath)) return 'heavy';
    return 'api';
}

app.use('/api', (req, res, next) => {
    const apiPath = req.originalUrl.replace(/^\/api/, '').split('?')[0];
    const cls = rateClass(apiPath);
    const conf = RATE_WINDOWS[cls];
    const key = cls + '|' + clientIp(req);
    const now = Date.now();
    if (rateBuckets.size > 50000 && !rateBuckets.has(key)) rateBuckets.clear();
    let b = rateBuckets.get(key);
    if (!b || now - b.start >= conf.ms) { b = { start: now, count: 0 }; rateBuckets.set(key, b); }
    b.count += 1;
    if (b.count > conf.max) {
        const retry = Math.max(1, Math.ceil((b.start + conf.ms - now) / 1000));
        res.setHeader('Retry-After', String(retry));
        return res.status(429).json({ error: `Слишком много запросов. Повторите через ${retry} с.` });
    }
    next();
});
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of rateBuckets) if (now - v.start > 10 * 60 * 1000) rateBuckets.delete(k);
}, 5 * 60 * 1000).unref();

// ---------------------------------------------------------------------------
// Аутентификация + защита от подбора
// ---------------------------------------------------------------------------
const loginFails = new Map(); // ip -> {count, until}

function loginKey(req) { return clientIp(req); }
function loginBlocked(key) {
    const e = loginFails.get(key);
    if (!e) return 0;
    // until = 0 означает «ещё не заблокирован», а не «блокировка истекла»
    if (e.until && Date.now() > e.until) { loginFails.delete(key); return 0; }
    if (!e.until) return 0;
    return Math.ceil((e.until - Date.now()) / 1000);
}
function registerLoginFail(key) {
    if (loginFails.size > 10000 && !loginFails.has(key)) loginFails.clear();
    const e = loginFails.get(key) || { count: 0, until: 0 };
    e.count += 1;
    e.last = Date.now();
    if (e.count >= 5) { e.until = Date.now() + 15 * 60 * 1000; e.count = 0; }
    loginFails.set(key, e);
}
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of loginFails) {
        if (v.until && now > v.until) loginFails.delete(k);
        else if (!v.until && now - (v.last || 0) > 15 * 60 * 1000) loginFails.delete(k);
    }
}, 10 * 60 * 1000).unref();

// Журнал входов для fail2ban (формат: "<дата> FAILED LOGIN from <IP> ...")
function authLog(ip, ok, username, note = '') {
    try {
        ensureDir(path.dirname(AUTH_LOG), 0o750);
        const date = new Date().toISOString().replace('T', ' ').slice(0, 19);
        const line = ok
            ? `${date} SUCCESS LOGIN from ${ip} user=${username}\n`
            : `${date} FAILED LOGIN from ${ip} user=${username}${note ? ' ' + note : ''}\n`;
        fs.appendFileSync(AUTH_LOG, line, { mode: 0o640 });
    } catch (e) { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Пользователи и роли (admin / viewer)
// ---------------------------------------------------------------------------
function loadUsers() {
    const j = readJson(USERS_FILE, { users: [] });
    return Array.isArray(j.users) ? j.users.filter(u => u && typeof u.username === 'string') : [];
}
function saveUsers(users) {
    ensureDir(DATA_DIR);
    writeJson(USERS_FILE, { users }, 0o600);
}
function hashPassword(password, salt) {
    return crypto.scryptSync(String(password), String(salt), 64).toString('hex');
}
function makeUser(username, password, role) {
    const salt = crypto.randomBytes(16).toString('hex');
    return {
        username,
        role,
        salt,
        hash: hashPassword(password, salt),
        createdAt: new Date().toISOString()
    };
}
function verifyUserPassword(user, password) {
    if (!user || !user.salt || !user.hash) return false;
    return safeEqual(hashPassword(password, user.salt), user.hash);
}
function findUser(username) {
    const name = String(username || 'admin').trim() || 'admin';
    if (name === 'admin') return { username: 'admin', role: 'admin', builtin: true };
    return loadUsers().find(u => u.username === name) || null;
}

// ---------------------------------------------------------------------------
// TOTP (2FA, RFC 6238): без внешних зависимостей
// ---------------------------------------------------------------------------
const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
    let bits = 0, value = 0, out = '';
    for (const byte of buf) {
        value = (value << 8) | byte; bits += 8;
        while (bits >= 5) { out += B32_ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
    return out;
}
function base32Decode(str) {
    const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0, value = 0;
    const out = [];
    for (const ch of clean) {
        const idx = B32_ALPHABET.indexOf(ch);
        if (idx === -1) continue;
        value = (value << 5) | idx; bits += 5;
        if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return Buffer.from(out);
}
function totpAt(secret, step) {
    const key = base32Decode(secret);
    if (!key.length) return '';
    const buf = Buffer.alloc(8);
    buf.writeUInt32BE(Math.floor(step / 0x100000000), 0);
    buf.writeUInt32BE(step >>> 0, 4);
    const h = crypto.createHmac('sha1', key).update(buf).digest();
    const o = h[h.length - 1] & 0x0f;
    const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
    return String(n % 1000000).padStart(6, '0');
}
function verifyTotp(secret, code, window = 1) {
    const given = String(code || '').trim();
    if (!secret || !/^\d{6}$/.test(given)) return false;
    const step = Math.floor(Date.now() / 30000);
    let ok = false;
    for (let i = -window; i <= window; i++) {
        if (safeEqual(totpAt(secret, step + i), given)) ok = true;
    }
    return ok;
}
function newTotpSecret() { return base32Encode(crypto.randomBytes(20)); }
function otpauthUri(secret, username) {
    const label = encodeURIComponent('Servpanel:' + (username || 'admin'));
    return `otpauth://totp/${label}?secret=${secret}&issuer=Servpanel&algorithm=SHA1&digits=6&period=30`;
}
function hashCode(code) {
    return crypto.createHash('sha256').update(String(code).replace(/[^A-Za-z0-9]/g, '').toLowerCase()).digest('hex');
}
function makeRecoveryCodes(n = 10) {
    return Array.from({ length: n }, () => crypto.randomBytes(5).toString('hex').match(/.{5}/g).join('-'));
}

function totpState(user) {
    if (user.builtin) {
        return {
            secret: SECRETS.totpSecret || '',
            pending: SECRETS.totpPending || '',
            enabled: !!SECRETS.totpEnabled,
            recovery: Array.isArray(SECRETS.totpRecovery) ? SECRETS.totpRecovery : []
        };
    }
    const u = loadUsers().find(x => x.username === user.username);
    return u ? {
        secret: u.totpSecret || '',
        pending: u.totpPending || '',
        enabled: !!u.totpEnabled,
        recovery: Array.isArray(u.totpRecovery) ? u.totpRecovery : []
    } : {};
}
function setTotpState(username, patch) {
    if (username === 'admin') {
        Object.assign(SECRETS, patch);
        saveSecrets();
        return;
    }
    const users = loadUsers();
    const u = users.find(x => x.username === username);
    if (!u) return;
    Object.assign(u, patch);
    saveUsers(users);
}

// QR-коды для 2FA и экспорта клиента. Пакет qrcode необязателен: без него
// панель продолжает работать, просто не рисует QR.
let QRCodeLib = null;
try { QRCodeLib = require('qrcode'); } catch (e) { QRCodeLib = null; }
async function qrDataUrl(text) {
    if (!QRCodeLib) return '';
    try { return await QRCodeLib.toDataURL(String(text), { margin: 1, width: 480, errorCorrectionLevel: 'M' }); }
    catch (e) { return ''; }
}

// ---------------------------------------------------------------------------
// Вход
// ---------------------------------------------------------------------------
app.post('/api/login', (req, res) => {
    const key = loginKey(req);
    const blocked = loginBlocked(key);
    if (blocked > 0) {
        authLog(key, false, '-', 'blocked');
        auditLog(req, 'Вход заблокирован (слишком много попыток)');
        return res.status(429).json({ error: `Слишком много попыток. Повторите через ${blocked} с.` });
    }

    const username = String((req.body && req.body.username) || 'admin').trim().slice(0, 64) || 'admin';
    const password = String((req.body && req.body.password) || '');
    const code = String((req.body && req.body.code) || '').trim();
    const user = findUser(username);

    const passwordOk = user && (user.builtin
        ? safeEqual(password, ADMIN_PASSWORD)
        : verifyUserPassword(user, password));

    if (!passwordOk) {
        registerLoginFail(key);
        authLog(key, false, username, 'bad-password');
        auditLog(req, `Неудачная попытка входа (пользователь ${username})`);
        return res.status(401).json({ error: 'Неверный пароль' });
    }

    const st = totpState(user);
    if (st.enabled) {
        let secondFactorOk = verifyTotp(st.secret, code);
        if (!secondFactorOk && code && st.recovery.length) {
            const h = hashCode(code);
            if (st.recovery.includes(h)) {
                secondFactorOk = true;
                setTotpState(user.username, { totpRecovery: st.recovery.filter(x => x !== h) });
                auditLog(req, `Использован резервный код 2FA (${user.username})`);
            }
        }
        if (!secondFactorOk) {
            registerLoginFail(key);
            authLog(key, false, username, 'bad-2fa');
            return res.status(401).json({
                error: code ? 'Неверный код 2FA' : 'Введите код из приложения-аутентификатора',
                need2fa: true
            });
        }
    }

    loginFails.delete(key);
    req.session.regenerate(err => {
        if (err) return res.status(500).json({ error: 'Ошибка сессии' });
        req.session.loggedIn = true;
        req.session.user = user.username;
        req.session.role = user.role;
        req.session.save(() => {
            auditLog(req, `Успешный вход в панель (${user.username}, ${user.role})`);
            authLog(key, true, user.username);
            res.json({
                success: true,
                user: user.username,
                role: user.role,
                defaultPassword: user.builtin && ADMIN_PASSWORD === 'admin123'
            });
        });
    });
});

app.post('/api/logout', (req, res) => {
    const who = req.session && req.session.user;
    const done = () => { res.clearCookie('panel.sid'); res.json({ success: true }); };
    try {
        req.session.destroy(() => {
            if (who) auditLog(req, `Выход из панели (${who})`);
            done();
        });
    } catch (e) { done(); }
});

// Внутренний токен панели: её собственный код (сборка каскада) вызывает API
// от имени администратора без сессии. Токен живёт в памяти процесса.
const LOCAL_ADMIN_TOKEN = crypto.randomBytes(24).toString('hex');
function isLocalAdmin(req) {
    return String(req.headers['x-panel-local'] || '') === LOCAL_ADMIN_TOKEN;
}

const checkAuth = (req, res, next) => {
    if (isLocalAdmin(req)) {
        req.session = req.session || {};
        req.session.loggedIn = true;
        req.session.role = 'admin';
        req.session.user = 'admin';
        return next();
    }
    if (req.session && req.session.loggedIn) {
        // Совместимость с сессиями, созданными до появления ролей
        if (!req.session.role) req.session.role = 'admin';
        if (!req.session.user) req.session.user = 'admin';
        return next();
    }
    res.status(401).json({ error: 'Unauthorized' });
};
const requireAdmin = (req, res, next) => {
    if (req.session && req.session.loggedIn && req.session.role === 'admin') return next();
    res.status(403).json({ error: 'Недостаточно прав: нужно войти как администратор' });
};
const isAdminSession = (req) => ((req.session && req.session.role) || 'admin') === 'admin';
// Скрываем публичные IP каскада от пользователей с ролью «только просмотр».
function redactIps(value) {
    return typeof value === 'string' ? value.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '•••') : value;
}

// Пользователи с ролью viewer могут только смотреть: любые изменения и
// скачивание ключей/конфигов/бэкапов для них закрыты.
const VIEWER_DENIED_GET = [
    /^\/audit/, /^\/users/, /^\/backup/, /^\/fail2ban/, /^\/notify/, /^\/install\//, /^\/diag\//,
    /^\/download\//, /^\/clients\/[^/]+\/key/, /^\/clients\/[^/]+\/export/,
    /^\/awg\/config/, /^\/cascade\/config/, /^\/obf\/export/, /^\/2fa\//
];
app.use('/api', (req, res, next) => {
    if (!req.session || !req.session.loggedIn) return next();
    if ((req.session.role || 'admin') === 'admin') return next();
    const apiPath = req.originalUrl.replace(/^\/api/, '').split('?')[0];
    if (req.method === 'GET' && !VIEWER_DENIED_GET.some(re => re.test(apiPath))) return next();
    if (req.method === 'POST' && (apiPath === '/logout' || apiPath === '/change-password')) return next();
    return res.status(403).json({ error: 'Недостаточно прав: режим только просмотра' });
});

// Keenetic fleet: отдельный модуль, чтобы не раздувать server.js.
const keenetic = createKeenetic({
    DATA_DIR, SECRETS, TEST_MODE, DEMO_MODE, checkAuth, requireAdmin, auditLog
});
keenetic.registerRoutes(app);
keenetic.start();

// Туннели AmneziaWG создаются через `awg-quick up`, но без `systemctl enable`
// они не поднимаются после перезагрузки. Тогда AdGuard, забинженный на адрес
// туннеля, не стартует, и сервер остаётся без DNS.
//
// Трогаем только awg0 (клиентский вход) и awg1 (каскад). Резервные awg2+
// не включаем и не поднимаем: их запускает резервирование, а принудительный
// старт может дать два интерфейса с одним адресом и сломать чужой каскад.
function ensureAwgUnits() {
    if (TEST_MODE || DEMO_MODE || NO_SYSTEM()) return;
    for (const name of ['awg0', 'awg1']) {
        const conf = path.join(AWG_CONF_DIR, name + '.conf');
        try { if (!fs.existsSync(conf)) continue; } catch (e) { continue; }
        const unit = 'awg-quick@' + name;
        try { sh('sudo', ['systemctl', 'enable', unit], { timeout: 30000 }); } catch (e) { /* ignore */ }
        try {
            if (isActive(unit) !== 'active') sh('sudo', ['systemctl', 'start', unit], { timeout: 60000 });
        } catch (e) { /* ignore */ }
    }
}
setTimeout(() => { try { ensureAwgUnits(); } catch (e) { /* ignore */ } }, 3000);

// ---------------------------------------------------------------------------
// Сбор истории трафика
// ---------------------------------------------------------------------------
// Храним скорость (байт/с), а не метки времени с «плавающей» длиной массива.
// Это даёт стабильное окно по времени и позволяет выбирать период.
//
// Две серии на каждый источник:
//   short — шаг 10 секунд, глубина 24 часа;
//   long  — шаг 5 минут, глубина 7 суток (строится сворачиванием старых short).
// Отдаём в график не более 360 точек, усредняя по «корзинам», поэтому кривая
// ровная, а число точек и подписи оси X не скачут от обновления к обновлению.
const HISTORY_STEP_MS = 10000;                 // шаг сбора — 10 секунд
const HISTORY_SHORT_POINTS = 8640;             // 24 часа по 10 секунд
const HISTORY_LONG_BUCKET = 30;                // 30 сэмплов = 5 минут
const HISTORY_LONG_POINTS = 2016;              // 7 суток по 5 минут
const HISTORY_RANGES = { '5m': 300, '1h': 3600, '3h': 10800, '24h': 86400, '7d': 604800 };
const HISTORY_RENDER_POINTS = 500;             // столько точек максимум рисует график
const HISTORY_FILE = path.join(DATA_DIR, '.traffic_history.json');
const HISTORY_SAVE_EVERY = 6;                  // сохранять файл раз в минуту

let historyData = {};                          // { global: {short, long}, <client>: {short, long} }
let lastHistoryStats = {};
let collectingHistory = false;
let historySaveTick = 0;

function historyEnsure(view) {
    if (!historyData[view]) historyData[view] = { short: [], long: [] };
    return historyData[view];
}

function historyPush(view, t, rx, tx) {
    const h = historyEnsure(view);
    h.short.push({ t, rx, tx });
    if (h.short.length > HISTORY_SHORT_POINTS) {
        // Самую старую пятёрку минут сворачиваем в одну точку длинной серии.
        const chunk = h.short.splice(0, HISTORY_LONG_BUCKET);
        const sum = chunk.reduce((a, s) => ({ rx: a.rx + s.rx, tx: a.tx + s.tx }), { rx: 0, tx: 0 });
        h.long.push({ t: chunk[Math.floor(chunk.length / 2)].t, rx: sum.rx / chunk.length, tx: sum.tx / chunk.length });
        if (h.long.length > HISTORY_LONG_POINTS) h.long.splice(0, h.long.length - HISTORY_LONG_POINTS);
    }
}

function saveTrafficHistory() {
    try {
        const out = {};
        for (const [k, v] of Object.entries(historyData)) out[k] = { short: v.short, long: v.long };
        fs.writeFile(HISTORY_FILE, JSON.stringify(out), () => { /* ignore */ });
    } catch (e) { /* ignore */ }
}

function loadTrafficHistory() {
    try {
        const parsed = JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
        const cutoff = Date.now() - HISTORY_RANGES['7d'] * 1000;
        for (const [k, v] of Object.entries(parsed || {})) {
            historyData[k] = {
                short: (v.short || []).filter(s => s && s.t >= cutoff),
                long: (v.long || []).filter(s => s && s.t >= cutoff)
            };
        }
    } catch (e) { /* файла нет или он битый — начинаем с чистого листа */ }
}

// «Сброс статистики трафика»: запоминаем текущие счётчики как базу и
// показываем всё относительно неё. Сами счётчики WireGuard/интерфейсов
// не трогаем — иначе пришлось бы рвать туннели.
const TRAFFIC_STATS_FILE = path.join(DATA_DIR, '.traffic_stats.json');

function readTrafficStats() {
    try {
        const j = JSON.parse(readTextSafe(TRAFFIC_STATS_FILE) || '{}');
        return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
    } catch (e) { return {}; }
}

function writeTrafficStats(value) {
    try { writeJson(TRAFFIC_STATS_FILE, value || {}, 0o600); } catch (e) { /* ignore */ }
}

function subtractTrafficBase(value, base) {
    const v = Number(value) || 0;
    const b = Number(base) || 0;
    if (!b) return v;
    // Счётчик сбросился (рестарт интерфейса или пересоздание клиента) —
    // старую базу не применяем, показываем новые значения.
    if (v < b) return v;
    return v - b;
}

function ifaceTrafficBase(iface) {
    const ifaces = readTrafficStats().ifaces || {};
    return Number((ifaces[String(iface || '')] || {}).total) || 0;
}

function applyTrafficBaselineToClients(list) {
    const base = readTrafficStats().clients || {};
    if (!Object.keys(base).length) return list;
    return (Array.isArray(list) ? list : []).map(c => {
        const b = base[c && c.name];
        if (!b) return c;
        const rx = subtractTrafficBase(c.rx, b.rx);
        const tx = subtractTrafficBase(c.tx, b.tx);
        const out = { ...c, rx, tx };
        if (c.total_octets !== undefined) out.total_octets = rx + tx;
        return out;
    });
}

if (DEMO_MODE) {
    const now = Date.now();
    const g = historyEnsure('global');
    for (let i = 359; i >= 0; i--) {
        const wave = Math.sin((359 - i) / 20) * 0.4 + 0.7;
        g.short.push({ t: now - i * HISTORY_STEP_MS, rx: 3.5 * 1024 * 1024 * wave, tx: 900 * 1024 * (1.2 - wave / 2) });
    }
}

function collectHistory() {
    if (collectingHistory) return;
    collectingHistory = true;
    execFile('sudo', ['bash', MANAGE, 'stats', '--json'], { maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
        collectingHistory = false;
        try {
            const jsonStart = String(stdout || '').indexOf('[');
            if (jsonStart === -1) return;
            const data = JSON.parse(String(stdout).substring(jsonStart));
            lastClientsSnapshot = Array.isArray(data) ? data : [];
            const t = Date.now();
            let totalRxSpeed = 0, totalTxSpeed = 0, counted = 0;

            data.forEach(client => {
                const prev = lastHistoryStats[client.name];
                lastHistoryStats[client.name] = { rx: client.rx, tx: client.tx, t };
                // Первый замер клиента пропускаем: иначе рисуется ложный ноль.
                if (!prev) return;
                const dt = (t - prev.t) / 1000;
                if (dt <= 0 || client.rx < prev.rx || client.tx < prev.tx) return;
                const rxSpeed = (client.rx - prev.rx) / dt;
                const txSpeed = (client.tx - prev.tx) / dt;
                totalRxSpeed += rxSpeed; totalTxSpeed += txSpeed; counted++;
                historyPush(client.name, t, rxSpeed, txSpeed);
            });

            if (counted > 0) historyPush('global', t, totalRxSpeed, totalTxSpeed);
            historySaveTick++;
            if (historySaveTick % HISTORY_SAVE_EVERY === 0) saveTrafficHistory();
        } catch (e) { /* ignore */ }
    });
}
if (!TEST_MODE) {
    loadTrafficHistory();
    collectHistory();
    setInterval(collectHistory, HISTORY_STEP_MS);
}

function historyFormatLabel(ms, rangeSec, timeZone) {
    const tz = timeZone || readPanelSettings().timezone;
    const opts = rangeSec <= 300
        ? { hour: '2-digit', minute: '2-digit', second: '2-digit' }
        : rangeSec <= 86400
            ? { hour: '2-digit', minute: '2-digit' }
            : { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' };
    try {
        return new Intl.DateTimeFormat('ru-RU', { ...opts, hourCycle: 'h23', timeZone: tz })
            .format(new Date(ms))
            .replace(',', '')
            .trim();
    } catch (e) {
        const d = new Date(ms);
        const p = n => String(n).padStart(2, '0');
        if (rangeSec <= 300) return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
        if (rangeSec <= 86400) return `${p(d.getHours())}:${p(d.getMinutes())}`;
        return `${p(d.getDate())}.${p(d.getMonth() + 1)} ${p(d.getHours())}:${p(d.getMinutes())}`;
    }
}

// Дополняет короткий ряд до maxPoints линейной интерполяцией: форма линии
// не меняется, но график всегда получает одинаковое число точек.
function historyInterpolate(list, maxPoints) {
    if (list.length >= maxPoints || list.length < 2) return list;
    const out = [];
    const step = (list.length - 1) / (maxPoints - 1);
    for (let i = 0; i < maxPoints; i++) {
        const pos = i * step;
        const i0 = Math.floor(pos);
        const i1 = Math.min(list.length - 1, i0 + 1);
        const frac = pos - i0;
        const a = list[i0], b = list[i1];
        out.push({
            t: a.t + (b.t - a.t) * frac,
            rx: a.rx + (b.rx - a.rx) * frac,
            tx: a.tx + (b.tx - a.tx) * frac
        });
    }
    return out;
}

// Усредняет точки по равным корзинам, чтобы на график ушло не больше maxPoints.
function historyDownsample(samples, fromMs, toMs, maxPoints) {
    const list = samples.filter(s => s && s.t >= fromMs && s.t <= toMs);
    if (!list.length) return list;
    if (list.length <= maxPoints) return historyInterpolate(list, maxPoints);
    const bucketMs = (toMs - fromMs) / maxPoints;
    const out = [];
    let curIdx = -1, sumRx = 0, sumTx = 0, cnt = 0, curT = 0;
    for (const s of list) {
        const idx = Math.max(0, Math.min(maxPoints - 1, Math.floor((s.t - fromMs) / bucketMs)));
        if (idx !== curIdx) {
            if (cnt) out.push({ t: curT, rx: sumRx / cnt, tx: sumTx / cnt });
            curIdx = idx; sumRx = 0; sumTx = 0; cnt = 0;
        }
        sumRx += s.rx; sumTx += s.tx; cnt++; curT = s.t;
    }
    if (cnt) out.push({ t: curT, rx: sumRx / cnt, tx: sumTx / cnt });
    return out.length === maxPoints ? out : historyInterpolate(out, maxPoints);
}

function readIfaceBytes(name) {
    try {
        const base = `/sys/class/net/${name}/statistics`;
        const rx = Number(fs.readFileSync(path.join(base, 'rx_bytes'), 'utf8')) || 0;
        const tx = Number(fs.readFileSync(path.join(base, 'tx_bytes'), 'utf8')) || 0;
        return { rx, tx, total: rx + tx };
    } catch (e) { return null; }
}

function readMangleSplit() {
    let direct = 0, tunnel = 0;
    try {
        const out = rootShTry('bash', ['-c',
            "iptables-save -c -t mangle 2>/dev/null || /usr/sbin/iptables-save -c -t mangle 2>/dev/null || true"
        ], { maxBuffer: 8 * 1024 * 1024 });
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            const m = /^\[(\d+):(\d+)\]\s+-A\s+PREROUTING\b/.exec(line);
            if (!m) continue;
            const bytes = Number(m[2]) || 0;
            if (line.includes('match-set ru dst') && /-j\s+RETURN\b/.test(line)) direct += bytes;
            else if (/(?:--set-xmark|--set-mark)\s+0x1\b/.test(line)) tunnel += bytes;
        }
    } catch (e) { /* ignore */ }
    if (!direct && !tunnel) {
        try {
            const out = rootShTry('iptables', ['-t', 'mangle', '-L', 'PREROUTING', '-v', '-n', '-x'], { maxBuffer: 8 * 1024 * 1024 });
            for (const line of String(out || '').split('\n')) {
                const m = /^\s*\d+\s+(\d+)\s+\S+/.exec(line);
                if (!m) continue;
                const bytes = Number(m[1]) || 0;
                if (line.includes('match-set ru dst') && /\bRETURN\b/.test(line)) direct += bytes;
                else if (/\bMARK\b/.test(line) && /0x1\b/.test(line)) tunnel += bytes;
            }
        } catch (e) { /* ignore */ }
    }
    return { direct, tunnel, total: direct + tunnel };
}

// ---------------------------------------------------------------------------
// Учёт трафика по клиентам: отдельная цепочка mangle AWG_SPLIT.
// Она только считает пакеты (RETURN), маршрутизацию не меняет.
// ---------------------------------------------------------------------------
let splitAccountingSig = '';
let splitAccountingAt = 0;
let splitAccountingDebug = { error: '', hasRu: null, ifaces: [], ips: [], added: 0, chain: '' };

function iptablesHas(args) {
    try { rootSh('iptables', args); return true; } catch (e) { return false; }
}

function ensureSplitAccounting(clients, force) {
    if (TEST_MODE) return;
    if (cascadeRole() !== 'ru' || !existingCascadeConf()) return;
    const ips = [...new Set((clients || []).map(c => String(c.ip || '').trim()).filter(Boolean))].sort();
    if (!ips.length) return;
    const ifaces = ['awg0', 'amn0'].filter(i => existingIfaces().includes(i));
    if (!ifaces.length) return;
    const sig = ifaces.join(',') + '|' + ips.join(',');
    const now = Date.now();
    try {
        rootShTry('iptables', ['-t', 'mangle', '-N', 'AWG_SPLIT']);
        for (const iface of ifaces) {
            try { rootSh('iptables', ['-t', 'mangle', '-D', 'PREROUTING', '-i', iface, '-j', 'AWG_SPLIT']); } catch (e) { /* ignore */ }
            rootSh('iptables', ['-t', 'mangle', '-I', 'PREROUTING', '1', '-i', iface, '-j', 'AWG_SPLIT']);
        }
        if (!force && sig === splitAccountingSig && now - splitAccountingAt < 60000) return;
        splitAccountingDebug = { error: '', hasRu: null, ifaces, ips, added: 0, existing: 0, steps: [], chain: '' };
        const hasRu = !!rootShTry('ipset', ['list', 'ru']).trim();
        splitAccountingDebug.hasRu = hasRu;
        const chainNow = String(rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT']) || '');
        // Старые правила с комментариями sp:* мешали новому формату — чистим один раз.
        if (chainNow.includes('--comment "sp:')) {
            try { rootSh('iptables', ['-t', 'mangle', '-F', 'AWG_SPLIT']); } catch (e) { /* ignore */ }
        }
        for (const ip of ips) {
            if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) continue;
            if (hasRu) {
                const ruRule = ['-s', ip, '-m', 'set', '--match-set', 'ru', 'dst', '-j', 'RETURN'];
                if (!iptablesHas(['-t', 'mangle', '-C', 'AWG_SPLIT', ...ruRule])) {
                    try { rootSh('iptables', ['-t', 'mangle', '-A', 'AWG_SPLIT', ...ruRule]); splitAccountingDebug.added++; splitAccountingDebug.steps.push('add ru ' + ip); }
                    catch (e) { splitAccountingDebug.steps.push('fail ru ' + ip + ': ' + e.message); throw e; }
                } else splitAccountingDebug.existing++;
            }
            const euRule = ['-s', ip, '-j', 'RETURN'];
            if (!iptablesHas(['-t', 'mangle', '-C', 'AWG_SPLIT', ...euRule])) {
                try { rootSh('iptables', ['-t', 'mangle', '-A', 'AWG_SPLIT', ...euRule]); splitAccountingDebug.added++; splitAccountingDebug.steps.push('add eu ' + ip); }
                catch (e) { splitAccountingDebug.steps.push('fail eu ' + ip + ': ' + e.message); throw e; }
            } else splitAccountingDebug.existing++;
        }
        const current = new Set(ips);
        const chain = rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT']);
        for (const raw of String(chain || '').split('\n')) {
            const line = raw.trim();
            const m = /^-A\s+AWG_SPLIT\s+-s\s+([0-9.]+)(?:\/32)?\b/.exec(line);
            if (!m || current.has(m[1])) continue;
            const spec = line.replace(/^-A\s+AWG_SPLIT\s+/, '');
            const args = iptablesSpecTokens(spec);
            try { rootSh('iptables', ['-t', 'mangle', '-D', 'AWG_SPLIT', ...args]); } catch (e) { /* ignore */ }
        }
        splitAccountingSig = sig;
        splitAccountingAt = now;
        splitAccountingDebug.chain = String(rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT']) || '').slice(0, 2000);
    } catch (e) {
        splitAccountingDebug.error = e.message || String(e);
    }
}

// EU: учёт по клиентам для каскада 2 — сколько ушло через RU (mark 0x3001),
// сколько напрямую с EU. Считаем только, маршрутизацию не меняем.
let euSplitSig = '';
function ensureEuSplitAccounting(clients) {
    if (TEST_MODE) return;
    if (!fileExists('/etc/amnezia/amneziawg/awg1.conf')) return;
    const ips = [...new Set((clients || []).map(c => String(c.ip || '').trim())
        .filter(ip => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)))].sort();
    if (!ips.length) return;
    try {
        rootShTry('iptables', ['-t', 'mangle', '-N', 'AWG_SPLIT_EU']);
        if (!iptablesHas(['-t', 'mangle', '-C', 'FORWARD', '-j', 'AWG_SPLIT_EU'])) {
            rootSh('iptables', ['-t', 'mangle', '-I', 'FORWARD', '1', '-j', 'AWG_SPLIT_EU']);
        }
        const chainNow = String(rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT_EU']) || '');
        const sig = ips.join(',');
        if (sig === euSplitSig && chainNow.trim()) return;
        const add = rule => {
            if (!iptablesHas(['-t', 'mangle', '-C', 'AWG_SPLIT_EU', ...rule])) {
                rootSh('iptables', ['-t', 'mangle', '-A', 'AWG_SPLIT_EU', ...rule]);
            }
        };
        for (const ip of ips) {
            add(['-s', ip, '-m', 'connmark', '--mark', '0x3001/0xffffffff', '-j', 'RETURN']);
            add(['-d', ip, '-m', 'connmark', '--mark', '0x3001/0xffffffff', '-j', 'RETURN']);
            add(['-s', ip, '-j', 'RETURN']);
            add(['-d', ip, '-j', 'RETURN']);
        }
        const current = new Set(ips);
        for (const raw of chainNow.split('\n')) {
            const line = raw.trim();
            const m = /^-A\s+AWG_SPLIT_EU\s+-(?:s|d)\s+((?:\d{1,3}\.){3}\d{1,3})\b/.exec(line);
            if (!m || current.has(m[1])) continue;
            const spec = line.replace(/^-A\s+AWG_SPLIT_EU\s+/, '');
            try { rootSh('iptables', ['-t', 'mangle', '-D', 'AWG_SPLIT_EU', ...iptablesSpecTokens(spec)]); } catch (e) { /* ignore */ }
        }
        euSplitSig = sig;
    } catch (e) { /* ignore */ }
}

function readEuSplitCounters() {
    const ru = {}, eu = {};
    if (TEST_MODE) return { ru, eu };
    try {
        const out = rootShTry('bash', ['-c',
            'iptables-save -c -t mangle 2>/dev/null || /usr/sbin/iptables-save -c -t mangle 2>/dev/null || true'
        ], { maxBuffer: 8 * 1024 * 1024 });
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            const m = /^\[(\d+):(\d+)\]\s+-A\s+AWG_SPLIT_EU\s+-(?:s|d)\s+((?:\d{1,3}\.){3}\d{1,3})\b/.exec(line);
            if (!m) continue;
            const bytes = Number(m[2]) || 0;
            const ip = m[3];
            const map = line.includes('--mark 0x3001') ? ru : eu;
            map[ip] = (map[ip] || 0) + bytes;
        }
    } catch (e) { /* ignore */ }
    return { ru, eu };
}

function readSplitCounters() {    const ru = {}, eu = {}, marks = {};
    if (TEST_MODE) return { ru, eu, marks };
    try {
        const out = rootShTry('bash', ['-c',
            "iptables-save -c -t mangle 2>/dev/null || /usr/sbin/iptables-save -c -t mangle 2>/dev/null || true"
        ], { maxBuffer: 8 * 1024 * 1024 });
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            const m = /^\[(\d+):(\d+)\]\s+-A\s+AWG_SPLIT\s+-s\s+([0-9.]+)(?:\/32)?\b/.exec(line);
            if (m) {
                const bytes = Number(m[2]) || 0;
                const ip = m[3];
                if (line.includes('--match-set ru dst')) ru[ip] = (ru[ip] || 0) + bytes;
                else eu[ip] = (eu[ip] || 0) + bytes;
                continue;
            }
            const bm = /^\[(\d+):(\d+)\]\s+-A\s+AWG_BALANCE_EXITS\s+-s\s+([0-9.]+)(?:\/32)?\s+-m\s+mark\s+--mark\s+(0x[0-9a-f]+)\s+-j\s+RETURN/.exec(line);
            if (bm) {
                const bytes = Number(bm[2]) || 0;
                const ip = bm[3];
                const mark = bm[4].toLowerCase();
                marks[mark] = marks[mark] || {};
                marks[mark][ip] = (marks[mark][ip] || 0) + bytes;
                continue;
            }
            const brm = /^\[(\d+):(\d+)\]\s+-A\s+AWG_BALANCE_RU\s+-s\s+([0-9.]+)(?:\/32)?\b/.exec(line);
            if (brm && line.includes('--match-set ru dst')) {
                const bytes = Number(brm[2]) || 0;
                const ip = brm[3];
                ru[ip] = (ru[ip] || 0) + bytes;
            }
        }
    } catch (e) { /* ignore */ }
    return { ru, eu, marks };
}

function attachClientSplit(clients) {
    if (TEST_MODE) return clients;
    if (cascadeRole() === 'eu' && fileExists('/etc/amnezia/amneziawg/awg1.conf')) {
        try {
            ensureEuSplitAccounting(clients);
            const s = readEuSplitCounters();
            return clients.map(c => {
                const ip = String(c.ip || '');
                return { ...c, split_cascade: s.ru[ip] || 0, split_direct: s.eu[ip] || 0 };
            });
        } catch (e) { return clients; }
    }
    if (cascadeRole() !== 'ru' || !existingCascadeConf()) return clients;
    try {
        const balance = cascadeBalanceEnabled();
        if (!balance) ensureSplitAccounting(clients);
        const split = readSplitCounters();
        const byMark = {};
        const exitNames = {};
        if (balance) {
            cascadeExitList().forEach(e => {
                byMark[cascadeExitMark(e.index)] = e;
                exitNames[e.id] = e.name;
            });
        }
        const balanceState = cascadeBalanceRead();
        const assigned = balanceState.assignments;
        const manual = balanceState.manual;
        return clients.map(c => {
            const ip = String(c.ip || '');
            const exitBytes = {};
            if (balance) {
                for (const [mark, map] of Object.entries(split.marks || {})) {
                    const bytes = map[ip] || 0;
                    if (!bytes) continue;
                    const exit = byMark[mark];
                    const id = exit ? exit.id : mark;
                    exitBytes[id] = (exitBytes[id] || 0) + bytes;
                }
            }
            const exitSum = Object.values(exitBytes).reduce((a, b) => a + b, 0);
            const exitId = assigned[ip] || '';
            const exitLabels = {};
            for (const id of Object.keys(exitBytes)) exitLabels[id] = exitNames[id] || id;
            return {
                ...c,
                split_cascade: balance ? (exitSum || split.eu[ip] || 0) : (split.eu[ip] || 0),
                split_direct: split.ru[ip] || 0,
                split_exits: exitBytes,
                split_exit_labels: exitLabels,
                exit_id: exitId,
                exit_name: exitNames[exitId] || '',
                exit_mode: balance ? (manual[ip] && assigned[ip] === manual[ip] ? 'manual' : 'auto') : '',
                exit_choice: manual[ip] || ''
            };
        });
    } catch (e) { return clients; }
}

function removeSplitAccounting() {
    try {
        const out = rootShTry('iptables', ['-t', 'mangle', '-S', 'PREROUTING']);
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            if (!line.startsWith('-A PREROUTING') || !line.includes('-j AWG_SPLIT')) continue;
            const spec = line.replace(/^-A PREROUTING\s+/, '');
            try { rootSh('iptables', ['-t', 'mangle', '-D', 'PREROUTING', ...iptablesSpecTokens(spec)]); } catch (e) { /* ignore */ }
        }
        try { rootSh('iptables', ['-t', 'mangle', '-F', 'AWG_SPLIT']); } catch (e) { /* ignore */ }
        try { rootSh('iptables', ['-t', 'mangle', '-X', 'AWG_SPLIT']); } catch (e) { /* ignore */ }
    } catch (e) { /* ignore */ }
    splitAccountingSig = '';
    splitAccountingAt = 0;
}

function readIpsetEntries(name) {
    const entries = new Set();
    try {
        const out = rootShTry('ipset', ['list', name], { maxBuffer: 8 * 1024 * 1024 });
        let members = false;
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            if (!line) continue;
            if (/^Members:$/.test(line)) { members = true; continue; }
            if (!members) continue;
            if (/^\d+\s+entr/.test(line)) continue;
            entries.add(line);
        }
    } catch (e) { /* ignore */ }
    return entries;
}

function readRuBlockBytes() {
    let total = 0;
    try {
        const out = rootShTry('bash', ['-c',
            "iptables-save -c -t filter 2>/dev/null || /usr/sbin/iptables-save -c -t filter 2>/dev/null || true"
        ], { maxBuffer: 8 * 1024 * 1024 });
        for (const raw of String(out || '').split('\n')) {
            const line = raw.trim();
            const m = /^\[(\d+):(\d+)\]\s+-A\s+FORWARD\b/.exec(line);
            if (m && line.includes('match-set ru_block') && /-j\s+DROP\b/.test(line)) total += Number(m[2]) || 0;
        }
    } catch (e) { /* ignore */ }
    if (!total) {
        try {
            const out = rootShTry('iptables', ['-L', 'ru_block', '-v', '-n', '-x'], { maxBuffer: 4 * 1024 * 1024 });
            for (const line of String(out || '').split('\n')) {
                const m = /^\s*\d+\s+(\d+)/.exec(line);
                if (m) total += Number(m[1]) || 0;
            }
        } catch (e) { /* ignore */ }
    }
    return total;
}

app.get('/api/traffic/distribution', checkAuth, (req, res) => {
    try {
        const statsBase = readTrafficStats();
        const clients = applyTrafficBaselineToClients(Array.isArray(lastClientsSnapshot) ? lastClientsSnapshot : []);
        const clientTotal = clients.reduce((a, c) => a + (Number(c.rx) || 0) + (Number(c.tx) || 0), 0);
        const tunnelIface = readIfaceBytes('awg1') || readIfaceBytes('amn1');
        const clientIface = readIfaceBytes('awg0') || readIfaceBytes('amn0');
        const tunnelBase = ifaceTrafficBase('awg1') || ifaceTrafficBase('amn1');
        const clientIfaceBase = ifaceTrafficBase('awg0') || ifaceTrafficBase('amn0');
        const tunnelRaw = subtractTrafficBase(tunnelIface ? tunnelIface.rx + tunnelIface.tx : 0, tunnelBase);
        const blockedRaw = subtractTrafficBase(readRuBlockBytes(), statsBase.blocked);
        let role = 'ru';
        try {
            const cd = cascadeDetails();
            if (cd && cd.mode === 'exit') role = 'eu';
        } catch (e) { /* ignore */ }
        if (role === 'eu') {
            const passedRaw = clientIface ? clientIface.total : (tunnelIface ? tunnelIface.total : 0);
            const passed = subtractTrafficBase(passedRaw, clientIface ? clientIfaceBase : tunnelBase);
            const blocked = blockedRaw;
            const total = passed + blocked;
            const payload = {
                role: 'eu',
                mode: 'exit',
                total,
                passed,
                blocked,
                clientTotal,
                blockedRaw,
                source: 'eu',
                interfaces: {
                    client: clientIface ? { rx: clientIface.rx, tx: clientIface.tx } : null,
                    tunnel: tunnelIface ? { rx: tunnelIface.rx, tx: tunnelIface.tx } : null
                }
            };
            if (String(req.query.debug || '') === '1') {
                payload.debug = {
                    isRoot: IS_ROOT,
                    mangleSave: String(rootShTry('bash', ['-c', "iptables-save -c -t mangle 2>&1 | head -100"]) || '').slice(0, 5000),
                    mangleList: String(rootShTry('iptables', ['-t', 'mangle', '-L', 'PREROUTING', '-v', '-n', '-x']) || '').slice(0, 5000),
                    ipRule: String(rootShTry('ip', ['rule', 'show']) || '').slice(0, 2000)
                };
            }
            return res.json(payload);
        }
        const balanceMode = cascadeBalanceEnabled();
        const mangleRaw = balanceMode ? { direct: 0, tunnel: 0, total: 0 } : readMangleSplit();
        const mangleBase = statsBase.mangle || {};
        const mangle = {
            tunnel: subtractTrafficBase(mangleRaw.tunnel, mangleBase.tunnel),
            direct: subtractTrafficBase(mangleRaw.direct, mangleBase.direct)
        };
        mangle.total = mangle.tunnel + mangle.direct;
        let tunnel, direct, blocked, source;
        let splitTotals = null, splitCascade = 0, splitDirect = 0, splitTotal = 0;
        let exitTotals = [];
        if (balanceMode) {
            splitTotals = readSplitCounters();
            // Объём по выходам берём из счётчиков самих интерфейсов awgN:
            // они не сбрасываются при пересоздании правил и совпадают с
            // карточками выходов. Раньше счётчики mangle масштабировались на
            // весь трафик клиентов — из-за этого значения прыгали на гигабайты.
            const exitSnap = cascadeExitSnapshot(false);
            exitTotals = exitSnap.map(e => ({
                id: e.id, name: e.name, iface: e.iface,
                bytes: subtractTrafficBase(e.traffic, ifaceTrafficBase(e.iface))
            }));
            splitCascade = exitTotals.reduce((a, e) => a + e.bytes, 0);
            splitDirect = subtractTrafficBase(Object.values(splitTotals.ru).reduce((a, b) => a + b, 0), statsBase.splitDirect);
            splitTotal = splitCascade + splitDirect;
        } else if (mangle.total === 0) {
            splitTotals = readSplitCounters();
            splitCascade = Object.values(splitTotals.eu).reduce((a, b) => a + b, 0);
            splitDirect = subtractTrafficBase(Object.values(splitTotals.ru).reduce((a, b) => a + b, 0), statsBase.splitDirect);
            splitTotal = splitCascade + splitDirect;
        }
        if (mangle.total > 0) {
            tunnel = mangle.tunnel;
            direct = mangle.direct;
            blocked = blockedRaw;
            source = 'mangle';
        } else if (splitTotal > 0) {
            tunnel = splitCascade;
            direct = splitDirect;
            blocked = blockedRaw;
            source = 'split';
            lastTrafficSplit = { total: clientTotal, tunnel, direct, blocked, exits: exitTotals };
            saveTrafficSplitCache();
        } else if (lastTrafficSplit && lastTrafficSplit.total > 0 &&
            !(balanceMode && !(Array.isArray(lastTrafficSplit.exits) && lastTrafficSplit.exits.length))) {
            // Счётчики пересозданы вместе с правилами: показываем последние
            // известные значения как есть, без масштабирования на lifetime-трафик.
            tunnel = Number(lastTrafficSplit.tunnel) || 0;
            direct = Number(lastTrafficSplit.direct) || 0;
            blocked = Number(lastTrafficSplit.blocked) || 0;
            if (balanceMode && Array.isArray(lastTrafficSplit.exits)) {
                exitTotals = lastTrafficSplit.exits.map(e => ({ ...e, bytes: Number(e.bytes) || 0 }));
            }
            source = 'cached';
        } else {
            tunnel = 0;
            direct = 0;
            blocked = 0;
            source = 'unavailable';
        }
        // Раньше здесь значения подгонялись под clientTotal. Это давало
        // «гигабайты в секунду» и скачки при сбросе счётчиков правил;
        // теперь показываем реальные счётчики интерфейсов и mangle.
        const total = tunnel + direct + blocked;
        if (exitTotals.length && source === 'cached') {
            const sumExits = exitTotals.reduce((a, e) => a + e.bytes, 0);
            if (sumExits === 0) exitTotals = [];
        }
        if (source === 'mangle' && total > 0) {
            lastTrafficSplit = { tunnel, direct, blocked, total, at: Date.now() };
            saveTrafficSplitCache();
        }
        const payload = {
            role: 'ru',
            mode: 'entry',
            total, tunnel, direct, blocked,
            clientTotal, tunnelRaw, blockedRaw,
            source,
            exits: exitTotals,
            mangle,
            interfaces: {
                client: clientIface ? { rx: clientIface.rx, tx: clientIface.tx } : null,
                tunnel: tunnelIface ? { rx: tunnelIface.rx, tx: tunnelIface.tx } : null
            }
        };
        if (String(req.query.debug || '') === '1') {
            payload.debug = {
                isRoot: IS_ROOT,
                mangleSave: String(rootShTry('bash', ['-c', "iptables-save -c -t mangle 2>&1 | head -100"]) || '').slice(0, 5000),
                mangleList: String(rootShTry('iptables', ['-t', 'mangle', '-L', 'PREROUTING', '-v', '-n', '-x']) || '').slice(0, 5000),
                ipRule: String(rootShTry('ip', ['rule', 'show']) || '').slice(0, 2000)
            };
        }
        res.json(payload);
    } catch (e) { res.status(500).json({ error: 'Не удалось получить распределение трафика' }); }
});

app.post('/api/traffic/reset', checkAuth, requireAdmin, (req, res) => {
    try {
        // Текущие счётчики запоминаем как базу: панель будет показывать
        // трафик с этого момента, не трогая сами интерфейсы и клиентов.
        const stats = manageStatsSync(true);
        const clients = {};
        for (const c of (Array.isArray(stats) ? stats : [])) {
            if (!c || !c.name) continue;
            clients[c.name] = { rx: Number(c.rx) || 0, tx: Number(c.tx) || 0 };
        }
        const ifaces = {};
        for (const name of ['awg0', 'awg1', 'awg2', 'amn0', 'amn1']) {
            const b = readIfaceBytes(name);
            if (b) ifaces[name] = { total: (Number(b.rx) || 0) + (Number(b.tx) || 0) };
        }
        const mangle = readMangleSplit();
        const split = readSplitCounters();
        const splitDirect = Object.values(split.ru || {}).reduce((a, b) => a + b, 0);
        writeTrafficStats({
            at: Date.now(),
            clients,
            ifaces,
            mangle: { tunnel: Number(mangle.tunnel) || 0, direct: Number(mangle.direct) || 0 },
            splitDirect,
            blocked: readRuBlockBytes()
        });
        historyData = {};
        lastHistoryStats = {};
        lastTrafficSplit = null;
        try { fs.unlinkSync(TRAFFIC_SPLIT_FILE); } catch (e) { /* файла нет */ }
        saveTrafficHistory();
        invalidateClientState();
        auditLog(req, 'Статистика трафика сброшена');
        res.json({ success: true, at: Date.now(), clients: Object.keys(clients).length, ifaces: Object.keys(ifaces).length });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сбросить статистику: ' + (e.message || e) });
    }
});

app.get('/api/history', checkAuth, (req, res) => {
    try {
        const rangeKey = String(req.query.range || '1h');
        const rangeSec = HISTORY_RANGES[rangeKey] || HISTORY_RANGES['1h'];
        const view = String(req.query.view || 'global');
        const h = historyData[view] || { short: [], long: [] };
        // Выравниваем окно по сетке сбора, чтобы «корзины» не съезжали между
        // обновлениями и подписи оси X не дёргались.
        const toMs = Math.floor(Date.now() / HISTORY_STEP_MS) * HISTORY_STEP_MS;
        const fromMs = toMs - rangeSec * 1000;
        const points = historyDownsample(h.long.concat(h.short), fromMs, toMs, HISTORY_RENDER_POINTS);
        const timezone = readPanelSettings().timezone;
        res.json({
            range: rangeKey,
            view,
            timezone,
            labels: points.map(p => historyFormatLabel(p.t, rangeSec, timezone)),
            rx: points.map(p => Math.round(p.rx)),
            tx: points.map(p => Math.round(p.tx)),
            views: ['global', ...Object.keys(historyData).filter(k => k !== 'global')]
        });
    } catch (e) { res.status(500).json({ error: 'Ошибка истории трафика' }); }
});

// Часовой пояс панели: применяется к подписям времени на графиках.
app.get('/api/panel/settings', checkAuth, (req, res) => {
    try {
        res.json({ ...readPanelSettings(), serverTimezone: DEFAULT_PANEL_TIMEZONE, serverTime: Date.now() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать настройки панели' });
    }
});

app.post('/api/panel/settings', checkAuth, requireAdmin, (req, res) => {
    try {
        const requested = String((req.body && req.body.timezone) || '').trim();
        if (!requested) return res.status(400).json({ error: 'Укажите часовой пояс' });
        if (!isValidTimeZone(requested)) return res.status(400).json({ error: 'Неизвестный часовой пояс: ' + requested.slice(0, 64) });
        const saved = writePanelSettings({ timezone: requested });
        res.json({ success: true, ...saved, serverTimezone: DEFAULT_PANEL_TIMEZONE, serverTime: Date.now() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сохранить часовой пояс' });
    }
});

// ---------------------------------------------------------------------------
// Системные метрики и статус безопасности
// ---------------------------------------------------------------------------
// loadavg — это не загрузка CPU, а число задач в очереди (включая D-state и
// I/O). На VPS с 1–2 ядрами loadavg 2.0 легко даёт «100%», хотя htop показывает
// 10–20%. Считаем реальную загрузку по дельтам /proc/stat (или os.cpus()).
function readCpuTimes() {
    if (process.platform === 'linux') {
        try {
            const line = fs.readFileSync('/proc/stat', 'utf8').split('\n')[0].trim();
            const n = line.split(/\s+/).slice(1).map(Number);
            if (n.length >= 4 && n.every(v => Number.isFinite(v))) {
                // user nice system idle iowait irq softirq steal (guest не считаем:
                // он уже входит в user/nice и дал бы двойной учёт).
                const idle = n[3] + (n[4] || 0);
                const total = n.slice(0, 8).reduce((a, b) => a + b, 0);
                if (total > 0) return { total, idle };
            }
        } catch (e) { /* not Linux / no procfs */ }
    }
    try {
        const cpus = os.cpus() || [];
        let idle = 0, total = 0;
        for (const c of cpus) {
            const t = c.times || {};
            idle += t.idle || 0;
            total += (t.user || 0) + (t.nice || 0) + (t.sys || 0) + (t.idle || 0) + (t.irq || 0);
        }
        if (total > 0) return { total, idle };
    } catch (e) { /* ignore */ }
    return null;
}
let cpuPrev = readCpuTimes();
let cpuCached = { usage: null, at: 0 };
function cpuUsagePercent() {
    const now = Date.now();
    // Не пересчитываем на каждый быстрый запрос: слишком малая дельта даёт шум.
    if (cpuCached.usage !== null && now - cpuCached.at < 900) return cpuCached.usage;
    const cur = readCpuTimes();
    if (cur && cpuPrev) {
        const dTotal = cur.total - cpuPrev.total;
        const dIdle = cur.idle - cpuPrev.idle;
        if (dTotal >= 40 && dIdle >= 0) {
            const usage = Math.max(0, Math.min(100, ((dTotal - dIdle) / dTotal) * 100));
            cpuPrev = cur;
            cpuCached = { usage, at: now };
            return usage;
        }
    }
    if (cur && cur.total > 0) {
        // Первый запрос после старта: средняя загрузка с момента boot.
        const usage = Math.max(0, Math.min(100, ((cur.total - cur.idle) / cur.total) * 100));
        cpuPrev = cur;
        if (cpuCached.usage === null) cpuCached = { usage, at: now };
        return cpuCached.usage;
    }
    const cores = os.cpus().length || 1;
    return Math.max(0, Math.min(100, (os.loadavg()[0] / cores) * 100));
}
function memoryUsage() {
    // os.freemem() на Linux — это только MemFree, без кэша. Из-за этого панель
    // показывала почти 100% RAM. MemAvailable — то же, что учитывает htop.
    try {
        const txt = fs.readFileSync('/proc/meminfo', 'utf8');
        const kb = key => {
            const m = txt.match(new RegExp('^' + key + ':\\s+(\\d+)\\s+kB', 'm'));
            return m ? parseInt(m[1], 10) * 1024 : 0;
        };
        const total = kb('MemTotal');
        const available = kb('MemAvailable') || (kb('MemFree') + kb('Buffers') + kb('Cached'));
        if (total > 0 && available > 0) {
            return { total, free: available, used: Math.max(0, total - available) };
        }
    } catch (e) { /* ignore */ }
    const total = os.totalmem(), free = os.freemem();
    return { total, free, used: Math.max(0, total - free) };
}

app.get('/api/sysinfo', checkAuth, (req, res) => {
    try {
        const mem = memoryUsage();
        const ramPercent = mem.total > 0 ? ((mem.used / mem.total) * 100).toFixed(1) : '0.0';
        const cpu = cpuUsagePercent().toFixed(1);
        const up = os.uptime();
        const d = Math.floor(up / 86400), h = Math.floor((up % 86400) / 3600), m = Math.floor((up % 3600) / 60);

        let disk = { total: 0, used: 0, free: 0, percent: '0%' };
        try {
            const dfStr = sh('bash', ['-c', "df -B1 --output=size,used,avail,pcent / | tail -1"]).trim();
            const df = dfStr.split(/\s+/);
            disk = { total: parseInt(df[0]), used: parseInt(df[1]), free: parseInt(df[2]), percent: df[3] };
        } catch (e) { /* ignore */ }

        res.json({
            cpu,
            ram: ramPercent,
            load: Number(os.loadavg()[0] || 0).toFixed(2),
            cores: os.cpus().length,
            uptime: `${d}д ${h}ч ${m}м`,
            disk
        });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения метрик' }); }
});

app.get('/api/security/status', checkAuth, (req, res) => {
    let passFileExists = false;
    try { passFileExists = fs.existsSync(PASS_FILE); } catch (e) { /* ignore */ }
    const me = findUser(req.session.user || 'admin') || { username: 'admin', role: 'admin', builtin: true };
    const st = totpState(me);
    const httpsState = panelHttpsState();
    res.json({
        defaultPassword: ADMIN_PASSWORD === 'admin123',
        passFileExists,
        secretsFileExists: fs.existsSync(SECRETS_FILE),
        https: String(req.headers['x-forwarded-proto'] || '').split(',')[0] === 'https' || req.secure === true,
        // HTTPS настроен на сервере (сертификат и ssl в конфиге панели),
        // независимо от того, как пришёл текущий запрос.
        httpsConfigured: httpsState.configured,
        httpsDomain: httpsState.domain,
        httpsPort: httpsState.port,
        node: process.version,
        panelPort: PANEL_PORT,
        panelPublicPort: PANEL_PUBLIC_PORT,
        user: req.session.user || 'admin',
        role: req.session.role || 'admin',
        users: loadUsers().length,
        totpEnabled: !!st.enabled,
        sessionStore: 'file',
        dataDir: DATA_DIR
    });
});

app.get('/api/interfaces', checkAuth, (req, res) => res.json(DEMO_MODE ? ['awg0'] : existingIfaces()));

// ---------------------------------------------------------------------------
// Администрирование: пользователи, 2FA, аудит, fail2ban, уведомления, бэкапы
// ---------------------------------------------------------------------------
app.get('/api/users', checkAuth, requireAdmin, (req, res) => {
    const users = loadUsers().map(u => ({
        username: u.username,
        role: u.role === 'admin' ? 'admin' : 'viewer',
        createdAt: u.createdAt || '',
        totpEnabled: !!u.totpEnabled
    }));
    res.json({ users, current: req.session.user || 'admin' });
});

app.post('/api/users', checkAuth, requireAdmin, (req, res) => {
    const username = String((req.body && req.body.username) || '').trim();
    const password = String((req.body && req.body.password) || '');
    const role = (req.body && req.body.role) === 'viewer' ? 'viewer' : 'admin';
    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username) || username === 'admin') {
        return res.status(400).json({ error: 'Имя: 3–32 символа, буквы/цифры/._-; «admin» зарезервировано' });
    }
    if (password.length < 10) return res.status(400).json({ error: 'Пароль должен быть не короче 10 символов' });
    const users = loadUsers();
    if (users.some(u => u.username === username)) return res.status(409).json({ error: 'Такой пользователь уже есть' });
    users.push(makeUser(username, password, role));
    try {
        saveUsers(users);
        auditLog(req, `Создан пользователь ${username} (${role})`);
        res.json({ success: true, username, role });
    } catch (e) { res.status(500).json({ error: 'Не удалось сохранить пользователя' }); }
});

app.delete('/api/users/:username', checkAuth, requireAdmin, (req, res) => {
    const username = String(req.params.username);
    if (username === 'admin') return res.status(400).json({ error: 'Встроенного администратора удалить нельзя' });
    if (username === req.session.user) return res.status(400).json({ error: 'Нельзя удалить самого себя' });
    const users = loadUsers();
    const next = users.filter(u => u.username !== username);
    if (next.length === users.length) return res.status(404).json({ error: 'Пользователь не найден' });
    saveUsers(next);
    auditLog(req, `Удалён пользователь ${username}`);
    res.json({ success: true });
});

app.post('/api/users/:username/password', checkAuth, requireAdmin, (req, res) => {
    const username = String(req.params.username);
    const password = String((req.body && req.body.password) || '');
    if (password.length < 10) return res.status(400).json({ error: 'Пароль должен быть не короче 10 символов' });
    if (username === 'admin') {
        try {
            fs.writeFileSync(PASS_FILE, password, { mode: 0o600 });
            ADMIN_PASSWORD = password;
            auditLog(req, 'Изменён пароль встроенного администратора');
            return res.json({ success: true });
        } catch (e) { return res.status(500).json({ error: 'Ошибка записи пароля' }); }
    }
    const users = loadUsers();
    const u = users.find(x => x.username === username);
    if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
    const salt = crypto.randomBytes(16).toString('hex');
    u.salt = salt;
    u.hash = hashPassword(password, salt);
    saveUsers(users);
    auditLog(req, `Сменён пароль пользователя ${username}`);
    res.json({ success: true });
});

// --- 2FA ---
app.get('/api/2fa/status', checkAuth, (req, res) => {
    const me = findUser(req.session.user || 'admin');
    const st = totpState(me);
    res.json({ user: me.username, enabled: !!st.enabled, pending: !!st.pending });
});

app.post('/api/2fa/setup', checkAuth, (req, res) => {
    const me = findUser(req.session.user || 'admin');
    if (!me) return res.status(404).json({ error: 'Пользователь не найден' });
    const secret = newTotpSecret();
    setTotpState(me.username, { totpPending: secret });
    const uri = otpauthUri(secret, me.username);
    qrDataUrl(uri).then(qr => res.json({ secret, otpauth: uri, qr }))
        .catch(() => res.json({ secret, otpauth: uri, qr: '' }));
});

app.post('/api/2fa/enable', checkAuth, (req, res) => {
    const me = findUser(req.session.user || 'admin');
    const st = totpState(me);
    const code = String((req.body && req.body.code) || '').trim();
    if (!st.pending) return res.status(400).json({ error: 'Сначала запустите настройку 2FA' });
    if (!verifyTotp(st.pending, code)) return res.status(400).json({ error: 'Неверный код. Проверьте время на телефоне.' });
    const codes = makeRecoveryCodes(10);
    setTotpState(me.username, {
        totpSecret: st.pending,
        totpPending: '',
        totpEnabled: true,
        totpRecovery: codes.map(hashCode)
    });
    auditLog(req, `Включена 2FA для ${me.username}`);
    res.json({ success: true, recoveryCodes: codes });
});

app.post('/api/2fa/disable', checkAuth, (req, res) => {
    const me = findUser(req.session.user || 'admin');
    const password = String((req.body && req.body.password) || '');
    const passwordOk = me.builtin ? safeEqual(password, ADMIN_PASSWORD) : verifyUserPassword(me, password);
    if (!passwordOk) return res.status(401).json({ error: 'Неверный пароль' });
    setTotpState(me.username, { totpSecret: '', totpPending: '', totpEnabled: false, totpRecovery: [] });
    auditLog(req, `Отключена 2FA для ${me.username}`);
    res.json({ success: true });
});

// --- Аудит ---
app.get('/api/audit', checkAuth, requireAdmin, (req, res) => {
    let text = '';
    try { text = fs.existsSync(AUDIT_LOG) ? readLogTail(AUDIT_LOG, 512 * 1024) : ''; } catch (e) { text = ''; }
    const limit = Math.min(2000, Math.max(1, parseInt(req.query.limit, 10) || 300));
    const entries = [];
    for (const line of text.split(/\r?\n/)) {
        const m = line.match(/^\[([^\]]+)\]\s+IP:\s*(\S*)\s*\|\s*(?:USER:\s*(\S*)\s*\|\s*)?ACTION:\s*(.*)$/);
        if (m) entries.push({ time: m[1], ip: m[2], user: m[3] || '-', action: m[4] });
    }
    const sliced = entries.slice(-limit).reverse();
    if (String(req.query.format || 'json') === 'csv') {
        const esc = v => '"' + String(v).replace(/"/g, '""') + '"';
        const csv = ['time,ip,user,action', ...sliced.map(e => [e.time, e.ip, e.user, e.action].map(esc).join(','))].join('\n');
        res.setHeader('Content-Disposition', 'attachment; filename="audit.csv"');
        return res.type('text/csv').send(csv);
    }
    res.json({ entries: sliced, total: entries.length, file: AUDIT_LOG });
});

// --- Fail2ban ---
function fail2banClientInstalled() {
    return ['/usr/bin/fail2ban-client', '/usr/sbin/fail2ban-client', '/usr/local/bin/fail2ban-client']
        .some(p => { try { return fs.existsSync(p); } catch (e) { return false; } });
}

function fail2banParseJail(name, out) {
    const text = String(out || '');
    const ips = [];
    const mBan = text.match(/Banned IP list:\s*(.*)/);
    if (mBan && mBan[1].trim()) ips.push(...mBan[1].trim().split(/\s+/).filter(Boolean));
    return {
        name,
        banned: [...new Set(ips)],
        currentlyFailed: parseInt((text.match(/Currently failed:\s*(\d+)/) || [])[1], 10) || 0,
        totalFailed: parseInt((text.match(/Total failed:\s*(\d+)/) || [])[1], 10) || 0,
        currentlyBanned: parseInt((text.match(/Currently banned:\s*(\d+)/) || [])[1], 10) || 0,
        totalBanned: parseInt((text.match(/Total banned:\s*(\d+)/) || [])[1], 10) || 0
    };
}

function fail2banStatus() {
    if (!fail2banClientInstalled()) {
        return { installed: false, jail: false, banned: [], jails: [], currentlyFailed: 0, totalFailed: 0 };
    }
    let listOut = '';
    try { listOut = shTry('sudo', ['fail2ban-client', 'status']); } catch (e) { listOut = ''; }
    const listMatch = String(listOut || '').match(/Jail list:\s*(.*)/i);
    let names = listMatch && listMatch[1].trim()
        ? listMatch[1].trim().split(/[,\s]+/).filter(Boolean)
        : [];
    if (!names.length && /Status for the jail/i.test(String(listOut || ''))) names = ['servpanel'];
    if (!names.length) names = ['servpanel'];

    const jails = [];
    for (const name of names) {
        let out = '';
        try { out = shTry('sudo', ['fail2ban-client', 'status', name]); } catch (e) { out = ''; }
        if (!/Status for the jail/i.test(String(out || ''))) continue;
        jails.push(fail2banParseJail(name, out));
    }
    const banned = [...new Set(jails.flatMap(j => j.banned))];
    return {
        installed: true,
        jail: jails.some(j => j.name === 'servpanel'),
        banned,
        jails,
        currentlyFailed: jails.reduce((n, j) => n + j.currentlyFailed, 0),
        totalFailed: jails.reduce((n, j) => n + j.totalFailed, 0)
    };
}

app.get('/api/fail2ban/status', checkAuth, requireAdmin, (req, res) => {
    res.json({ ...fail2banStatus(), log: AUTH_LOG });
});

app.post('/api/fail2ban/unban', checkAuth, requireAdmin, (req, res) => {
    const ip = String((req.body && req.body.ip) || '').trim();
    if (!IPV4_RE.test(ip)) return res.status(400).json({ error: 'Неверный IP' });
    try {
        const st = fail2banStatus();
        const targets = (st.jails || []).filter(j => j.banned.includes(ip)).map(j => j.name);
        if (!targets.length) targets.push('servpanel');
        let ok = 0;
        for (const jail of targets) {
            try { sh('sudo', ['fail2ban-client', 'set', jail, 'unbanip', ip]); ok++; } catch (e) { /* jail мог не знать IP */ }
        }
        if (!ok) throw new Error('fail2ban не разбанил IP');
        auditLog(req, `Fail2ban: разбанен ${ip} (${targets.join(', ')})`);
        res.json({ success: true, jails: targets });
    } catch (e) { res.status(500).json({ error: 'Не удалось разбанить (fail2ban установлен?)' }); }
});

// Разбанить все IP во всех jail и убрать оставшиеся UFW-правила Fail2Ban.
app.post('/api/fail2ban/unban-all', checkAuth, requireAdmin, (req, res) => {
    try {
        const st = fail2banStatus();
        let unbanned = 0;
        for (const jail of (st.jails || [])) {
            for (const ip of (jail.banned || [])) {
                try {
                    sh('sudo', ['fail2ban-client', 'set', jail.name, 'unbanip', ip]);
                    unbanned++;
                } catch (e) { /* ignore */ }
            }
        }
        const removed = clearFail2banUfwRules();
        auditLog(req, `Fail2ban: разбанено ${unbanned} IP, удалено UFW-правил ${removed}`);
        res.json({ success: true, unbanned, removedRules: removed });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось очистить баны: ' + e.message });
    }
});

// --- Telegram-уведомления ---
const notifyCfg = readJson(NOTIFY_FILE, {
    telegram: { enabled: false, token: '', chatId: '' },
    lastAlertAt: 0,
    lastState: ''
});
function saveNotify() { try { writeJson(NOTIFY_FILE, notifyCfg, 0o600); } catch (e) { /* ignore */ } }
const TG_TOKEN_RE = /^\d{5,20}:[A-Za-z0-9_-]{20,80}$/;
const TG_CHAT_RE = /^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$/;

async function sendTelegram(text) {
    const t = notifyCfg.telegram || {};
    if (!t.enabled || !t.token || !t.chatId) return { ok: false, error: 'Уведомления не настроены' };
    try {
        const r = await fetchWithTimeout(`https://api.telegram.org/bot${t.token}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: t.chatId, text, parse_mode: 'HTML', disable_web_page_preview: true })
        }, 12000);
        const j = await r.json().catch(() => ({}));
        return { ok: r.ok && j.ok !== false, status: r.status, data: j };
    } catch (e) { return { ok: false, error: e.message }; }
}

app.get('/api/notify/status', checkAuth, requireAdmin, (req, res) => {
    const t = notifyCfg.telegram || {};
    res.json({
        enabled: !!t.enabled,
        chatId: t.chatId || '',
        hasToken: !!t.token,
        lastAlertAt: notifyCfg.lastAlertAt || 0,
        lastState: notifyCfg.lastState || ''
    });
});

app.post('/api/notify/telegram', checkAuth, requireAdmin, (req, res) => {
    const { enabled, token, chatId } = req.body || {};
    const t = notifyCfg.telegram || {};
    if (token !== undefined && String(token).trim()) {
        if (!TG_TOKEN_RE.test(String(token).trim())) return res.status(400).json({ error: 'Неверный формат токена бота' });
        t.token = String(token).trim();
    }
    if (chatId !== undefined && String(chatId).trim()) {
        if (!TG_CHAT_RE.test(String(chatId).trim())) return res.status(400).json({ error: 'Неверный chat_id' });
        t.chatId = String(chatId).trim();
    }
    if (enabled !== undefined) t.enabled = !!enabled;
    if (t.enabled && (!t.token || !t.chatId)) return res.status(400).json({ error: 'Для включения нужны токен и chat_id' });
    notifyCfg.telegram = t;
    saveNotify();
    auditLog(req, `Уведомления Telegram: ${t.enabled ? 'включены' : 'выключены'}`);
    res.json({ success: true, enabled: !!t.enabled });
});

app.post('/api/notify/test', checkAuth, requireAdmin, async (req, res) => {
    const r = await sendTelegram('🛰 <b>Servpanel</b>: тестовое уведомление. Связь есть.');
    if (r.ok) { auditLog(req, 'Отправлено тестовое уведомление Telegram'); return res.json({ success: true }); }
    res.status(502).json({ error: 'Telegram отклонил сообщение', detail: (r.data && r.data.description) || r.error || 'нет ответа' });
});

// --- Здоровье каскада ---
function cascadeHealth() {
    const d = cascadeDetails();
    if (d.mode === 'exit') {
        const handshake = d.handshakeAgo !== null && d.handshakeAgo < 180;
        return {
            ok: !!d.configured && handshake,
            checks: {
                config: !!d.configured,
                tunnel: d.tunnelActive,
                handshake,
                timer: true,
                rule: true,
                table: true,
                ipset: true,
                role: true,
                endpoint: true
            },
            details: {
                role: 'eu',
                expectedRole: 'eu',
                endpoint: d.entryEndpoint || '',
                handshakeAgo: d.handshakeAgo,
                traffic: d.traffic || 0,
                peer: d.entryPeer,
                configPath: d.confPath
            },
            checkedAt: new Date().toISOString()
        };
    }
    const checks = {
        config: !!d.configured,
        tunnel: d.tunnelActive,
        handshake: d.handshakeAgo !== null && d.handshakeAgo < 180,
        timer: d.timerActive,
        rule: !!d.ruleExists,
        table: !!d.tableRoute,
        ipset: d.ipsetCount > 100,
        // Роль должна соответствовать машине: если awg0.conf есть, это вход.
        role: true,
        // Endpoint должен быть доступен не через awg1 (для RU это внутренний
        // адрес, для EU — публичный адрес RU).
        endpoint: true
    };
    const details = {
        endpoint: d.endpoint,
        effectiveEndpoint: d.effectiveEndpoint || d.endpoint,
        endpointSource: d.endpointSource || '',
        handshakeAgo: d.handshakeAgo,
        ifaces: d.ifaces,
        ipsetCount: d.ipsetCount,
        tableRoute: d.tableRoute,
        lastRun: d.lastRun,
        role: d.role || '',
        expectedRole: cascadeRole()
    };
    if (d.configured) {
        const confFile = existingCascadeConf();
        details.configRole = confFile ? (cascadeRoleFrom(readTextSafe(confFile)) || 'не определена') : 'не определена';
        checks.role = details.configRole === 'не определена' ? true : details.configRole === details.expectedRole;
        if (!checks.role) {
            details.roleHint = (details.configRole === 'ru'
                ? 'В awg1.conf лежит клиент с маршрутом 0.0.0.0/0 — это конфиг ВХОДА (RU). '
                : 'В awg1.conf клиент без маршрута 0.0.0.0/0 — это конфиг ВЫХОДА (EU). ') +
                'На этой машине ожидается роль ' + details.expectedRole.toUpperCase() + '.';
        }
    }
    const critical = [checks.config, checks.tunnel, checks.handshake, checks.role];
    return {
        ok: critical.every(Boolean),
        checks,
        details,
        checkedAt: new Date().toISOString()
    };
}

app.get('/api/cascade/health', checkAuth, (req, res) => {
    try { res.json(cascadeHealth()); }
    catch (e) { res.json({ ok: false, error: 'Ошибка проверки' }); }
});

async function cascadeMonitor() {
    if (TEST_MODE) return;
    if (!existingCascadeConf()) return; // каскад не настроен — не дёргаем систему
    let h;
    try { h = cascadeHealth(); } catch (e) { return; }
    if (!h.details || !h.details.endpoint) return; // каскад не настроен
    if (!h.ok) {
        const last = notifyCfg.lastAlertAt || 0;
        if (notifyCfg.lastState !== 'fail' && Date.now() - last > 30 * 60 * 1000) {
            const text = `⚠️ <b>Каскад RU→EU не работает</b>\n` +
                `Endpoint: <code>${h.details.endpoint}</code>\n` +
                `Туннель: ${h.checks.tunnel ? 'ок' : 'нет'}\n` +
                `Рукопожатие: ${h.details.handshakeAgo === null ? 'нет' : h.details.handshakeAgo + ' c. назад'}\n` +
                `Маршрут таблицы 100: ${h.details.tableRoute || '—'}`;
            const r = await sendTelegram(text);
            if (r.ok) { notifyCfg.lastAlertAt = Date.now(); notifyCfg.lastState = 'fail'; saveNotify(); }
        }
    } else if (notifyCfg.lastState === 'fail') {
        const r = await sendTelegram('✅ <b>Каскад RU→EU восстановлен</b>. Рукопожатие с EU снова проходит.');
        if (r.ok) { notifyCfg.lastState = 'ok'; saveNotify(); }
    }
}
if (!TEST_MODE) {
    const t1 = setTimeout(cascadeMonitor, 60 * 1000); if (t1.unref) t1.unref();
    const t2 = setInterval(cascadeMonitor, 5 * 60 * 1000); if (t2.unref) t2.unref();
}

// --- Автоматические резервные копии ---
function backupConfig() {
    const c = readJson(BACKUP_CONFIG_FILE, {});
    const time = /^([01]\d|2[0-3]):[0-5]\d$/.test(String(c.time || '')) ? String(c.time) : '04:30';
    return {
        enabled: !!c.enabled,
        schedule: c.schedule === 'weekly' ? 'weekly' : 'daily',
        time,
        keep: Math.min(60, Math.max(1, parseInt(c.keep, 10) || 7)),
        encrypt: c.encrypt !== false
    };
}
function backupPassword() {
    try { return fs.readFileSync(BACKUP_PASS_FILE, 'utf8').trim(); } catch (e) { return ''; }
}
function ensureBackupPassword() {
    let p = backupPassword();
    if (!p) {
        p = crypto.randomBytes(18).toString('base64url');
        ensureDir(DATA_DIR, 0o700);
        fs.writeFileSync(BACKUP_PASS_FILE, p + '\n', { mode: 0o600 });
    }
    return p;
}
function listBackups() {
    try {
        return fs.readdirSync(BACKUP_DIR)
            .filter(f => /^servpanel-\d{8}-\d{6}\.tar\.gz(\.enc)?$/.test(f))
            .map(f => {
                const st = fs.statSync(path.join(BACKUP_DIR, f));
                return { name: f, size: st.size, mtime: st.mtime.toISOString() };
            })
            .sort((a, b) => b.name.localeCompare(a.name))
            .slice(0, 100);
    } catch (e) { return []; }
}

function buildBackupScript(cfg) {
    const pass = cfg.encrypt ? ensureBackupPassword() : '';
    return `#!/bin/bash
# Автоматический бэкап Servpanel. Сгенерировано панелью.
set -euo pipefail
umask 077
DIR="${BACKUP_DIR}"
KEEP="${cfg.keep}"
PASS_FILE="${BACKUP_PASS_FILE}"
mkdir -p "$DIR"
chmod 700 "$DIR"
TS=$(date +%Y%m%d-%H%M%S)
OUT="$DIR/servpanel-$TS.tar.gz"
PATHS=()
for p in /etc/amnezia/amneziawg /root/awg /root/servpanel /etc/nginx/sites-available/awg-admin /etc/nginx/.htpasswd /etc/fail2ban/filter.d/servpanel.conf /etc/fail2ban/jail.d/servpanel.local; do
  [ -e "$p" ] && PATHS+=("$p")
done
if [ \${#PATHS[@]} -eq 0 ]; then echo "Нечего архивировать"; exit 1; fi
tar -czf "$OUT" --exclude='*/.backup_pass' --exclude='*/.sessions' --exclude='*/node_modules' "\${PATHS[@]}"
${cfg.encrypt ? `openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$OUT" -out "$OUT.enc" -pass "file:$PASS_FILE"
rm -f "$OUT"
OUT="$OUT.enc"` : '# Шифрование отключено'}
find "$DIR" -maxdepth 1 -type f -name 'servpanel-*' -mtime +"$KEEP" -delete
echo "OK: $OUT"
`;
}

const BACKUP_SERVICE = `[Unit]
Description=Servpanel automatic backup
After=network-online.target

[Service]
Type=oneshot
ExecStart=${BACKUP_SCRIPT}
`;
function backupTimerUnit(cfg) {
    const [hh, mm] = cfg.time.split(':');
    const when = cfg.schedule === 'weekly'
        ? `Mon *-*-* ${hh}:${mm}:00`
        : `*-*-* ${hh}:${mm}:00`;
    return `[Unit]
Description=Servpanel automatic backup timer

[Timer]
OnCalendar=${when}
Persistent=true
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
`;
}

function installBackupTimer(cfg) {
    if (TEST_MODE || process.platform === 'win32') return { simulated: true };
    writeRootFile(BACKUP_SCRIPT, buildBackupScript(cfg), '0755');
    writeRootFile('/etc/systemd/system/servpanel-backup.service', BACKUP_SERVICE, '0644');
    writeRootFile('/etc/systemd/system/servpanel-backup.timer', backupTimerUnit(cfg), '0644');
    sh('sudo', ['systemctl', 'daemon-reload']);
    if (cfg.enabled) sh('sudo', ['systemctl', 'enable', '--now', 'servpanel-backup.timer']);
    else {
        try { sh('sudo', ['systemctl', 'disable', '--now', 'servpanel-backup.timer']); } catch (e) { /* ignore */ }
    }
    return { simulated: false };
}

app.get('/api/backup/auto', checkAuth, requireAdmin, (req, res) => {
    res.json({
        config: backupConfig(),
        timerActive: isActive('servpanel-backup.timer') === 'active',
        passwordSet: !!backupPassword(),
        archives: listBackups(),
        dir: BACKUP_DIR
    });
});

app.post('/api/backup/auto', checkAuth, requireAdmin, (req, res) => {
    const b = req.body || {};
    const cfg = {
        enabled: !!b.enabled,
        schedule: b.schedule === 'weekly' ? 'weekly' : 'daily',
        time: /^([01]\d|2[0-3]):[0-5]\d$/.test(String(b.time || '')) ? String(b.time) : '04:30',
        keep: Math.min(60, Math.max(1, parseInt(b.keep, 10) || 7)),
        encrypt: b.encrypt !== false
    };
    try {
        writeJson(BACKUP_CONFIG_FILE, cfg, 0o600);
        const r = installBackupTimer(cfg);
        auditLog(req, `Автобэкап: ${cfg.enabled ? 'включён' : 'выключен'} (${cfg.schedule} ${cfg.time}, хранить ${cfg.keep}, шифрование ${cfg.encrypt ? 'да' : 'нет'})`);
        res.json({ success: true, config: cfg, ...(r.simulated ? { simulated: true } : {}) });
    } catch (e) { res.status(500).json({ error: 'Ошибка настройки автобэкапа: ' + e.message }); }
});

app.post('/api/backup/run', checkAuth, requireAdmin, (req, res) => {
    try {
        if (DEMO_MODE) {
            auditLog(req, '[DEMO] Ручной запуск автобэкапа');
            return res.json({ success: true, output: 'DEMO: архив создан (имитация)', archives: listBackups() });
        }
        if (!fs.existsSync(BACKUP_SCRIPT)) return res.status(400).json({ error: 'Сначала включите автобэкап' });
        const out = sh('sudo', ['bash', BACKUP_SCRIPT], { timeout: 180000, maxBuffer: 16 * 1024 * 1024 });
        auditLog(req, 'Ручной запуск автобэкапа');
        res.json({ success: true, output: out, archives: listBackups() });
    } catch (e) { res.status(500).json({ error: 'Ошибка бэкапа: ' + (e.stdout || e.message) }); }
});

app.get('/api/backup/list', checkAuth, requireAdmin, (req, res) => {
    res.json({ archives: listBackups(), dir: BACKUP_DIR });
});

app.get('/api/backup/password', checkAuth, requireAdmin, (req, res) => {
    const p = ensureBackupPassword();
    auditLog(req, 'Просмотр пароля резервных копий');
    res.json({ password: p });
});

app.post('/api/backup/password', checkAuth, requireAdmin, (req, res) => {
    const p = String((req.body && req.body.password) || '');
    if (p.length < 12) return res.status(400).json({ error: 'Пароль должен быть не короче 12 символов' });
    try {
        fs.writeFileSync(BACKUP_PASS_FILE, p + '\n', { mode: 0o600 });
        const cfg = backupConfig();
        if (cfg.enabled) installBackupTimer(cfg);
        auditLog(req, 'Изменён пароль резервных копий');
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Ошибка сохранения пароля' }); }
});

app.get('/api/backup/archive/:name', checkAuth, requireAdmin, (req, res) => {
    const name = String(req.params.name);
    if (!/^servpanel-\d{8}-\d{6}\.tar\.gz(\.enc)?$/.test(name)) return res.status(400).json({ error: 'Неверное имя архива' });
    const file = path.join(BACKUP_DIR, name);
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'Архив не найден' });
    auditLog(req, `Скачивание авто-бэкапа ${name}`);
    res.download(file, name);
});

app.get('/api/backup/encrypted', checkAuth, requireAdmin, (req, res) => {
    const pass = ensureBackupPassword();
    const stamp = new Date().toISOString().replace(/T/, '-').replace(/:/g, '-').slice(0, 16);
    const plain = path.join(os.tmpdir(), `servpanel-${stamp}.tar.gz`);
    const enc = plain + '.enc';
    const paths = BACKUP_PATHS.filter(p => { try { return fs.existsSync(p); } catch (e) { return false; } });
    try {
        sh('sudo', ['tar', '-czf', plain,
            '--exclude=*/.backup_pass', '--exclude=*/.sessions', '--exclude=*/node_modules',
            ...paths], { timeout: 180000 });
        sh('openssl', ['enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-salt', '-in', plain, '-out', enc, '-pass', `pass:${pass}`], { timeout: 180000 });
        auditLog(req, 'Скачивание зашифрованной резервной копии');
        res.download(enc, `servpanel-${stamp}.tar.gz.enc`, () => {
            try { fs.unlinkSync(plain); } catch (e) { /* ignore */ }
            try { fs.unlinkSync(enc); } catch (e) { /* ignore */ }
        });
    } catch (e) {
        try { fs.unlinkSync(plain); } catch (e2) { /* ignore */ }
        try { fs.unlinkSync(enc); } catch (e2) { /* ignore */ }
        res.status(500).json({ error: 'Не удалось создать зашифрованный бэкап' });
    }
});
// ---------------------------------------------------------------------------
// Каскад: статус
// ---------------------------------------------------------------------------
// На EU каскад — это пир ru_host в awg0.conf, а не awg1. Ищем его по
// комментарию #_Name = ru_host (его пишет manage_amneziawg.sh) или по
// адресу 172.16.61.4/32.
function euCascadePeer(confText) {
    const blocks = String(confText || '').split(/^\s*\[Peer\]\s*$/mi).slice(1);
    for (const block of blocks) {
        const name = (block.match(/^#_Name\s*=\s*(.+)$/mi) || [])[1];
        const pub = (block.match(/^PublicKey\s*=\s*(.+)$/mi) || [])[1];
        const allowed = (block.match(/^AllowedIPs\s*=\s*(.+)$/mi) || [])[1];
        if (!pub) continue;
        const n = (name || '').trim();
        const a = (allowed || '').trim();
        if (n === 'ru_host' || /(^|,\s*)172\.16\.61\.4\/32($|,)/.test(a)) {
            return { name: n || 'ru_host', publicKey: pub.trim(), allowedIps: a };
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// Резервирование каскада: несколько awg1-конфигов, ручное и авто-переключение
// ---------------------------------------------------------------------------
const CASCADE_BACKUPS_FILE = path.join(DATA_DIR, '.cascade_backups.json');
const CASCADE_FAILOVER_FILE = path.join(DATA_DIR, '.cascade_failover.json');
const CASCADE_FAILOVER_STATE = path.join(DATA_DIR, '.cascade_failover_state.json');
const CASCADE_PRIMARY_COPY = path.join(DATA_DIR, '.cascade_primary.awg1.conf');
const CASCADE_FAILOVER_DEFAULTS = {
    enabled: false,
    // Проверяем только зарубежные сервисы: запросы к российским сервисам
    // с EU-выхода светят IP туннеля и могут привести к блокировкам.
    domains: ['youtube.com', 'telegram.org', 'github.com', 'cloudflare.com'],
    interval: 60,
    timeout: 5,
    failures: 3
};
const RU_CHECK_DOMAIN_BLOCK = new Set([
    'ozon.ru', 'wildberries.ru', 'avito.ru', 'vk.com', 'ok.ru', 'mail.ru',
    'rutracker.org', 'yandex.ru', 'yandex.com', 'sber.ru', 'tinkoff.ru',
    'gosuslugi.ru', 'ria.ru', 'lenta.ru', 'kinopoisk.ru'
]);
function isRussianCheckDomain(domain) {
    const d = String(domain || '').toLowerCase();
    return /\.(ru|рф)$/i.test(d) || RU_CHECK_DOMAIN_BLOCK.has(d);
}

function cascadeHostList(value) {
    const list = Array.isArray(value) ? value : String(value || '').split(/[\s,;]+/);
    return [...new Set(list.map(x => String(x || '').trim().toLowerCase())
        .filter(x => x && HOST_RE.test(x) && !isRussianCheckDomain(x)))].slice(0, 20);
}

function cascadeEndpointFromText(text) {
    try {
        const ini = parseIni(String(text || ''));
        return String(((ini.Peer || {}).Endpoint) || '').trim();
    } catch (e) { return ''; }
}

function cascadeBackupsRead() {
    const j = readJson(CASCADE_BACKUPS_FILE, { backups: [] });
    const list = Array.isArray(j.backups) ? j.backups : [];
    return list.filter(b => b && b.id && b.name && b.endpoint && b.config_enc)
        .map(b => ({
            id: String(b.id),
            name: String(b.name).slice(0, 40),
            endpoint: String(b.endpoint),
            config_enc: String(b.config_enc),
            createdAt: b.createdAt || ''
        }));
}
function cascadeBackupsWrite(list) {
    writeJson(CASCADE_BACKUPS_FILE, { backups: list }, 0o600);
}

// ---------------------------------------------------------------------------
// Режим балансировки каскада: несколько выходов и распределение клиентов.
// ---------------------------------------------------------------------------
const CASCADE_BALANCE_FILE = path.join(DATA_DIR, '.cascade_balance.json');

function normalizePingTargets(value) {
    const raw = Array.isArray(value) ? value.join('\n') : String(value || '');
    const list = raw.split(/[\s,;]+/)
        .map(s => s.trim())
        .filter(Boolean)
        .map(s => {
            // Принимаем и ссылки: https://web.telegram.org/path -> web.telegram.org
            let t = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
            t = t.split('/')[0].split('?')[0].split('#')[0];
            if (/^\[[^\]]+\](?::\d+)?$/.test(t)) t = t.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1');
            else if (/^[^:]+:\d+$/.test(t)) t = t.replace(/:\d+$/, '');
            return t.replace(/\.+$/, '');
        })
        .filter(s => s && /^[A-Za-z0-9._:-]{1,253}$/.test(s));
    return [...new Set(list)].slice(0, 10);
}

function cascadeBalanceRead() {
    const j = readJson(CASCADE_BALANCE_FILE, {});
    const targets = normalizePingTargets(j && j.pingTargets);
    return {
        mode: j && j.mode === 'balance' ? 'balance' : 'classic',
        assignments: j && j.assignments && typeof j.assignments === 'object' ? j.assignments : {},
        manual: j && j.manual && typeof j.manual === 'object' ? j.manual : {},
        capacities: j && j.capacities && typeof j.capacities === 'object' ? j.capacities : {},
        capacityAt: j && j.capacityAt && typeof j.capacityAt === 'object' ? j.capacityAt : {},
        agents: j && j.agents && typeof j.agents === 'object' ? j.agents : {},
        method: j && j.method === 'bandwidth' ? 'bandwidth' : 'clients',
        intervalHours: Math.max(1, Math.min(168, Number(j && j.intervalHours) || 24)),
        checkSec: Math.max(10, Math.min(600, Number(j && j.checkSec) || 30)),
        pingTargets: targets.length ? targets : ['1.1.1.1', '8.8.8.8'],
        capacityCheckedAt: Number(j && j.capacityCheckedAt) || 0,
        moves: j && j.moves && typeof j.moves === 'object' ? j.moves : {},
        lastRebalance: j && j.lastRebalance ? String(j.lastRebalance) : '',
        lastDailyRebalance: j && j.lastDailyRebalance ? String(j.lastDailyRebalance) : '',
        updatedAt: (j && j.updatedAt) || 0
    };
}

function cascadeBalanceWrite(value) {
    const prev = cascadeBalanceRead();
    const targets = normalizePingTargets(value && value.pingTargets !== undefined ? value.pingTargets : prev.pingTargets);
    const data = {
        mode: value && value.mode === 'balance' ? 'balance' : 'classic',
        assignments: value && value.assignments && typeof value.assignments === 'object' ? value.assignments : {},
        manual: value && value.manual && typeof value.manual === 'object' ? value.manual : {},
        capacities: value && value.capacities && typeof value.capacities === 'object' ? value.capacities : (prev.capacities || {}),
        capacityAt: value && value.capacityAt && typeof value.capacityAt === 'object' ? value.capacityAt : (prev.capacityAt || {}),
        agents: value && value.agents && typeof value.agents === 'object' ? value.agents : (prev.agents || {}),
        method: value && value.method === 'bandwidth' ? 'bandwidth' : (value && value.method === 'clients' ? 'clients' : (prev.method || 'clients')),
        intervalHours: Math.max(1, Math.min(168, Number(value && value.intervalHours !== undefined ? value.intervalHours : prev.intervalHours) || 24)),
        checkSec: Math.max(10, Math.min(600, Number(value && value.checkSec !== undefined ? value.checkSec : prev.checkSec) || 30)),
        pingTargets: targets.length ? targets : (prev.pingTargets || ['1.1.1.1', '8.8.8.8']),
        capacityCheckedAt: value && value.capacityCheckedAt !== undefined ? Number(value.capacityCheckedAt) || 0 : (prev.capacityCheckedAt || 0),
        moves: value && value.moves && typeof value.moves === 'object' ? value.moves : (prev.moves || {}),
        lastRebalance: value && value.lastRebalance !== undefined ? String(value.lastRebalance || '') : (prev.lastRebalance || ''),
        lastDailyRebalance: value && value.lastDailyRebalance !== undefined ? String(value.lastDailyRebalance || '') : (prev.lastDailyRebalance || ''),
        updatedAt: Date.now()
    };
    writeJson(CASCADE_BALANCE_FILE, data, 0o600);
    return data;
}

function cascadeBalanceEnabled() {
    return cascadeBalanceRead().mode === 'balance';
}

function cascadeExitMark(index) {
    return '0x' + (0x2001 + Number(index || 0)).toString(16);
}

function cascadeExitTable(index) {
    return 2001 + Number(index || 0);
}

function cascadeExitList() {
    const conf = existingCascadeConf();
    const backups = cascadeBackupsRead();
    const list = [];
    if (conf) {
        list.push({
            id: 'primary',
            name: 'EU-1',
            iface: 'awg1',
            index: 0,
            endpoint: cascadeEndpointFromText(readTextSafe(conf)),
            backup: null
        });
    }
    backups.forEach((b, i) => {
        list.push({
            id: b.id,
            name: 'EU-' + (i + 2),
            iface: 'awg' + (i + 2),
            index: i + 1,
            endpoint: b.endpoint,
            backup: b
        });
    });
    return list;
}

const cascadeExitProbeCache = new Map();

// Активная проверка выхода: пакет/запрос уходит именно через туннель awgN.
// Пассивного рукопожатия мало: провайдер может пропускать служебный трафик,
// но блокировать пользовательский. Проверка идёт в фоне, чтобы не блокировать
// обработку запросов панели; результат кэшируется.
function execFileResult(cmd, args, timeout) {
    return new Promise(resolve => {
        execFile(cmd, args, { encoding: 'utf8', timeout }, (error, stdout) => {
            resolve({ ok: !error, out: String(stdout || '') });
        });
    });
}

async function pingViaIface(iface, target) {
    const r = await execFileResult('ping', ['-c', '1', '-W', '3', '-I', iface, target], 8000);
    return /\b1 (?:packets )?received\b/i.test(r.out);
}

function cascadeExitProbe(iface) {
    const now = Date.now();
    let st = cascadeExitProbeCache.get(iface);
    if (!st) {
        // Первый замер ещё не сделан — не считаем выход упавшим.
        st = { at: 0, ok: true, fails: 0, busy: false };
        cascadeExitProbeCache.set(iface, st);
    }
    const state = cascadeBalanceRead();
    const checkMs = Math.max(10, Math.min(600, Number(state.checkSec) || 30)) * 1000;
    const targets = Array.isArray(state.pingTargets) && state.pingTargets.length
        ? state.pingTargets
        : ['1.1.1.1', '8.8.8.8'];
    if (!st.busy && now - st.at >= checkMs) {
        st.busy = true;
        (async () => {
            let ok = false;
            for (const target of targets) {
                if (await pingViaIface(iface, target)) { ok = true; break; }
            }
            if (!ok) {
                const host = targets[0];
                const r = await execFileResult('curl', [
                    '-s', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '6',
                    '--interface', iface, 'http://' + host + '/'
                ], 10000);
                ok = /^[23]\d\d$/.test(r.out.trim());
            }
            const cur = cascadeExitProbeCache.get(iface) || st;
            cur.at = Date.now();
            cur.fails = ok ? 0 : (Number(cur.fails) || 0) + 1;
            // Два провала подряд — выход считается заблокированным.
            cur.ok = cur.fails < 2;
            cur.busy = false;
            cascadeExitProbeCache.set(iface, cur);
        })().catch(() => {
            const cur = cascadeExitProbeCache.get(iface) || st;
            cur.at = Date.now();
            cur.fails = (Number(cur.fails) || 0) + 1;
            cur.ok = cur.fails < 2;
            cur.busy = false;
            cascadeExitProbeCache.set(iface, cur);
        });
    }
    return st;
}

function cascadeExitHealth(iface) {
    if (TEST_MODE || NO_SYSTEM()) return { active: false, healthy: false, handshakeAgo: null, traffic: 0, probeOk: false };
    let active = false;
    try { active = isActive('awg-quick@' + iface) === 'active'; } catch (e) { /* ignore */ }
    let handshakeAgo = null;
    try {
        const hs = shTry('sudo', ['awg', 'show', iface, 'latest-handshakes']).trim();
        let latest = 0;
        for (const line of hs.split('\n')) {
            const ts = parseInt((line.split('\t')[1] || '0'), 10) || 0;
            if (ts > latest) latest = ts;
        }
        if (latest > 0) handshakeAgo = Math.floor(Date.now() / 1000) - latest;
    } catch (e) { /* ignore */ }
    let traffic = 0;
    try {
        const tr = shTry('sudo', ['awg', 'show', iface, 'transfer']).trim();
        for (const line of tr.split('\n')) {
            const parts = line.split('\t');
            traffic += (parseInt(parts[1], 10) || 0) + (parseInt(parts[2], 10) || 0);
        }
    } catch (e) { /* ignore */ }
    const handshakeOk = active && handshakeAgo !== null && handshakeAgo < 180;
    const probe = active ? cascadeExitProbe(iface) : { ok: false, at: 0 };
    return {
        active,
        // Выход жив, только если туннель поднят, рукопожатие свежее и через
        // него реально проходит трафик наружу.
        healthy: handshakeOk && probe.ok !== false,
        handshakeAgo,
        traffic,
        probeOk: probe.ok !== false,
        probeAt: probe.at || 0
    };
}

let cascadeExitCache = { at: 0, exits: [] };
function cascadeExitSnapshot(force) {
    if (!force && Date.now() - cascadeExitCache.at < 5000) return cascadeExitCache.exits;
    const exits = cascadeExitList().map(e => ({ ...e, ...cascadeExitHealth(e.iface) }));
    cascadeExitCache = { at: Date.now(), exits };
    return exits;
}

// --- DNS через EU: адреса upstream и проверка пути -------------------------
const DNS_ROUTES_SCRIPT = '/root/awg/dns-routes.sh';
const DNS_ROUTES_SERVICE = '/etc/systemd/system/servpanel-dns-routes.service';
const DNS_ROUTES_TIMER = '/etc/systemd/system/servpanel-dns-routes.timer';
let lastDnsCascadeCheck = null;

function dnsConfAddress(iface) {
    const name = String(iface || '');
    const conf = path.join(AWG_CONF_DIR, name + '.conf');
    const text = readTextSafe(conf);
    if (!text) return '';
    const m = text.match(/^\s*Address\s*=\s*([0-9.]+)\//m);
    return m ? m[1] : '';
}

// Адрес EU внутри туннеля. Для основного выхода это служебный 10.9.9.1,
// для резервных — первый адрес подсети (172.16.61.5 -> 172.16.61.1).
function dnsPeerAddress(iface, local) {
    if (iface === 'awg1') return '10.9.9.1';
    if (!local) return '';
    const parts = String(local).split('.');
    if (parts.length !== 4) return '';
    return parts.slice(0, 3).join('.') + '.1';
}

function dnsRouteDev(ip) {
    try {
        const out = String(shTry('ip', ['route', 'get', ip]) || '');
        const m = out.match(/\bdev\s+(\S+)/);
        return m ? m[1] : '';
    } catch (e) { return ''; }
}

function dnsResolveVia(ip) {
    return new Promise((resolve, reject) => {
        const resolver = new dns.promises.Resolver({ timeout: 3000, tries: 1 });
        resolver.setServers([ip]);
        const timer = setTimeout(() => reject(new Error('таймаут DNS')), 4000);
        resolver.resolve4('example.com').then(
            a => { clearTimeout(timer); resolve(a); },
            e => { clearTimeout(timer); reject(e); }
        );
    });
}

function adguardConfigInfo() {
    const text = readTextSafe('/opt/AdGuardHome/AdGuardHome.yaml');
    if (!text) return null;
    const out = { dnsPort: 0, bindHosts: [], upstreams: [] };
    let inDns = false, inBind = false, inUpstream = false;
    for (const line of text.split('\n')) {
        if (/^dns:\s*$/.test(line)) { inDns = true; inBind = false; inUpstream = false; continue; }
        if (/^\S/.test(line) && !/^dns:/.test(line)) { inDns = false; }
        if (!inDns) continue;
        let m;
        if ((m = line.match(/^\s+port:\s*(\d+)/))) { out.dnsPort = Number(m[1]); continue; }
        if (/^\s+bind_hosts:\s*$/.test(line)) { inBind = true; inUpstream = false; continue; }
        if (/^\s+upstream_dns:\s*$/.test(line)) { inUpstream = true; inBind = false; continue; }
        if (inBind) {
            if ((m = line.match(/^\s+-\s*(\S+)/))) { out.bindHosts.push(m[1]); continue; }
            if (/^\s{0,2}\S/.test(line)) inBind = false;
        }
        if (inUpstream) {
            if ((m = line.match(/^\s+-\s*(\S+)/))) { out.upstreams.push(m[1]); continue; }
            if (/^\s{0,2}\S/.test(line)) inUpstream = false;
        }
    }
    return out;
}

function dnsCascadeInfo() {
    if (cascadeRole() === 'eu') {
        const own = dnsConfAddress('awg0');
        const text = readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf'));
        const peer = (String(text).match(/^\s*AllowedIPs\s*=\s*([0-9.]+)\//m) || [])[1] || '';
        const ss = String(shTry('ss', ['-lunpH']) || '') + '\n' + String(shTry('ss', ['-ltnpH']) || '');
        const lines = ss.split('\n').filter(l => /AdGuardHome/.test(l) && /:53\b/.test(l));
        const listen = [...new Set(lines.map(l => {
            const m = l.match(/(\S+):53\b/);
            return m ? m[1] + ':53' : '';
        }).filter(Boolean))];
        const adguard = isActive('AdGuardHome') === 'active';
        const cfg = adguardConfigInfo();
        const dnsPort = cfg ? cfg.dnsPort : 0;
        const bindHosts = cfg ? cfg.bindHosts : [];
        const upstreamActual = own && dnsPort ? own + ':' + dnsPort : '';
        const upstreamRecommended = own ? own + ':53' : '';
        let warning = '';
        if (!adguard) warning = 'AdGuard Home не установлен или не запущен';
        else if (!dnsPort) warning = 'Не удалось прочитать dns.port из AdGuardHome.yaml';
        else if (dnsPort !== 53) {
            warning = `AdGuard слушает plain DNS на порту ${dnsPort}. Для upstream из RU по 53 измените dns.port на 53 и bind_hosts на 127.0.0.1 и ${own || 'туннельный адрес'}, затем перезапустите AdGuardHome.`;
        } else if (bindHosts.includes('0.0.0.0')) {
            warning = 'AdGuard слушает 0.0.0.0:53. Чтобы не конфликтовать с systemd-resolved, укажите bind_hosts: 127.0.0.1 и ' + (own || 'туннельный адрес') + '.';
        } else if (!lines.length) {
            warning = 'AdGuard не слушает 53 на туннельном адресе — проверьте bind_hosts и перезапустите службу.';
        }
        return {
            role: 'eu',
            tunnelIp: own,
            peer,
            upstream: upstreamRecommended,
            upstreamActual,
            dnsPort,
            bindHosts,
            adguard,
            plain53: dnsPort === 53 && lines.length > 0,
            listen,
            ufwHint: peer && own
                ? `ufw allow in on awg0 from ${peer} to any port 53 proto udp`
                : '',
            dohUpstreams: (cfg && cfg.upstreams.filter(u => /^https:\/\//i.test(u))).length
                ? cfg.upstreams.filter(u => /^https:\/\//i.test(u))
                : ['https://dns.google/dns-query', 'https://cloudflare-dns.com/dns-query'],
            fixAvailable: fs.existsSync('/opt/AdGuardHome/AdGuardHome'),
            fixNeeded: dnsPort !== 53 || !bindHosts.includes(own) || !bindHosts.includes('127.0.0.1'),
            rollbackAvailable: !!adguardFixState(),
            warning
        };
    }
    const check = (lastDnsCascadeCheck && lastDnsCascadeCheck.exits) || {};
    const exits = cascadeExitList().map(e => {
        const local = dnsConfAddress(e.iface);
        const tunnelIp = local ? dnsPeerAddress(e.iface, local) : '';
        const active = isActive('awg-quick@' + e.iface) === 'active';
        const routeDev = tunnelIp ? dnsRouteDev(tunnelIp) : '';
        const c = check[e.id] || {};
        return {
            id: e.id,
            name: e.name,
            iface: e.iface,
            local,
            tunnelIp,
            upstream: tunnelIp ? tunnelIp + ':53' : '',
            active,
            routeDev,
            routeOk: !!tunnelIp && routeDev === e.iface,
            reachable: c.reachable,
            dnsOk: c.dnsOk,
            error: c.error || ''
        };
    }).filter(e => e.tunnelIp);
    return {
        role: 'ru',
        exits,
        upstreams: exits.map(e => e.upstream).filter(Boolean),
        routesActive: isActive('servpanel-dns-routes.timer') === 'active',
        checkedAt: (lastDnsCascadeCheck && lastDnsCascadeCheck.at) || 0
    };
}

function dnsApplyRoutes(exits) {
    const lines = (Array.isArray(exits) ? exits : [])
        .filter(e => e && e.tunnelIp && e.local && e.iface)
        .map(e => `ip route replace ${e.tunnelIp}/32 dev ${e.iface} src ${e.local} 2>/dev/null || true`);
    if (!lines.length) throw new Error('Нет туннельных адресов для маршрутов');
    writeRootFile(DNS_ROUTES_SCRIPT, '#!/bin/bash\n' + lines.join('\n') + '\n', '0755');
    writeRootFile(DNS_ROUTES_SERVICE, [
        '[Unit]',
        'Description=Servpanel DNS tunnel routes',
        'After=network-online.target',
        'Wants=network-online.target',
        '',
        '[Service]',
        'Type=oneshot',
        'ExecStart=' + DNS_ROUTES_SCRIPT,
        'RemainAfterExit=yes',
        '',
        '[Install]',
        'WantedBy=multi-user.target',
        ''
    ].join('\n'), '0644');
    writeRootFile(DNS_ROUTES_TIMER, [
        '[Unit]',
        'Description=Keep DNS tunnel routes up to date',
        '',
        '[Timer]',
        'OnBootSec=30s',
        'OnUnitActiveSec=60s',
        '',
        '[Install]',
        'WantedBy=timers.target',
        ''
    ].join('\n'), '0644');
    try { sh('sudo', ['systemctl', 'daemon-reload']); } catch (e) { /* ignore */ }
    try { sh('sudo', ['systemctl', 'enable', '--now', 'servpanel-dns-routes.timer']); } catch (e) { /* ignore */ }
    try { sh('sudo', [DNS_ROUTES_SCRIPT]); } catch (e) { /* ignore */ }
    try { sh('sudo', ['systemctl', 'restart', 'servpanel-dns-routes.service']); } catch (e) { /* ignore */ }
    return lines.length;
}

const ADGUARD_YAML = '/opt/AdGuardHome/AdGuardHome.yaml';
const ADGUARD53_DIR = '/root/awg/adguard53-backup';
const ADGUARD53_STATE = path.join(ADGUARD53_DIR, 'state.json');

function adguardFixState() {
    try { return JSON.parse(fs.readFileSync(ADGUARD53_STATE, 'utf8')); } catch (e) { return null; }
}

function adguardEditDns53(text, bindHosts) {
    const lines = String(text).split('\n');
    const start = lines.findIndex(l => /^dns:\s*$/.test(l));
    if (start < 0) throw new Error('В AdGuardHome.yaml нет блока dns:');
    let end = lines.length;
    for (let i = start + 1; i < lines.length; i++) {
        if (/^\S/.test(lines[i]) && !/^\s*#/.test(lines[i])) { end = i; break; }
    }
    const block = lines.slice(start + 1, end);
    let portIdx = block.findIndex(l => /^\s{2}port:\s*\d+/.test(l));
    if (portIdx < 0) block.unshift('  port: 53');
    else block[portIdx] = '  port: 53';
    let bindIdx = block.findIndex(l => /^\s{2}bind_hosts:\s*$/.test(l));
    const newBind = ['  bind_hosts:'].concat(bindHosts.map(h => '    - ' + h));
    if (bindIdx < 0) {
        const pi = block.findIndex(l => /^\s{2}port:\s*53/.test(l));
        block.splice(pi + 1, 0, ...newBind);
    } else {
        let j = bindIdx + 1;
        while (j < block.length && /^\s{4}-\s*/.test(block[j])) j++;
        block.splice(bindIdx, j - bindIdx, ...newBind);
    }
    return lines.slice(0, start + 1).concat(block, lines.slice(end)).join('\n');
}

// Xray должен резолвить домены своим DNS, иначе при AdGuard в роли
// системного резолвера получается петля: AdGuard переписывает AI-домен на
// IP этого же сервера, и Xray соединяется сам с собой.
function xrayDnsPatch() {
    const text = readTextSafe(XRAY_CONFIG);
    if (!text) return null;
    let cfg;
    try { cfg = JSON.parse(text); } catch (e) { return null; }
    if (cfg.dns && Array.isArray(cfg.dns.servers) && cfg.dns.servers.length) return { changed: false };
    cfg.dns = { servers: ['1.1.1.1', '8.8.8.8'], queryStrategy: 'UseIPv4' };
    return { changed: true, content: JSON.stringify(cfg, null, 2) + '\n' };
}

// WARP-выход должен резолвить домен сам и отдавать WARP уже IP.
// Если отдать hostname (socks "AsIs"), WARP резолвит его через свой DNS и
// для части Google-доменов возвращает адрес, с которым TLS не проходит.
// Поэтому warp = freedom (свой DNS) + dialerProxy на локальный SOCKS WARP.
function xrayWarpOutboundPatch() {
    const text = readTextSafe(XRAY_CONFIG);
    if (!text) return null;
    let cfg;
    try { cfg = JSON.parse(text); } catch (e) { return null; }
    const outs = Array.isArray(cfg.outbounds) ? cfg.outbounds : [];
    const idx = outs.findIndex(o => o && o.tag === 'warp');
    if (idx < 0) return { changed: false };
    if (outs[idx].protocol === 'freedom') return { changed: false };
    const socks = outs[idx];
    const port = socks && socks.settings && Array.isArray(socks.settings.servers) && socks.settings.servers[0]
        ? socks.settings.servers[0].port : 40000;
    const rawTag = 'warp-raw';
    outs.splice(idx, 1,
        { tag: rawTag, protocol: 'socks', settings: { servers: [{ address: '127.0.0.1', port }] } },
        { tag: 'warp', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' }, streamSettings: { sockopt: { dialerProxy: rawTag } } }
    );
    cfg.outbounds = outs;
    return { changed: true, content: JSON.stringify(cfg, null, 2) + '\n' };
}

function setResolvedDns(text, dns) {
    const lines = String(text || '').split('\n');
    let sec = lines.findIndex(l => /^\[Resolve\]\s*$/.test(l));
    if (sec < 0) {
        lines.push('', '[Resolve]', 'DNS=' + dns);
        return lines.join('\n');
    }
    let end = lines.length;
    for (let i = sec + 1; i < lines.length; i++) {
        if (/^\[/.test(lines[i])) { end = i; break; }
    }
    let dnsIdx = -1;
    for (let i = sec + 1; i < end; i++) {
        if (/^\s*#?\s*DNS\s*=/.test(lines[i])) { dnsIdx = i; break; }
    }
    if (dnsIdx >= 0) lines[dnsIdx] = 'DNS=' + dns;
    else lines.splice(sec + 1, 0, 'DNS=' + dns);
    // В resolved.conf не должно быть второго DNS=: он перекрывает первый и
    // уводит системный резолвер мимо AdGuard. Лишние строки комментируем.
    for (let i = sec + 1; i < lines.length; i++) {
        if (/^\[/.test(lines[i])) break;
        if (i !== dnsIdx && /^\s*DNS\s*=/.test(lines[i])) {
            lines[i] = '# ' + lines[i].trim() + '  # отключено панелью (дубль DNS)';
        }
    }
    // Запасные резолверы: если AdGuard не поднялся (например, не встал туннель),
    // система не должна оставаться без DNS вовсе.
    if (!lines.some(l => /^\s*FallbackDNS\s*=/.test(l))) {
        const at = lines.findIndex((l, i) => i > sec && /^\s*#?\s*DNS\s*=/.test(l));
        lines.splice(at >= 0 ? at + 1 : sec + 2, 0, 'FallbackDNS=1.1.1.1 8.8.8.8');
    }
    return lines.join('\n');
}

function adguardApply53() {
    const yaml = readTextSafe(ADGUARD_YAML);
    if (!yaml) throw new Error('AdGuardHome.yaml не найден');
    if (!fs.existsSync('/opt/AdGuardHome/AdGuardHome')) throw new Error('AdGuard Home не установлен');
    const own = dnsConfAddress('awg0');
    if (!own) throw new Error('Не найден туннельный адрес awg0');
    // Порт 53 может быть занят только systemd-resolved на loopback или самим AdGuard.
    const ss = String(shTry('ss', ['-lunpH']) || '') + '\n' + String(shTry('ss', ['-ltnpH']) || '');
    const busy = ss.split('\n').filter(l => /:53\b/.test(l) && !/systemd-resolve/.test(l) && !/AdGuardHome/.test(l));
    if (busy.length) throw new Error('Порт 53 уже занят: ' + busy[0].trim());

    const cfg = adguardConfigInfo() || {};
    const oldPort = Number(cfg.dnsPort) || 0;
    const oldBind = Array.isArray(cfg.bindHosts) ? cfg.bindHosts : [];
    const bindHosts = ['127.0.0.1', own];

    // Резервные копии.
    fs.mkdirSync(ADGUARD53_DIR, { recursive: true, mode: 0o700 });
    fs.copyFileSync(ADGUARD_YAML, path.join(ADGUARD53_DIR, 'AdGuardHome.yaml'));
    let resolv = { content: '', symlink: '' };
    try {
        const st = fs.lstatSync('/etc/resolv.conf');
        if (st.isSymbolicLink()) resolv.symlink = fs.readlinkSync('/etc/resolv.conf');
        else resolv.content = fs.readFileSync('/etc/resolv.conf', 'utf8');
    } catch (e) { /* ignore */ }
    const resolvedPath = '/etc/systemd/resolved.conf';
    const resolvedActive = isActive('systemd-resolved') === 'active';
    let resolvedContent = '';
    try { resolvedContent = fs.readFileSync(resolvedPath, 'utf8'); } catch (e) { resolvedContent = ''; }
    const state = {
        at: Date.now(),
        oldPort,
        oldBind,
        bindHosts,
        own,
        resolv,
        resolved: { active: resolvedActive, content: resolvedContent }
    };
    const xrayPatch = xrayDnsPatch();
    if (xrayPatch && xrayPatch.changed) {
        try { fs.copyFileSync(XRAY_CONFIG, path.join(ADGUARD53_DIR, 'xray-config.json')); } catch (e) { /* ignore */ }
    }
    state.xray = xrayPatch ? { changed: !!xrayPatch.changed, existed: fs.existsSync(XRAY_CONFIG) } : null;

    // AdGuard биндится на адрес туннеля. Если интерфейс не поднят (частая
    // ситуация после перезагрузки), AdGuard не стартует, а система остаётся
    // без DNS. Поднимаем/включаем туннель и ставим AdGuard после него.
    const dropInDir = '/etc/systemd/system/AdGuardHome.service.d';
    const dropInFile = path.join(dropInDir, 'servpanel-tunnel.conf');
    state.dropIn = { created: false, file: dropInFile };
    try {
        sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@awg0'], { timeout: 60000 });
    } catch (e) { /* интерфейс мог быть поднят иначе */ }
    try {
        sh('sudo', ['mkdir', '-p', dropInDir]);
        writeRootFile(dropInFile,
            '[Unit]\nAfter=network-online.target awg-quick@awg0.service\nWants=awg-quick@awg0.service\n', '0644');
        sh('sudo', ['systemctl', 'daemon-reload']);
        state.dropIn.created = true;
    } catch (e) { /* ignore */ }

    fs.writeFileSync(ADGUARD53_STATE, JSON.stringify(state, null, 2), { mode: 0o600 });

    try {
        sh('sudo', ['systemctl', 'stop', 'AdGuardHome']);
        sh('sleep', ['1']);
        writeRootFile(ADGUARD_YAML, adguardEditDns53(yaml, bindHosts), '0600');
        try { fs.unlinkSync('/etc/resolv.conf'); } catch (e) { /* ignore */ }
        writeRootFile('/etc/resolv.conf', 'nameserver 127.0.0.1\noptions edns0\n', '0644');
        if (resolvedActive) {
            writeRootFile(resolvedPath, setResolvedDns(resolvedContent, '127.0.0.1'), '0644');
            sh('sudo', ['systemctl', 'restart', 'systemd-resolved']);
            sh('sleep', ['1']);
        }
        if (xrayPatch && xrayPatch.changed) {
            writeRootFile(XRAY_CONFIG, xrayPatch.content, '0640');
            try { sh('sudo', ['chown', 'root:xray', XRAY_CONFIG]); } catch (e) { /* ignore */ }
            sh('sudo', ['systemctl', 'restart', 'xray']);
            sh('sleep', ['1']);
        }
        sh('sudo', ['systemctl', 'start', 'AdGuardHome']);
        let on53 = false;
        for (let i = 0; i < 15; i++) {
            sh('sleep', ['1']);
            const ss2 = String(shTry('ss', ['-lunpH']) || '') + '\n' + String(shTry('ss', ['-ltnpH']) || '');
            on53 = ss2.split('\n').some(l => /AdGuardHome/.test(l) && /:53\b/.test(l));
            if (on53) break;
        }
        if (isActive('AdGuardHome') !== 'active' || !on53) {
            throw new Error('AdGuardHome не поднялся на порту 53');
        }
        return { success: true, port: 53, bindHosts, resolver: '127.0.0.1' };
    } catch (e) {
        try { adguardRollback53(); } catch (e2) { /* ignore */ }
        throw e;
    }
}

function adguardRollback53() {
    const state = adguardFixState();
    if (!state) throw new Error('Нет сохранённых изменений для отката');
    const backupYaml = path.join(ADGUARD53_DIR, 'AdGuardHome.yaml');
    if (!fs.existsSync(backupYaml)) throw new Error('Резервная копия AdGuardHome.yaml не найдена');
    try { sh('sudo', ['systemctl', 'stop', 'AdGuardHome']); } catch (e) { /* ignore */ }
    sh('sleep', ['1']);
    fs.copyFileSync(backupYaml, ADGUARD_YAML);
    try { fs.chmodSync(ADGUARD_YAML, 0o600); } catch (e) { /* ignore */ }
    try { fs.unlinkSync('/etc/resolv.conf'); } catch (e) { /* ignore */ }
    if (state.resolv && state.resolv.symlink) {
        try { fs.symlinkSync(state.resolv.symlink, '/etc/resolv.conf'); } catch (e) { /* ignore */ }
    } else {
        writeRootFile('/etc/resolv.conf', (state.resolv && state.resolv.content) || 'nameserver 1.1.1.1\n', '0644');
    }
    if (state.resolved && state.resolved.content !== undefined) {
        try { writeRootFile('/etc/systemd/resolved.conf', state.resolved.content, '0644'); } catch (e) { /* ignore */ }
        if (state.resolved.active) {
            try { sh('sudo', ['systemctl', 'restart', 'systemd-resolved']); } catch (e) { /* ignore */ }
            sh('sleep', ['1']);
        }
    }
    if (state.xray && state.xray.changed) {
        const xb = path.join(ADGUARD53_DIR, 'xray-config.json');
        if (fs.existsSync(xb)) {
            try {
                fs.copyFileSync(xb, XRAY_CONFIG);
                fs.chmodSync(XRAY_CONFIG, 0o640);
                sh('sudo', ['chown', 'root:xray', XRAY_CONFIG]);
                sh('sudo', ['systemctl', 'restart', 'xray']);
                sh('sleep', ['1']);
            } catch (e) { /* ignore */ }
        }
    }
    try { sh('sudo', ['systemctl', 'start', 'AdGuardHome']); } catch (e) { /* ignore */ }
    sh('sleep', ['1']);
    if (state.dropIn && state.dropIn.created && state.dropIn.file) {
        try {
            fs.unlinkSync(state.dropIn.file);
            sh('sudo', ['systemctl', 'daemon-reload']);
        } catch (e) { /* ignore */ }
    }
    try { fs.rmSync(ADGUARD53_DIR, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    return { success: true, restoredPort: state.oldPort || 0, restoredBind: state.oldBind || [] };
}

function cascadeClientIps() {
    if (TEST_MODE || NO_SYSTEM()) return [];
    try {
        const source = Array.isArray(lastClientsSnapshot) && lastClientsSnapshot.length
            ? lastClientsSnapshot
            : JSON.parse(sh('sudo', ['bash', MANAGE, 'list', '--json'], { maxBuffer: 16 * 1024 * 1024 }));
        return [...new Set((Array.isArray(source) ? source : []).map(c => String(c.ip || '')).filter(ip => IPV4_RE.test(ip)))];
    } catch (e) { return []; }
}

// Средняя нагрузка клиента по истории трафика (байт/с, сумма rx+tx), ключ — IP.
// Нужна суточной перетасовке: клиенты раскладываются по выходам с учётом
// своей средней нагрузки и ёмкости канала, а не «по головам».
function clientAvgLoads(windowSec) {
    const cutoff = Date.now() - Math.max(300, Number(windowSec) || 86400) * 1000;
    const byName = {};
    for (const [name, h] of Object.entries(historyData || {})) {
        if (!h || name === 'global') continue;
        let pts = (h.short || []).filter(p => p && p.t >= cutoff);
        if (!pts.length) pts = (h.long || []).filter(p => p && p.t >= cutoff);
        if (!pts.length) continue;
        let sum = 0;
        for (const p of pts) sum += (Number(p.rx) || 0) + (Number(p.tx) || 0);
        byName[name] = sum / pts.length;
    }
    const out = {};
    for (const c of (Array.isArray(lastClientsSnapshot) ? lastClientsSnapshot : [])) {
        const name = String((c && c.name) || '');
        const ip = String((c && c.ip) || '');
        if (!IPV4_RE.test(ip)) continue;
        const v = byName[name];
        if (v > 0) out[ip] = v;
    }
    return out;
}

// Распределение: сохраняем выбор пользователя, пока выход жив; новых и
// клиентов упавшего выхода отправляем на наименее загруженный выход.
// В режиме «по ширине канала» клиенты делятся пропорционально capacity,
// а выходы без данных о ширине не используются (туда не переносим).
function cascadeBalancePlanOpts(state) {
    return {
        method: state && state.method === 'bandwidth' ? 'bandwidth' : 'clients',
        capacities: (state && state.capacities) || {}
    };
}

function cascadeBalanceAssignments(exits, ips, current, manual, opts) {
    const o = opts || {};
    const capacityOf = e => Math.max(0, Number((o.capacities || {})[e.id]) || 0);
    const loadOf = ip => Math.max(0, Number((o.loads || {})[ip]) || 0);
    const pool = (exits || []).filter(e => e.healthy);
    const use = pool.length ? pool : (exits || []);
    const weighted = o.method === 'bandwidth' ? use.filter(e => capacityOf(e) > 0) : [];
    const target = weighted.length ? weighted : use;
    const counts = {};
    use.forEach(e => { counts[e.id] = 0; });
    const assignments = {};
    const manualMap = manual && typeof manual === 'object' ? manual : {};
    const sorted = [...new Set((ips || []).filter(Boolean))].sort();
    // 1. Ручные привязки неприкосновенны.
    for (const ip of sorted) {
        const chosen = manualMap[ip];
        if (chosen && use.some(e => e.id === chosen)) {
            assignments[ip] = chosen;
            counts[chosen] = (counts[chosen] || 0) + 1;
        }
    }
    // 2. Между перетасовками сохраняем текущее распределение: тик раз в 15 с
    //    больше не тасует всех, он только добирает новых и уводит с упавших.
    if (o.keepExisting) {
        for (const ip of sorted) {
            if (assignments[ip]) continue;
            const cur = current && current[ip];
            if (cur && use.some(e => e.id === cur)) {
                assignments[ip] = cur;
                counts[cur] = (counts[cur] || 0) + 1;
            }
        }
    }
    // 3. Остальные: по средней нагрузке клиента (если есть) или по числу
    //    клиентов — в обоих случаях пропорционально ёмкости выхода.
    const loads = {};
    for (const ip of sorted) {
        if (assignments[ip]) loads[assignments[ip]] = (loads[assignments[ip]] || 0) + loadOf(ip);
    }
    const rest = sorted.filter(ip => !assignments[ip]);
    if (o.loads && Object.keys(o.loads).length && weighted.length) {
        rest.sort((a, b) => loadOf(b) - loadOf(a) || String(a).localeCompare(String(b)));
        for (const ip of rest) {
            const add = loadOf(ip);
            const next = target.slice().sort((a, b) =>
                ((loads[a.id] || 0) + add) / capacityOf(a) - ((loads[b.id] || 0) + add) / capacityOf(b)
            )[0];
            assignments[ip] = next.id;
            counts[next.id] = (counts[next.id] || 0) + 1;
            loads[next.id] = (loads[next.id] || 0) + add;
        }
    } else {
        for (const ip of rest) {
            const next = weighted.length
                ? target.slice().sort((a, b) =>
                    ((counts[a.id] + 1) / capacityOf(a)) - ((counts[b.id] + 1) / capacityOf(b))
                )[0]
                : target.slice().sort((a, b) =>
                    (counts[a.id] - counts[b.id]) || String(a.name).localeCompare(String(b.name))
                )[0];
            assignments[ip] = next.id;
            counts[next.id] = (counts[next.id] || 0) + 1;
        }
    }
    return { assignments, counts, manual: manualMap };
}

function cascadeBalanceStatus(force) {
    const state = cascadeBalanceRead();
    const exits = cascadeExitSnapshot(force);
    const ips = cascadeClientIps();
    const plan = cascadeBalanceAssignments(exits, ips, state.assignments, state.manual, { ...cascadeBalancePlanOpts(state), keepExisting: true });
    return {
        mode: state.mode,
        enabled: state.mode === 'balance',
        exits: exits.map(e => ({
            id: e.id,
            name: e.name,
            iface: e.iface,
            endpoint: e.endpoint,
            mark: cascadeExitMark(e.index),
            table: cascadeExitTable(e.index),
            active: !!e.active,
            healthy: !!e.healthy,
            handshakeAgo: e.handshakeAgo,
            probeOk: !!e.probeOk,
            probeAt: e.probeAt || 0,
            traffic: subtractTrafficBase(e.traffic || 0, ifaceTrafficBase(e.iface)),
            clients: plan.counts[e.id] || 0,
            capacity: Number(state.capacities[e.id]) || 0,
            capacityAt: Number(state.capacityAt[e.id]) || 0,
            agent: !!(state.agents && state.agents[e.id]),
            agentUrl: (state.agents && state.agents[e.id] && state.agents[e.id].url) || '',
            mtu: ifaceMtuOf(e.iface)
        })),
        assignments: plan.assignments,
        manual: plan.manual,
        method: state.method || 'clients',
        intervalHours: state.intervalHours || 24,
        checkSec: state.checkSec || 30,
        pingTargets: state.pingTargets || ['1.1.1.1', '8.8.8.8'],
        capacityVia: 'tunnel',
        dailyAt: '00:00 MSK',
        lastDailyRebalance: state.lastDailyRebalance || '',
        updatedAt: state.updatedAt
    };
}

// ---------------------------------------------------------------------------
// iperf3-агент: ограниченный API для замера канала между панелями.
// ---------------------------------------------------------------------------
const IPERF_AGENT_FILE = path.join(DATA_DIR, '.iperf_agent.json');
const IPERF_RUN_FILE = path.join(DATA_DIR, '.iperf_run.json');
let iperfRun = null;
let iperfRunTimer = null;

function iperfAgentsRead() {
    const j = readJson(IPERF_AGENT_FILE, { tokens: [] });
    return Array.isArray(j.tokens) ? j.tokens.filter(t => t && t.id && t.hash) : [];
}
function iperfAgentsWrite(tokens) {
    writeJson(IPERF_AGENT_FILE, { tokens: Array.isArray(tokens) ? tokens : [] }, 0o600);
}
function iperfTokenHash(token) {
    return crypto.createHash('sha256').update(String(token || '')).digest('hex');
}
function iperfAgentCreate(label, peerIp, ttlHours) {
    const tokens = iperfAgentsRead();
    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const item = {
        id: crypto.randomBytes(6).toString('hex'),
        label: String(label || 'iperf').slice(0, 60),
        hash: iperfTokenHash(token),
        peerIp: IPV4_RE.test(String(peerIp || '')) ? String(peerIp) : '',
        createdAt: now,
        expiresAt: now + Math.max(1, Math.min(8760, Number(ttlHours) || 720)) * 3600000
    };
    tokens.push(item);
    iperfAgentsWrite(tokens);
    return { token, agent: item };
}
function iperfAgentAuth(req) {
    const raw = String(req.headers.authorization || '');
    const token = raw.replace(/^Bearer\s+/i, '').trim();
    if (!token) return null;
    const hash = iperfTokenHash(token);
    const agent = iperfAgentsRead().find(t => t.hash === hash);
    if (!agent || agent.expiresAt <= Date.now()) return null;
    const ip = clientIp(req);
    if (agent.peerIp && ip && agent.peerIp !== ip) return null;
    return agent;
}
function requireIperfAgent(req, res, next) {
    const agent = iperfAgentAuth(req);
    if (!agent) return res.status(401).json({ error: 'Неверный или просроченный ключ iperf' });
    req.iperfAgent = agent;
    next();
}
function iperfRunRead() {
    if (iperfRun) return iperfRun;
    try { iperfRun = JSON.parse(readTextSafe(IPERF_RUN_FILE) || 'null'); } catch (e) { iperfRun = null; }
    if (iperfRun && iperfRun.expiresAt && iperfRun.expiresAt < Date.now()) {
        iperfCleanup();
        return null;
    }
    return iperfRun;
}
// Убираем временный UFW/iptables-разрешатель, если он создавался под этот прогон.
function iperfRemoveRule(item) {
    if (!item || !item.port) return;
    if (item.rule === 'ufw') {
        if (!item.peerIp) return;
        try { sh('sudo', ['ufw', 'delete', 'allow', 'from', item.peerIp, 'to', 'any', 'port', String(item.port), 'proto', 'tcp']); } catch (e) { /* ignore */ }
    } else if (item.rule === 'ufw-iface') {
        if (!item.iface) return;
        try { sh('sudo', ['ufw', 'delete', 'allow', 'in', 'on', item.iface, 'to', 'any', 'port', String(item.port), 'proto', 'tcp']); } catch (e) { /* ignore */ }
    } else if (item.rule === 'iptables') {
        if (!item.peerIp) return;
        try { sh('sudo', ['iptables', '-D', 'INPUT', '-p', 'tcp', '-s', item.peerIp, '--dport', String(item.port), '-j', 'ACCEPT']); } catch (e) { /* ignore */ }
    }
}
function iperfKillPort(port) {
    if (!port) return;
    try { sh('sudo', ['bash', '-c', `pkill -f "^iperf3 -s -p ${port} " >/dev/null 2>&1 || true`], { timeout: 10000 }); } catch (e) { /* ignore */ }
}
function iperfCleanup() {
    const run = iperfRun || (() => { try { return JSON.parse(readTextSafe(IPERF_RUN_FILE) || 'null'); } catch (e) { return null; } })();
    if (run) {
        const items = Array.isArray(run.items) && run.items.length
            ? run.items
            : [{ port: run.port, pid: run.pid, rule: run.rule, peerIp: run.peerIp, script: run.script }];
        for (const it of items) {
            if (!it) continue;
            if (it.pid) { try { sh('sudo', ['kill', String(it.pid)]); } catch (e) { /* ignore */ } }
            iperfKillPort(it.port);
            iperfRemoveRule(it);
            if (it.script) { try { fs.unlinkSync(it.script); } catch (e) { /* ignore */ } }
        }
    }
    iperfRun = null;
    clearTimeout(iperfRunTimer);
    iperfRunTimer = null;
    try { fs.unlinkSync(IPERF_RUN_FILE); } catch (e) { /* ignore */ }
}

let iperfInstalled = false;
function iperfEnsureInstalled() {
    if (iperfInstalled) return;
    try {
        sh('sudo', ['bash', '-c', 'command -v iperf3 >/dev/null 2>&1 || (DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3)'], { timeout: 240000 });
        iperfInstalled = true;
    } catch (e) {
        const tail = String(e.stdout || e.stderr || e.message || e).trim().split(/\r?\n/).slice(-3).join(' ');
        throw new Error('iperf3 не установлен: ' + (tail || 'apt-get install iperf3 не удался'));
    }
}
function iperfVersion() {
    try { return String(sh('iperf3', ['--version'], { timeout: 10000 }) || '').trim().split(/\r?\n/)[0]; }
    catch (e) { return ''; }
}
// Порты, которые UFW уже разрешает на входящие: их обычно пропускает и фаервол провайдера.
function iperfUfwTcpPorts() {
    const out = String(shTry('sudo', ['ufw', 'status']) || '');
    const ports = [];
    for (const line of out.split(/\r?\n/)) {
        const m = line.match(/^(\d{1,5})(?:\/(tcp))?\s+ALLOW\b/i);
        if (!m) continue;
        const port = Number(m[1]);
        if (port > 0 && port <= 65535 && !ports.includes(port)) ports.push(port);
    }
    return ports;
}
function iperfPortBusy(port) {
    const out = String(shTry('sudo', ['ss', '-ltnH', 'sport = :' + port]) || '').trim();
    return !!out;
}
function iperfUfwActive() {
    return /Status:\s*active/i.test(String(shTry('sudo', ['ufw', 'status']) || ''));
}
function iperfStartServer(port, secs, peerIp, rule, iface, bindIp) {
    const allow = rule === 'ufw' ? `ufw allow from ${peerIp} to any port ${port} proto tcp`
        : rule === 'ufw-iface' ? `ufw allow in on ${iface} to any port ${port} proto tcp`
            : rule === 'iptables' ? `iptables -I INPUT -p tcp -s ${peerIp} --dport ${port} -j ACCEPT`
                : 'true';
    const deny = rule === 'ufw' ? `ufw delete allow from ${peerIp} to any port ${port} proto tcp`
        : rule === 'ufw-iface' ? `ufw delete allow in on ${iface} to any port ${port} proto tcp`
            : rule === 'iptables' ? `iptables -D INPUT -p tcp -s ${peerIp} --dport ${port} -j ACCEPT`
                : 'true';
    const bind = bindIp ? ` -B ${bindIp}` : ' -B 0.0.0.0';
    const scriptFile = path.join(os.tmpdir(), `servpanel-iperf-${port}.sh`);
    const logFile = `/tmp/servpanel-iperf-${port}.log`;
    const life = secs * 3 + 25;
    const script = `#!/bin/bash\nset -e\n${allow} >/dev/null 2>&1 || true\ncleanup(){ ${deny} >/dev/null 2>&1 || true; }\ntrap cleanup EXIT\ntimeout ${life} iperf3 -s -p ${port}${bind}\n`;
    writeRootFile(scriptFile, script, '0700');
    const pidOut = sh('sudo', ['bash', '-c', `nohup ${scriptFile} >${logFile} 2>&1 & echo $!`], { timeout: 15000 });
    return { port, rule, peerIp, iface: iface || '', ip: bindIp || '', script: scriptFile, log: logFile, pid: parseInt(String(pidOut || '').trim(), 10) || 0 };
}

// Туннельные адреса каскада: к ним можно подключиться с другой панели
// через уже поднятый awg, без открытия новых портов наружу.
function iperfTunnelAddrs() {
    const out = [];
    const role = cascadeRole();
    const files = role === 'eu'
        ? [path.join(AWG_CONF_DIR, 'awg0.conf')]
        : ((() => { try { return cascadeExitList().map(e => path.join(AWG_CONF_DIR, e.iface + '.conf')); } catch (e) { return []; } })());
    for (const file of files) {
        try {
            const ini = parseIni(readTextSafe(file));
            const raw = String((ini.Interface || {}).Address || '').split(',')[0].trim();
            const ip = raw.replace(/\/.*$/, '');
            if (!IPV4_RE.test(ip)) continue;
            out.push({ iface: path.basename(file, '.conf'), ip });
        } catch (e) { /* ignore */ }
    }
    if (out.length) return out;
    // Роль/конфиг могли не определиться: берём адреса всех awg-интерфейсов,
    // кроме клиентской подсети входа. Лишние кандидаты просто не ответят.
    try {
        const txt = String(sh('ip', ['-4', '-o', 'addr', 'show'], { timeout: 10000 }) || '');
        for (const line of txt.split(/\r?\n/)) {
            const m = line.match(/^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
            if (!m) continue;
            const iface = m[1];
            const ip = m[2];
            if (!/^(awg|wg)\d*$/i.test(iface)) continue;
            if (/^10\.8\./.test(ip)) continue;
            if (!IPV4_RE.test(ip)) continue;
            if (out.some(x => x.ip === ip)) continue;
            out.push({ iface, ip });
            if (out.length >= 2) break;
        }
    } catch (e) { /* ignore */ }
    return out;
}

async function iperfAgentPrepare(seconds, req, preferPort) {
    iperfCleanup();
    iperfEnsureInstalled();
    const agent = iperfAgentAuth(req) || null;
    const peerIp = agent && agent.peerIp;
    if (!peerIp) throw new Error('Ключ iperf не привязан к IP');
    const secs = Math.max(5, Math.min(20, Number(seconds) || 10));
    const ufw = iperfUfwActive();
    const tempRule = ufw ? 'ufw' : 'iptables';
    // 1) порт, который указал пользователь; 2) уже открытые в UFW и свободные;
    // 3) стандартный 5201; 4) случайный. Для всех, кроме уже открытых,
    // временно разрешаем вход только с IP инициатора.
    const picks = [];
    const prefer = Number(preferPort);
    if (isPort(prefer) && !iperfPortBusy(prefer)) picks.push({ port: prefer, rule: tempRule });
    for (const port of iperfUfwTcpPorts()) {
        if (picks.length >= 2) break;
        if (port === 22 || picks.some(p => p.port === port) || iperfPortBusy(port)) continue;
        picks.push({ port, rule: 'existing' });
    }
    if (picks.length < 3 && !picks.some(p => p.port === 5201) && !iperfPortBusy(5201)) {
        picks.push({ port: 5201, rule: tempRule });
    }
    let guard = 0;
    while (picks.length < 3 && guard++ < 50) {
        const port = crypto.randomInt(20000, 60000);
        if (picks.some(p => p.port === port) || iperfPortBusy(port)) continue;
        picks.push({ port, rule: tempRule });
    }
    const items = picks.map(p => iperfStartServer(p.port, secs, peerIp, p.rule));
    // Туннельные замеры: слушаем на внутреннем адресе awg — наружу ничего
    // открывать не нужно, порт доступен только через сам каскад.
    for (const t of iperfTunnelAddrs().slice(0, 2)) {
        let port = 0;
        let guard2 = 0;
        while (guard2++ < 50) {
            const candidate = crypto.randomInt(20000, 60000);
            if (items.some(it => it.port === candidate) || iperfPortBusy(candidate)) continue;
            port = candidate;
            break;
        }
        if (!port) continue;
        const it = iperfStartServer(port, secs, peerIp, ufw ? 'ufw-iface' : 'existing', t.iface, t.ip);
        it.kind = 'tunnel';
        it.iface = t.iface;
        items.push(it);
    }
    await new Promise(r => setTimeout(r, 500));
    for (const it of items) it.listening = !!String(shTry('ss', ['-ltnH', `sport = :${it.port}`]) || '').trim();
    if (!items.some(it => it.listening)) {
        iperfCleanup();
        throw new Error('iperf3-сервер не запустился ни на одном порту');
    }
    iperfRun = {
        items,
        seconds: secs,
        peerIp,
        startedAt: Date.now(),
        expiresAt: Date.now() + (secs * 3 + 40) * 1000
    };
    writeJson(IPERF_RUN_FILE, iperfRun, 0o600);
    iperfRunTimer = setTimeout(() => { try { iperfCleanup(); } catch (e) { /* ignore */ } }, (secs * 3 + 40) * 1000);
    iperfRunTimer.unref && iperfRunTimer.unref();
    return iperfRun;
}

app.post('/api/iperf/agent/token', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const peerIp = clientIp(req);
    const created = iperfAgentCreate(body.label || 'servpanel-balance', peerIp, body.ttlHours);
    res.json({ success: true, token: created.token, id: created.agent.id, peerIp: created.agent.peerIp, expiresAt: created.agent.expiresAt });
});

app.get('/api/iperf/agent/status', requireIperfAgent, (req, res) => {
    const run = iperfRunRead();
    const items = run && Array.isArray(run.items) ? run.items : [];
    res.json({
        success: true,
        running: !!run,
        port: items.length ? items[0].port : 0,
        ports: items.map(it => ({ port: it.port, rule: it.rule, listening: !!it.listening })),
        seconds: run ? run.seconds : 0,
        expiresAt: run ? run.expiresAt : 0,
        iperf3: iperfVersion()
    });
});

app.post('/api/iperf/agent/prepare', requireIperfAgent, async (req, res) => {
    try {
        const run = await iperfAgentPrepare(req.body && req.body.seconds, req, req.body && req.body.port);
        const items = run.items || [];
        const plain = items.filter(it => it.kind !== 'tunnel');
        res.json({
            success: true,
            port: plain.length ? plain[0].port : 0,
            ports: plain.map(it => ({ port: it.port, rule: it.rule, listening: !!it.listening })),
            tunnels: items.filter(it => it.kind === 'tunnel' && it.listening).map(it => ({ ip: it.ip, port: it.port, iface: it.iface })),
            seconds: run.seconds,
            expiresAt: run.expiresAt,
            host: await cascadePublicHost()
        });
    } catch (e) {
        res.status(500).json({ error: e.message || 'Не удалось запустить iperf3' });
    }
});

app.post('/api/iperf/agent/cleanup', requireIperfAgent, (req, res) => {
    iperfCleanup();
    res.json({ success: true });
});

// Замер по HTTPS через порт самой панели: работает там, где фаервол
// провайдера закрывает все порты кроме панельного.
const IPERF_BLOB_PATH = path.join(os.tmpdir(), 'servpanel-iperf-blob.bin');
const IPERF_BLOB_BYTES = 24 * 1024 * 1024;
function iperfBlobFile() {
    try {
        if (fs.statSync(IPERF_BLOB_PATH).size === IPERF_BLOB_BYTES) return IPERF_BLOB_PATH;
    } catch (e) { /* файла ещё нет */ }
    try {
        sh('sudo', ['bash', '-c', `dd if=/dev/zero of=${IPERF_BLOB_PATH} bs=1M count=24 status=none && chmod 600 ${IPERF_BLOB_PATH}`], { timeout: 60000 });
        return IPERF_BLOB_PATH;
    } catch (e) {
        return '';
    }
}
function iperfBlobSize(req) {
    const mb = Math.max(1, Math.min(256, Number((req.query && req.query.mb) || 32) || 32));
    return Math.round(mb * 1024 * 1024);
}
function iperfBlobDownload(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Accel-Buffering', 'no');
    // sendFile отдаёт данные из файла через ядро — это заметно быстрее,
    // чем собирать поток в JS, и не упирается в event loop.
    const file = iperfBlobFile();
    if (file) {
        res.sendFile(file, { headers: { 'Content-Type': 'application/octet-stream', 'X-Accel-Buffering': 'no' }, cacheControl: false }, err => {
            if (err && !res.headersSent) { try { res.status(500).end(); } catch (e) { /* ignore */ } }
        });
        return;
    }
    const size = iperfBlobSize(req);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', String(size));
    const chunk = Buffer.alloc(256 * 1024, 0x5a);
    let sent = 0;
    const pump = () => {
        while (sent < size) {
            const part = sent + chunk.length <= size ? chunk : chunk.subarray(0, size - sent);
            sent += part.length;
            if (!res.write(part)) { res.once('drain', pump); return; }
        }
        res.end();
    };
    pump();
}
function iperfBlobUpload(req, res) {
    const max = 256 * 1024 * 1024;
    let bytes = 0;
    req.on('data', c => {
        bytes += c.length;
        if (bytes > max) { try { req.destroy(); } catch (e) { /* ignore */ } }
    });
    req.on('end', () => {
        try { res.json({ success: true, bytes }); } catch (e) { /* ignore */ }
    });
    req.on('error', () => { try { res.destroy(); } catch (e) { /* ignore */ } });
}
app.get('/api/iperf/agent/blob', requireIperfAgent, iperfBlobDownload);
app.post('/api/iperf/agent/blob', requireIperfAgent, iperfBlobUpload);
app.put('/api/iperf/agent/blob', requireIperfAgent, iperfBlobUpload);

function iperfBits(data, key) {
    try {
        const b = data && data.end && data.end[key] && data.end[key].bits_per_second;
        return Number(b) || 0;
    } catch (e) { return 0; }
}

function tcpProbe(host, port, timeoutMs) {
    return new Promise(resolve => {
        const socket = net.connect({ host, port });
        let done = false;
        const finish = result => {
            if (done) return;
            done = true;
            try { socket.destroy(); } catch (e) { /* ignore */ }
            resolve(result);
        };
        socket.setTimeout(Math.max(1000, Number(timeoutMs) || 5000));
        socket.once('connect', () => finish('ok'));
        socket.once('timeout', () => finish('timeout'));
        socket.once('error', e => finish(e && e.code === 'ECONNREFUSED' ? 'refused' : String((e && e.code) || 'error').toLowerCase()));
    });
}

function iperfClientRun(target, port, seconds, reverse) {
    const args = ['-c', target, '-p', String(port), '-t', String(seconds), '-J'];
    if (reverse) args.push('-R');
    let out = '';
    try {
        out = String(sh('iperf3', args, { timeout: (seconds + 30) * 1000 }) || '');
    } catch (e) {
        out = String(e.stdout || '');
        let msg = '';
        try { const j = JSON.parse(out); if (j && j.error) msg = String(j.error); } catch (e2) { /* ignore */ }
        if (!msg) {
            msg = String(e.stderr || e.message || e).trim().split(/\r?\n/).filter(Boolean).slice(-2).join(' ') || 'нет ответа';
        }
        throw new Error('iperf3 ' + target + ':' + port + ' — ' + msg);
    }
    try { return JSON.parse(out || '{}'); } catch (e) { throw new Error('iperf3 вернул не-JSON ответ'); }
}

// Замер скорости по HTTPS через уже открытый порт панели.
// Нужен там, где фаервол провайдера не пропускает ни 5201, ни случайные порты.
// В несколько потоков: один TLS-поток упирается в буферы nginx/Node,
// а не в реальную ширину канала.
function iperfHttpStreams(base, token, seconds, upload) {
    const url = String(base).replace(/\/+$/, '') + '/api/iperf/agent/blob?mb=24';
    const deadline = Math.max(20, (Number(seconds) || 8) * 4);
    const timeout = (deadline + 25) * 1000;
    const streams = 4;
    let out = '';
    if (!upload) {
        const cmd = `seq 1 ${streams} | xargs -P ${streams} -I{} curl -4 -fsS --http1.1 --max-time ${deadline} ` +
            `-H "Authorization: Bearer ${token}" -o /dev/null -w "%{size_download} %{time_total}\\n" "${url}"`;
        out = String(sh('bash', ['-c', cmd], { timeout }) || '');
    } else {
        const bytes = 12 * 1024 * 1024;
        const cmd = `seq 1 ${streams} | xargs -P ${streams} -I{} bash -c 'head -c ${bytes} /dev/zero | ` +
            `curl -4 -fsS --http1.1 --max-time ${deadline} -X POST -H "Authorization: Bearer ${token}" ` +
            `-H "Content-Type: application/octet-stream" --data-binary @- -o /dev/null ` +
            `-w "%{size_upload} %{time_total}\\n" "${url}"'`;
        out = String(sh('bash', ['-c', cmd], { timeout }) || '');
    }
    let bytesTotal = 0;
    let slowest = 0;
    for (const line of out.trim().split(/\r?\n/)) {
        const [size, time] = line.trim().split(/\s+/).map(Number);
        bytesTotal += size || 0;
        if (time > slowest) slowest = time;
    }
    return { bps: slowest > 0 ? bytesTotal / slowest : 0, bytes: bytesTotal };
}

function iperfHttpTest(base, token, seconds) {
    let down = { bps: 0 };
    let up = { bps: 0 };
    try { down = iperfHttpStreams(base, token, seconds, false); } catch (e) { /* ignore */ }
    try { up = iperfHttpStreams(base, token, seconds, true); } catch (e) { /* ignore */ }
    const downMbps = Math.round(down.bps / 1e6 * 10) / 10;
    const upMbps = Math.round(up.bps / 1e6 * 10) / 10;
    const capacity = upMbps && downMbps ? Math.min(upMbps, downMbps) : (upMbps || downMbps);
    return { upMbps, downMbps, capacity };
}

async function iperfAgentCall(base, token, pathName, body, timeoutMs) {
    const r = await fetch(String(base).replace(/\/+$/, '') + pathName, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
        body: JSON.stringify(body || {}),
        signal: AbortSignal.timeout(Math.max(5000, Number(timeoutMs) || 30000))
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
    return data;
}

async function iperfRunTest(opts) {
    const body = opts || {};
    const state = cascadeBalanceRead();
    const exitId = String(body.exitId || '');
    let base = String(body.panelUrl || '').trim();
    let token = '';
    if (!base && exitId && state.agents[exitId]) {
        base = String(state.agents[exitId].url || '');
        try { token = cascadeDecrypt(state.agents[exitId].token); } catch (e) { token = ''; }
    }
    if (!base) throw new Error('Укажите URL панели-ответчика');
    if (!/^https?:\/\//i.test(base)) base = 'https://' + base;
    if (!token) {
        if (!body.panelUser || !body.panelPass) throw new Error('Нужны логин и пароль панели-ответчика');
        const remote = new Panel(base, String(body.panelUser), String(body.panelPass));
        const login = await remote.login();
        if (!login.ok) throw new Error(login.error || 'Не удалось войти в панель-ответчик');
        const created = await remote.post('/api/iperf/agent/token', { label: 'servpanel-balance', ttlHours: 720 }, 30000);
        const data = created && created.json;
        if (!data || !data.token) throw new Error('Ответная панель не выдала ключ iperf');
        token = data.token;
        if (exitId) {
            state.agents[exitId] = { url: base, token: cascadeEncrypt(token), createdAt: Date.now(), peerIp: data.peerIp || '' };
            cascadeBalanceWrite({ ...state, agents: state.agents });
        }
    }
    let iperfReady = false;
    try {
        iperfEnsureInstalled();
        iperfReady = true;
    } catch (e) {
        iperfReady = false;
    }
    const exits = cascadeExitList();
    const exit = exitId ? exits.find(e => e.id === exitId) : null;
    const target = exit && exit.endpoint ? String(exit.endpoint).split(':')[0] : new URL(base).hostname;
    const seconds = Math.max(5, Math.min(20, Number(body.seconds) || 10));
    const transport = body.transport === 'https' ? 'https' : (body.transport === 'iperf3' ? 'iperf3' : (body.transport === 'tunnel' ? 'tunnel' : 'auto'));
    let port = 0;
    let via = 'iperf3';
    let tunnelRule = null;
    let tunnelRoute = null;
    const probes = [];
    try {
        let prep = null;
        if (iperfReady && transport !== 'https') {
            try {
                prep = await iperfAgentCall(base, token, '/api/iperf/agent/prepare', { seconds, port: Number(body.preferPort) || 0 }, 240000);
            } catch (e) {
                prep = null;
            }
        }
        const candidates = transport === 'tunnel' ? [] : (prep && Array.isArray(prep.ports) && prep.ports.length
            ? prep.ports.map(p => Number(p && p.port ? p.port : p)).filter(Boolean)
            : prep ? [Number(prep.port) || 0].filter(Boolean) : []);
        for (const candidate of candidates) {
            const r = await tcpProbe(target, candidate, 5000);
            probes.push({ port: candidate, result: r });
            if (r === 'ok') { port = candidate; break; }
        }
        let targetHost = target;
        if (!port && (transport === 'tunnel' || transport === 'auto')) {
            // Порты наружу закрыты — пробуем замер через сам туннель awg.
            // Пакет заворачиваем меткой нужного выхода: таблица маршрутов
            // каскада уже знает, как вести трафик через awg1/awg2.
            const mark = cascadeExitMark(exit ? exit.index : 0);
            const exitIface = exit ? exit.iface : 'awg1';
            // Адрес выхода мог совпасть с локальным адресом входа (например,
            // оба .1): тогда «туннельный» замер стучится в сам себя (refused).
            const localIpText = String(shTry('ip', ['-4', '-o', 'addr', 'show']) || '');
            const isLocalIp = ip => new RegExp('inet ' + String(ip).replace(/\./g, '\\.') + '/').test(localIpText);
            for (const t of (prep && Array.isArray(prep.tunnels) ? prep.tunnels : [])) {
                if (!t || !t.ip || !t.port || isLocalIp(t.ip)) continue;
                // Обратный путь должен идти в тот же туннель, иначе rp_filter
                // выбросит ответ. Добавляем маршрут в основную таблицу.
                let routeAdded = false;
                try {
                    const cur = String(shTry('ip', ['route', 'get', t.ip]) || '');
                    const specific = String(shTry('ip', ['route', 'show', t.ip + '/32']) || '').trim();
                    if (!cur.includes('dev ' + exitIface) && !specific) {
                        sh('sudo', ['ip', 'route', 'add', t.ip + '/32', 'dev', exitIface]);
                        routeAdded = true;
                    }
                } catch (e) { /* без маршрута попробуем метку */ }
                const add = ['-w', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp', '-d', t.ip, '--dport', String(t.port), '-j', 'MARK', '--set-mark', mark];
                const del = ['-w', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp', '-d', t.ip, '--dport', String(t.port), '-j', 'MARK', '--set-mark', mark];
                let marked = false;
                let markError = '';
                try { sh('sudo', ['iptables', ...add]); marked = true; } catch (e) { markError = String(e.stderr || e.message || e).trim().slice(0, 160); }
                const r = await tcpProbe(t.ip, t.port, 4000);
                probes.push({ port: t.port, ip: t.ip, result: r, kind: 'tunnel', marked, markError });
                if (r === 'ok') {
                    port = t.port;
                    targetHost = t.ip;
                    if (marked) tunnelRule = del;
                    if (routeAdded) tunnelRoute = { ip: t.ip, iface: exitIface };
                    break;
                }
                if (marked) { try { sh('sudo', ['iptables', ...del]); } catch (e) { /* ignore */ } }
                if (routeAdded) { try { sh('sudo', ['ip', 'route', 'del', t.ip + '/32', 'dev', exitIface]); } catch (e) { /* ignore */ } }
            }
        }
        const saveCapacity = value => {
            if (!exitId || !(value > 0)) return;
            const cur = cascadeBalanceRead();
            cur.capacities[exitId] = value;
            cur.capacityAt[exitId] = Date.now();
            cascadeBalanceWrite(cur);
        };
        if (!port) {
            if (transport === 'tunnel' && !(prep && Array.isArray(prep.tunnels) && prep.tunnels.length)) {
                throw new Error('Ответная панель не отдала туннельный адрес: на ней не найден конфиг каскада (awg0/awg1) или интерфейс не поднят.');
            }
            if (transport === 'iperf3' || transport === 'tunnel') {
                throw new Error('Порты iperf3 недоступны с этой панели (' +
                    probes.map(p => (p.ip ? p.ip + ':' : '') + p.port + ': ' + p.result).join(', ') + ').');
            }
            // Порты iperf3 закрыты: меряем через уже открытый порт самой панели.
            via = 'https';
            const http = iperfHttpTest(base, token, seconds);
            if (!http.capacity) {
                throw new Error('Порты iperf3 недоступны с этой панели (' +
                    probes.map(p => p.port + ': ' + p.result).join(', ') +
                    '), замер по HTTPS тоже не удался. Нужен хотя бы один открытый порт.');
            }
            saveCapacity(http.capacity);
            return {
                success: true, target: new URL(base).hostname, via, port: 0, probes, seconds,
                upMbps: http.upMbps, downMbps: http.downMbps, capacity: http.capacity, exitId
            };
        }
        const up = iperfClientRun(targetHost, port, seconds, false);
        const down = iperfClientRun(targetHost, port, seconds, true);
        const upMbps = Math.round(iperfBits(up, 'sum_sent') / 1e6 * 10) / 10;
        const downMbps = Math.round(iperfBits(down, 'sum_received') / 1e6 * 10) / 10;
        if (!upMbps && !downMbps) throw new Error('iperf3 не передал данные — канал не отвечает');
        const viaTunnel = targetHost !== target;
        // Через туннель отдача упирается в MTU/маршруты, поэтому берём
        // скорость скачивания — она ближе к тому, что получают клиенты.
        const capacity = viaTunnel
            ? Math.round((downMbps || upMbps) * 10) / 10
            : Math.round((upMbps && downMbps ? Math.min(upMbps, downMbps) : (upMbps || downMbps)) * 10) / 10;
        saveCapacity(capacity);
        return { success: true, target: targetHost, via: viaTunnel ? 'tunnel' : 'iperf3', port, probes, seconds, upMbps, downMbps, capacity, exitId };
    } finally {
        if (tunnelRule) { try { sh('sudo', ['iptables', ...tunnelRule]); } catch (e) { /* ignore */ } }
        if (tunnelRoute) { try { sh('sudo', ['ip', 'route', 'del', tunnelRoute.ip + '/32', 'dev', tunnelRoute.iface]); } catch (e) { /* ignore */ } }
        if (port || probes.length) {
            try { await iperfAgentCall(base, token, '/api/iperf/agent/cleanup', { port }); } catch (e) { /* ignore */ }
        }
        try { sh('sudo', ['pkill', '-f', `iperf3 -c ${target}`]); } catch (e) { /* ignore */ }
    }
}

app.post('/api/diag/iperf', checkAuth, requireAdmin, async (req, res) => {
    try {
        const result = await iperfRunTest(req.body || {});
        auditLog(req, `iperf3: ${result.target} → ${result.capacity} Мбит/с`);
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message || 'Ошибка iperf3' });
    }
});

// Проверка TCP-доступности порта с этой панели (диагностика фаервола).
app.post('/api/diag/tcp-probe', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const host = String(body.host || '').trim();
    const port = Number(body.port) || 0;
    if (!host || !isPort(port)) return res.status(400).json({ error: 'Нужны host и port' });
    const result = await tcpProbe(host, port, Math.max(1000, Math.min(15000, Number(body.timeout) || 5000)));
    res.json({ success: true, host, port, result });
});

// Состояние iperf-агента на этой панели (для отладки ответной стороны).
app.get('/api/diag/iperf/agent', checkAuth, requireAdmin, (req, res) => {
    const run = iperfRunRead();
    const items = run && Array.isArray(run.items) ? run.items : [];
    res.json({
        success: true,
        installed: !!iperfVersion(),
        version: iperfVersion(),
        ufwActive: iperfUfwActive(),
        allowedPorts: iperfUfwTcpPorts(),
        running: !!run,
        expiresAt: run ? run.expiresAt : 0,
        tunnels: iperfTunnelAddrs(),
        agents: iperfAgentsRead().map(a => ({ id: a.id, label: a.label, peerIp: a.peerIp, expiresAt: a.expiresAt })),
        ports: items.map(it => ({
            port: it.port,
            rule: it.rule,
            listening: iperfPortBusy(it.port),
            log: String(readTextSafe(it.log) || '').trim().split(/\r?\n/).slice(-6).join('\n')
        }))
    });
});

// ---------------------------------------------------------------------------
// MTU и MSS каскада: замер пути, проверка клампинга и авто-исправление.
// ---------------------------------------------------------------------------
const MSS_MIN = 536;
const MSS_SCRIPT = '/usr/local/sbin/servpanel-mss.sh';
const MSS_UNIT = '/etc/systemd/system/servpanel-mss.service';

function cascadeTunnelTargets() {
    const out = [];
    if (cascadeRole() === 'eu') {
        out.push({ id: 'eu', name: 'EU', iface: 'awg0', endpoint: '' });
        return out;
    }
    try {
        for (const e of cascadeExitList()) out.push({ id: e.id, name: e.name, iface: e.iface, endpoint: e.endpoint || '' });
    } catch (e) { /* ignore */ }
    return out;
}

function ifaceMtuOf(iface) {
    const name = String(iface || '');
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) return 0;
    const out = String(shTry('ip', ['-o', 'link', 'show', 'dev', name]) || '');
    const m = out.match(/\bmtu\s+(\d+)/);
    return m ? Number(m[1]) : 0;
}

function mssRulesOf(iface) {
    const name = String(iface || '');
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) return [];
    const rules = [];
    const out = String(shTry('sudo', ['iptables', '-w', '5', '-t', 'mangle', '-S', 'FORWARD']) || '');
    for (const line of out.split(/\r?\n/)) {
        const raw = line.trim();
        if (!raw.startsWith('-A FORWARD') || !raw.includes('TCPMSS')) continue;
        const isOut = raw.includes('-o ' + name);
        const isIn = raw.includes('-i ' + name);
        // Правило без -o/-i действует на весь FORWARD — оно тоже покрывает туннель.
        const global = !/(?:^|\s)-[oi]\s+\S+/.test(raw);
        if (!isOut && !isIn && !global) continue;
        const m = raw.match(/--set-mss\s+(\d+)/);
        rules.push({
            raw,
            dir: isOut ? 'out' : isIn ? 'in' : 'both',
            global,
            mss: m ? Number(m[1]) : 0,
            clamp: raw.includes('--clamp-mss-to-pmtu')
        });
    }
    return rules;
}

function mtuRecommend(mtu, rules) {
    const value = Number(mtu) || 0;
    const expectedMss = value > 0 ? Math.max(MSS_MIN, value - 40) : 0;
    const list = Array.isArray(rules) ? rules : [];
    if (!value) {
        return { ok: false, level: 'error', expectedMss: 0, message: 'Интерфейс не поднят — MTU неизвестен.' };
    }
    if (!list.length) {
        return {
            ok: false,
            level: 'warn',
            expectedMss,
            message: `Клампинга MSS нет. Нужно ${expectedMss} (MTU ${value} − 40); лучше автоматически: --clamp-mss-to-pmtu.`
        };
    }
    const over = list.filter(r => r.mss > 0 && r.mss > expectedMss);
    if (over.length) {
        const bad = Math.max(...over.map(r => r.mss));
        return {
            ok: false,
            level: 'error',
            expectedMss,
            message: `MSS ${bad} больше допустимого ${expectedMss} при MTU ${value}: пакеты до ${bad + 40} байт будут теряться. Замените на --clamp-mss-to-pmtu или --set-mss ${expectedMss}.`
        };
    }
    const dirs = new Set();
    for (const r of list) {
        if (r.dir === 'both') { dirs.add('out'); dirs.add('in'); } else dirs.add(r.dir);
    }
    if (dirs.size < 2) {
        return {
            ok: false,
            level: 'warn',
            expectedMss,
            message: 'Клампинг стоит только в одну сторону — нужно и -o, и -i.'
        };
    }
    if (list.some(r => r.clamp)) {
        return { ok: true, level: 'ok', expectedMss, message: `Клампинг по PMTU, MSS ${expectedMss} — корректно.` };
    }
    return { ok: true, level: 'ok', expectedMss, message: `MSS ${expectedMss} соответствует MTU ${value}.` };
}

function mtuLocalReport() {
    return cascadeTunnelTargets().map(t => {
        const mtu = ifaceMtuOf(t.iface);
        const rules = mssRulesOf(t.iface);
        const rec = mtuRecommend(mtu, rules);
        return { ...t, mtu, expectedMss: rec.expectedMss, ok: rec.ok, level: rec.level, advice: rec.message, rules };
    });
}

function pingDfOk(host, mtu, iface) {
    const payload = Math.max(0, Number(mtu) - 28);
    const args = ['-n', '-c', '1', '-W', '2', '-M', 'do', '-s', String(payload)];
    if (iface) args.push('-I', String(iface));
    args.push(String(host));
    let out = '';
    try {
        out = String(sh('ping', args, { timeout: 6000 }) || '');
    } catch (e) {
        out = String((e && e.stdout) || '') + String((e && e.stderr) || '');
    }
    return /ttl=/i.test(out);
}

// Бинарный поиск PMTU: ping с DF, payload = MTU − 28 (IP+ICMP).
// Верхняя граница — MTU интерфейса: если путь его держит, хватает одной пробы.
function pmtuMeasure(host, iface, maxMtu) {
    const top = Math.max(MSS_MIN + 28, Math.min(1500, Number(maxMtu) || 1500));
    if (pingDfOk(host, top, iface)) return top;
    let lo = MSS_MIN + 28;
    let hi = top - 1;
    let best = 0;
    while (lo <= hi) {
        const mid = Math.floor((lo + hi) / 2);
        if (pingDfOk(host, mid, iface)) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return best;
}

function mssApplyOne(iface, mss, mode) {
    const name = String(iface || '');
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) throw new Error('Неверный интерфейс');
    const out = String(shTry('sudo', ['iptables', '-w', '5', '-t', 'mangle', '-S', 'FORWARD']) || '');
    const re = new RegExp('(?:-o|-i)\\s+' + name + '(?:\\s|$)');
    let removed = 0;
    for (const line of out.split(/\r?\n/)) {
        const raw = line.trim();
        if (!raw.startsWith('-A FORWARD') || !raw.includes('TCPMSS') || !re.test(raw)) continue;
        const args = raw.replace(/^-A FORWARD\s+/, '').split(/\s+/).filter(Boolean);
        try {
            sh('sudo', ['iptables', '-w', '5', '-t', 'mangle', '-D', 'FORWARD', ...args]);
            removed++;
        } catch (e) { /* ignore */ }
    }
    const spec = mode === 'set' ? ['--set-mss', String(Math.max(MSS_MIN, Number(mss) || 0))] : ['--clamp-mss-to-pmtu'];
    for (const dir of ['-o', '-i']) {
        sh('sudo', ['iptables', '-w', '5', '-t', 'mangle', '-A', 'FORWARD', dir, name,
            '-p', 'tcp', '--tcp-flags', 'SYN,RST', 'SYN', '-j', 'TCPMSS', ...spec]);
    }
    return removed;
}

// Установщик AmneziaWG прописывает MSS в PostUp/PostDown. После смены MTU эти
// строки возвращают старое значение при каждом рестарте интерфейса, поэтому
// убираем TCPMSS из PostUp/PostDown: клампинг делает servpanel-mss.service.
function mssPatchConf(iface) {
    const name = String(iface || '');
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) return false;
    const file = path.join(AWG_CONF_DIR, name + '.conf');
    if (!fs.existsSync(file)) return false;
    const kept = [];
    let changed = false;
    for (const line of readTextSafe(file).split(/\r?\n/)) {
        const m = line.match(/^(\s*(?:PostUp|PostDown)\s*=\s*)(.*)$/i);
        if (!m) { kept.push(line); continue; }
        const parts = m[2].split(';').map(s => s.trim()).filter(Boolean);
        const rest = parts.filter(p => !/TCPMSS/i.test(p));
        if (rest.length === parts.length) { kept.push(line); continue; }
        changed = true;
        if (rest.length) kept.push(m[1] + rest.join('; '));
    }
    if (changed) writeRootFile(file, kept.join('\n').trim() + '\n', '0600');
    return changed;
}

function mssPersist(list) {
    const items = Array.isArray(list) ? list.filter(it => it && it.iface) : [];
    const script = [
        '#!/bin/sh',
        '# Servpanel: MSS clamping для каскадных туннелей',
        'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
        ''
    ];
    for (const it of items) {
        const spec = it.mode === 'set' ? `--set-mss ${Math.max(MSS_MIN, Number(it.mss) || 0)}` : '--clamp-mss-to-pmtu';
        script.push('for d in -o -i; do');
        script.push(`    iptables -w 5 -t mangle -C FORWARD $d ${it.iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS ${spec} 2>/dev/null || \\`);
        script.push(`        iptables -w 5 -t mangle -A FORWARD $d ${it.iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS ${spec}`);
        script.push('done');
    }
    writeRootFile(MSS_SCRIPT, script.join('\n') + '\n', '0755');
    writeRootFile(MSS_UNIT, [
        '[Unit]',
        'Description=Servpanel MSS clamp for cascade tunnels',
        'After=network-online.target',
        'Wants=network-online.target',
        '',
        '[Service]',
        'Type=oneshot',
        `ExecStart=${MSS_SCRIPT}`,
        'RemainAfterExit=yes',
        '',
        '[Install]',
        'WantedBy=multi-user.target',
        ''
    ].join('\n'), '0644');
    sh('sudo', ['systemctl', 'daemon-reload']);
    try { sh('sudo', ['systemctl', 'enable', '--now', 'servpanel-mss.service'], { timeout: 30000 }); } catch (e) { /* ignore */ }
}

function setCascadeIfaceMtu(iface, mtu) {
    const name = String(iface || '');
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) throw new Error('Неверный интерфейс');
    const value = Number(mtu);
    if (!Number.isInteger(value) || value < 576 || value > 1500) throw new Error('MTU должен быть 576…1500');
    const file = path.join(AWG_CONF_DIR, name + '.conf');
    if (!fs.existsSync(file)) throw new Error('Конфиг ' + name + '.conf не найден');
    const lines = readTextSafe(file).split(/\r?\n/).filter(l => !/^\s*MTU\s*=/i.test(l));
    const idx = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (idx < 0) throw new Error('В конфиге нет секции [Interface]');
    lines.splice(idx + 1, 0, 'MTU = ' + value);
    writeRootFile(file, lines.join('\n').trim() + '\n', '0600');
    try { sh('sudo', ['systemctl', 'restart', 'awg-quick@' + name], { timeout: 60000 }); } catch (e) { /* ignore */ }
    return ifaceMtuOf(name);
}

app.get('/api/cascade/mtu', checkAuth, requireAdmin, (req, res) => {
    try {
        res.json({ success: true, role: cascadeRole(), items: mtuLocalReport() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать MTU: ' + (e.message || e) });
    }
});

app.post('/api/cascade/mtu/test', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const host = String(body.host || '').trim() || '1.1.1.1';
    if (!IPV4_RE.test(host) && !/^[A-Za-z0-9.-]+$/.test(host)) return res.status(400).json({ error: 'Неверный хост' });
    try {
        const all = mtuLocalReport();
        const target = body.iface ? all.filter(i => i.iface === String(body.iface)) : all;
        if (!target.length) return res.status(404).json({ error: 'Каскадный интерфейс не найден' });
        const items = target.map(item => {
            const pmtu = item.mtu ? pmtuMeasure(host, item.iface, item.mtu) : 0;
            const baseMtu = pmtu || item.mtu || 0;
            const recommendedMss = baseMtu ? Math.max(MSS_MIN, baseMtu - 40) : 0;
            return {
                ...item,
                pmtu,
                recommendedMtu: baseMtu,
                recommendedMss,
                suggestion: pmtu && item.mtu && pmtu < item.mtu
                    ? `Путь держит ${pmtu} байт, а интерфейс ${item.mtu}. Поставьте MTU ${pmtu} на клиентском туннеле и MSS ${recommendedMss} (клампинг по PMTU).`
                    : (pmtu ? `Путь держит ${pmtu} байт. Рекомендуется MSS ${recommendedMss} (MTU − 40) и клампинг по PMTU.` : 'ICMP с DF не прошёл — проверьте доступность хоста через туннель.')
            };
        });
        res.json({ success: true, host, items });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка замера MTU: ' + (e.message || e) });
    }
});

app.post('/api/cascade/mtu/apply', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    try {
        const all = mtuLocalReport();
        const target = body.iface ? all.filter(i => i.iface === String(body.iface)) : all;
        if (!target.length) return res.status(404).json({ error: 'Каскадный интерфейс не найден' });
        const mode = body.mode === 'set' ? 'set' : 'clamp';
        const wantMtu = Number(body.mtu) || 0;
        const done = [];
        for (const item of target) {
            if (wantMtu && wantMtu !== item.mtu) {
                setCascadeIfaceMtu(item.iface, wantMtu);
            }
            const mtu = wantMtu || ifaceMtuOf(item.iface) || item.mtu;
            const mss = Math.max(MSS_MIN, (Number(body.mss) || (mtu - 40)));
            const removed = mssApplyOne(item.iface, mss, mode);
            const confPatched = mssPatchConf(item.iface);
            done.push({ iface: item.iface, mtu, mss: mode === 'set' ? mss : 0, mode, removed, confPatched });
        }
        mssPersist(done.map(d => ({ iface: d.iface, mss: d.mss, mode: d.mode })));
        for (const d of done) auditLog(req, `MTU ${d.iface}: MSS ${d.mode === 'set' ? d.mss : 'PMTU'}, MTU ${d.mtu}`);
        res.json({
            success: true,
            applied: done,
            persist: { unit: 'servpanel-mss.service', enabled: isEnabled('servpanel-mss.service') === 'enabled', active: isActive('servpanel-mss.service') === 'active' },
            items: mtuLocalReport()
        });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось применить клампинг: ' + (e.message || e) });
    }
});

// Отчёт о MTU/MSS на ответной панели (по ключу iperf-агента).
app.get('/api/iperf/agent/mtu', requireIperfAgent, (req, res) => {
    try {
        res.json({ success: true, role: cascadeRole(), items: mtuLocalReport() });
    } catch (e) {
        res.status(500).json({ error: e.message || 'Ошибка чтения MTU' });
    }
});

async function remotePanelLogin(body) {
    const raw = String((body && body.panelUrl) || '').trim();
    const user = String((body && body.panelUser) || '').trim();
    const pass = String((body && body.panelPass) || '');
    if (!raw || !user || !pass) return null;
    const base = /^https?:\/\//i.test(raw) ? raw : 'https://' + raw;
    const remote = new Panel(base, user, pass);
    const login = await remote.login();
    if (!login.ok) throw new Error(login.error || 'Не удалось войти в панель-ответчик');
    return { base, remote };
}

app.post('/api/cascade/mtu/remote', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    try {
        // Основной путь: логин в панель-ответчик по URL/логину/паролю из блока iperf.
        const session = await remotePanelLogin(body);
        if (session) {
            const r = await session.remote.get('/api/cascade/mtu', 20000);
            if (r.status !== 200 || !r.json) {
                return res.status(502).json({ error: 'Ответная панель вернула ' + (r.error || ('HTTP ' + r.status)) });
            }
            return res.json({ success: true, url: session.base, via: 'panel', remote: r.json });
        }
        const exitId = String(body.exitId || '');
        const state = cascadeBalanceRead();
        const agent = state.agents && state.agents[exitId];
        if (!agent || !agent.url) {
            return res.status(404).json({ error: 'Укажите URL, логин и пароль панели-ответчика (или сначала выполните тест канала, чтобы сохранить ключ iperf)' });
        }
        let token = '';
        try { token = cascadeDecrypt(agent.token); } catch (e) { token = ''; }
        if (!token) return res.status(400).json({ error: 'Не удалось расшифровать ключ ответной панели' });
        const r = await fetch(String(agent.url).replace(/\/+$/, '') + '/api/iperf/agent/mtu', {
            headers: { Authorization: 'Bearer ' + token },
            signal: AbortSignal.timeout(15000)
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) return res.status(r.status).json({ error: data.error || ('HTTP ' + r.status) });
        res.json({ success: true, exitId, url: agent.url, via: 'agent', remote: data });
    } catch (e) {
        res.status(502).json({ error: 'Не удалось получить MTU с ответной панели: ' + (e.message || e) });
    }
});

app.post('/api/cascade/mtu/remote-apply', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    try {
        const session = await remotePanelLogin(body);
        if (!session) return res.status(400).json({ error: 'Нужны URL, логин и пароль панели-ответчика' });
        const payload = { mode: body.mode === 'set' ? 'set' : 'clamp' };
        const mtu = Number(body.mtu) || 0;
        if (mtu) payload.mtu = mtu;
        const r = await session.remote.post('/api/cascade/mtu/apply', payload, 90000);
        if (r.status !== 200 || !r.json) {
            return res.status(502).json({ error: (r.json && r.json.error) || r.error || ('HTTP ' + r.status) });
        }
        auditLog(req, `MTU на ответной панели ${session.base}: ${payload.mode === 'set' ? 'MSS ' + payload.mtu : 'клампинг по PMTU'}`);
        res.json({ success: true, url: session.base, result: r.json });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось исправить на ответной панели: ' + (e.message || e) });
    }
});

// ---------------------------------------------------------------------------
// MTU клиентских конфигов: общая сводка, массовая правка и правка по клиенту.
// ---------------------------------------------------------------------------
app.get('/api/cascade/mtu/clients', checkAuth, requireAdmin, (req, res) => {
    try {
        res.json({ success: true, ...clientMtuReport() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать MTU клиентов: ' + (e.message || e) });
    }
});

app.post('/api/cascade/mtu/clients', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const mtu = Number(body.mtu) || 0;
    if (!mtu || mtu < 576 || mtu > 1500) return res.status(400).json({ error: 'MTU должен быть 576…1500' });
    const store = readClientMtuStore();
    const failed = [];
    let applied = 0;
    for (const name of clientNamesOnDisk()) {
        // Пир каскада живёт на MTU туннеля — его не переписываем.
        if (name === 'ru_host') continue;
        try {
            if (clientConfMtuOf(name) !== mtu) {
                setClientConfMtu(name, mtu);
                applied++;
            }
            store.clients[name] = mtu;
        } catch (e) {
            failed.push({ name, error: e.message || String(e) });
        }
    }
    store.default = mtu;
    writeClientMtuStore(store);
    auditLog(req, `MTU клиентских конфигов: ${mtu} (обновлено ${applied} из ${clientNamesOnDisk().length})`);
    res.json({ success: true, mtu, applied, failed, ...clientMtuReport() });
});

app.get('/api/clients/:name/mtu', checkAuth, (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).json({ error: 'Неверное имя' });
    if (!fs.existsSync(clientConfPath(name))) return res.status(404).json({ error: 'Конфиг клиента не найден' });
    const suggested = clientPathMtu();
    const mtu = clientConfMtuOf(name);
    const rec = clientMtuAdvice(mtu, suggested);
    const store = readClientMtuStore();
    res.json({
        name,
        mtu,
        suggested,
        remembered: Number(store.clients[name]) || Number(store.default) || 0,
        ok: rec.ok,
        level: rec.level,
        advice: rec.message
    });
});

app.post('/api/clients/:name/mtu', checkAuth, requireAdmin, (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).json({ error: 'Неверное имя' });
    const body = req.body || {};
    const mtu = Number(body.mtu) || 0;
    if (mtu && (mtu < 576 || mtu > 1500)) return res.status(400).json({ error: 'MTU должен быть 576…1500' });
    try {
        setClientConfMtu(name, mtu);
        const store = readClientMtuStore();
        if (mtu) store.clients[name] = mtu;
        else delete store.clients[name];
        writeClientMtuStore(store);
        auditLog(req, `Клиент ${name}: MTU ${mtu || 'по умолчанию'}`);
        const suggested = clientPathMtu();
        const rec = clientMtuAdvice(mtu, suggested);
        res.json({ success: true, name, mtu, suggested, ok: rec.ok, level: rec.level, advice: rec.message });
    } catch (e) {
        res.status(500).json({ error: e.message || 'Не удалось изменить MTU' });
    }
});

app.post('/api/cascade/balance/capacity', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const id = String(body.id || '');
    const exit = cascadeExitList().find(e => e.id === id);
    if (!exit) return res.status(404).json({ error: 'Выход не найден' });
    const mbps = Math.max(0, Math.min(100000, Number(body.mbps) || 0));
    const state = cascadeBalanceRead();
    state.capacities[id] = mbps;
    state.capacityAt[id] = mbps ? Date.now() : 0;
    cascadeBalanceWrite(state);
    auditLog(req, `Каскад: ширина ${exit.iface} = ${mbps} Мбит/с`);
    res.json({ success: true, id, capacity: mbps });
});

function forceCascadeMtu(text) {
    const lines = String(text || '').split(/\r?\n/).filter(l => !/^\s*MTU\s*=/i.test(l));
    const idx = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (idx >= 0) lines.splice(idx + 1, 0, 'MTU = 1200');
    return lines.join('\n').trim() + '\n';
}

async function cascadeBalancePrepareBackupExits() {
    const exits = cascadeExitList().filter(e => e.backup);
    for (const exit of exits) {
        const content = forceCascadeMtu(prepareCascadeBackupConf(cascadeDecrypt(exit.backup.config_enc)));
        writeRootFile(path.join(AWG_CONF_DIR, exit.iface + '.conf'), content, '0600');
        sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@' + exit.iface], { timeout: 60000 });
        await new Promise(r => setTimeout(r, 800));
    }
    if (exits.length) await new Promise(r => setTimeout(r, 2500));
}

function cascadeBalanceScript(ifaces, extraRuNets, exits, assignments, manual) {
    const list = (ifaces || []).filter(Boolean);
    const active = (exits || []).filter(e => e.healthy);
    const use = active.length ? active : (exits || []).slice(0, 1);
    if (!list.length) throw new Error('Не выбраны клиентские интерфейсы');
    if (!use.length) throw new Error('Нет доступных выходов');
    const indexOf = id => Math.max(0, use.findIndex(e => e.id === id));
    const defaultExit = use.slice().sort((a, b) =>
        (assignments ? Object.values(assignments).filter(x => x === a.id).length : 0) -
        (assignments ? Object.values(assignments).filter(x => x === b.id).length : 0)
    )[0] || use[0];
    const clientIps = Object.keys(assignments || {});
    const clientIndexes = clientIps.map(ip => indexOf(assignments[ip]));
    const ruBlockSet = new Set(clientRuBlockIps());
    const clientRuBlock = clientIps.map(ip => (ruBlockSet.has(ip) ? '1' : '0'));
    const extra = (extraRuNets || []).join('\n');
    const bashArray = arr => arr.map(v => `"${String(v).replace(/"/g, '\\"')}"`).join(' ');
    return `#!/bin/bash
# Каскад RU -> EU: несколько выходов и балансировка. Сгенерировано панелью.
set -euo pipefail

CASC_IFACES=(${bashArray(list)})
EXIT_IFS=(${bashArray(use.map(e => e.iface))})
EXIT_MARKS=(${bashArray(use.map(e => cascadeExitMark(e.index)))})
EXIT_TABLES=(${bashArray(use.map(e => String(cascadeExitTable(e.index))))})
EXIT_ENDPOINTS=(${bashArray(use.map(e => e.endpoint || ''))})
CLIENT_IPS=(${bashArray(clientIps)})
CLIENT_EXITS=(${bashArray(clientIndexes.map(String))})
CLIENT_RUBLOCK=(${bashArray(clientRuBlock)})
DEFAULT_EXIT=${Math.max(0, use.indexOf(defaultExit))}
RU_ZONE_URL="https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"
RU_ZONE_FALLBACK_URL="https://raw.githubusercontent.com/bivlked/amneziawg-installer/main/cascade/ru.zone"
EXTRA_RU_NETS="${extra}"
AWG_DIR="/root/awg"
RU_ZONE="$AWG_DIR/ru.zone"
ACCOUNTING_MARK="$AWG_DIR/.balance-accounting"
SKIP_LIST=0
CLIENTS_ONLY=0
[ "\${1:-}" = "--no-list" ] && SKIP_LIST=1
if [ "\${1:-}" = "--clients-only" ]; then CLIENTS_ONLY=1; SKIP_LIST=1; fi
mkdir -p "$AWG_DIR"
if [ "$CLIENTS_ONLY" = "1" ]; then
    exec 8>"$AWG_DIR/awg-balance-clients.lock"
    flock -w 10 8 || { echo "ERROR: занято, повторите"; exit 2; }
else
    exec 9>"$AWG_DIR/awg-routing.lock"
    flock -w 300 9 || exit 1
fi
trap 'rm -f "$RU_ZONE.tmp"' EXIT

if [ "\${#CASC_IFACES[@]}" -eq 0 ]; then
    echo "ERROR: не выбраны клиентские интерфейсы."
    exit 1
fi
if [ "\${#EXIT_IFS[@]}" -eq 0 ]; then
    echo "ERROR: нет доступных выходов."
    exit 1
fi

# IPv6 в каскад не заворачивается.
if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = "0" ]; then
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -N SERVPANEL_V6 2>/dev/null || true
        ip6tables -F SERVPANEL_V6 2>/dev/null || true
        for IFACE in "\${CASC_IFACES[@]}"; do
            [ -n "$IFACE" ] && ip6tables -A SERVPANEL_V6 -i "$IFACE" -j DROP 2>/dev/null || true
        done
        ip6tables -C FORWARD -j SERVPANEL_V6 2>/dev/null || ip6tables -I FORWARD -j SERVPANEL_V6 2>/dev/null || true
    fi
fi

if [ "$SKIP_LIST" = "0" ]; then
fetch_ru_zone() {
    curl -fsS --retry 2 --connect-timeout 10 --max-time 60 -o "$RU_ZONE.tmp" "$1" || return 1
    local valid
    valid=$(grep -cE '^[0-9]{1,3}([.][0-9]{1,3}){3}(/[0-9]{1,2})?$' "$RU_ZONE.tmp" || true)
    [ "$valid" -ge 1000 ]
}
if fetch_ru_zone "$RU_ZONE_URL"; then
    mv -f "$RU_ZONE.tmp" "$RU_ZONE"
elif fetch_ru_zone "$RU_ZONE_FALLBACK_URL"; then
    mv -f "$RU_ZONE.tmp" "$RU_ZONE"
fi
if [ -s "$RU_ZONE" ]; then
    ipset create ru hash:net -exist
    ipset create ru_tmp hash:net -exist
    ipset flush ru_tmp
    {
        awk 'NF { print "add ru_tmp " $0 " -exist" }' "$RU_ZONE"
        if [ -n "$EXTRA_RU_NETS" ]; then
            set -f
            for net in $EXTRA_RU_NETS; do printf 'add ru_tmp %s -exist\\n' "$net"; done
            set +f
        fi
    } | ipset restore -exist
    ipset swap ru_tmp ru
    ipset destroy ru_tmp
fi
fi

# Старый учёт обычного каскада не должен перехватывать клиентов до политики.
iptables -t mangle -D PREROUTING -j AWG_SPLIT 2>/dev/null || true
iptables -t mangle -F AWG_SPLIT 2>/dev/null || true
iptables -t mangle -X AWG_SPLIT 2>/dev/null || true

# Не чистим рабочие правила, если у клиентского интерфейса ещё нет IPv4
# (например, awg0 поднимается после старта панели).
VALID_IFACES=0
for CIFACE in "\${CASC_IFACES[@]}"; do
    SUBNET=$(ip -o -f inet addr show "$CIFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)
    [ -n "$SUBNET" ] && VALID_IFACES=$((VALID_IFACES + 1))
done
if [ "$VALID_IFACES" -eq 0 ]; then
    echo "ERROR: у клиентских интерфейсов нет IPv4 — маршруты не изменены."
    exit 1
fi

# Чистим только свои цепочки; чужие правила не трогаем.
iptables -t mangle -D PREROUTING -j AWG_POLICY 2>/dev/null || true
iptables -t mangle -N AWG_POLICY 2>/dev/null || true
iptables -t mangle -F AWG_POLICY
iptables -t mangle -N AWG_BALANCE_RU 2>/dev/null || true
iptables -t mangle -N AWG_BALANCE_EXITS 2>/dev/null || true
# Эти цепочки целиком пересобираются из CLIENT_IPS, поэтому чистим их каждый
# раз. Иначе старые RETURN-правила остаются и перекрывают новые DROP (блокировка
# RU у клиента не срабатывала), а у удалённых клиентов висят мусорные правила.
iptables -t mangle -F AWG_BALANCE_RU
iptables -t mangle -F AWG_BALANCE_EXITS

if [ "$CLIENTS_ONLY" = "0" ]; then
for idx in "\${!EXIT_IFS[@]}"; do
    IFACE="\${EXIT_IFS[$idx]}"
    MARK="\${EXIT_MARKS[$idx]}"
    TABLE="\${EXIT_TABLES[$idx]}"
    EP="\${EXIT_ENDPOINTS[$idx]}"
    ip rule del fwmark "$MARK" table "$TABLE" 2>/dev/null || true
    ip route flush table "$TABLE" 2>/dev/null || true
    ip route replace default dev "$IFACE" table "$TABLE"
    ip route replace blackhole default table "$TABLE" metric 1000
    ip rule add fwmark "$MARK" table "$TABLE" priority $((10000 + idx))
    EP_HOST="\${EP%%:*}"
    if [ -n "$EP_HOST" ]; then
        case "$EP_HOST" in
            *[!0-9.]*) EP_HOST="$(getent ahostsv4 "$EP_HOST" 2>/dev/null | awk 'NR==1{print $1}')" ;;
        esac
        EP_ROUTE="$(ip -4 route get "$EP_HOST" 2>/dev/null | head -1 || true)"
        WAN_IF="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )dev \\K\\S+' || true)"
        WAN_GW="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )via \\K\\S+' || true)"
        if [ -n "$EP_HOST" ] && [ -n "$WAN_IF" ] && [ "$WAN_IF" != "$IFACE" ]; then
            if [ -n "$WAN_GW" ]; then
                ip route replace "$EP_HOST" via "$WAN_GW" dev "$WAN_IF" onlink 2>/dev/null || true
                ip route replace "$EP_HOST" via "$WAN_GW" dev "$WAN_IF" table "$TABLE" 2>/dev/null || true
            else
                ip route replace "$EP_HOST" dev "$WAN_IF" 2>/dev/null || true
            fi
        fi
    fi
    for CIFACE in "\${CASC_IFACES[@]}"; do
        SUBNET=$(ip -o -f inet addr show "$CIFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)
        [ -n "$SUBNET" ] || continue
        iptables -w 5 -t nat -D POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE 2>/dev/null || true
        iptables -w 5 -t nat -A POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
        # Старые правила MSS (например, --set-mss 1240) перекрывают клампинг по PMTU.
        iptables -w 5 -t mangle -S FORWARD | grep -F TCPMSS | grep -F " $IFACE " | sed -n "s/^-A FORWARD /iptables -w 5 -t mangle -D FORWARD /p" | sh || true
        iptables -w 5 -t mangle -D FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
        iptables -w 5 -t mangle -A FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        iptables -w 5 -t mangle -A FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    done
done
fi

# Учёт: RU-направления считаем отдельно, остальное — по метке выхода.
for idx in "\${!CLIENT_IPS[@]}"; do
    IP="\${CLIENT_IPS[$idx]}"
    EXIT_IDX="\${CLIENT_EXITS[$idx]}"
    MARK="\${EXIT_MARKS[$EXIT_IDX]}"
    if [ "\${CLIENT_RUBLOCK[$idx]:-0}" = "1" ]; then
        iptables -w 5 -t mangle -C AWG_BALANCE_RU -s "$IP" -m set --match-set ru dst -j DROP 2>/dev/null || \\
            iptables -w 5 -t mangle -A AWG_BALANCE_RU -s "$IP" -m set --match-set ru dst -j DROP
    else
        iptables -w 5 -t mangle -C AWG_BALANCE_RU -s "$IP" -m set --match-set ru dst -j RETURN 2>/dev/null || \\
            iptables -w 5 -t mangle -A AWG_BALANCE_RU -s "$IP" -m set --match-set ru dst -j RETURN
    fi
    iptables -w 5 -t mangle -C AWG_BALANCE_EXITS -s "$IP" -m mark --mark "$MARK" -j RETURN 2>/dev/null || \\
        iptables -w 5 -t mangle -A AWG_BALANCE_EXITS -s "$IP" -m mark --mark "$MARK" -j RETURN
done

for CIFACE in "\${CASC_IFACES[@]}"; do
    SUBNET=$(ip -o -f inet addr show "$CIFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)
    [ -n "$SUBNET" ] || continue
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j CONNMARK --restore-mark
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -j AWG_BALANCE_RU
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$SUBNET" -m set --match-set ru dst -j RETURN
    for idx in "\${!CLIENT_IPS[@]}"; do
        IP="\${CLIENT_IPS[$idx]}"
        EXIT_IDX="\${CLIENT_EXITS[$idx]}"
        MARK="\${EXIT_MARKS[$EXIT_IDX]}"
        # Явный выбор клиента применяется сразу ко всем его пакетам,
        # включая уже открытые соединения.
        iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$IP" -j MARK --set-xmark "$MARK"
        iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$IP" -j CONNMARK --save-mark
    done
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -j AWG_BALANCE_EXITS
    for idx in "\${!CLIENT_IPS[@]}"; do
        IP="\${CLIENT_IPS[$idx]}"
        iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$IP" -j RETURN
    done
    DMARK="\${EXIT_MARKS[$DEFAULT_EXIT]}"
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$SUBNET" -j MARK --set-xmark "$DMARK"
    iptables -w 5 -t mangle -A AWG_POLICY -i "$CIFACE" -s "$SUBNET" -j CONNMARK --save-mark
done
iptables -w 5 -t mangle -I PREROUTING 1 -j AWG_POLICY

if [ "$CLIENTS_ONLY" = "1" ]; then
    echo "OK: выходы клиентов обновлены"
    exit 0
fi

# Для MTProto-прокси используем первый (основной) выход.
AWG1_IF="\${EXIT_IFS[0]}"
AWG1_ENDPOINT="\${EXIT_ENDPOINTS[0]}"
FWMARK="\${EXIT_MARKS[0]}"
TABLE_ID="\${EXIT_TABLES[0]}"
EP_HOST="\${AWG1_ENDPOINT%%:*}"
EP_ROUTE="$(ip -4 route get "$EP_HOST" 2>/dev/null | head -1 || true)"
WAN_IF="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )dev \\K\\S+' || true)"
WAN_GW="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )via \\K\\S+' || true)"

${sshBuild.PROXY_CASCADE_LINES.join('\n')}

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
echo "OK: балансировка каскада применена ($(date '+%Y-%m-%d %H:%M:%S'), выходов: \${#EXIT_IFS[@]})"
`;
}

function cascadeFailoverSettingsRead() {
    const j = readJson(CASCADE_FAILOVER_FILE, null);
    const s = { ...CASCADE_FAILOVER_DEFAULTS, ...(j && typeof j === 'object' ? j : {}) };
    const domains = cascadeHostList(s.domains);
    return {
        enabled: !!s.enabled,
        domains: domains.length ? domains : CASCADE_FAILOVER_DEFAULTS.domains.slice(),
        interval: Math.max(30, Math.min(3600, Number(s.interval) || 60)),
        timeout: Math.max(3, Math.min(30, Number(s.timeout) || 5)),
        failures: Math.max(1, Math.min(10, Number(s.failures) || 3))
    };
}
function cascadeFailoverSettingsWrite(settings) {
    const s = settings || {};
    const domains = cascadeHostList(s.domains);
    const out = {
        enabled: !!s.enabled,
        domains: domains.length ? domains : CASCADE_FAILOVER_DEFAULTS.domains.slice(),
        interval: Math.max(30, Math.min(3600, Number(s.interval) || 60)),
        timeout: Math.max(3, Math.min(30, Number(s.timeout) || 5)),
        failures: Math.max(1, Math.min(10, Number(s.failures) || 3))
    };
    writeJson(CASCADE_FAILOVER_FILE, out, 0o600);
    return out;
}

function cascadeFailoverStateRead() {
    const j = readJson(CASCADE_FAILOVER_STATE, null);
    return {
        active: j && typeof j.active === 'string' && j.active ? j.active : 'primary',
        switchedAt: j && j.switchedAt ? j.switchedAt : 0,
        lastCheck: j && j.lastCheck ? j.lastCheck : 0,
        failures: j && Number.isFinite(Number(j.failures)) ? Number(j.failures) : 0,
        lastError: j && typeof j.lastError === 'string' ? j.lastError : ''
    };
}
function cascadeFailoverStateWrite(state) {
    writeJson(CASCADE_FAILOVER_STATE, state, 0o600);
}

function cascadeCipherKey() {
    return crypto.createHash('sha256')
        .update(String((SECRETS && SECRETS.sessionSecret) || 'servpanel-cascade'))
        .digest();
}
function cascadeEncrypt(text) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', cascadeCipherKey(), iv);
    const data = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
    return [iv.toString('base64'), cipher.getAuthTag().toString('base64'), data.toString('base64')].join('.');
}
function cascadeDecrypt(payload) {
    try {
        const [iv, tag, data] = String(payload || '').split('.');
        if (!iv || !tag || !data) return '';
        const decipher = crypto.createDecipheriv('aes-256-gcm', cascadeCipherKey(), Buffer.from(iv, 'base64'));
        decipher.setAuthTag(Buffer.from(tag, 'base64'));
        return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
    } catch (e) { return ''; }
}

// Сохраняем текущий основной awg1 перед первым переключением на резерв.
function ensureCascadePrimaryCopy(force = false) {
    if (!force && fs.existsSync(CASCADE_PRIMARY_COPY)) return true;
    const conf = existingCascadeConf();
    if (!conf) return false;
    try {
        writeRootFile(CASCADE_PRIMARY_COPY, readTextSafe(conf), '0600');
        return true;
    } catch (e) { return false; }
}

function cascadeFailoverStatus() {
    if (cascadeRole() !== 'ru') {
        return { applicable: false, reason: 'Резервирование настраивается на RU-входе' };
    }
    if (!existingCascadeConf()) {
        return { applicable: false, reason: 'Сначала постройте каскад' };
    }
    const settings = cascadeFailoverSettingsRead();
    const backups = cascadeBackupsRead();
    const state = cascadeFailoverStateRead();
    if (state.active !== 'primary' && !backups.some(b => b.id === state.active)) {
        state.active = 'primary';
    }
    const currentText = readTextSafe(existingCascadeConf());
    const currentEndpoint = cascadeEndpointFromText(currentText);
    const savedPrimary = fs.existsSync(CASCADE_PRIMARY_COPY) ? readTextSafe(CASCADE_PRIMARY_COPY) : '';
    const primaryEndpoint = state.active === 'primary'
        ? (currentEndpoint || cascadeEndpointFromText(savedPrimary))
        : cascadeEndpointFromText(savedPrimary);
    return {
        applicable: true,
        active: state.active,
        primary: {
            id: 'primary',
            name: 'Основной',
            endpoint: primaryEndpoint || currentEndpoint || '',
            state: state.active === 'primary' ? 'active' : 'standby'
        },
        backups: backups.map(b => ({
            id: b.id,
            name: b.name,
            endpoint: b.endpoint,
            state: b.id === state.active ? 'active' : 'standby'
        })),
        settings,
        currentEndpoint,
        primarySaved: !!savedPrimary,
        switchedAt: state.switchedAt,
        lastCheck: state.lastCheck,
        failures: state.failures,
        lastError: state.lastError
    };
}

async function waitCascadeHandshake(startedAt, seconds = 25) {
    const deadline = Date.now() + seconds * 1000;
    while (Date.now() < deadline) {
        try {
            const r = await sshRunner.run({ host: '127.0.0.1' },
                "awg show awg1 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1", 15000);
            const ts = parseInt(String(r.out || '').trim(), 10) || 0;
            if (ts >= startedAt - 5) return true;
        } catch (e) { /* ignore */ }
        await new Promise(r => setTimeout(r, 2000));
    }
    return false;
}

// Применяет произвольный awg1-конфиг: туннель, маршруты, MTProto через EU.
async function applyCascadeTunnelContent(content) {
    const conf = existingCascadeConf();
    if (!conf) throw new Error('Сначала постройте каскад');
    content = prepareCascadeBackupConf(content);
    const previous = readTextSafe(conf);
    const startedAt = Math.floor(Date.now() / 1000);
    try {
        writeRootFile(conf, content, '0600');
        await sshRunner.run({ host: '127.0.0.1' }, 'systemctl restart awg-quick@awg1', 60000);
        await new Promise(r => setTimeout(r, 2500));
        const st = await sshRunner.run({ host: '127.0.0.1' }, 'systemctl is-active awg-quick@awg1', 20000);
        if (!/active/.test(String(st.out || ''))) {
            const why = await sshRunner.run({ host: '127.0.0.1' },
                'journalctl -u awg-quick@awg1 -n 80 --no-pager 2>&1 | tail -n 40', 30000);
            throw new Error('awg1 не запустился: ' + String(why.out || '').trim().slice(-1200));
        }
        if (fs.existsSync(ROUTING_SCRIPT)) {
            const rr = await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
            if (rr.code !== 0) {
                throw new Error('маршруты не применились: ' + String(rr.out || '').trim().slice(-500));
            }
        }
        if (!await waitCascadeHandshake(startedAt, 25)) {
            throw new Error('нет рукопожатия с выбранным сервером — проверьте Endpoint и ключи резерва');
        }
        const settings = cascadeFailoverSettingsRead();
        const check = await checkCascadeDomains(settings);
        const trafficOk = check.ok;
        let proxyReconnected = false;
        let exitIp = '';
        let proxyError = '';
        if (fs.existsSync(PROXY_CASCADE_FLAG_FILE)) {
            try {
                exitIp = proxyCascadeExitIp();
                if (exitIp) {
                    applyProxyCascadeNatIp(exitIp);
                    for (const unit of ['telemt', 'kvguardd', 'mtproxyl']) {
                        try { sh('systemctl', ['restart', unit]); } catch (e) { /* ignore */ }
                    }
                    proxyReconnected = true;
                } else {
                    proxyError = 'не удалось определить EU-IP через awg1';
                }
            } catch (e) { proxyError = e.message || String(e); }
        }
        return {
            success: true,
            trafficOk,
            trafficResults: check.results,
            warning: trafficOk ? '' : 'проверка сервисов через сервер не прошла: ' +
                check.results.map(r => r.domain + '=' + r.code).join(', '),
            proxyReconnected,
            exitIp,
            proxyError
        };
    } catch (e) {
        try {
            if (previous) writeRootFile(conf, previous, '0600');
            await sshRunner.run({ host: '127.0.0.1' }, 'systemctl restart awg-quick@awg1', 60000);
            if (fs.existsSync(ROUTING_SCRIPT)) {
                await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
            }
        } catch (e2) { /* ignore */ }
        throw e;
    }
}

async function switchCascadeTarget(target, req) {
    if (cascadeBalanceEnabled()) throw new Error('Сначала выключите балансировку выходов');
    if (cascadeRole() !== 'ru') throw new Error('Резервирование доступно только на RU-входе');
    if (!existingCascadeConf()) throw new Error('Сначала постройте каскад');
    const state = cascadeFailoverStateRead();
    let id = String(target || '');
    if (!id || id === 'next') {
        const order = ['primary', ...cascadeBackupsRead().map(b => b.id)];
        const idx = Math.max(0, order.indexOf(state.active));
        id = order[(idx + 1) % order.length];
    }
    if (id === state.active) {
        return { success: true, unchanged: true, status: cascadeFailoverStatus() };
    }
    let content = '';
    let label = '';
    if (id === 'primary') {
        if (!fs.existsSync(CASCADE_PRIMARY_COPY)) throw new Error('Основной конфиг не сохранён');
        content = readTextSafe(CASCADE_PRIMARY_COPY);
        label = 'Основной';
    } else {
        const backup = cascadeBackupsRead().find(b => b.id === id);
        if (!backup) throw new Error('Резервный сервер не найден');
        content = cascadeDecrypt(backup.config_enc);
        if (!content) throw new Error('Не удалось расшифровать конфиг резерва');
        content = prepareCascadeBackupConf(content);
        label = backup.name;
        if (state.active === 'primary') ensureCascadePrimaryCopy(true);
    }
    const applied = await applyCascadeTunnelContent(content);
    state.active = id;
    state.switchedAt = Date.now();
    state.failures = 0;
    state.lastError = '';
    cascadeFailoverStateWrite(state);
    if (req) auditLog(req, 'Каскад: переключение на ' + label);
    return { ...applied, active: id, name: label, status: cascadeFailoverStatus() };
}

async function checkCascadeDomains(settings) {
    const domains = settings.domains || [];
    const results = [];
    for (const domain of domains) {
        let code = '';
        try {
            const r = await sshRunner.run({ host: '127.0.0.1' },
                `curl -4 -sS -o /dev/null -w '%{http_code}' --max-time ${settings.timeout} --interface awg1 https://${domain}`,
                (settings.timeout + 6) * 1000);
            code = String(r.out || '').trim().split('\n').pop() || '';
        } catch (e) { code = ''; }
        results.push({ domain, code: code || '000', ok: /^[1-5]\d\d$/.test(code) });
    }
    return { ok: results.some(x => x.ok), results };
}

async function tryCascadeCandidates(currentId, settings) {
    const order = ['primary', ...cascadeBackupsRead().map(b => b.id)];
    const start = Math.max(0, order.indexOf(currentId));
    const tried = [];
    for (let step = 1; step < order.length; step++) {
        const id = order[(start + step) % order.length];
        tried.push(id);
        try {
            const switched = await switchCascadeTarget(id, null);
            if (switched.trafficOk !== false) return { id, tried, ok: true };
        } catch (e) { /* пробуем следующий */ }
    }
    return { id: null, tried, ok: false };
}

let cascadeFailoverBusy = false;
async function cascadeFailoverTick() {
    if (cascadeFailoverBusy || TEST_MODE || DEMO_MODE) return;
    if (cascadeBalanceEnabled()) return;
    if (cascadeRole() !== 'ru' || !existingCascadeConf()) return;
    if (cascadeBuildJob && cascadeBuildJob.running) return;
    const settings = cascadeFailoverSettingsRead();
    if (!settings.enabled) return;
    const backups = cascadeBackupsRead();
    if (!backups.length) return;
    const state = cascadeFailoverStateRead();
    const now = Date.now();
    if (now - state.lastCheck < settings.interval * 1000) return;
    cascadeFailoverBusy = true;
    try {
        const check = await checkCascadeDomains(settings);
        state.lastCheck = now;
        if (check.ok) {
            state.failures = 0;
            state.lastError = '';
            cascadeFailoverStateWrite(state);
            return;
        }
        state.failures = (state.failures || 0) + 1;
        state.lastError = 'все проверки недоступны';
        if (state.failures >= settings.failures) {
            const result = await tryCascadeCandidates(state.active, settings);
            if (result.ok) {
                state.active = result.id;
                state.switchedAt = Date.now();
                state.failures = 0;
                state.lastError = '';
            } else {
                state.failures = 0;
                state.lastError = 'нет доступного сервера после перебора резервов';
            }
        }
        cascadeFailoverStateWrite(state);
    } catch (e) {
        state.lastError = e.message || String(e);
        cascadeFailoverStateWrite(state);
    } finally {
        cascadeFailoverBusy = false;
    }
}
setInterval(cascadeFailoverTick, 15000).unref();

let cascadeBalanceBusy = false;
let cascadeBalanceSig = '';
async function cascadeBalanceTick() {
    if (cascadeBalanceBusy || TEST_MODE || DEMO_MODE) return;
    if (!cascadeBalanceEnabled() || cascadeRole() !== 'ru' || !existingCascadeConf()) return;
    let sig = '';
    try {
        const state = cascadeBalanceRead();
        const exits = cascadeExitSnapshot(true);
        const plan = cascadeBalanceAssignments(exits, cascadeClientIps(), state.assignments, state.manual, { ...cascadeBalancePlanOpts(state), keepExisting: true });
        const healthy = exits.filter(e => e.healthy).map(e => e.id).join(',');
        const policy = String(shTry('iptables', ['-t', 'mangle', '-S', 'AWG_POLICY']) || '');
        sig = healthy + '|' + JSON.stringify(plan.assignments) +
            '|' + (state.method || 'clients') + '|' + JSON.stringify(state.capacities || {}) +
            (policy.includes('-A AWG_POLICY') ? '' : '|no-policy');
        if (sig === cascadeBalanceSig) return;
        cascadeBalanceBusy = true;
        const res = await cascadeBalanceReapply({ keepExisting: true });
        cascadeBalanceSig = (res && res.sig) || sig;
    } catch (e) {
        // Не повторяем каждые 15 секунд: скрипт тяжёлый, а панель должна жить.
        if (sig) cascadeBalanceSig = sig;
    } finally {
        cascadeBalanceBusy = false;
    }
}
setInterval(cascadeBalanceTick, 15000).unref();

// Периодический замер ширины канала для режима «по ширине канала».
// Сам замер делает iperf3 через агентские ключи, интервал задаёт пользователь.
let cascadeCapacityBusy = false;
async function cascadeCapacityTick(force) {
    if (cascadeCapacityBusy || TEST_MODE || DEMO_MODE) return;
    if (!cascadeBalanceEnabled() || cascadeRole() !== 'ru' || !existingCascadeConf()) return;
    const state = cascadeBalanceRead();
    if (state.method !== 'bandwidth') return;
    const intervalMs = Math.max(1, Number(state.intervalHours) || 24) * 3600000;
    if (!force && Date.now() - (Number(state.capacityCheckedAt) || 0) < intervalMs) return;
    cascadeCapacityBusy = true;
    let tested = 0;
    try {
        const exits = cascadeExitSnapshot(true);
        for (const exit of exits) {
            if (!exit.healthy) continue;
            if (!state.agents || !state.agents[exit.id]) continue;
            try {
                // Ширину канала меряем только внутри туннеля: внешние порты
                // iperf3/HTTPS не используются, чтобы не зависеть от фильтров
                // провайдера и не светить сервис наружу.
                const r = await iperfRunTest({ exitId: exit.id, seconds: 8, transport: 'tunnel' });
                if (r && r.capacity > 0) tested++;
            } catch (e) { /* один выход не ответил — остальные проверим */ }
        }
        const cur = cascadeBalanceRead();
        cur.capacityCheckedAt = Date.now();
        cascadeBalanceWrite(cur);
    } finally {
        cascadeCapacityBusy = false;
    }
    if (tested) {
        try { await cascadeBalanceReapply({ clientsOnly: true, keepExisting: true }); } catch (e) { /* ignore */ }
    }
}
setInterval(cascadeCapacityTick, 10 * 60 * 1000).unref();

// Суточная перетасовка: раз в день в 00:00 по Москве (UTC+3, без перехода на
// летнее время). Свежие ёмкости каналов + средняя нагрузка клиентов за сутки.
// Между перетасовками тик только добирает новых и уводит клиентов с упавших
// выходов — существующие привязки не трогаются.
function mskNow() { return new Date(Date.now() + 3 * 3600 * 1000); }
function mskDateKey() { return mskNow().toISOString().slice(0, 10); }
let cascadeDailyBusy = false;
async function cascadeDailyRebalance(force) {
    if (cascadeDailyBusy || TEST_MODE || DEMO_MODE) return { skipped: 'busy' };
    if (cascadeRole() !== 'ru' || !existingCascadeConf()) return { skipped: 'role' };
    const state = cascadeBalanceRead();
    if (state.mode !== 'balance') return { skipped: 'mode' };
    const day = mskDateKey();
    if (!force && state.lastDailyRebalance === day) return { skipped: 'done', day };
    cascadeDailyBusy = true;
    try {
        if (state.method === 'bandwidth') {
            try { await cascadeCapacityTick(true); } catch (e) { /* берём прошлые значения */ }
        }
        const fresh = cascadeBalanceRead();
        const exits = cascadeExitSnapshot(true);
        const ips = cascadeClientIps();
        const loads = clientAvgLoads(24 * 3600);
        const plan = cascadeBalanceAssignments(exits, ips, fresh.assignments, fresh.manual, {
            method: fresh.method === 'bandwidth' ? 'bandwidth' : 'clients',
            capacities: fresh.capacities,
            loads,
            keepExisting: false
        });
        const oldKeys = Object.keys(fresh.assignments || {});
        const newKeys = Object.keys(plan.assignments || {});
        const changed = oldKeys.length !== newKeys.length ||
            ips.some(ip => (plan.assignments[ip] || '') !== (fresh.assignments[ip] || ''));
        cascadeBalanceWrite({ mode: 'balance', assignments: plan.assignments, manual: fresh.manual, lastDailyRebalance: day });
        cascadeBalanceSig = '';
        if (changed) await cascadeBalanceReapply({ keepExisting: true });
        return { ok: true, day, changed, assignments: plan.assignments, loads };
    } finally {
        cascadeDailyBusy = false;
    }
}
setInterval(() => {
    try {
        if (mskNow().getUTCHours() !== 0) return;
        cascadeDailyRebalance(false).catch(() => { /* попробуем в следующую минуту */ });
    } catch (e) { /* ignore */ }
}, 60 * 1000).unref();

function cascade2EuDetails(det) {
    const out = {
        configured: true, mode: 'exit', confPath: '/etc/amnezia/amneziawg/awg1.conf',
        role: 'eu', entryPeer: null, entryEndpoint: '', traffic: 0,
        tunnelActive: false, timerActive: false, endpoint: '', endpointSource: 'awg1',
        ifaces: det && det.ifaces ? det.ifaces : [], ipsetCount: 0, ruleExists: false,
        tableRoute: '', handshakeAgo: null, lastRun: null
    };
    try {
        const ts = Number(shTry('sudo', ['bash', '-c', "awg show awg1 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1"]).trim()) || 0;
        if (ts > 0) out.handshakeAgo = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    } catch (e) { /* ignore */ }
    try {
        out.entryEndpoint = String(shTry('sudo', ['bash', '-c', "awg show awg1 endpoints 2>/dev/null | awk '{print $2}' | head -1"]) || '').trim();
        out.endpoint = out.entryEndpoint;
    } catch (e) { /* ignore */ }
    try {
        out.traffic = Number(shTry('sudo', ['bash', '-c', "awg show awg1 transfer 2>/dev/null | awk '{s+=$2+$3} END {print s+0}'"]).trim()) || 0;
    } catch (e) { /* ignore */ }
    try {
        const cnt = shTry('sudo', ['bash', '-c', "ipset list ru 2>/dev/null | grep -c '^[0-9]' || true"]).trim();
        out.ipsetCount = parseInt(cnt, 10) || 0;
    } catch (e) { /* ignore */ }
    try {
        out.ruleExists = String(shTry('ip', ['rule', 'show']) || '').includes('fwmark 0x3001');
        out.tableRoute = String(shTry('ip', ['route', 'show', 'table', '3001']) || '').trim().split('\n')[0] || '';
    } catch (e) { /* ignore */ }
    out.tunnelActive = out.handshakeAgo !== null && out.handshakeAgo < 180;
    out.failover = { applicable: false, reason: 'Резервирование настраивается на RU-входе' };
    return out;
}

function cascadeDetailsEu() {    const confPath = path.join(AWG_CONF_DIR, 'awg0.conf');
    const text = readTextSafe(confPath);
    const peer = text ? euCascadePeer(text) : null;
    const out = {
        configured: !!peer,
        mode: 'exit',
        confPath,
        role: 'eu',
        entryPeer: peer,
        entryEndpoint: '',
        traffic: 0,
        tunnelActive: false,
        timerActive: false,
        endpoint: '',
        endpointSource: '',
        ifaces: [],
        ipsetCount: 0,
        ruleExists: false,
        tableRoute: '',
        handshakeAgo: null,
        lastRun: null
    };
    if (!peer) return out;
    try {
        const hs = shTry('sudo', ['awg', 'show', 'awg0', 'latest-handshakes']).trim();
        const line = hs.split('\n').find(l => l.split('\t')[0] === peer.publicKey);
        const ts = line ? parseInt(line.split('\t')[1] || '0', 10) : 0;
        if (ts > 0) out.handshakeAgo = Math.floor(Date.now() / 1000) - ts;
    } catch (e) { /* ignore */ }
    try {
        const ep = shTry('sudo', ['awg', 'show', 'awg0', 'endpoints']).trim();
        const line = ep.split('\n').find(l => l.split('\t')[0] === peer.publicKey);
        if (line) out.entryEndpoint = line.split('\t')[1] || '';
    } catch (e) { /* ignore */ }
    try {
        const tr = shTry('sudo', ['awg', 'show', 'awg0', 'transfer']).trim();
        const line = tr.split('\n').find(l => l.split('\t')[0] === peer.publicKey);
        if (line) {
            const parts = line.split('\t');
            out.traffic = (parseInt(parts[1], 10) || 0) + (parseInt(parts[2], 10) || 0);
        }
    } catch (e) { /* ignore */ }
    out.tunnelActive = out.handshakeAgo !== null && out.handshakeAgo < 180;
    out.endpoint = out.entryEndpoint;
    out.ifaces = ['ru_host'];
    out.failover = { applicable: false, reason: 'Резервирование настраивается на RU-входе' };
    return out;
}

function cascadeDetails() {
    if (cascadeRole() === 'eu') {
        const d2 = cascade2Detect();
        if (d2.relay && d2.role === 'eu') return cascade2EuDetails(d2);
        return cascadeDetailsEu();
    }
    const conf = existingCascadeConf();
    if (TEST_MODE) {
        // В тестах не трогаем systemd/iptables и не шумим ошибками sudo
        return {
            configured: !!conf, confPath: conf || CASCADE_CONF, role: cascadeRole(),
            tunnelActive: false, timerActive: false,
            endpoint: '', endpointSource: '', ifaces: [], ipsetCount: 0, ruleExists: false, tableRoute: '', handshakeAgo: null, lastRun: null
        };
    }
    const out = {
        configured: !!conf,
        confPath: conf || CASCADE_CONF,
        role: (conf ? cascadeRoleFrom(readTextSafe(conf)) : '') || cascadeRole(),
        tunnelActive: isActive('awg-quick@awg1') === 'active',
        timerActive: isActive('awg-routing.timer') === 'active',
        endpoint: '',
        endpointSource: '',
        ifaces: [],
        ipsetCount: 0,
        ruleExists: false,
        tableRoute: '',
        handshakeAgo: null,
        lastRun: null
    };
    // Туннель (awg1): рукопожатие
    try {
        const hs = shTry('sudo', ['awg', 'show', 'awg1', 'latest-handshakes']).trim();
        if (hs) {
            const first = hs.split('\n')[0].split('\t');
            const ts = parseInt(first[1] || '0', 10);
            if (ts > 0) out.handshakeAgo = Math.floor(Date.now() / 1000) - ts;
        }
    } catch (e) { /* ignore */ }
    // Endpoint из awg1.conf: на RU дополнительно показываем, какой адрес
    // реально используется в правилах (внутренний ли публичный).
    try {
        if (conf) {
            const ini = parseIni(fs.readFileSync(conf, 'utf8'));
            if (ini.Peer && (ini.Peer || {}).Endpoint) out.endpoint = (ini.Peer || {}).Endpoint;
            const plan = cascadeEndpointPlan();
            if (plan) { out.endpointSource = plan.source; out.effectiveEndpoint = plan.raw; }
        }
    } catch (e) { /* ignore */ }
    // Маршрутизация: интерфейсы, ipset, ip rule, таблица
    try {
        const mangle = rootShTry('iptables', ['-t', 'mangle', '-S', 'PREROUTING']) +
            '\n' + rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_POLICY']);
        const matches = [...mangle.matchAll(/^\s*(?:-A\s+(?:PREROUTING|AWG_POLICY)).*?-i\s+(\S+).*?(?:--set-xmark|--set-mark)\s+0x(?:1|200[0-9a-f])/gm)];
        out.ifaces = [...new Set(matches.map(m => m[1]))];
    } catch (e) { /* ignore */ }
    try {
        const cnt = shTry('sudo', ['bash', '-c', "ipset list ru 2>/dev/null | grep -c '^[0-9]' || true"]).trim();
        out.ipsetCount = parseInt(cnt, 10) || 0;
    } catch (e) { /* ignore */ }
    try {
        const balanceMode = cascadeBalanceEnabled();
        out.balanceMode = balanceMode;
        out.ruleExists = sh('ip', ['rule', 'show']).includes('fwmark ' + (balanceMode ? '0x2001' : '0x1'));
    } catch (e) { /* ignore */ }
    // Почему туннель не поднялся: без журнала в интерфейсе видно только
    // «не активен», а причина (неверный Endpoint) остаётся в systemctl.
    if (conf && !out.tunnelActive) {
        out.tunnelState = isActive('awg-quick@awg1');
        out.routeState = isActive('awg-routing.service');
        try {
            out.tunnelError = shTry('sudo', ['bash', '-c',
                'systemctl status awg-quick@awg1 --no-pager -l 2>&1 | grep -iE "error|ошибка|fail|resolve|unreachable|endpoint" | tail -n 3'
            ]).trim().slice(0, 500);
        } catch (e) { /* ignore */ }
    }
    try {
        const table = cascadeBalanceEnabled() ? 2001 : 100;
        out.tableRoute = shTry('ip', ['route', 'show', 'table', String(table)]).trim().split('\n')[0] || '';
    } catch (e) { /* ignore */ }
    try {
        if (fs.existsSync(ROUTING_SCRIPT)) out.lastRun = fs.statSync(ROUTING_SCRIPT).mtime.toISOString();
    } catch (e) { /* ignore */ }
    try { out.failover = cascadeFailoverStatus(); }
    catch (e) { out.failover = { applicable: false, reason: e.message || String(e) }; }
    try { out.balance = cascadeBalanceStatus(false); }
    catch (e) { out.balance = { mode: 'classic', exits: [], assignments: {} }; }
    return out;
}

// Адрес туннеля каскада не должен совпадать с адресом клиента: пакеты с
// локальным адресом источника ядро отбрасывает как martian, и получается
// «рукопожатие есть, трафика нет». Возвращает {tunnel, client} или null.
function cascadeTunnelClientConflict() {
    try {
        const conf = existingCascadeConf();
        const srv = serverConfPath();
        if (!conf || !srv) return null;
        const tunnel = (readTextSafe(conf).match(/^\s*Address\s*=\s*([0-9.]+)\//m) || [])[1];
        if (!tunnel) return null;
        for (const block of readTextSafe(srv).split('[Peer]')) {
            const ip = (block.match(/^\s*AllowedIPs\s*=\s*([0-9.]+)\/32/m) || [])[1];
            if (ip !== tunnel) continue;
            const name = (block.match(/#_Name\s*=\s*(\S+)/) || [])[1] || ip;
            return { tunnel, client: name };
        }
    } catch (e) { /* ignore */ }
    return null;
}

app.get('/api/cascade/status', checkAuth, (req, res) => {
    try {
        const d = cascadeDetails();
        if (d.mode === 'exit') {
            let text = 'Каскад не настроен: клиент ru_host на EU не найден';
            let color = '#ff4c4c';
            if (d.configured) {
                if (d.handshakeAgo === null) { text = 'Каскад: вход RU не подключён (нет рукопожатия)'; color = '#ffa500'; }
                else if (d.handshakeAgo < 180) { text = `Каскад: вход RU подключён (обмен ${d.handshakeAgo} сек. назад)`; color = '#4caf50'; }
                else { text = `Каскад: вход RU потерян (${d.handshakeAgo} сек. назад)`; color = '#ff4c4c'; }
            }
            const payload = {
                ...d,
                active: d.configured && d.handshakeAgo !== null && d.handshakeAgo < 180,
                text,
                color
            };
            if (!isAdminSession(req)) {
                for (const k of ['endpoint', 'effectiveEndpoint', 'entryEndpoint', 'endpointSource', 'tunnelError', 'text']) {
                    if (typeof payload[k] === 'string') payload[k] = redactIps(payload[k]);
                }
            }
            return res.json(payload);
        }
        let text = 'Туннель EU не настроен';
        let color = '#ff4c4c';
        if (d.configured) {
            if (!d.tunnelActive) { text = 'Туннель awg1 поднят, но не активен'; color = '#ffa500'; }
            else if (d.handshakeAgo === null) { text = 'Туннель поднят, ожидание пира EU'; color = '#ffa500'; }
            else if (d.handshakeAgo < 150) { text = `Каскад работает (обмен ${d.handshakeAgo} сек. назад)`; color = '#4caf50'; }
            else { text = `Туннель awg1 поднят, рукопожатие ${d.handshakeAgo} сек. назад`; color = '#ffa500'; }
        }
        const conflict = cascadeTunnelClientConflict();
        if (conflict && color === '#4caf50') {
            text = `Каскад работает, но адрес туннеля ${conflict.tunnel} совпадает с клиентом ${conflict.client} — его трафик не пройдёт. Переустановите каскад 1.`;
            color = '#ffa500';
        }
        const payload = { ...d, active: d.configured && d.tunnelActive, text, color };
        if (!isAdminSession(req)) {
            for (const k of ['endpoint', 'effectiveEndpoint', 'entryEndpoint', 'endpointSource', 'tunnelError', 'text']) {
                if (typeof payload[k] === 'string') payload[k] = redactIps(payload[k]);
            }
        }
        res.json(payload);
    } catch (e) {
        res.json({ active: false, text: 'Ошибка проверки', color: '#ff4c4c' });
    }
});

// ---------------------------------------------------------------------------
// IPv6: полный запрет с удалением правил и без новых v6-правил при открытии портов
// ---------------------------------------------------------------------------
const IPV6_STATE_FILE = path.join(DATA_DIR, '.ipv6_block.json');
function ipv6StateRead() {
    const j = readJson(IPV6_STATE_FILE, null);
    return j && typeof j === 'object' ? j : {};
}
function ipv6StateWrite(v) {
    try { writeJson(IPV6_STATE_FILE, v, 0o600); } catch (e) { /* ignore */ }
}
function ipv6IsBlocked() {
    try {
        return String(fs.readFileSync('/proc/sys/net/ipv6/conf/all/disable_ipv6', 'utf8')).trim() === '1';
    } catch (e) {
        return !!ipv6StateRead().blocked;
    }
}
function ufwIpv6Setting() {
    return /^\s*IPV6\s*=\s*yes\s*$/mi.test(readTextSafe('/etc/default/ufw')) ? 'yes' : 'no';
}
function setUfwIpv6(value) {
    let text = readTextSafe('/etc/default/ufw');
    if (/^\s*IPV6\s*=/mi.test(text)) text = text.replace(/^\s*IPV6\s*=.*$/mi, 'IPV6=' + value);
    else text += (text.endsWith('\n') ? '' : '\n') + 'IPV6=' + value + '\n';
    writeRootFile('/etc/default/ufw', text, '0644');
}
function ip6Cleanup() {
    try {
        sh('sudo', ['bash', '-c',
            'ip6tables -P INPUT DROP 2>/dev/null || true; ' +
            'ip6tables -P FORWARD DROP 2>/dev/null || true; ' +
            'ip6tables -P OUTPUT DROP 2>/dev/null || true; ' +
            'ip6tables -F 2>/dev/null || true; ip6tables -X 2>/dev/null || true; ' +
            'ip -6 route flush table all 2>/dev/null || true'
        ], { timeout: 60000 });
    } catch (e) { /* ignore */ }
}

app.get('/api/ipv6/status', checkAuth, (req, res) => {
    const st = ipv6StateRead();
    const sysctlBlocked = ipv6IsBlocked();
    const ufwIpv6 = ufwIpv6Setting();
    res.json({
        success: true,
        blocked: sysctlBlocked && ufwIpv6 === 'no',
        sysctlBlocked,
        ufwIpv6,
        blockedAt: st.blockedAt || null,
        originalUfwIpv6: st.ufwIpv6 || null
    });
});

app.post('/api/ipv6/block', checkAuth, requireAdmin, (req, res) => {
    try {
        const st = ipv6StateRead();
        if (!st.blocked) {
            ipv6StateWrite({
                blocked: true,
                blockedAt: Date.now(),
                ufwIpv6: ufwIpv6Setting(),
                ufwActive: isActive('ufw') === 'active'
            });
        }
        writeRootFile('/etc/sysctl.d/99-servpanel-ipv6.conf',
            'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n', '0644');
        // UFW больше не должен добавлять v6-правила при ufw allow.
        setUfwIpv6('no');
        if (isActive('ufw') === 'active') {
            try { sh('sudo', ['ufw', 'reload'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        }
        try { sh('sudo', ['sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=1'], { timeout: 30000 }); } catch (e) { /* ignore */ }
        try { sh('sudo', ['sysctl', '-w', 'net.ipv6.conf.default.disable_ipv6=1'], { timeout: 30000 }); } catch (e) { /* ignore */ }
        try { sh('sudo', ['sysctl', '--system'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        ip6Cleanup();
        auditLog(req, 'IPv6 запрещён: правила ip6tables удалены, UFW без IPv6');
        res.json({ success: true, blocked: true, ufwIpv6: 'no' });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось запретить IPv6: ' + (e.message || e) });
    }
});

app.post('/api/ipv6/unblock', checkAuth, requireAdmin, (req, res) => {
    try {
        const st = ipv6StateRead();
        const restoreUfw = st.ufwIpv6 === 'yes' ? 'yes' : st.ufwIpv6 === 'no' ? 'no' : 'yes';
        try { fs.unlinkSync('/etc/sysctl.d/99-servpanel-ipv6.conf'); } catch (e) { /* нет файла */ }
        try { sh('sudo', ['sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=0'], { timeout: 30000 }); } catch (e) { /* ignore */ }
        try { sh('sudo', ['sysctl', '-w', 'net.ipv6.conf.default.disable_ipv6=0'], { timeout: 30000 }); } catch (e) { /* ignore */ }
        setUfwIpv6(restoreUfw);
        // Снимаем DROP-политики и старые цепочки; UFW вернёт разрешённые v6-правила.
        try {
            sh('sudo', ['bash', '-c',
                'ip6tables -P INPUT ACCEPT 2>/dev/null || true; ' +
                'ip6tables -P FORWARD ACCEPT 2>/dev/null || true; ' +
                'ip6tables -P OUTPUT ACCEPT 2>/dev/null || true; ' +
                'ip6tables -F 2>/dev/null || true; ip6tables -X 2>/dev/null || true'
            ], { timeout: 60000 });
        } catch (e) { /* ignore */ }
        if (isActive('ufw') === 'active') {
            try { sh('sudo', ['ufw', 'reload'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        }
        try { fs.unlinkSync(IPV6_STATE_FILE); } catch (e) { /* нет файла */ }
        auditLog(req, 'IPv6 разрешён: правила UFW восстановлены');
        res.json({ success: true, blocked: false, ufwIpv6: restoreUfw });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось разрешить IPv6: ' + (e.message || e) });
    }
});

// ---------------------------------------------------------------------------
// UFW
// ---------------------------------------------------------------------------
const UFW_STATUS_RE = /^\[\s*(\d+)\]\s+(.*?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.*)$/;

function ufwParseStatusLine(line) {
    const m = String(line).match(UFW_STATUS_RE);
    if (!m) return null;
    return {
        id: m[1],
        to: m[2].trim(),
        action: (m[3] + (m[4] ? ' ' + m[4] : '')).toUpperCase(),
        from: m[5].trim()
    };
}

// Правила, добавленные через `ufw allow`, но ещё не применённые: при
// выключенном UFW `ufw status` их не показывает. Читаем `ufw show added`,
// чтобы панель не выглядела пустой.
function ufwParseAddedLine(line) {
    const m = String(line).trim().match(/^ufw\s+(allow|deny|reject|limit)\s+(.*)$/i);
    if (!m) return null;
    let action = m[1].toUpperCase();
    let rest = m[2].trim();
    let iface = '';
    const dir = rest.match(/^(in|out)\s+on\s+(\S+)(?:\s+|$)/i);
    if (dir) {
        action += ' ' + dir[1].toUpperCase();
        iface = dir[2];
        rest = rest.slice(dir[0].length).trim();
    }
    const fromM = rest.match(/\bfrom\s+(\S+)/i);
    const from = fromM ? fromM[1] : '';
    const portM = rest.match(/\bport\s+(\d+)/i);
    const protoM = rest.match(/\bproto\s+(tcp|udp|any)\b/i);
    let to = '';
    if (portM) to = portM[1] + (protoM ? '/' + protoM[1].toLowerCase() : '');
    else if (/^app\s+/i.test(rest)) to = rest.replace(/^app\s+/i, '').replace(/^['"]|['"]$/g, '');
    else if (/^from\s+/i.test(rest)) to = 'Anywhere';
    else to = rest;
    if (!to) to = iface ? ('on ' + iface) : 'Anywhere';
    return { id: null, to, action, from, raw: String(line).trim() };
}

function ufwReadList() {
    const raw = sh('sudo', ['ufw', 'status', 'numbered']);
    const active = /^\s*Status:\s*active\b/im.test(raw);
    const rules = raw.split('\n').map(ufwParseStatusLine).filter(Boolean);
    if (!rules.length) {
        let added = '';
        try { added = String(sh('sudo', ['ufw', 'show', 'added']) || ''); } catch (e) { added = ''; }
        for (const line of added.split('\n')) {
            if (!/^\s*ufw\s+/i.test(line)) continue;
            const rule = ufwParseAddedLine(line);
            if (rule) rules.push(rule);
        }
    }
    return { active, rules, raw };
}

app.get('/api/ufw', checkAuth, (req, res) => {
    try {
        const ufw = ufwReadList();
        const ssOut = sh('sudo', ['ss', '-tunlp']).trim().split('\n').slice(1);
        const ports = ssOut.filter(l => l).map(line => {
            const parts = line.trim().split(/\s+/);
            if (parts.length < 6) return null;
            const local = parts[4] || '';
            const port = Number((local.match(/:(\d+)$/) || [])[1]) || 0;
            const pm = line.match(/users:\(\("([^"]+)",pid=(\d+)/);
            return {
                proto: parts[0],
                state: parts[1],
                addr: local,
                port,
                proc: pm ? pm[1] : '',
                pid: pm ? Number(pm[2]) : 0
            };
        }).filter(Boolean).sort((a, b) => (a.port - b.port) || String(a.proto).localeCompare(String(b.proto)));
        const f2b = ufw.rules.filter(ufwIsFail2banRow);
        const rules = ufw.rules.filter(r => !ufwIsFail2banRow(r));
        const ips = [...new Set(f2b.map(r => String(r.from || '').split('#')[0].trim()).filter(Boolean))];
        res.json({
            rules,
            fail2banRules: f2b,
            fail2ban: { count: f2b.length, ips },
            ports,
            active: ufw.active
        });
    } catch (e) { res.status(500).json({ error: 'Ошибка' }); }
});

app.post('/api/ufw', checkAuth, (req, res) => {
    const { port, proto, iface } = req.body || {};
    if (!isPort(port)) return res.status(400).json({ error: 'Укажите корректный порт (1-65535)' });
    if (proto && !['tcp', 'udp', 'any'].includes(proto)) return res.status(400).json({ error: 'Неверный протокол' });
    if (iface && iface !== 'any' && !(IFACE_RE.test(iface) && existingIfaces().includes(iface))) {
        return res.status(400).json({ error: 'Неверный интерфейс' });
    }
    try {
        const args = ['ufw', 'allow'];
        if (iface && iface !== 'any') args.push('in', 'on', iface);
        args.push('to', 'any', 'port', String(port));
        if (proto && proto !== 'any') args.push('proto', proto);
        sh('sudo', args);
        sh('sudo', ['ufw', 'reload']);
        auditLog(req, `UFW: открыт порт ${port}/${proto || 'any'}`);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Ошибка добавления' }); }
});

function ufwNormSpec(s) {
    return String(s || '').replace(/\s*\(v6\)\s*/gi, '').trim();
}
function ufwIsFail2banRow(row) {
    return /#\s*by\s*Fail2Ban/i.test(String((row && row.from) || ''));
}
function ufwStatusRows() {
    return sh('sudo', ['ufw', 'status', 'numbered']).split('\n').map(ufwParseStatusLine).filter(Boolean);
}
// Удаляет только оставшиеся UFW-правила Fail2Ban (после unban).
function clearFail2banUfwRules() {
    const rows = ufwStatusRows().filter(ufwIsFail2banRow);
    const ids = [...new Set(rows.map(r => r.id))].sort((a, b) => Number(b) - Number(a));
    for (const id of ids) {
        try { sh('sudo', ['ufw', '--force', 'delete', id]); } catch (e) { /* ignore */ }
    }
    if (ids.length) {
        try { sh('sudo', ['ufw', 'reload'], { timeout: 60000 }); } catch (e) { /* ignore */ }
    }
    return ids.length;
}
// Удаляет правило по порту/действию (вместе с IPv6-двойником) или по номеру.
// Возвращает список реально удалённых номеров.
function deleteUfwSpecs(specs) {
    const rows = ufwStatusRows();
    const ids = new Set();
    for (const spec of (Array.isArray(specs) ? specs : [])) {
        let target = null;
        if (spec && spec.to) {
            target = rows.find(r => ufwNormSpec(r.to) === ufwNormSpec(spec.to) && (!spec.action || r.action === spec.action));
        } else if (spec && spec.id) {
            target = rows.find(r => r.id === String(spec.id));
        }
        if (!target) continue;
        const targetF2b = ufwIsFail2banRow(target);
        for (const r of rows) {
            if (ufwIsFail2banRow(r) !== targetF2b) continue;
            if (ufwNormSpec(r.to) === ufwNormSpec(target.to) && r.action === target.action) ids.add(r.id);
        }
    }
    for (const id of [...ids].sort((a, b) => Number(b) - Number(a))) {
        sh('sudo', ['ufw', '--force', 'delete', id]);
    }
    if (ids.size) {
        try { sh('sudo', ['ufw', 'reload'], { timeout: 60000 }); } catch (e) { /* ignore */ }
    }
    return [...ids];
}

app.delete('/api/ufw/:id', checkAuth, (req, res) => {
    const id = String(req.params.id);
    if (!/^\d{1,5}$/.test(id)) return res.status(400).json({ error: 'Неверный номер правила' });
    const wantTo = String(req.query.to || '').trim();
    const wantAction = String(req.query.action || '').trim();
    try {
        const deleted = deleteUfwSpecs([{ id, to: wantTo, action: wantAction }]);
        if (!deleted.length) return res.status(404).json({ error: 'Правило уже удалено или изменилось' });
        auditLog(req, `UFW: удалено правило ${wantTo || ('#' + id)} (${deleted.length} шт., включая IPv6-двойники)`);
        res.json({ success: true, deleted, rule: wantTo || id });
    } catch (e) { res.status(500).json({ error: 'Ошибка удаления' }); }
});

app.post('/api/ufw/bulk-delete', checkAuth, (req, res) => {
    const rules = Array.isArray((req.body || {}).rules) ? req.body.rules : [];
    if (!rules.length) return res.status(400).json({ error: 'Не выбраны правила' });
    if (rules.length > 500) return res.status(400).json({ error: 'Слишком много правил за один раз' });
    try {
        const deleted = deleteUfwSpecs(rules);
        auditLog(req, `UFW: массово удалено правил: ${deleted.length}`);
        res.json({ success: true, deleted });
    } catch (e) { res.status(500).json({ error: 'Ошибка массового удаления' }); }
});

// ---------------------------------------------------------------------------
// iptables: базовые цепочки filter. Показываем INPUT/FORWARD/OUTPUT,
// правила UFW (переходы в ufw-*) защищены от удаления.
// ---------------------------------------------------------------------------
const IPTABLES_CHAINS = ['INPUT', 'FORWARD', 'OUTPUT'];

function iptablesSpecTokens(spec) {
    const out = [];
    let cur = '', quote = null, esc = false;
    for (const ch of String(spec || '')) {
        if (esc) { cur += ch; esc = false; continue; }
        if (ch === '\\') { esc = true; continue; }
        if (quote) {
            if (ch === quote) quote = null; else cur += ch;
            continue;
        }
        if (ch === '"' || ch === "'") { quote = ch; continue; }
        if (/\s/.test(ch)) {
            if (cur) { out.push(cur); cur = ''; }
            continue;
        }
        cur += ch;
    }
    if (cur) out.push(cur);
    return out;
}

function readIptablesRules() {
    const rules = [];
    for (const chain of IPTABLES_CHAINS) {
        let text = '';
        try { text = rootShTry('iptables', ['-S', chain], { maxBuffer: 4 * 1024 * 1024 }); } catch (e) { text = ''; }
        for (const raw of String(text || '').split('\n')) {
            const spec = raw.trim();
            if (!spec.startsWith('-A ')) continue;
            const parts = iptablesSpecTokens(spec);
            if (parts[0] !== '-A' || parts[1] !== chain) continue;
            const j = parts.indexOf('-j');
            const target = j >= 0 ? (parts[j + 1] || '') : '';
            const ufwManaged = /^ufw-/.test(target);
            rules.push({
                id: crypto.createHash('sha1').update(spec).digest('hex').slice(0, 16),
                chain,
                spec,
                target: target || '-',
                deletable: !ufwManaged,
                ufwManaged
            });
        }
    }
    return rules;
}

app.get('/api/iptables', checkAuth, (req, res) => {
    try {
        res.json({ chains: IPTABLES_CHAINS, rules: readIptablesRules(), splitDebug: splitAccountingDebug });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать iptables: ' + e.message });
    }
});

app.post('/api/iptables/split-test', checkAuth, requireAdmin, (req, res) => {
    try {
        ensureSplitAccounting(lastClientsSnapshot, true);
        res.json({ debug: splitAccountingDebug, chain: String(rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT']) || '') });
    } catch (e) {
        res.status(500).json({ error: e.message, debug: splitAccountingDebug });
    }
});

app.post('/api/iptables', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const chain = String(body.chain || 'INPUT').toUpperCase();
    if (!IPTABLES_CHAINS.includes(chain)) return res.status(400).json({ error: 'Недопустимая цепочка' });
    const proto = String(body.proto || 'tcp').toLowerCase();
    if (!['tcp', 'udp', 'icmp', 'any'].includes(proto)) return res.status(400).json({ error: 'Недопустимый протокол' });
    const action = String(body.action || 'ACCEPT').toUpperCase();
    if (!['ACCEPT', 'DROP', 'REJECT'].includes(action)) return res.status(400).json({ error: 'Недопустимое действие' });
    const port = String(body.port || '').trim();
    if (port && !isPort(port)) return res.status(400).json({ error: 'Некорректный порт (1-65535)' });
    if (port && !['tcp', 'udp'].includes(proto)) return res.status(400).json({ error: 'Порт можно указать только для TCP/UDP' });
    const ipRe = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;
    const src = String(body.src || '').trim();
    const dst = String(body.dst || '').trim();
    if (src && !ipRe.test(src)) return res.status(400).json({ error: 'Некорректный адрес источника' });
    if (dst && !ipRe.test(dst)) return res.status(400).json({ error: 'Некорректный адрес назначения' });
    const comment = String(body.comment || '').trim().slice(0, 64).replace(/[^A-Za-z0-9 _.\-]/g, '');
    const insert = body.insert !== false;
    const args = ['iptables', insert ? '-I' : '-A', chain];
    if (insert) args.push('1');
    if (proto !== 'any') args.push('-p', proto);
    if (src) args.push('-s', src);
    if (dst) args.push('-d', dst);
    if (port) args.push('--dport', port);
    if (comment) args.push('-m', 'comment', '--comment', comment);
    args.push('-j', action);
    try {
        sh('sudo', args);
        auditLog(req, `iptables: добавлено ${chain} ${proto} ${src || 'any'} -> ${dst || 'any'}${port ? ':' + port : ''} ${action}`);
        res.json({ success: true, spec: args.slice(1).join(' ') });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось добавить правило iptables' });
    }
});

app.delete('/api/iptables/:id', checkAuth, requireAdmin, (req, res) => {
    const id = String(req.params.id || '');
    if (!/^[a-f0-9]{8,40}$/.test(id)) return res.status(400).json({ error: 'Некорректный идентификатор правила' });
    try {
        const rule = readIptablesRules().find(r => r.id === id);
        if (!rule) return res.status(404).json({ error: 'Правило не найдено (список изменился)' });
        if (!rule.deletable) return res.status(400).json({ error: 'Правило управляется UFW и защищено от удаления' });
        const parts = iptablesSpecTokens(rule.spec);
        if (parts[0] !== '-A' || !IPTABLES_CHAINS.includes(parts[1])) return res.status(400).json({ error: 'Некорректное правило' });
        sh('sudo', ['iptables', '-D', rule.chain, ...parts.slice(2)]);
        auditLog(req, `iptables: удалено правило ${rule.chain} ${parts.slice(2).join(' ')}`);
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось удалить правило iptables' });
    }
});

// ---------------------------------------------------------------------------
// Сетевые инструменты: статус
// ---------------------------------------------------------------------------
app.get('/api/tools/status', checkAuth, (req, res) => {
    let ruCount = 0, ruActive = false, ruIfaces = [], ruAllPorts = false;
    try {
        const count = rootShTry('bash', ['-c', "ipset list ru_block 2>/dev/null | grep -c '^[0-9]' || true"]).trim();
        ruCount = parseInt(count, 10) || 0;
        const forward = rootShTry('iptables', ['-S', 'FORWARD']);
        // Ищем ru_block в любом месте правила: в режиме «только порты» перед
        // --match-set стоит -p tcp/udp, а не -m set сразу после -i.
        const matches = [...forward.matchAll(/-A FORWARD .*?-i\s+(\S+).*?--match-set ru_block/g)];
        ruIfaces = [...new Set(matches.map(m => m[1]))];
        // Правило без --dport блокирует все порты; с --dport — только выбранные.
        ruAllPorts = forward.split('\n').some(l => l.includes('ru_block') && /-i\s+\S+\s+-m set --match-set ru_block\s+dst\s+-j DROP/.test(l));
        // Без правил в FORWARD один ipset ничего не блокирует — не показываем
        // «активно» только из-за непустого списка.
        ruActive = ruCount > 0 && ruIfaces.length > 0;
    } catch (e) { /* ignore */ }

    let cascActive = false, cascIfaces = [];
    try {
        const mangle = rootShTry('iptables', ['-t', 'mangle', '-S', 'PREROUTING']) +
            '\n' + rootShTry('iptables', ['-t', 'mangle', '-S', 'AWG_POLICY']);
        const matches = [...mangle.matchAll(/^\s*(?:-A\s+(?:PREROUTING|AWG_POLICY)).*?-i\s+(\S+).*?(?:--set-xmark|--set-mark)\s+0x(?:1|200[0-9a-f])/gm)];
        cascIfaces = [...new Set(matches.map(m => m[1]))];
        cascActive = cascIfaces.length > 0;
    } catch (e) { /* ignore */ }

    let dnsActive = false, dnsTarget = '', dnsIfaces = [];
    try {
        const nat = rootShTry('iptables', ['-t', 'nat', '-S', 'PREROUTING']);
        const dnat = [...nat.matchAll(/-A PREROUTING -i\s+(\S+).*?--dport 53 -j DNAT --to-destination\s+(\S+)/g)];
        const redirect = [...nat.matchAll(/-A PREROUTING -i\s+(\S+).*?--dport 53 -j REDIRECT --to-ports\s+(\d+)/g)];
        dnsIfaces = [...new Set([...dnat, ...redirect].map(m => m[1]))];
        if (dnat.length > 0) dnsTarget = dnat[0][2];
        else if (redirect.length > 0) dnsTarget = `127.0.0.1:${redirect[0][2]}`;
        dnsActive = dnsIfaces.length > 0;
    } catch (e) { /* ignore */ }

    // Каскад и GeoIP-блокировка на одном интерфейсе противоречат друг другу:
    // каскад отправляет RU-адреса напрямую, а ru_block их дропает.
    const conflictIfaces = ruIfaces.filter(i => cascIfaces.includes(i));

    res.json({
        ruDrop: { active: ruActive, count: ruCount, ifaces: ruIfaces, allPorts: ruAllPorts },
        cascade: { active: cascActive, ifaces: cascIfaces },
        dns: { active: dnsActive, ifaces: dnsIfaces, target: dnsTarget },
        conflictIfaces
    });
});

// ---------------------------------------------------------------------------
// GeoIP-блокировка RU-трафика
// ---------------------------------------------------------------------------
app.post('/api/tools/rudrop', checkAuth, (req, res) => {
    const { ifaces, schedule, enable } = req.body || {};

    // Сначала всегда снимаем старые правила/ipset. Важно: удаляем и
    // портовые правила, иначе при повторном включении они дублируются.
    const removeRuRules = () => {
        try {
            const forward = rootShTry('iptables', ['-S', 'FORWARD']);
            forward.split('\n').forEach(rule => {
                if (rule.includes('ru_block')) {
                    const args = rule.replace(/^-A FORWARD /, '').split(/\s+/).filter(Boolean);
                    if (args.length) { try { rootSh('iptables', ['-D', 'FORWARD', ...args]); } catch (e) { /* ignore */ } }
                }
            });
        } catch (e) { /* ignore */ }
    };
    removeRuRules();

    if (!enable) {
        try { rootSh('rm', ['-f', '/etc/cron.d/ru-drop-refresh', '/root/awg/ru-drop.sh']); } catch (e) { /* ignore */ }
        try { rootSh('ipset', ['destroy', 'ru_block']); } catch (e) { /* ignore */ }
        auditLog(req, 'GeoIP-блокировка выключена');
        return res.json({ success: true });
    }

    if (!validGeoIfaces(ifaces)) return res.status(400).json({ error: 'Выберите существующие интерфейсы' });
    const scheduleVal = String(schedule || 'weekly');
    const cronLine = scheduleVal === 'daily' ? '0 4 * * *' : (scheduleVal === 'weekly' ? '0 4 * * 1' : '');
    const ports = String((req.body && req.body.ports) || '').trim();
    const portsArr = ports ? [...new Set(ports.split(',').map(p => p.trim()).filter(Boolean))] : [];
    if (!portsArr.every(p => isPort(p))) return res.status(400).json({ error: 'Неверный список портов' });
    const mode = portsArr.length ? 'ports' : 'all';
    const customUrl = String((req.body && req.body.customUrl) || '').trim();
    const listMode = String((req.body && req.body.listMode) || 'opencck');
    let sourceType = 'url';
    let zoneUrl = RU_GEOIP_SOURCES.opencck;
    let fallbackUrls = [RU_GEOIP_SOURCES.antifilter];
    let minValid = 1000;
    if (listMode === 'standard' || listMode === 'antifilter') {
        zoneUrl = RU_GEOIP_SOURCES.antifilter;
        fallbackUrls = [RU_GEOIP_SOURCES.opencck];
    } else if (listMode === 'custom') {
        if (!customUrl) return res.status(400).json({ error: 'Укажите URL списка' });
        if (!validGeoUrl(customUrl)) {
            return res.status(400).json({
                error: 'Неверный URL списка',
                detail: 'Нужен https:// URL без пробелов и кавычек, длиной до 8192 символов.'
            });
        }
        zoneUrl = customUrl;
        fallbackUrls = [];
        minValid = 1;
    } else if (listMode === 'upload' || listMode === 'file') {
        sourceType = 'file';
        zoneUrl = '';
        fallbackUrls = [];
        minValid = 1;
    } else if (listMode !== 'opencck') {
        return res.status(400).json({ error: 'Неизвестный источник списка' });
    }

    // URL уже прошли проверку; подставляем в bash-массив в кавычках.
    const urlsLiteral = [zoneUrl, ...fallbackUrls].filter(Boolean).map(u => `"${u}"`).join(' ');
    const cronContent =
        `@reboot root sleep 30 && /bin/bash /root/awg/ru-drop.sh >/var/log/ru-drop.log 2>&1\n` +
        (cronLine ? `${cronLine} root /bin/bash /root/awg/ru-drop.sh >/var/log/ru-drop.log 2>&1\n` : '');

    const scriptContent = `#!/bin/bash
set -euo pipefail
IFACES=(${ifaces.join(' ')})
MODE="${mode}"
PORTS="${portsArr.join(' ')}"
SOURCE_TYPE="${sourceType}"
MIN_VALID="${minValid}"
URLS=(${urlsLiteral})
AWG_DIR="/root/awg"
# Отдельный файл: не перетираем ru.zone, который использует каскад.
RU_ZONE="$AWG_DIR/ru-drop.zone"
mkdir -p "$AWG_DIR"
exec 9>"$AWG_DIR/ru-drop.lock"
flock -n 9 || { echo "Уже запущен" >&2; exit 1; }

# На минимальных образах ipset не установлен — ставим его сами.
ensure_ipset() {
  command -v ipset >/dev/null 2>&1 && return 0
  echo "ipset не найден, устанавливаю..." >&2
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ipset || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y ipset || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y ipset || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache ipset || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm ipset || true
  fi
  command -v ipset >/dev/null 2>&1
}
ensure_ipset || { echo "Не удалось установить ipset. Установите вручную: apt install ipset (или dnf install ipset)" >&2; exit 3; }

if [ "$SOURCE_TYPE" = "file" ]; then
  [ -s "$RU_ZONE" ] || { echo "Файл списка не найден. Загрузите его заново." >&2; exit 2; }
  valid=$(grep -cE '^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' "$RU_ZONE" || true)
  [ "$valid" -ge "$MIN_VALID" ] || { echo "В файле нет IPv4/CIDR." >&2; exit 2; }
else
  ok=0
  last_err=""
  for url in "\${URLS[@]}"; do
    if curl -fsS --retry 2 --connect-timeout 10 --max-time 60 -o "$RU_ZONE.tmp" "$url"; then
      valid=$(grep -cE '^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' "$RU_ZONE.tmp" || true)
      if [ "$valid" -ge "$MIN_VALID" ]; then
        mv -f "$RU_ZONE.tmp" "$RU_ZONE"
        ok=1
        break
      fi
      last_err="Источник $url: найдено $valid адресов, нужно минимум $MIN_VALID"
    else
      last_err="Не удалось скачать источник: $url"
    fi
  done
  if [ "$ok" -ne 1 ]; then
    rm -f "$RU_ZONE.tmp"
    echo "\${last_err:-Не удалось загрузить список}" >&2
    exit 1
  fi
fi
ipset create ru_block hash:net -exist
ipset create ru_tmp hash:net -exist
ipset flush ru_tmp
awk 'NF { print "add ru_tmp " $0 " -exist" }' "$RU_ZONE" | ipset restore -exist
ipset swap ru_tmp ru_block
ipset destroy ru_tmp

# Убираем все прежние правила ru_block (включая портовые), чтобы не плодить дубли.
while IFS= read -r rule; do
  [ -n "$rule" ] || continue
  # shellcheck disable=SC2086
  iptables -w 5 -D FORWARD \${rule#-A FORWARD } 2>/dev/null || true
done < <(iptables -S FORWARD | grep 'ru_block' || true)

for AWG_IF in "\${IFACES[@]}"; do
  if [ "$MODE" = "ports" ]; then
    for PORT in $PORTS; do
      iptables -w 5 -I FORWARD 1 -i "$AWG_IF" -p tcp --dport "$PORT" -m set --match-set ru_block dst -j DROP
      iptables -w 5 -I FORWARD 1 -i "$AWG_IF" -p udp --dport "$PORT" -m set --match-set ru_block dst -j DROP
    done
  else
    iptables -w 5 -I FORWARD 1 -i "$AWG_IF" -m set --match-set ru_block dst -j DROP
  fi
done
# Разрешаем уже установленные соединения (правило должно быть выше DROP).
for AWG_IF in "\${IFACES[@]}"; do
  iptables -w 5 -I FORWARD 1 -i "$AWG_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done
echo "OK"
`;
    try {
        writeRootFile('/root/awg/ru-drop.sh', scriptContent, '0755');
        // Cron — только автообновление. Если /etc/cron.d недоступен, сама
        // блокировка всё равно должна включиться, поэтому не валим запрос.
        let cronWarning = '';
        try {
            writeRootFile('/etc/cron.d/ru-drop-refresh', cronContent, '0644');
        } catch (e) {
            cronWarning = String(e.stderr || e.message || '').trim().slice(-800) ||
                'не удалось записать /etc/cron.d/ru-drop-refresh';
        }
        // 5 минут: на минимальных образах первый запуск может доустанавливать ipset.
        const beforeSet = readIpsetEntries('ru_block');
        rootExecFile('/root/awg/ru-drop.sh', [], { timeout: 300000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
            if (err) {
                let detail = String(stderr || stdout || err.message || '').trim();
                if (!detail) {
                    try {
                        detail = fs.readFileSync('/var/log/ru-drop.log', 'utf8').trim().split(/\r?\n/).slice(-8).join('\n');
                    } catch (e) { /* ignore */ }
                }
                detail = detail.slice(-1200);
                auditLog(req, `GeoIP-блокировка: ошибка загрузки списка ${detail}`.slice(0, 900));
                return res.status(500).json({ error: 'Ошибка загрузки базы GeoIP', detail });
            }
            const afterSet = readIpsetEntries('ru_block');
            let zoneLines = 0;
            try {
                zoneLines = fs.readFileSync('/root/awg/ru-drop.zone', 'utf8')
                    .split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith('#')).length;
            } catch (e) { /* ignore */ }
            const added = [...afterSet].filter(x => !beforeSet.has(x)).length;
            const removed = [...beforeSet].filter(x => !afterSet.has(x)).length;
            auditLog(req, `GeoIP-блокировка включена для: ${ifaces.join(', ')} (${afterSet.size} правил, +${added}/-${removed})`);
            const payload = {
                success: true,
                count: afterSet.size,
                before: beforeSet.size,
                added,
                removed,
                zoneLines,
                ifaces,
                schedule: scheduleVal,
                listMode
            };
            if (cronWarning) {
                payload.warning = 'Блокировка включена, но автообновление не настроено: ' + cronWarning;
            }
            res.json(payload);
        });
    } catch (e) {
        let detail = String(e.stderr || e.stdout || e.message || '').trim().slice(-1200);
        if (!detail) detail = 'Не удалось записать /root/awg/ru-drop.sh.';
        auditLog(req, `GeoIP-блокировка: ошибка установки скрипта ${detail}`.slice(0, 900));
        res.status(500).json({ error: 'Ошибка установки скрипта', detail });
    }
});

// Загрузка своего списка IP/CIDR. Принимаем любой текстовый формат:
// из файла извлекаются все IPv4 и подсети, остальное игнорируется.
app.post('/api/tools/rudrop/upload', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const name = String(body.name || 'list.txt').replace(/[\r\n]/g, ' ').slice(0, 120);
    const data = String(body.data || '');
    if (!data) return res.status(400).json({ error: 'Файл не передан' });
    if (data.length > 14 * 1024 * 1024) return res.status(413).json({ error: 'Файл слишком большой (максимум 10 МБ)' });

    let text;
    try {
        text = Buffer.from(data, 'base64').toString('utf8');
    } catch (e) {
        return res.status(400).json({ error: 'Не удалось прочитать файл' });
    }
    const list = parseIpList(text);
    if (!list.length) return res.status(400).json({ error: 'В файле не найдено IPv4-адресов или подсетей' });
    if (list.length > 2000000) return res.status(413).json({ error: 'Слишком много адресов (максимум 2 000 000)' });

    if (TEST_MODE || DEMO_MODE) {
        return res.json({ success: true, count: list.length, name, demo: true });
    }
    try {
        writeRootFile('/root/awg/ru-drop.zone', list.join('\n') + '\n', '0644');
        auditLog(req, `GeoIP: загружен свой список «${name}» (${list.length} адресов)`);
        res.json({ success: true, count: list.length, name });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сохранить список на сервере' });
    }
});

// ---------------------------------------------------------------------------
// Перехват DNS
// ---------------------------------------------------------------------------
// Удаляем все DNS-правила панели на интерфейсе (DNAT/REDIRECT :53 и DROP :853).
// Перечисляем правила через iptables -S, а не полагаемся только на oldIfaces:
// так не остаются дубли, если предыдущее состояние не прочиталось.
function removeDnsRules(iface, target) {
    if (!IFACE_RE.test(String(iface))) return;
    try {
        const nat = rootShTry('iptables', ['-t', 'nat', '-S', 'PREROUTING']);
        nat.split('\n').forEach(rule => {
            if (!rule.startsWith('-A PREROUTING ') || !rule.includes('--dport 53')) return;
            if (!new RegExp(`-i\\s+${iface.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:\\s|$)`).test(rule)) return;
            if (!rule.includes('DNAT') && !rule.includes('REDIRECT')) return;
            const args = rule.replace(/^-A PREROUTING /, '').split(/\s+/).filter(Boolean);
            if (args.length) { try { sh('sudo', ['iptables', '-t', 'nat', '-D', 'PREROUTING', ...args]); } catch (e) { /* ignore */ } }
        });
    } catch (e) { /* ignore */ }
    // На случай, если iptables -S недоступен, пробуем удалить точное правило.
    if (isDnsTarget(target)) {
        const parts = String(target).split(':');
        const ip = parts[0], port = parts[1] || '53';
        for (const proto of ['udp', 'tcp']) {
            try {
                if (ip.startsWith('127.')) {
                    sh('sudo', ['iptables', '-t', 'nat', '-D', 'PREROUTING', '-i', iface, '-p', proto,
                        '--dport', '53', '-j', 'REDIRECT', '--to-ports', port]);
                } else {
                    sh('sudo', ['iptables', '-t', 'nat', '-D', 'PREROUTING', '-i', iface, '-p', proto,
                        '--dport', '53', '-j', 'DNAT', '--to-destination', target]);
                }
            } catch (e) { /* ignore */ }
        }
    }
    try {
        const forward = rootShTry('iptables', ['-S', 'FORWARD']);
        forward.split('\n').forEach(rule => {
            if (!rule.startsWith('-A FORWARD ') || !rule.includes('--dport 853') || !rule.includes('-j DROP')) return;
            if (!new RegExp(`-i\\s+${iface.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:\\s|$)`).test(rule)) return;
            const args = rule.replace(/^-A FORWARD /, '').split(/\s+/).filter(Boolean);
            if (args.length) { try { sh('sudo', ['iptables', '-D', 'FORWARD', ...args]); } catch (e) { /* ignore */ } }
        });
    } catch (e) { /* ignore */ }
}

app.post('/api/tools/dns', checkAuth, (req, res) => {
    const { ifaces, target, enable, oldIfaces, oldTarget } = req.body || {};

    // Снятие старых правил (и на старых интерфейсах, и на выбранных — чтобы
    // смена цели не оставляла второе правило с прежним IP).
    if (Array.isArray(oldIfaces) && oldIfaces.length > 0) {
        oldIfaces.forEach(oldIface => removeDnsRules(oldIface, oldTarget));
    }

    if (enable) {
        if (!validIfaces(ifaces)) return res.status(400).json({ error: 'Выберите существующие интерфейсы' });
        if (!isDnsTarget(target)) return res.status(400).json({ error: 'Неверный IP DNS (ожидается IP или IP:порт)' });
        const parts = String(target).split(':');
        const ip = parts[0], port = parts[1] || '53';
        if (ip === '0.0.0.0') return res.status(400).json({ error: 'Укажите конкретный IP AdGuard, а не 0.0.0.0' });
        const loopback = ip.startsWith('127.');

        try {
            const fwd = shTry('sudo', ['sysctl', '-n', 'net.ipv4.ip_forward']).trim();
            if (fwd !== '1') {
                return res.status(400).json({ error: 'Включите IP-форвардинг: sysctl -w net.ipv4.ip_forward=1 (обычно его включает AWG)' });
            }
        } catch (e) { /* ignore */ }

        ifaces.forEach(iface => {
            removeDnsRules(iface, target);
            for (const proto of ['udp', 'tcp']) {
                try {
                    if (loopback) {
                        // REDIRECT приводит пакет на локальный порт. AdGuard должен
                        // слушать 0.0.0.0 (а не только 127.0.0.1), иначе ответа не будет.
                        sh('sudo', ['iptables', '-t', 'nat', '-I', 'PREROUTING', '1', '-i', iface, '-p', proto,
                            '--dport', '53', '-j', 'REDIRECT', '--to-ports', port]);
                    } else {
                        sh('sudo', ['iptables', '-t', 'nat', '-I', 'PREROUTING', '1', '-i', iface, '-p', proto,
                            '--dport', '53', '-j', 'DNAT', '--to-destination', `${ip}:${port}`]);
                    }
                } catch (e) { /* ignore */ }
            }
            // DoT (tcp/853) и DoQ (udp/853) — иначе клиент обойдёт перехват.
            for (const proto of ['tcp', 'udp']) {
                try {
                    sh('sudo', ['iptables', '-I', 'FORWARD', '1', '-i', iface, '-p', proto,
                        '--dport', '853', '-j', 'DROP']);
                } catch (e) { /* ignore */ }
            }
        });
        auditLog(req, `Перехват DNS включён (${ifaces.join(', ')}) -> ${loopback ? '127.0.0.1:' + port : ip + ':' + port}`);
        res.json({ success: true, target: loopback ? `127.0.0.1:${port}` : `${ip}:${port}`, warning: loopback ? 'AdGuard должен слушать 0.0.0.0, иначе REDIRECT не сработает' : undefined });
    } else {
        auditLog(req, 'Перехват DNS выключен');
        res.json({ success: true });
    }
});
// ---------------------------------------------------------------------------
// DNS через EU: адреса upstream для AdGuard Home и проверка пути
// ---------------------------------------------------------------------------
app.get('/api/dns/cascade', checkAuth, (req, res) => {
    try { res.json(dnsCascadeInfo()); }
    catch (e) { res.status(500).json({ error: 'Не удалось прочитать DNS-настройки: ' + (e.message || e) }); }
});

app.post('/api/dns/cascade/check', checkAuth, requireAdmin, async (req, res) => {
    try {
        const info = dnsCascadeInfo();
        if (info.role !== 'ru') return res.json(info);
        for (const e of info.exits) {
            e.reachable = await pingViaIface(e.iface, e.tunnelIp);
            e.routeDev = dnsRouteDev(e.tunnelIp);
            e.routeOk = e.routeDev === e.iface;
            if (!e.routeOk) {
                e.dnsOk = false;
                e.error = 'маршрут идёт через ' + (e.routeDev || '—') + ', а не через ' + e.iface;
                continue;
            }
            try {
                await dnsResolveVia(e.tunnelIp);
                e.dnsOk = true;
                e.error = '';
            } catch (err) {
                e.dnsOk = false;
                const code = String((err && err.code) || '');
                e.error = code === 'ECONNREFUSED'
                    ? 'порт 53 закрыт или AdGuard слушает другой порт'
                    : (code === 'ETIMEOUT' || /timeout/i.test(String((err && err.message) || '')))
                        ? 'таймаут — AdGuard не отвечает на 53'
                        : String((err && err.message) || err);
            }
        }
        info.checkedAt = Date.now();
        lastDnsCascadeCheck = {
            at: info.checkedAt,
            exits: Object.fromEntries(info.exits.map(e => [e.id, {
                reachable: !!e.reachable, dnsOk: !!e.dnsOk, error: e.error || ''
            }]))
        };
        auditLog(req, 'DNS через EU: проверка выходов');
        res.json(info);
    } catch (e) {
        res.status(500).json({ error: 'Не удалось проверить DNS: ' + (e.message || e) });
    }
});

app.post('/api/dns/cascade/routes', checkAuth, requireAdmin, (req, res) => {
    try {
        const info = dnsCascadeInfo();
        if (info.role !== 'ru') return res.status(400).json({ error: 'Маршруты DNS настраиваются на RU-входе' });
        const count = dnsApplyRoutes(info.exits);
        lastDnsCascadeCheck = null;
        auditLog(req, `DNS через EU: применены маршруты (${count})`);
        const updated = dnsCascadeInfo();
        res.json({ success: true, ...updated });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось применить маршруты: ' + (e.message || e) });
    }
});
app.post('/api/adguard/dns53', checkAuth, requireAdmin, (req, res) => {
    try {
        const result = adguardApply53();
        auditLog(req, `AdGuard: plain DNS переведён на 53 (bind ${result.bindHosts.join(', ')})`);
        res.json({ success: true, ...result });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось перевести AdGuard на 53: ' + (e.message || e) });
    }
});

app.post('/api/adguard/dns53/rollback', checkAuth, requireAdmin, (req, res) => {
    try {
        const result = adguardRollback53();
        auditLog(req, 'AdGuard: изменения порта 53 откатены');
        res.json({ success: true, ...result });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось откатить изменения: ' + (e.message || e) });
    }
});

// ---------------------------------------------------------------------------
// Каскад: генерация скрипта маршрутизации (по CASCADE.md от bivlked)
// ---------------------------------------------------------------------------
// Роль сервера в каскаде:
//   RU (вход)  — есть awg0.conf со слушающим портом: сюда подключаются клиенты,
//                туннель awg1 идёт в EU;
//   EU (выход) — awg0 нет (или это только туннель): сюда приходит RU, а
//                клиентские конфиги RU создаются через manage_amneziawg.sh.
function cascadeRoleFrom(confText) {
    const ini = parseIni(confText);
    const iface = ini.Interface || {};
    const peer = ini.Peer || {};
    const firstAddr = String(iface.Address || "").split(",")[0].trim();
    if (!/^10\.9\.9\.\d+\/\d{1,2}$/.test(firstAddr)) return "";
    // Интерфейс сервера-входа: адрес подсети и ListenPort.
    if (/^10\.9\.9\.\d+\/(2[4-9]|30)$/.test(firstAddr) && iface.ListenPort) return "ru";
    // Выход: адрес сервера .1/32 (по инструкции awg1 на выходе — .1/32).
    if (/^10\.9\.9\.1\/32$/.test(firstAddr)) return "eu";
    return "ru";
}










// Роль сервера определяем по awg0.conf: у входа клиенты с 0.0.0.0/0, у выхода
// awg0 либо нет, либо это переставленный конфиг входа.
function cascadeRole() {
    if (TEST_MODE) return 'ru';
    // 1. Каскад 2, RU: есть DNAT на EU.
    try {
        const det = cascade2Detect();
        if (det.euHost) return 'ru';
    } catch (e) { /* ignore */ }
    // 2. Есть awg1 с Endpoint: клиентская сторона туннеля.
    let awg1 = '';
    try { awg1 = fs.readFileSync('/etc/amnezia/amneziawg/awg1.conf', 'utf8'); } catch (e) { awg1 = ''; }
    if (/^Endpoint\s*=/m.test(awg1)) {
        // Каскад 2 EU: пометка российских адресов именно меткой 0x3001.
        // У каскада 1 на RU используется метка 0x1/таблица 100 — это не EU.
        try {
            const mangle = String(shTry('sudo', ['iptables', '-t', 'mangle', '-S', 'PREROUTING']) || '');
            if (/--match-set ru dst/.test(mangle) && /0x3001/.test(mangle)) return 'eu';
        } catch (e) { /* ignore */ }
        return 'ru';
    }
    // 2b. Каскад 2 EU: awg1 — сервер для RU-клиента (ru_host).
    if (/^ListenPort\s*=/m.test(awg1) && /#_Name\s*=\s*ru_host\b/.test(awg1)) return 'eu';
    // 3. Нет awg1: EU каскада 1 создаёт клиента ru_host в awg0, у RU awg1 всегда есть.
    let awg0 = '';
    try { awg0 = fs.readFileSync('/etc/amnezia/amneziawg/awg0.conf', 'utf8'); } catch (e) { awg0 = ''; }
    if (/#_Name\s*=\s*ru_host\b/.test(awg0)) return 'eu';
    // 4. Каскад 2 EU: признак — правила пометки на интерфейсах (0x3001).
    // Только ipset ru/public IP недостаточно: ipset остаётся и после удаления.
    try {
        const det2 = cascade2Detect();
        if (det2.role === 'eu' && det2.ifaces.length) return 'eu';
    } catch (e) { /* ignore */ }
    // 5. Запасной вариант по подсетям.
    for (const name of ['awg0.conf', 'amn0.conf']) {
        const file = path.join(AWG_CONF_DIR, name);
        if (!fileExists(file)) continue;
        const ini = parseIni(readTextSafe(file));
        const iface = ini.Interface || {};
        const addr = String(iface.Address || '');
        if (/^172\.16\.61\./.test(addr)) return 'eu';
        if (/^172\.16\.17\./.test(addr) || /^10\.9\.9\./.test(addr)) return 'ru';
        const clientPeers = (readTextSafe(file).match(/^\[Peer\]/gm) || []).length;
        if (iface.ListenPort && clientPeers > 0) return 'ru';
    }
    return 'eu';
}


function firstIpv4(value) {
    const m = String(value || '').match(/\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/);
    return m ? m[1] : '';
}

// Адрес второй стороны ВНУТРИ туннеля (10.9.9.x). Первый адрес из AllowedIPs
// брать нельзя: клиенты панели записывают туда список маршрутов (1.0.0.0/8 …).
function firstTunnelIp(value) {
    const m = String(value || "").match(/\b(10\.9\.9\.\d{1,3})\b/);
    return m ? m[1] : "";
}



// Endpoint для awg1 с учётом роли:
//   * на RU нужен ВНУТРЕННИЙ адрес EU в туннеле (10.9.9.3) — публичный IP
//     внутри туннеля недоступен, и awg-quick падал;
//   * на EU нужен публичный адрес RU.
// Адреса туннеля (10.9.9.x) из конфигов этого сервера: awg0/amn0 и
// клиентские .conf. Нужны, чтобы отличить публичный адрес второй стороны
// от внутреннего, который внутри туннеля недоступен.
function localTunnelIps() {
    const ips = new Set(['10.9.9.1']);
    for (const dir of [AWG_CONF_DIR, AWG_DIR]) {
        let names = [];
        try { names = fs.readdirSync(dir); } catch (e) { continue; }
        for (const name of names) {
            if (!/\.conf$/.test(name)) continue;
            const text = readTextSafe(path.join(dir, name));
            let m;
            const re = /\b(10\.9\.9\.\d{1,3})\b/g;
            while ((m = re.exec(text))) ips.add(m[1]);
        }
    }
    return ips;
}

function isPublicAddress(host, localIps) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
    if (localIps.has(host)) return false;
    return !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(host);
}

function cascadeEndpointPlan() {
    const conf = existingCascadeConf();
    if (!conf) return null;
    let ini;
    try { ini = parseIni(readTextSafe(conf)); } catch (e) { return null; }
    const peer = ini.Peer || {};
    // Роль определяем по самому awg1.conf: он точнее роли сервера.
    const role = cascadeRoleFrom(readTextSafe(conf)) || cascadeRole();
    // Выход: нужен адрес входа в туннеле.
    if (role === "eu") {
        const peerIp = String(peer.AllowedIPs || "").split(",")[0].trim().replace(/\/\d+$/, "");
        if (!peerIp) return null;
        return { host: peerIp, port: "", raw: peerIp, source: "peer" };
    }
    // Вход: адрес выхода — первый 10.9.9.x из AllowedIPs клиента.
    const inner = String(peer.AllowedIPs || "").match(/\b(10\.9\.9\.\d{1,3})\b/);
    const epMatch = String(peer.Endpoint || "").match(/^([A-Za-z0-9.\-]+):(\d{1,5})$/);
    const port = epMatch ? epMatch[2] : "";
    if (inner) return { host: inner[1], port, raw: inner[1] + (port ? ":" + port : ""), source: "tunnel" };
    if (epMatch) return { host: epMatch[1], port, raw: epMatch[1] + ":" + port, source: "public" };
    return null;
}



function cascadeEndpoint() {
    const plan = cascadeEndpointPlan();
    return plan ? { host: plan.host, port: plan.port, raw: plan.raw } : null;
}

// Клиентский конфиг панели часто содержит домен в Endpoint. В маршрутах нужен
// адрес, поэтому резолвим имя и берём внутренний 10.9.9.x, если он есть.
const dnsAnsCache = new Map();
// Синхронное разрешение домена: в клиентском конфиге панели Endpoint — имя
// хоста второй стороны. Внутренний 10.9.9.x для этого не подходит.
function resolveHostSync(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
    const cached = dnsAnsCache.get(host);
    if (cached && Date.now() - cached.at < 60000) return cached.ip;
    try {
        const out = require('child_process').execFileSync('getent', ['hosts', host], { encoding: 'utf8', timeout: 5000 }).trim();
        const parts = out.split(/\s+/);
        const ip = parts.find(x => /^\d{1,3}(\.\d{1,3}){3}$/.test(x)) || '';
        if (ip) dnsAnsCache.set(host, { at: Date.now(), ip });
        return ip;
    } catch (e) {
        return '';
    }
}
async function resolveHost(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
    const cached = dnsAnsCache.get(host);
    if (cached && Date.now() - cached.at < 60000) return cached.ip;
    try {
        const res = await dns.promises.lookup(host, { family: 4 });
        dnsAnsCache.set(host, { at: Date.now(), ip: res.address });
        return res.address;
    } catch (e) {
        return '';
    }
}

async function cascadeEndpointPlanAsync() {
    const plan = cascadeEndpointPlan();
    if (plan) return plan;
    const conf = existingCascadeConf();
    if (!conf) return null;
    let peer = {};
    try { peer = (parseIni(readTextSafe(conf)).Peer) || {}; } catch (e) { return null; }
    const m = String(peer.Endpoint || '').match(/^([A-Za-z0-9.\-]+):(\d{1,5})$/);
    if (!m) return null;
    const ip = await resolveHost(m[1]);
    if (!ip || !firstTunnelIp(ip)) return null;
    return { host: ip, port: m[2], raw: ip + ':' + m[2], source: 'tunnel' };
}

// Приводит конфиг к виду, который требует CASCADE.md: без DNS и с
// Table = off. Таблицу выключения маршрутов проверяем в обоих регистрах.
function ipv6Enabled() {
    if (TEST_MODE) return false;
    try {
        const all = parseInt(String(readTextSafe('/proc/sys/net/ipv6/conf/all/disable_ipv6')).trim(), 10);
        return all === 0;
    } catch (e) { return false; }
}

function normalizeCascadeConf(text) {
    const lines = String(text || '').split(/\r?\n/)
        .filter(l => !/^\s*DNS\s*=/i.test(l))
        .filter(l => !/^\s*Table\s*=/i.test(l))
        // awg-quick падает с "IPv6 is disabled on this device", если в Address
        // остался IPv6-адрес, а в ядре IPv6 выключен.
        .map(l => {
            if (ipv6Enabled()) return l;
            const m = l.match(/^(\s*Address\s*=\s*)(.*)$/i);
            if (!m) return l;
            const keep = m[2].split(',').map(s => s.trim()).filter(Boolean)
                .filter(a => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(a));
            return m[1] + keep.join(', ');
        })
        .filter(l => !/^\s*Address\s*=\s*$/i.test(l));
    const idx = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (idx >= 0) lines.splice(idx + 1, 0, 'Table = off');
    return lines.join('\n').trim() + '\n';
}

const ROUTING_SERVICE = `[Unit]
Description=AmneziaWG cascade routing (RU -> EU)
After=network-online.target awg-quick@awg1.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/root/awg/awg-routing.sh
RemainAfterExit=no
`;

const ROUTING_TIMER = `[Unit]
Description=Refresh AmneziaWG cascade routing

[Timer]
OnBootSec=30s
OnUnitActiveSec=300s
AccuracySec=10s

[Install]
WantedBy=timers.target
`;

const CASCADE_MARKER = '/root/awg/.cascade-managed';
const PROXY_CASCADE_UID_FILE = '/root/awg/proxy-cascade.uid';
const PROXY_CASCADE_FLAG_FILE = '/root/awg/proxy-cascade.enabled';

// ---------------------------------------------------------------------------
// Подготовка каскада без участия пользователя
// ---------------------------------------------------------------------------
// Роль берём по awg0.conf. Публичный адрес — из настроек панели (домен или
// IP), иначе узнаём внешний IP у api.ipify.org.
async function cascadePublicHost() {
    try {
        const s = readAppSettings();
        const d = (s && s.server && s.server.domain) ? String(s.server.domain).trim() : '';
        if (d && HOST_RE.test(d)) return d;
    } catch (e) { /* ignore */ }
    try {
        const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(5000) });
        const ip = String(await r.text()).trim();
        if (IPV4_RE.test(ip)) return ip;
    } catch (e) { /* ignore */ }
    return '';
}

// Приводим конфиг каскада к рабочему виду: без DNS, с Table = off, без IPv6
// при выключенном IPv6 и с параметрами обфускации этой стороны, если в
// конфиге их нет (иначе рукопожатие не проходит).
// IPv6-адрес из Address убираем, если IPv6 выключен в ядре: иначе awg-quick
// падает с «IPv6 is disabled on this device» и туннель не поднимается.
function stripIpv6Address(text) {
    if (ipv6Enabled()) return text;
    return String(text || '').split(/\r?\n/).map(l => {
        const m = l.match(/^(\s*Address\s*=\s*)(.*)$/i);
        if (m) {
            const keep = m[2].split(',').map(s => s.trim()).filter(Boolean)
                .filter(a => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(a));
            return keep.length ? m[1] + keep.join(', ') : '';
        }
        // IPv6 в AllowedIPs при выключенном IPv6 заставляет awg-quick лезть
        // в ip -6 и падать с «IPv6 is disabled on nexthop device».
        const a = l.match(/^(\s*AllowedIPs\s*=\s*)(.*)$/i);
        if (a) {
            const keep = a[2].split(',').map(s => s.trim()).filter(Boolean)
                .filter(x => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(x));
            return keep.length ? a[1] + keep.join(', ') : l;
        }
        return l;
    }).filter(Boolean).join('\n');
}

// Резервный awg1-конфиг из другой панели: убираем DNS, принудительно
// Table = off (иначе awg-quick лезет в IPv6/маршруты и падает) и
// вычищаем IPv6-адрес, если IPv6 на этом сервере выключен.
function prepareCascadeBackupConf(text) {
    const lines = String(text || '').split(/\r?\n/)
        .filter(l => !/^\s*DNS\s*=/i.test(l))
        .filter(l => !/^\s*Table\s*=/i.test(l));
    const idx = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (idx >= 0) {
        lines.splice(idx + 1, 0, 'Table = off');
    }
    const peerIdx = lines.findIndex(l => /^\s*\[Peer\]\s*$/i.test(l));
    if (peerIdx >= 0) {
        const hasKeepalive = lines.slice(peerIdx).some(l => /^\s*PersistentKeepalive\s*=/i.test(l));
        if (!hasKeepalive) lines.splice(peerIdx + 1, 0, 'PersistentKeepalive = 33');
    }
    return stripIpv6Address(lines.join('\n').trim() + '\n');
}

function prepareCascadeConf(text, ownIface) {
    const lines = String(text || '').split(/\r?\n/)
        .filter(l => !/^\s*DNS\s*=/i.test(l))
        .filter(l => !/^\s*Table\s*=/i.test(l));
    const idx = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (idx < 0) return String(text || '').trim() + '\n';
    const iface = parseIni(readTextSafe(path.join(AWG_CONF_DIR, (ownIface || 'awg0') + '.conf'))).Interface || {};
    const end = lines.findIndex((l, i) => i > idx && /^\s*\[/.test(l));
    const block = lines.slice(idx + 1, end < 0 ? lines.length : end);
    const has = (k) => block.some(l => new RegExp('^\\s*' + k + '\\s*=', 'i').test(l));
    const add = ['Table = off'];
    // Политика каскада живёт в таблице 100; awg-quick её не знает. Без PostUp
    // любой рестарт awg1 (правка конфига, обновление) оставляет клиентов без
    // выхода до следующего запуска awg-routing.
    if (!has('PostUp')) add.push('PostUp = ip route replace default dev %i table 100; ip rule add fwmark 0x1 table 100 priority 10000 2>/dev/null || true');
    if (!has('PostDown')) add.push('PostDown = ip route del default dev %i table 100 2>/dev/null || true');
    for (const k of ['Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5']) {
        if (!has(k) && iface[k]) add.push(k + ' = ' + iface[k]);
    }
    lines.splice(idx + 1, 0, ...add);
    return lines.join('\n').trim() + '\n';
}

// Создаёт на ЭТОМ сервере клиента для второй стороны и возвращает его конфиг.
// Используется, когда панель настроена как выход (EU): входу нужен конфиг,
// созданный именно здесь.
function createCascadePeerClient(name) {
    const safe = String(name || 'cascade-peer').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || 'cascade-peer';
    try {
        sh('sudo', ['bash', MANAGE, 'add', safe, '--json'], { timeout: 60000 });
    } catch (e) {
        // Уже существует — это не ошибка, конфиг всё равно читаем ниже.
    }
    let conf = '';
    try { conf = sh('sudo', ['cat', path.join(AWG_DIR, safe + '.conf')]); } catch (e) { conf = ''; }
    if (!/\[Interface\]/i.test(conf)) return null;
    return { name: safe, conf };
}

// Конфиг клиента с другой панели (только чтение): логин, затем скачивание.
async function fetchRemoteClientConf(url, user, pass, name) {
    const base = String(url || '').replace(/\/+$/, '');
    if (!base) return null;
    let jar = '';
    const login = await fetch(base + '/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'servpanel-cascade' },
        body: JSON.stringify({ username: user, password: pass }),
        signal: AbortSignal.timeout(15000)
    }).catch(() => null);
    if (!login || !login.ok) return null;
    const raw = login.headers.getSetCookie ? login.headers.getSetCookie() : [];
    jar = raw.map(c => c.split(';')[0]).join('; ');
    const res = await fetch(base + '/api/download/' + encodeURIComponent(name), {
        headers: { Cookie: jar, 'User-Agent': 'servpanel-cascade' },
        signal: AbortSignal.timeout(20000)
    }).catch(() => null);
    if (!res || !res.ok) return null;
    const conf = await res.text();
    return /\[Interface\]/i.test(conf) ? conf : null;
}

// Конфиг клиента с ДРУГОЙ панели: логин, затем скачивание конфига.
async function fetchPeerClientConf(url, user, pass, name) {
    const base = String(url || "").replace(/\/+$/, "");
    if (!base || !user) return null;
    const login = await fetch(base + "/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "servpanel-cascade" },
        body: JSON.stringify({ username: user, password: pass }),
        signal: AbortSignal.timeout(15000)
    }).catch(() => null);
    if (!login || !login.ok) return null;
    const raw = login.headers.getSetCookie ? login.headers.getSetCookie() : [];
    const jar = raw.map(c => c.split(";")[0]).join("; ");
    const res = await fetch(base + "/api/download/" + encodeURIComponent(name), {
        headers: { Cookie: jar, "User-Agent": "servpanel-cascade" },
        signal: AbortSignal.timeout(20000)
    }).catch(() => null);
    if (!res || !res.ok) return null;
    const conf = await res.text();
    return /\[Interface\]/i.test(conf) ? conf : null;
}

// Создаёт на этом сервере клиента для второй стороны (для выхода EU).
// Возвращает клиента из awg0.conf (имя пира), его конфиг с сервера.
function clientFromAwg0(name) {
    const text = readTextSafe(path.join(AWG_CONF_DIR, "awg0.conf"));
    if (!text) return null;
    const blocks = text.split(/^\[Peer\]\s*$/m).slice(1);
    for (const block of blocks) {
        const nameMatch = block.match(/^\s*#_Name\s*=\s*(\S+)\s*$/m);
        if (!nameMatch || nameMatch[1] !== name) continue;
        const pub = (block.match(/^\s*PublicKey\s*=\s*(\S+)\s*$/m) || [])[1];
        const ips = (block.match(/^\s*AllowedIPs\s*=\s*(.+)$/m) || [])[1] || "";
        const iface = parseIni(text).Interface || {};
        if (!pub || !iface.PrivateKey) return null;
        return { publicKey: pub, allowedIps: ips.trim(), address: iface.Address || "", privateKey: iface.PrivateKey, listenPort: iface.ListenPort || "" };
    }
    return null;
}

function _createPeerClientRaw(name) {
    const safe = String(name || "cascade-peer").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40) || "cascade-peer";
    const out = { name: safe, conf: "", file: "", error: "" };
    try {
        sh("sudo", ["bash", MANAGE, "add", safe, "--json"], { timeout: 60000 });
    } catch (e) {
        out.error = String((e.stdout || "") + (e.stderr || "") || e.message || "").trim().slice(0, 300);
    }
    const candidates = [
        path.join(AWG_DIR, safe + ".conf"),
        path.join(AWG_CONF_DIR, safe + ".conf"),
        path.join("/root", safe + ".conf")
    ];
    for (const f of candidates) {
        let conf = "";
        try { conf = sh("sudo", ["cat", f]); } catch (e) { conf = ""; }
        if (/\[Interface\]/i.test(conf)) { out.conf = conf; out.file = f; return out; }
    }
    // Файла нет, но клиент мог быть создан раньше: собираем конфиг из awg0.
    const peer = clientFromAwg0(safe);
    if (peer) {
        const addr = String(peer.allowedIps).split(",")[0].trim() || "10.9.9.4/32";
        const conf = [
            "[Interface]",
            "PrivateKey = " + peer.privateKey,
            "Address = " + addr,
            "MTU = 1200",
            "",
            "[Peer]",
            "PublicKey = " + peer.publicKey,
            "AllowedIPs = 0.0.0.0/0, ::/0",
            "Endpoint = 127.0.0.1:" + (peer.listenPort || "3977")
        ].join("\n") + "\n";
        out.conf = conf;
        out.file = "awg0.conf";
    }
    return out;
}

// ru_host в каскаде — транспортный пир, а не клиент. Если его адрес попадает
// в клиентский пул входа (обычно .2), трафик клиента с тем же IP сервер
// отбрасывает как martian: handshake есть, данных нет. Уводим адрес туннеля
// на старший свободный адрес подсети (.254 и ниже).
function replacePeerAllowedIp(confText, oldIp, newIps) {
    const oldLine = 'AllowedIPs = ' + oldIp + '/32';
    let done = false;
    return String(confText).split('\n').map(line => {
        if (!done && line.trim() === oldLine) { done = true; return 'AllowedIPs = ' + newIps; }
        return line;
    }).join('\n');
}

function relocateCascadePeer(peer) {
    try {
        const confText = String((peer && peer.conf) || '');
        const m = confText.match(/^\s*Address\s*=\s*([0-9.]+)\/(\d{1,2})\s*$/m);
        if (!m) return peer;
        const oldIp = m[1];
        if (/^10\.9\.9\./.test(oldIp)) return peer;
        const confPath = path.join(AWG_CONF_DIR, 'awg0.conf');
        const serverConf = readTextSafe(confPath);
        const taken = new Set([...serverConf.matchAll(/^\s*AllowedIPs\s*=\s*([0-9.]+)\//gm)].map(x => x[1]));
        const own = (serverConf.match(/^\s*Address\s*=\s*([0-9.]+)/m) || [])[1];
        if (own) taken.add(own);
        // 10.9.9.0/24 — служебная подсеть каскада: не пересекается с пулом
        // клиентов (10.8.x/172.16.x), поэтому совпадение с IP клиента исключено.
        let newIp = '';
        for (let i = 4; i <= 250; i++) {
            const cand = '10.9.9.' + i;
            if (!taken.has(cand)) { newIp = cand; break; }
        }
        if (!newIp || newIp === oldIp) return peer;
        const updated = replacePeerAllowedIp(serverConf, oldIp, newIp + '/32');
        if (updated === serverConf) return peer;
        writeRootFile(confPath, updated, '0600');
        try {
            sh('sudo', ['bash', '-c',
                'awg-quick strip awg0 > /tmp/awg0.stripped && awg syncconf awg0 /tmp/awg0.stripped; rm -f /tmp/awg0.stripped']);
        } catch (e) { /* применится при следующем рестарте интерфейса */ }
        const newConf = confText.replace(/^\s*Address\s*=.*$/m, 'Address = ' + newIp + '/32');
        const clientPath = path.join(AWG_DIR, peer.name + '.conf');
        writeRootFile(clientPath, newConf, '0600');
        try { fs.unlinkSync(path.join(AWG_DIR, peer.name + '.vpnuri')); } catch (e) { /* ignore */ }
        try { fs.unlinkSync(path.join(AWG_DIR, peer.name + '.vpnuri.png')); } catch (e) { /* ignore */ }
        peer.conf = newConf;
        peer.file = clientPath;
    } catch (e) { /* не ломаем создание пира */ }
    return peer;
}

function createPeerClient(name) {
    const out = _createPeerClientRaw(name);
    if (out && out.conf && /^ru_host$/i.test(out.name)) {
        const moved = relocateCascadePeer(out);
        try { ensureLocalExitTunnelAddress(); } catch (e) { /* ignore */ }
        return moved;
    }
    return out;
}

// Адрес выхода внутри туннеля должен отличаться от адреса входа. Если awg0
// выхода унаследовал клиентскую подсеть (172.16.17.1) и на входе есть такой
// же адрес, пакеты входа «в выход» попадают в сам вход: iperf по туннелю даёт
// connection refused, а замеры ёмкости не работают. Переводим выход на
// служебный 10.9.9.1/24 — но только если awg0 это чистый туннельный сервер
// (один пир ru_host), чтобы не задеть клиентский интерфейс каскада 2.
function ensureLocalExitTunnelAddress() {
    const confPath = path.join(AWG_CONF_DIR, 'awg0.conf');
    const conf = readTextSafe(confPath);
    if (!conf) return;
    const peers = (conf.match(/^\[Peer\]/gm) || []).length;
    if (peers !== 1 || !/#_Name = ru_host\b/.test(conf)) return;
    const addr = (conf.match(/^\s*Address\s*=\s*([0-9.]+)\//m) || [])[1];
    if (addr && /^10\.9\.9\./.test(addr)) return;
    writeRootFile(confPath, conf.replace(/^\s*Address\s*=.*$/m, 'Address = 10.9.9.1/24'), '0600');
    try { sh('sudo', ['systemctl', 'restart', 'awg-quick@awg0']); } catch (e) { /* ignore */ }
}




async function installRouting(ifaces, extraRuNets) {
    const plan = await cascadeEndpointPlanAsync();
    if (!plan) throw new Error("Не удалось определить адрес второго сервера в туннеле (проверьте awg1.conf)");
    // Конфиг в рабочий вид: Table = off, без DNS, без IPv6 при выключенном IPv6.
    const confFile = existingCascadeConf();
    if (confFile) {
        const before = readTextSafe(confFile);
        const after = prepareCascadeConf(before, "awg0");
        if (after !== before) writeRootFile(confFile, after, "0600");
    }
    const script = buildRoutingScript(ifaces, extraRuNets, plan);
    writeRootFile(ROUTING_SCRIPT, script, "0755");
    writeRootFile("/etc/systemd/system/awg-routing.service", ROUTING_SERVICE, "0644");
    writeRootFile("/etc/systemd/system/awg-routing.timer", ROUTING_TIMER, "0644");
    sh("sudo", ["systemctl", "daemon-reload"]);
    try {
        // 1. Сначала маршруты: скрипт добавляет маршрут до второй стороны через
        //    WAN. Без него awg-quick не довезёт рукопожатие (внутренний адрес
        //    уходит в туннель) и падает.
        const run = await runScriptAsync("sudo", [ROUTING_SCRIPT], { timeout: 180000 });
        if (!run.ok) throw new Error(run.out || run.error || "awg-routing не запустился");
        const out = run.out;
        // 2. Теперь поднимаем туннель и включаем таймер.
        sh("sudo", ["systemctl", "enable", "--now", "awg-quick@awg1"]);
        try { sh("sleep", ["2"]); } catch (e) { /* ignore */ }
        sh("sudo", ["systemctl", "enable", "--now", "awg-routing.timer"]);
        try { sh("sudo", ["systemctl", "start", "--no-block", "awg-routing.service"]); } catch (e) { /* уже применено */ }
        return { script, out, endpoint: plan };
    } catch (e) {
        try { sh("sudo", ["systemctl", "stop", "awg-quick@awg1"]); } catch (err) { /* ignore */ }
        // child_process кладёт текст скрипта в stdout/stderr, message — общий.
        const detail = [e.stdout, e.stderr, e.message].map(x => String(x || "").trim()).filter(Boolean).join("\n").trim();
        throw new Error((detail || "awg-routing не запустился") +
            "\n\nТуннель awg1 остановлен, правила каскада не применены.");
    }
}


function buildRoutingScript(ifaces, extraRuNets, endpoint) {
    const ep = endpoint || cascadeEndpoint();
    if (!ep) throw new Error('Не удалось определить Endpoint туннеля awg1 (проверьте awg1.conf)');
    const extra = (extraRuNets || []).join('\n');
    const list = (ifaces || []).filter(Boolean).join(' ');
    const ruBlock = clientRuBlockIps();
    return `#!/bin/bash
# Каскад RU -> EU. Сгенерировано панелью (схема: bivlked/amneziawg-installer/CASCADE.md)
set -euo pipefail

CASC_IFACES=(${list})
AWG1_IF="awg1"
AWG1_ENDPOINT="${ep.raw}"
TABLE_ID=100
FWMARK="0x1"
RULE_PRIO=10000
RU_ZONE_URL="https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"
RU_ZONE_FALLBACK_URL="https://raw.githubusercontent.com/bivlked/amneziawg-installer/main/cascade/ru.zone"
EXTRA_RU_NETS="${extra}"
AWG_DIR="/root/awg"
RU_ZONE="$AWG_DIR/ru.zone"
mkdir -p "$AWG_DIR"
exec 9>"$AWG_DIR/awg-routing.lock"
flock -w 300 9 || exit 1
trap 'rm -f "$RU_ZONE.tmp"' EXIT

# Выход (EU): клиентских интерфейсов нет, маршруты не нужны.
if [ "\${#CASC_IFACES[@]}" -eq 0 ]; then
    if ! ip link show "$AWG1_IF" >/dev/null 2>&1; then
        echo "ERROR: интерфейс $AWG1_IF не поднят (выход). Проверьте awg1.conf."
        exit 1
    fi
    echo "OK: выход каскада, маршруты не требуются."
    exit 0
fi

# Адрес второй стороны без порта: ip route порт не принимает.
EP_HOST="\${AWG1_ENDPOINT%%:*}"
EP_ROUTE="$(ip -4 route get "$EP_HOST" 2>/dev/null | head -1)"
WAN_IF="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )dev \\K\\S+' || true)"
WAN_GW="$(printf '%s' "$EP_ROUTE" | grep -oP '(^| )via \\K\\S+' || true)"
if [ -z "$WAN_IF" ] || [ "$WAN_IF" = "$AWG1_IF" ]; then
    echo "ERROR: адрес второй стороны $AWG1_ENDPOINT недоступен напрямую (через $AWG1_IF)."
    exit 1
fi

# IPv6 в каскад не заворачивается: блокируем форвардинг с клиентских
# интерфейсов, иначе IPv6 уйдёт напрямую через WAN (утечка).
if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = "0" ]; then
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -N SERVPANEL_V6 2>/dev/null || true
        ip6tables -F SERVPANEL_V6 2>/dev/null || true
        for IFACE in "\${CASC_IFACES[@]}"; do
            [ -n "$IFACE" ] && ip6tables -A SERVPANEL_V6 -i "$IFACE" -j DROP 2>/dev/null || true
        done
        ip6tables -C FORWARD -j SERVPANEL_V6 2>/dev/null || ip6tables -I FORWARD -j SERVPANEL_V6 2>/dev/null || true
        echo "IPv6: форвардинг с клиентских интерфейсов заблокирован."
    else
        echo "WARN: IPv6 включён, ip6tables нет — IPv6 может пойти мимо каскада."
    fi
fi

fetch_ru_zone() {
    curl -fsS --retry 2 --connect-timeout 10 --max-time 60 -o "$RU_ZONE.tmp" "$1" || return 1
    local valid
    valid=$(grep -cE '^[0-9]{1,3}([.][0-9]{1,3}){3}(/[0-9]{1,2})?$' "$RU_ZONE.tmp" || true)
    [ "$valid" -ge 1000 ]
}
if fetch_ru_zone "$RU_ZONE_URL"; then
    mv -f "$RU_ZONE.tmp" "$RU_ZONE"
elif fetch_ru_zone "$RU_ZONE_FALLBACK_URL"; then
    mv -f "$RU_ZONE.tmp" "$RU_ZONE"
fi

# Список российских сетей
if [ -s "$RU_ZONE" ]; then
    ipset create ru hash:net -exist
    ipset create ru_tmp hash:net -exist
    ipset flush ru_tmp
    {
        awk 'NF { print "add ru_tmp " $0 " -exist" }' "$RU_ZONE"
        if [ -n "$EXTRA_RU_NETS" ]; then
            set -f
            for net in $EXTRA_RU_NETS; do printf 'add ru_tmp %s -exist\\n' "$net"; done
            set +f
        fi
    } | ipset restore -exist
    ipset swap ru_tmp ru
    ipset destroy ru_tmp
fi

# Таблица 100 — для трафика, помеченного fwmark.
ip route replace default dev "$AWG1_IF" table "$TABLE_ID"
# Kill switch: при падении awg1 помеченный трафик уходит в blackhole,
# а не напрямую через WAN.
ip route replace blackhole default table "$TABLE_ID" metric 1000
ip rule del fwmark "$FWMARK" table "$TABLE_ID" 2>/dev/null || true
ip rule add fwmark "$FWMARK" table "$TABLE_ID" priority "$RULE_PRIO"

# Маршрут до второй стороны — всегда через WAN: иначе пакеты уйдут в туннель.
if [ -n "$WAN_GW" ]; then
    ip route replace "$EP_HOST" via "$WAN_GW" dev "$WAN_IF" onlink 2>/dev/null || \\
        ip route replace "$EP_HOST" via "$WAN_GW" dev "$WAN_IF"
    ip route replace "$EP_HOST" via "$WAN_GW" dev "$WAN_IF" table "$TABLE_ID" 2>/dev/null || true
fi

# Правила: RU-сети — напрямую, остальное — в туннель.
# Сначала снимаем старые блокировки RU для отдельных клиентов, затем ставим
# актуальные: DROP должен стоять выше RETURN для клиентской подсети.
iptables -w 5 -t mangle -S PREROUTING 2>/dev/null | grep -F 'match-set ru dst -j DROP' | sed -n 's/^-A PREROUTING /iptables -w 5 -t mangle -D PREROUTING /p' | sh || true
COUNT=0
for IFACE in "\${CASC_IFACES[@]}"; do
    SUBNET=$(ip -o -f inet addr show "$IFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)
    if [ -z "$SUBNET" ]; then
        echo "WARNING: у интерфейса $IFACE нет IPv4 — пропускаем."
        continue
    fi
    COUNT=$((COUNT + 1))
    iptables -w 5 -t mangle -D PREROUTING -i "$IFACE" -s "$SUBNET" -m set --match-set ru dst -j RETURN 2>/dev/null || true
    iptables -w 5 -t mangle -D PREROUTING -i "$IFACE" -s "$SUBNET" -j MARK --set-xmark "$FWMARK" 2>/dev/null || true
    iptables -w 5 -t nat -D POSTROUTING -s "$SUBNET" -o "$AWG1_IF" -j MASQUERADE 2>/dev/null || true
    iptables -w 5 -t nat -D POSTROUTING -s "$SUBNET" -o "$WAN_IF" -j MASQUERADE 2>/dev/null || true
    iptables -w 5 -t mangle -I PREROUTING 1 -i "$IFACE" -s "$SUBNET" -m set --match-set ru dst -j RETURN
${ruBlock.map(ip => `    iptables -w 5 -t mangle -I PREROUTING 1 -i "$IFACE" -s ${ip} -m set --match-set ru dst -j DROP`).join('\n')}
    iptables -w 5 -t mangle -A PREROUTING -i "$IFACE" -s "$SUBNET" -j MARK --set-xmark "$FWMARK"
    iptables -w 5 -t nat -A POSTROUTING -s "$SUBNET" -o "$AWG1_IF" -j MASQUERADE
    iptables -w 5 -t nat -A POSTROUTING -s "$SUBNET" -o "$WAN_IF" -j MASQUERADE
done
if [ "$COUNT" -eq 0 ]; then
    echo "ERROR: ни у одного интерфейса (\${CASC_IFACES[*]}) нет IPv4."
    echo "Проверьте: systemctl status awg-quick@awg0"
    exit 1
fi

${sshBuild.PROXY_CASCADE_LINES.join('\n')}

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
echo "OK: маршруты каскада применены ($(date '+%Y-%m-%d %H:%M:%S'))"
`;
}
function cascadeScriptIfaces() {
    const script = readTextSafe(ROUTING_SCRIPT);
    const m = script.match(/^CASC_IFACES=\(([^)]*)\)/m) || script.match(/^CLIENT_IFACES="([^"]*)"/m);
    const list = m ? m[1].replace(/[\\"']/g, '').split(/\s+/).filter(Boolean) : [];
    return list.length ? list : ['awg0'];
}

function cascadeScriptExtraNets() {
    const m = readTextSafe(ROUTING_SCRIPT).match(/^EXTRA_RU_NETS="([^"]*)"/m);
    return m ? m[1].split(/\n/).map(s => s.trim()).filter(Boolean) : [];
}

async function cascadeBalanceReapply(arg) {
    const opts = typeof arg === 'boolean' ? { clientsOnly: arg } : (arg || {});
    const state = cascadeBalanceRead();
    if (state.mode !== 'balance') throw new Error('Балансировка не включена');
    const exits = cascadeExitSnapshot(true);
    if (!exits.length) throw new Error('Нет выходов каскада');
    const plan = cascadeBalanceAssignments(exits, cascadeClientIps(), state.assignments, state.manual, {
        ...cascadeBalancePlanOpts(state),
        keepExisting: !!opts.keepExisting,
        loads: opts.loads || {}
    });
    cascadeBalanceWrite({ mode: 'balance', assignments: plan.assignments, manual: state.manual });
    const script = cascadeBalanceScript(cascadeScriptIfaces(), cascadeScriptExtraNets(), exits, plan.assignments);
    writeRootFile(ROUTING_SCRIPT, script, '0755');
    // Для смены выхода клиента не скачиваем RU-список заново: это делает
    // полный запуск и таймер. Иначе кнопка «Применить» висит минутами.
    const out = await runScriptAsync('sudo', [ROUTING_SCRIPT, opts.clientsOnly ? '--clients-only' : '--no-list'], { timeout: 180000 });
    if (!out.ok) {
        try { writeRootFile('/root/awg/balance-error.log', out.out || out.error, '0600'); } catch (e) { /* ignore */ }
        throw new Error('awg-routing: ' + (out.error || out.out).slice(-400));
    }
    const policy = String(shTry('iptables', ['-t', 'mangle', '-S', 'AWG_POLICY']) || '');
    const sig = exits.filter(e => e.healthy).map(e => e.id).join(',') + '|' + JSON.stringify(plan.assignments) +
        '|' + (state.method || 'clients') + '|' + JSON.stringify(state.capacities || {}) +
        (policy.includes('-A AWG_POLICY') ? '' : '|no-policy');
    const proxy = syncProxyCascadeExit(false);
    cascadeExitCache = { at: 0, exits: [] };
    return { out: out.out, assignments: plan.assignments, proxy, sig };
}

function cascadeBalanceCleanup() {
    const state = cascadeBalanceRead();
    const exits = cascadeExitList();
    try { sh('sudo', ['iptables', '-t', 'mangle', '-D', 'PREROUTING', '-j', 'AWG_POLICY']); } catch (e) { /* ignore */ }
    for (const chain of ['AWG_POLICY', 'AWG_BALANCE_RU', 'AWG_BALANCE_EXITS']) {
        try { sh('sudo', ['iptables', '-t', 'mangle', '-F', chain]); } catch (e) { /* ignore */ }
        try { sh('sudo', ['iptables', '-t', 'mangle', '-X', chain]); } catch (e) { /* ignore */ }
    }
    for (const exit of exits) {
        try { sh('sudo', ['ip', 'rule', 'del', 'fwmark', cascadeExitMark(exit.index), 'table', String(cascadeExitTable(exit.index))]); } catch (e) { /* ignore */ }
        try { sh('sudo', ['ip', 'route', 'flush', 'table', String(cascadeExitTable(exit.index))]); } catch (e) { /* ignore */ }
        if (exit.backup) {
            try { sh('sudo', ['systemctl', 'stop', 'awg-quick@' + exit.iface]); } catch (e) { /* ignore */ }
            try { sh('sudo', ['systemctl', 'disable', 'awg-quick@' + exit.iface]); } catch (e) { /* ignore */ }
        }
        try {
            const nat = shTry('sudo', ['iptables', '-t', 'nat', '-S', 'POSTROUTING']);
            for (const raw of nat.split('\n')) {
                if (!raw.startsWith('-A POSTROUTING') || !raw.includes('-o ' + exit.iface + ' -j MASQUERADE')) continue;
                const args = raw.replace(/^-A POSTROUTING /, '').split(/\s+/).filter(Boolean);
                if (args.length) { try { sh('sudo', ['iptables', '-t', 'nat', '-D', 'POSTROUTING', ...args]); } catch (e) { /* ignore */ } }
            }
        } catch (e) { /* ignore */ }
        try {
            const mangle = shTry('sudo', ['iptables', '-t', 'mangle', '-S', 'FORWARD']);
            for (const raw of mangle.split('\n')) {
                if (!raw.startsWith('-A FORWARD') || !raw.includes('-o ' + exit.iface) || !raw.includes('TCPMSS')) continue;
                const args = raw.replace(/^-A FORWARD /, '').split(/\s+/).filter(Boolean);
                if (args.length) { try { sh('sudo', ['iptables', '-t', 'mangle', '-D', 'FORWARD', ...args]); } catch (e) { /* ignore */ } }
            }
        } catch (e) { /* ignore */ }
    }
    try { sh('sudo', ['rm', '-f', '/root/awg/.balance-accounting']); } catch (e) { /* ignore */ }
    try { removeSplitAccounting(); } catch (e) { /* ignore */ }
    cascadeExitCache = { at: 0, exits: [] };
}

async function cascadeBalanceApply() {
    if (cascadeRole() !== 'ru') throw new Error('Балансировка настраивается на RU-входе');
    if (!existingCascadeConf()) throw new Error('Сначала постройте каскад');
    const ifaces = cascadeScriptIfaces();
    const extra = cascadeScriptExtraNets();
    await cascadeBalancePrepareBackupExits();
    try { teardownRouting(); } catch (e) { /* ignore */ }
    const exits = cascadeExitSnapshot(true);
    const state = cascadeBalanceRead();
    // Включение балансировки — полное распределение (не «сохранить как было»).
    const plan = cascadeBalanceAssignments(exits, cascadeClientIps(), state.assignments, state.manual, cascadeBalancePlanOpts(state));
    const script = cascadeBalanceScript(ifaces, extra, exits, plan.assignments);
    writeRootFile(ROUTING_SCRIPT, script, '0755');
    writeRootFile('/etc/systemd/system/awg-routing.service', ROUTING_SERVICE, '0644');
    writeRootFile('/etc/systemd/system/awg-routing.timer', ROUTING_TIMER, '0644');
    sh('sudo', ['systemctl', 'daemon-reload']);
    const run = await runScriptAsync('sudo', [ROUTING_SCRIPT], { timeout: 180000 });
    if (!run.ok) {
        let detail = String(run.out || run.error || '').trim();
        try { writeRootFile('/root/awg/balance-error.log', detail, '0600'); } catch (err) { /* ignore */ }
        // Не оставляем каскад без маршрутов: возвращаем обычный режим.
        try {
            cascadeBalanceCleanup();
            await installRouting(ifaces, extra);
        } catch (e3) {
            detail += '\nrollback: ' + (e3.message || String(e3));
        }
        throw new Error(detail.split('\n').slice(-12).join('\n'));
    }
    const policyRules = String(shTry('iptables', ['-t', 'mangle', '-S', 'AWG_POLICY']) || '');
    if (!policyRules.includes('-A AWG_POLICY')) {
        try {
            cascadeBalanceCleanup();
            await installRouting(ifaces, extra);
        } catch (e3) { /* ignore */ }
        throw new Error('Скрипт балансировки не добавил правила AWG_POLICY — каскад возвращён в обычный режим');
    }
    const proxy = syncProxyCascadeExit(true);
    cascadeBalanceWrite({ mode: 'balance', assignments: plan.assignments, manual: state.manual });
    resetTrafficSplitCache();
    cascadeBalanceSig = exits.filter(e => e.healthy).map(e => e.id).join(',') + '|' + JSON.stringify(plan.assignments) +
        '|' + (state.method || 'clients') + '|' + JSON.stringify(state.capacities || {});
    sh('sudo', ['systemctl', 'enable', '--now', 'awg-routing.timer']);
    try { sh('sudo', ['systemctl', 'start', '--no-block', 'awg-routing.service']); } catch (e) { /* уже применено */ }
    cascadeExitCache = { at: 0, exits: [] };
    const status = cascadeBalanceStatus(true);
    status.proxy = proxy;
    return status;
}

async function cascadeBalanceDisable() {
    const ifaces = cascadeScriptIfaces();
    const extra = cascadeScriptExtraNets();
    cascadeBalanceCleanup();
    await installRouting(ifaces, extra);
    const proxy = syncProxyCascadeExit(true);
    cascadeBalanceWrite({ mode: 'classic', assignments: {} });
    resetTrafficSplitCache();
    cascadeBalanceSig = '';
    cascadeExitCache = { at: 0, exits: [] };
    const status = cascadeBalanceStatus(true);
    status.proxy = proxy;
    return status;
}

function cascadeBalanceSwitchClient(ip, exitId) {
    const state = cascadeBalanceRead();
    if (state.mode !== 'balance') throw new Error('Балансировка выходов выключена — сначала включите её в «Каскаде»');
    if (!IPV4_RE.test(String(ip || ''))) throw new Error('Некорректный IP клиента');
    const exits = cascadeExitList();
    if (exitId && exitId !== 'balance' && !exits.some(e => e.id === exitId)) {
        throw new Error('Неизвестный выход');
    }
    if (exitId === 'balance' || !exitId) delete state.manual[ip];
    else state.manual[ip] = exitId;
    cascadeBalanceWrite({ mode: state.mode, assignments: state.assignments, manual: state.manual });
    cascadeBalanceSig = '';
    return cascadeBalanceReapply({ clientsOnly: true, keepExisting: true });
}

function teardownRouting() {
    try { removeSplitAccounting(); } catch (e) { /* ignore */ }
    try { sh('sudo', ['systemctl', 'stop', 'awg-routing.timer', 'awg-routing.service']); } catch (e) { /* ignore */ }
    try { sh('sudo', ['systemctl', 'disable', 'awg-routing.timer']); } catch (e) { /* ignore */ }
    try {
        const mangle = rootShTry('iptables', ['-t', 'mangle', '-S', 'PREROUTING']);
        mangle.split('\n').forEach(rule => {
            if (rule.startsWith('-A PREROUTING') && (rule.includes('--set-xmark 0x1') || rule.includes('--set-mark 0x1') || rule.includes('match-set ru dst -j RETURN'))) {
                const args = rule.replace(/^-A PREROUTING /, '').split(/\s+/).filter(Boolean);
                if (args.length) { try { sh('sudo', ['iptables', '-t', 'mangle', '-D', 'PREROUTING', ...args]); } catch (e) { /* ignore */ } }
            }
        });
    } catch (e) { /* ignore */ }
    try {
        const nat = shTry('sudo', ['iptables', '-t', 'nat', '-S', 'POSTROUTING']);
        nat.split('\n').forEach(rule => {
            if (rule.startsWith('-A POSTROUTING') && rule.includes('-o awg1 -j MASQUERADE')) {
                const args = rule.replace(/^-A POSTROUTING /, '').split(/\s+/).filter(Boolean);
                if (args.length) { try { sh('sudo', ['iptables', '-t', 'nat', '-D', 'POSTROUTING', ...args]); } catch (e) { /* ignore */ } }
            }
        });
    } catch (e) { /* ignore */ }
    try { sh('sudo', ['ip', 'rule', 'del', 'fwmark', '0x1', 'table', '100']); } catch (e) { /* ignore */ }
    try { sh('sudo', ['ip', 'route', 'flush', 'table', '100']); } catch (e) { /* ignore */ }
    try { sh('sudo', ['ipset', 'destroy', 'ru']); } catch (e) { /* ignore */ }
}

// Настройка каскада из клиентского конфига EU-сервера (вставка в панель)
app.post('/api/cascade/setup', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const config = String(body.config || '').trim();
    const ifaces = body.ifaces;
    const extraRuNets = body.extraRuNets;
    // Роль из запроса всегда важнее догадки по конфигам.
    const requested = String(body.role || '');
    const role = ['ru', 'eu'].includes(requested) ? requested : cascadeRole();
    const isExit = role === 'eu';
    let text = config;

    // Вход: клиентский конфиг с выхода (или можно забрать его с его панели).
    if (!text && !isExit) {
        const peerHost = String(body.peerHost || '').trim();
        const peerUser = String(body.peerUser || '').trim();
        const peerName = String(body.peerClient || 'ru_host').trim();
        if (!peerHost || !peerUser) {
            return res.status(400).json({ error: 'Вставьте конфиг клиента со второй стороны либо укажите адрес панели EU и логин' });
        }
        const scheme = /^https?:\/\//i.test(peerHost) ? '' : 'https://';
        const remote = await fetchPeerClientConf(scheme + peerHost, peerUser, String(body.peerPass || ''), peerName);
        if (!remote) return res.status(502).json({ error: 'Не удалось забрать конфиг ' + peerName + ' с ' + peerHost });
        text = remote;
    }

    if (!isExit && !text) return res.status(400).json({ error: 'Нет конфига входа для настройки каскада' });
    if (text.length > 64 * 1024) return res.status(400).json({ error: 'Конфиг слишком большой' });

    const ini = parseIni(text);
    // На выходе конфига может не быть: там нужен только адрес входа, а ключ
    // и адрес берутся из собственного awg0 и из клиентского конфига.
    if (!isExit && (!ini.Peer || !ini.Peer.PublicKey)) {
        return res.status(400).json({ error: 'В конфиге нет [Peer] с PublicKey' });
    }
    if (!isExit && text && (!ini.Interface || !ini.Interface.PrivateKey)) {
        return res.status(400).json({ error: 'В конфиге входа нет [Interface] с PrivateKey' });
    }

    // На входе нужен клиентский интерфейс (awg0), на выходе — нет.
    let useIfaces = Array.isArray(ifaces) ? ifaces.filter(Boolean) : [];
    if (!isExit && !validIfaces(useIfaces)) {
        const available = DEMO_MODE ? ['awg0'] : existingIfaces();
        const guess = available.find(i => i === 'awg0') || available.find(i => /^(awg|amn)/.test(i)) || '';
        useIfaces = guess ? [guess] : [];
    }
    if (!isExit && !validIfaces(useIfaces)) {
        return res.status(400).json({ error: 'Нет клиентского интерфейса awg0: сначала установите AmneziaWG на этом сервере' });
    }
    const extra = parseCidrList(extraRuNets);
    if (extra === null) return res.status(400).json({ error: 'Некорректная подсеть в «дополнительных сетях РФ»' });

    try {
        let cleanConf;
        if (isExit) {
            // Выход: свой конфиг из локального awg0 + адрес входа из конфига.
            const own = parseIni(readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf'))).Interface || {};
            if (!own.PrivateKey) return res.status(400).json({ error: 'На этом сервере нет awg0.conf — установите AmneziaWG' });
            const givenIface = ini.Interface || {};
            const entryIp = (String(givenIface.Address || '').match(/10\.9\.9\.(\d{1,3})/) || [])[1] || '';
            // Awg0 выхода слушает 10.9.9.1/24; адрес входа — 10.9.9.4.
            const ownAddr = String(own.Address || '10.9.9.1/24').split(',')[0].trim().replace(/\/\d+$/, '');
            const epMatch = String((ini.Peer || {}).Endpoint || '').match(/^([^:]+):(\d{1,5})$/);
            const entryKey = (ini.Peer && ini.Peer.PublicKey) || '';
            if (!entryIp) return res.status(400).json({ error: 'В конфиге входа нет адреса 10.9.9.x' });
            if (!entryKey) return res.status(400).json({ error: 'В конфиге входа нет PublicKey' });
            cleanConf = [
                '[Interface]',
                'PrivateKey = ' + own.PrivateKey,
                'Address = ' + ownAddr + '/32',
                'MTU = 1200',
                'Table = off',
                '',
                '[Peer]',
                'PublicKey = ' + entryKey,
                'AllowedIPs = 10.9.9.' + entryIp + '/32',
                'Endpoint = ' + (epMatch ? epMatch[1] + ':' + (own.ListenPort || epMatch[2]) : String(own.ListenPort || '3977')),
                'PersistentKeepalive = 33'
            ].join('\n') + '\n';
            cleanConf = stripIpv6Address(prepareCascadeConf(cleanConf, 'awg0'));
        } else {
            cleanConf = stripIpv6Address(prepareCascadeConf(text, 'awg0'));
            // Адрес пира (выхода) должен быть в AllowedIPs. Если там 0.0.0.0/0,
            // значит конфиг пришёл не с той стороны — берём адрес из Address.
            const eIni = parseIni(cleanConf);
            const ePeer = eIni.Peer || {};
            const eIface = eIni.Interface || {};
            const peerNets = String(ePeer.AllowedIPs || '').split(',').map(s => s.trim()).filter(Boolean);
            if (peerNets.length && peerNets.every(n => n === '0.0.0.0/0' || n === '::/0')) {
                const myIp = (String(eIface.Address || '').match(/10\.9\.9\.(\d{1,3})/) || [])[1] || '';
                const other = myIp === '4' ? '1' : '4';
                cleanConf = cleanConf.replace(/^AllowedIPs\s*=.*$/m, 'AllowedIPs = 10.9.9.' + other + '/32');
            }
        }

        writeRootFile(CASCADE_CONF, cleanConf, '0600');
        if (CASCADE_CONF_LEGACY !== CASCADE_CONF && fs.existsSync(CASCADE_CONF_LEGACY)) {
            try { sh('sudo', ['rm', '-f', CASCADE_CONF_LEGACY]); } catch (e) { /* ignore */ }
        }
        writeRootFile(CASCADE_MARKER, String(Date.now()), '0600');

        sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@awg1']);
        try { sh('sleep', ['2']); } catch (e) { /* ignore */ }
        let r;
        if (isExit) {
            try { sh('sudo', ['systemctl', 'disable', '--now', 'awg-routing.timer', 'awg-routing.service']); } catch (e) { /* ignore */ }
            r = { endpoint: cascadeEndpointPlan(), out: 'маршруты на выходе не требуются' };
        } else {
            r = await installRouting(useIfaces, extra);
        }
        const ep = r.endpoint || { raw: '-', source: '' };
        auditLog(req, 'Каскад настроен (' + role.toUpperCase() + '): awg1 -> ' + ep.raw);
        res.json({ success: true, role, endpoint: ep.raw, endpointSource: ep.source, output: r.out, details: cascadeDetails() });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка настройки каскада: ' + (e.message || 'неизвестно') });
    }
});// Диагностика каскада: что именно ломается — по шагам.
app.get('/api/cascade/diag', checkAuth, requireAdmin, async (req, res) => {
    const run = (cmd, args) => {
        try { return { ok: true, out: String(sh('sudo', [cmd, ...(args || [])], { timeout: 120000 }) || '') }; }
        catch (e) { return { ok: false, out: String((e.stdout || '') + (e.stderr || '') || e.message || '').trim() }; }
    };
    const conf = existingCascadeConf();
    const result = {
        role: cascadeRole(),
        files: {},
        awg0: null,
        configured: !!conf,
        confRole: conf ? cascadeRoleFrom(readTextSafe(conf)) : '',
        endpoint: conf ? ((parseIni(readTextSafe(conf)).Peer || {}).Endpoint || '') : ''
    };
    for (const dir of [AWG_DIR, AWG_CONF_DIR, '/root']) {
        try { result.files[dir] = fs.readdirSync(dir).filter(n => /\.conf$/.test(n)).slice(0, 40); }
        catch (e) { result.files[dir] = 'нет каталога'; }
    }
    try { result.awg0 = readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf')).slice(0, 400); } catch (e) { result.awg0 = ''; }
    if (conf) {
        const host = String(result.endpoint).replace(/:[0-9]+$/, '');
        result.route = run('ip', ['-4', 'route', 'get', host]).out;
        result.table100 = run('ip', ['-4', 'route', 'show', 'table', '100']).out;
        result.rules = run('ip', ['-4', 'rule', 'show']).out;
        result.ipv6Firewall = run('ip6tables', ['-S', 'SERVPANEL_V6']).out;
        result.tunnel = run('systemctl', ['is-active', 'awg-quick@awg1']).out;
        result.routing = fs.existsSync(ROUTING_SCRIPT)
            ? run(ROUTING_SCRIPT)
            : { ok: false, out: 'скрипта маршрутов нет' };
        // Трассировка: видно строку, на которой скрипт остановился.
        if (!result.routing.ok && fs.existsSync(ROUTING_SCRIPT)) {
            result.trace = run('bash', ['-x', ROUTING_SCRIPT]);
        }
        result.scriptPath = ROUTING_SCRIPT;
    }
    res.json(result);
});

app.post('/api/cascade/refresh', checkAuth, (req, res) => {
    try {
        if (!fs.existsSync(ROUTING_SCRIPT)) return res.status(400).json({ error: 'Каскад ещё не настроен' });
        const before = readIpsetEntries('ru');
        const out = sh('sudo', [ROUTING_SCRIPT], { timeout: 120000 });
        const after = readIpsetEntries('ru');
        let zoneLines = 0;
        try {
            zoneLines = fs.readFileSync('/root/awg/ru.zone', 'utf8')
                .split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith('#')).length;
        } catch (e) { /* ignore */ }
        const added = [...after].filter(x => !before.has(x)).length;
        const removed = [...before].filter(x => !after.has(x)).length;
        auditLog(req, `Обновление списков каскада: ${after.size} правил (+${added}/-${removed})`);
        res.json({
            success: true,
            output: out,
            count: after.size,
            before: before.size,
            added,
            removed,
            zoneLines
        });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка обновления: ' + (e.stdout || e.message) });
    }
});

// Починка каскада: ставит Table = off, пересобирает awg1 и маршруты.
// Нужна, если каскад настраивали вручную или старой версией панели.
app.post('/api/cascade/repair', checkAuth, requireAdmin, async (req, res) => {
    const conf = existingCascadeConf();
    if (!conf) return res.status(400).json({ error: 'Туннель не настроен: сначала нажмите «Настроить каскад»' });
    const role = cascadeRole();
    const before = readTextSafe(conf);
    try {
        // 1. Чистим конфиг: Table = off, без DNS и IPv6, параметры обфускации.
        const after = stripIpv6Address(prepareCascadeConf(before, 'awg0'));
        if (after !== before) writeRootFile(conf, after, '0600');

        // 2. Выход (EU), а в конфиге лежит чужой вход — пересобираем правильный
        //    конфиг EU: свой адрес /24, пир — адрес входа, публичный Endpoint.
        if (role === 'eu' && cascadeRoleFrom(after) === 'ru') {
            const own = parseIni(readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf'))).Interface || {};
            const peerIni = parseIni(after).Peer || {};
            const addr = String(own.Address || '').split(',')[0].trim();
            const peerIp = (String((parseIni(after).Interface || {}).Address || '').match(/10\.9\.9\.(\d{1,3})/) || [])[1];
            const pub = await cascadePublicHost();
            if (!pub || !own.ListenPort || !peerIp || !addr) {
                return res.status(400).json({ error: 'Не удалось собрать конфиг выхода: нет awg0.conf, адреса входа или публичного адреса сервера' });
            }
            const euConf = [
                '[Interface]',
                'PrivateKey = ' + own.PrivateKey,
                'Address = ' + addr,
                'MTU = 1200',
                'Table = off',
                '',
                '[Peer]',
                'PublicKey = ' + String(peerIni.PublicKey || ''),
                'AllowedIPs = 10.9.9.' + peerIp + '/32',
                'Endpoint = ' + pub + ':' + String(own.ListenPort),
                'PersistentKeepalive = 33'
            ].join('\n') + '\n';
            writeRootFile(conf, euConf, '0600');
        }

        // 3. Пересобираем туннель и маршруты.
        const plan = cascadeEndpointPlan();
        if (!plan) {
            return res.status(400).json({ error: role === 'ru'
                ? 'В awg1.conf нет адреса выхода. Нажмите «Настроить каскад» — панель заберёт конфиг с другой стороны.'
                : 'В awg1.conf нет публичного адреса входа.' });
        }
        sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1']);
        // Даём awg-quick до 8 секунд: на медленных хостах интерфейс
        // появляется не мгновенно, и ложный откат ломал бы рабочий конфиг.
        let tunnelOk = false;
        for (let i = 0; i < 4; i++) {
            try { sh('sleep', ['2']); } catch (e) { /* ignore */ }
            const ifaceOk = /awg1/.test(String(shTry('ip', ['-br', 'addr', 'show', 'awg1']) || ''));
            if (isActive('awg-quick@awg1') === 'active' && ifaceOk) { tunnelOk = true; break; }
        }
        if (!tunnelOk) {
            const tail = String(shTry('journalctl', ['-u', 'awg-quick@awg1', '-n', '8', '--no-pager']) || '').trim();
            throw new Error('awg1 не поднялся после применения конфига. ' + tail.slice(-600));
        }
        let ifaces = [];
        try {
            const mangle = rootShTry('iptables', ['-t', 'mangle', '-S', 'PREROUTING']);
            ifaces = [...new Set([...mangle.matchAll(/-A PREROUTING.*?-i\s+(\S+).*?(?:--set-xmark|--set-mark)\s+0x1/g)].map(m => m[1]))];
        } catch (e) { /* ignore */ }
        if (!ifaces.length) ifaces = ['awg0'];
        const r = await installRouting(ifaces, []);
        auditLog(req, 'Каскад пересобран (' + plan.source + '): awg1 -> ' + plan.raw);
        res.json({ success: true, role, endpoint: plan.raw, endpointSource: plan.source, ifaces, output: r.out, details: cascadeDetails() });
    } catch (e) {
        // Откат: возвращаем прежний конфиг и поднимаем туннель, чтобы
        // «исправление» не оставляло сервер без каскада. Пустой/нечитаемый
        // прежний конфиг не затираем — иначе можно потерять рабочий файл.
        if (before && before.trim()) {
            try {
                writeRootFile(conf, before, '0600');
                sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1']);
            } catch (e2) { /* ignore */ }
        }
        res.status(500).json({ error: 'Не удалось пересобрать каскад: ' + (e.message || 'неизвестно') + (before && before.trim() ? ' (конфиг восстановлен)' : '') });
    }
});// Конфиг транзитного туннеля (awg1.conf) — чтение/запись
// Состояние второй панели для мастера: версия, AWG, адрес.
app.post('/api/cascade/peer-info', checkAuth, requireAdmin, async (req, res) => {
    const { host, user, pass } = req.body || {};
    if (!host || !user || !pass) return res.status(400).json({ error: 'Нужны адрес, логин и пароль второй панели' });
    const remote = new Panel(String(host), String(user), String(pass));
    const l = await remote.login();
    if (!l.ok) return res.status(502).json({ error: 'Не удалось войти во вторую панель: ' + l.error });
    const ifaces = await remote.get('/api/interfaces');
    const ready = await remote.get('/api/cascade/ready');
    const st = await remote.get('/api/cascade/status');
    const pkg = await remote.get('/api/panel/version');
    res.json({
        ok: true,
        host: Panel ? String(host) : '',
        interfaces: Array.isArray(ifaces.json) ? ifaces.json : [],
        hasAwg: (Array.isArray(ifaces.json) ? ifaces.json : []).some(i => i === 'awg0' || i === 'amn0'),
        role: (ready.json && ready.json.role) || '',
        publicHost: (ready.json && ready.json.publicHost) || '',
        tunnel: !!(st.json && st.json.tunnelActive),
        version: (pkg.json && pkg.json.version) || ''
    });
});

// Автоматическая сборка каскада с двух сторон (панель все сделает сама).
// Полное удаление каскада на этой стороне: службы, правила, скрипты, клиент.
// Удаление каскада на ОБЕИХ сторонах из панели: правила, скрипты, туннель.
app.post('/api/cascade/cleanup', checkAuth, requireAdmin, async (req, res) => {
    const data = req.body || {};
    const mode = ['full', 'keep-awg', 'cascade'].includes(String(data.mode))
        ? String(data.mode)
        : (data.full === true ? 'full' : 'keep-awg');
    const full = mode === 'full';
    const cleanAwg = mode === 'keep-awg';
    const host = String(data.peerHost || '').replace(/^https?:\/\//i, '').replace(/[:/].*$/, '').trim();
    const pass = String(data.peerPass || '');
    const peerClient = String(data.peerClient || 'ru_host').replace(/[^A-Za-z0-9_-]/g, '') || 'ru_host';
    const steps = [];
    const log = (title, text, ok = true) => steps.push({ title, text: String(text || ''), ok: !!ok });
    // 1. Своя сторона: службы, правила, туннель, клиент.
    let local = null;
    try { local = await localPost('/api/cascade/teardown', { peerClient, removeTunnel: true, removeClient: true }); }
    catch (e) { local = { error: (e && e.message) || String(e) }; }
    if (local && Array.isArray(local.removed) && local.removed.length) {
        for (const t of local.removed) log('Этот сервер', t, true);
    } else {
        log('Этот сервер', (local && local.error) || 'готово', !(local && local.error));
    }
    const fullPorts = new Set();
    if (full || cleanAwg) {
        // Собираем все порты AWG и каскада ДО удаления конфигов, чтобы после
        // очистки закрыть их в UFW на обеих сторонах.
        try {
            const localAwg = await cascade2Migrate.awgListenPorts({ host: '127.0.0.1' });
            for (const p of localAwg) fullPorts.add(p);
        } catch (e) { /* ignore */ }
        try {
            const st = cascade2Read();
            for (const p of (st.ports || [])) fullPorts.add(Number(p));
            for (const p of [st.ruPort, st.ruExitPort, st.euPort]) if (Number(p) > 0) fullPorts.add(Number(p));
            const raw = readJson(CASCADE2_FILE, null) || {};
            for (const p of [raw.euPort, raw.ruPort, raw.ruExitPort]) if (Number(p) > 0) fullPorts.add(Number(p));
        } catch (e) { /* ignore */ }
        try {
            const remoteAwg = await cascade2Migrate.awgListenPorts({ host, port: Number(data.peerPort) || 22, user: String(data.peerUser || 'root'), pass });
            for (const p of remoteAwg) fullPorts.add(p);
            const stOut = await sshRunner.run({ host, port: Number(data.peerPort) || 22, user: String(data.peerUser || 'root'), pass },
                'for f in /root/servpanel/.cascade2.json /root/awg-admin/.cascade2.json; do [ -f "$f" ] && cat "$f"; echo; done', 20000);
            for (const line of String(stOut.out || '').split(/\r?\n/)) {
                const t = line.trim();
                if (!t.startsWith('{')) continue;
                try {
                    const j = JSON.parse(t);
                    for (const p of (Array.isArray(j.ports) ? j.ports : [])) fullPorts.add(Number(p));
                    for (const p of [j.ruPort, j.ruExitPort, j.euPort]) if (Number(p) > 0) fullPorts.add(Number(p));
                } catch (e) { /* ignore */ }
            }
        } catch (e) { /* SSH недоступен — закроем хотя бы локальные */ }
        try {
            if (full) {
                rootSh('bash', ['-c', cascade2Migrate.PURGE_AWG], { timeout: 600000 });
                log('Этот сервер', 'удалены AWG и все клиентские конфиги', true);
            } else {
                rootSh('bash', ['-c', cascade2Migrate.CLEAN_AWG_KEEP], { timeout: 180000 });
                log('Этот сервер', 'удалены клиенты, обфускация и порты AWG; AWG оставлен', true);
            }
        } catch (e) {
            log('Этот сервер', (full ? 'AWG: ' : 'очистка AWG: ') + ((e && e.message) || String(e)), false);
        }
    }

    // 2. Вторая сторона по SSH: те же действия + удаление клиента ru_host.
    if (host && pass) {
        const remote = { host, port: Number(data.peerPort) || 22, user: String(data.peerUser || 'root'), pass };
        const cmd = [
            'systemctl stop awg-routing.timer awg-routing.service awg-quick@awg1 2>/dev/null || true',
            'systemctl disable awg-routing.timer awg-quick@awg1 2>/dev/null || true',
            'ip rule del fwmark 0x1 table 100 2>/dev/null || true',
            'ip rule del fwmark 0x3001 table 3001 2>/dev/null || true',
            "ip route flush table 100 2>/dev/null || true",
            "ip route flush table 3001 2>/dev/null || true",
            "ipset destroy ru 2>/dev/null || true",
            "ipset destroy ru_tmp 2>/dev/null || true",
            "iptables -t mangle -S PREROUTING 2>/dev/null | grep -E 'set-mark 0x1|set-mark 0x3001|set-xmark 0x3001|match-set ru dst' | sed 's/^-A /-D /' | xargs -r -L1 iptables -t mangle 2>/dev/null || true",
            "iptables -t nat -S POSTROUTING 2>/dev/null | grep -E -- '-o awg1 .*MASQUERADE|-p udp( -m udp)? --dport [0-9]+ .*MASQUERADE' | sed 's/^-A /-D /' | xargs -r -L1 iptables -t nat 2>/dev/null || true",
            "iptables -t nat -S PREROUTING 2>/dev/null | grep -E -- '-p udp( -m udp)? --dport [0-9]+ .*DNAT --to-destination [0-9.]+:[0-9]+' | sed 's/^-A /-D /' | xargs -r -L1 iptables -t nat 2>/dev/null || true",
            `if [ -f /root/awg/manage_amneziawg.sh ]; then bash /root/awg/manage_amneziawg.sh remove ${peerClient} --yes --json >/dev/null 2>&1 || true; fi`,
            'rm -f /etc/amnezia/amneziawg/awg1.conf /root/awg/awg-routing.sh /root/awg/ru.zone /root/awg/ru-restore.txt /etc/systemd/system/awg-routing.service /etc/systemd/system/awg-routing.timer',
            `rm -f /root/awg/${peerClient}.conf /root/awg/${peerClient}.png /root/awg/${peerClient}.vpnuri /root/awg/${peerClient}.vpnuri.png`,
            'APP=$(systemctl show -p WorkingDirectory --value servpanel 2>/dev/null); [ -n "$APP" ] && rm -f "$APP/.cascade2.json" || true',
            'systemctl daemon-reload',
            'echo cleaned'
        ].join('; ');
        let remoteOk = false;
        try {
            const r = await sshRunner.run(remote, cmd, 120000);
            const out = String(r.out || '').trim();
            const authFail = /Permission denied|Authentication failed|Access denied/i.test(out);
            const ok = r.code === 0 && !authFail;
            remoteOk = ok;
            log('Вторая сторона ' + host,
                ok ? 'каскад и клиент ' + peerClient + ' удалены'
                    : authFail ? 'неверный логин или пароль SSH (Permission denied). Локальная часть очищена, вторую сторону почистите с её панели.'
                        : out.slice(0, 300) || 'SSH вернул ошибку',
                ok);
        } catch (e) {
            log('Вторая сторона ' + host, (e && e.message) || String(e), false);
        }
        if ((full || cleanAwg) && remoteOk) {
            try {
                const pr = await sshRunner.run(remote, full ? cascade2Migrate.PURGE_AWG : cascade2Migrate.CLEAN_AWG_KEEP, full ? 600000 : 180000);
                const pout = String(pr.out || '').trim();
                const pauth = /Permission denied|Authentication failed|Access denied/i.test(pout);
                const pok = pr.code === 0 && !pauth;
                log('Вторая сторона ' + host,
                    pok ? (full ? 'удалены AWG и все клиентские конфиги' : 'удалены клиенты, обфускация и порты AWG; AWG оставлен')
                        : pauth ? 'AWG: неверный логин или пароль SSH'
                            : pout.slice(0, 300) || (full ? 'ошибка удаления AWG' : 'ошибка очистки AWG'),
                    pok);
            } catch (e) {
                log('Вторая сторона ' + host, 'AWG: ' + ((e && e.message) || String(e)), false);
            }
        }
    } else {
        log('Вторая сторона', 'не указана — почистите её так же из своей панели', false);
    }
    // 3. Полная очистка или очистка с сохранением AWG: закрываем порты AWG/каскада.
    if ((full || cleanAwg) && fullPorts.size) {
        const protectedPorts = new Set([22, 80, 443, 4444, 4446, 2999, 53]);
        const localConn = { host: '127.0.0.1' };
        const remoteConn = { host, port: Number(data.peerPort) || 22, user: String(data.peerUser || 'root'), pass };
        let localUsed = new Set();
        let remoteUsed = new Set();
        try { localUsed = await cascade2Migrate.usedUdpPorts(localConn); } catch (e) { /* ignore */ }
        if (host && pass) {
            try { remoteUsed = await cascade2Migrate.usedUdpPorts(remoteConn); } catch (e) { /* ignore */ }
        }
        for (const p of [...fullPorts].sort((a, b) => a - b)) {
            if (protectedPorts.has(p)) continue;
            if (!localUsed.has(p)) {
                try {
                    if (await cascade2Migrate.closeUfwPort(localConn, p)) log('Этот сервер', 'закрыт порт ' + p + '/udp', true);
                } catch (e) { /* ignore */ }
            }
            if (host && pass && !remoteUsed.has(p)) {
                try {
                    if (await cascade2Migrate.closeUfwPort(remoteConn, p)) log('Вторая сторона ' + host, 'закрыт порт ' + p + '/udp', true);
                } catch (e) { /* ignore */ }
            }
        }
    }
    auditLog(req, 'Каскад удалён' + (host ? ' (и на ' + host + ')' : ''));
    res.json({ success: true, steps });
});// Клиент для второй стороны каскада: создаётся на этой панели (выход EU).
app.post('/api/cascade/peer', checkAuth, requireAdmin, async (req, res) => {
    const name = String((req.body && req.body.name) || 'ru_host').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || 'ru_host';
    if (DEMO_MODE) return res.json({ success: true, name, conf: '' });
    try {
        const own = parseIni(readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf'))).Interface || {};
        if (!own.ListenPort || !own.PrivateKey) {
            return res.status(400).json({ error: 'На этом сервере нет awg0.conf — сначала установите AmneziaWG' });
        }
        const peer = createPeerClient(name);
        if (!peer.conf) {
            return res.status(500).json({
                error: 'Клиент ' + name + ' создан, но файл не найден. ' + (peer.error ? 'Менеджер ответил: ' + peer.error : 'Проверьте /root/awg.')
            });
        }
        // Endpoint в конфиге клиента — публичный адрес этого сервера.
        const epMatch = String((parseIni(peer.conf).Peer || {}).Endpoint || '').match(/^([^:]+):/);
        const hostPart = epMatch ? epMatch[1] : '';
        if (!hostPart || hostPart === '127.0.0.1' || hostPart === '10.9.9.1') {
            const pub = await cascadePublicHost();
            if (pub) {
                const fixed = peer.conf.replace(/^Endpoint\s*=.*$/m, 'Endpoint = ' + pub + ':' + (own.ListenPort || '3977'));
                writeRootFile(path.join(AWG_DIR, name + '.conf'), fixed, '0600');
                peer.conf = fixed;
            }
        }
        auditLog(req, 'Создан клиент каскада ' + peer.name);
        res.json({ success: true, name: peer.name, conf: peer.conf });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось создать клиента: ' + (e.stderr || e.message) });
    }
});

// Починка адреса клиента каскада. На EU AllowedIPs пира должен совпадать
// с Address на RU-стороне (awg1.conf). Если они разошлись — рукопожатие есть,
// а трафик отбрасывается. Меняем только один пир и применяем через syncconf,
// без перезапуска интерфейса и без разрыва остальных клиентов.
app.post('/api/cascade/peer/address', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const name = String(body.name || '').trim();
    const raw = String(body.address || '').trim();
    if (!/^[A-Za-z0-9_.-]{1,40}$/.test(name)) {
        return res.status(400).json({ error: 'Некорректное имя клиента каскада' });
    }
    const m = raw.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/\d{1,2})?$/);
    if (!m || m[1].split('.').some(x => Number(x) > 255)) {
        return res.status(400).json({ error: 'Укажите IPv4-адрес, например 172.16.17.2' });
    }
    const addr = m[1];
    if (DEMO_MODE) return res.json({ success: true, name, address: addr, applied: true });
    const confPath = path.join(AWG_CONF_DIR, 'awg0.conf');
    const text = readTextSafe(confPath);
    if (!text) return res.status(400).json({ error: 'awg0.conf не найден' });
    const parts = text.split(/(?=^\[Peer\]\s*$)/m);
    let found = false;
    let changed = false;
    const next = parts.map(part => {
        if (!/^\[Peer\]\s*$/m.test(part)) return part;
        const peerName = (part.match(/^\s*#_Name\s*=\s*(\S+)\s*$/m) || [])[1];
        if (peerName !== name) return part;
        if (!/^\s*AllowedIPs\s*=/m.test(part)) return part;
        found = true;
        const fixed = part.replace(/^\s*AllowedIPs\s*=.*$/m, 'AllowedIPs = ' + addr + '/32');
        if (fixed !== part) changed = true;
        return fixed;
    }).join('');
    if (!found) {
        return res.status(404).json({ error: 'В awg0.conf нет пира ' + name + ' с AllowedIPs' });
    }
    const busy = new Set();
    for (const part of parts) {
        if (!/^\[Peer\]\s*$/m.test(part)) continue;
        const peerName = (part.match(/^\s*#_Name\s*=\s*(\S+)\s*$/m) || [])[1];
        if (peerName === name) continue;
        for (const hit of part.matchAll(/^\s*AllowedIPs\s*=\s*([0-9.]+)\//gm)) busy.add(hit[1]);
    }
    if (busy.has(addr)) {
        return res.status(409).json({ error: 'Адрес ' + addr + ' уже занят другим пиром в awg0.conf' });
    }
    if (changed) writeRootFile(confPath, next, '0600');
    // Копия клиентского конфига на этом сервере — чтобы совпадала с RU.
    const clientConf = path.join(AWG_DIR, name + '.conf');
    const cc = readTextSafe(clientConf);
    if (cc) {
        writeRootFile(clientConf, cc.replace(/^\s*Address\s*=.*$/m, 'Address = ' + addr + '/32'), '0600');
        for (const ext of ['.vpnuri', '.vpnuri.png']) {
            try { fs.unlinkSync(path.join(AWG_DIR, name + ext)); } catch (e) { /* ignore */ }
        }
    }
    let applied = false;
    let applyError = '';
    try {
        sh('sudo', ['bash', '-c',
            'awg-quick strip awg0 > /tmp/awg0.peerfix && awg syncconf awg0 /tmp/awg0.peerfix; rm -f /tmp/awg0.peerfix']);
        applied = true;
    } catch (e) {
        applyError = String(e.stderr || e.message || '').trim().slice(0, 300);
    }
    auditLog(req, 'Каскад: адрес пира ' + name + ' исправлен на ' + addr);
    res.json({
        success: true, name, address: addr, applied,
        warning: applied ? '' : ('Конфиг сохранён, но применить без перезапуска не удалось: ' + applyError)
    });
});

// Каскад по SSH: панель накатывает EU, создаёт ru_host и поднимает вход.
// Проверка SSH до второй стороны до запуска сборки: понятная причина.
app.post('/api/cascade/ssh-check', checkAuth, requireAdmin, async (req, res) => {
    const data = req.body || {};
    const host = String(data.peerHost || '').replace(/^https?:\/\//i, '').replace(/[:/].*$/, '').trim();
    const pass = String(data.peerPass || '');
    if (!host || !pass) return res.status(400).json({ error: 'Нужны IP и пароль root второй стороны' });
    const conn = { host, port: Number(data.peerPort) || 22, user: String(data.peerUser || 'root'), pass };
    const r = await sshRunner.run(conn, 'hostname; command -v awg >/dev/null && echo awg=yes || echo awg=no; test -f /etc/amnezia/amneziawg/awg0.conf && echo awg0=yes || echo awg0=no', 30000);
    const out = String(r.out || '');
    const denied = /Permission denied|Access denied|authentication failed/i.test(out);
    const timeout = /timed out|Connection refused|No route to host/i.test(out);
    res.json({
        ok: r.code === 0 && !denied && !timeout,
        host,
        reason: denied ? 'неверный пароль root' : timeout ? 'SSH недоступен с этого сервера' : r.code === 0 ? '' : out.trim().slice(0, 200),
        output: out.trim().slice(0, 400),
        hasAwg: out.includes('awg=yes'),
        hasAwg0: out.includes('awg0=yes')
    });
});

// Сборка каскада идёт минутами (установка AWG перезагружает сервер), поэтому
// HTTP-запрос только запускает её, а прогресс забирается отдельным запросом.
let cascadeBuildJob = null;

function cascadeJobSnapshot() {
    if (!cascadeBuildJob) {
        const saved = loadCascadeJob();
        if (saved && !saved.running && Array.isArray(saved.steps) && saved.steps.length) {
            return {
                running: false,
                done: true,
                last: true,
                startedAt: saved.startedAt || '',
                finishedAt: saved.finishedAt || '',
                role: saved.role || '',
                peer: saved.peer || '',
                steps: saved.steps.slice(-300),
                error: saved.error || '',
                result: saved.result || null,
                obf: !!(saved.opts && saved.opts.obf && Object.keys(saved.opts.obf).length)
            };
        }
        return { running: false, done: false, steps: [] };
    }
    return {
        running: cascadeBuildJob.running,
        done: !cascadeBuildJob.running,
        startedAt: cascadeBuildJob.startedAt,
        finishedAt: cascadeBuildJob.finishedAt || '',
        role: cascadeBuildJob.role,
        peer: cascadeBuildJob.peer,
        steps: cascadeBuildJob.steps.slice(-300),
        error: cascadeBuildJob.error || '',
        result: cascadeBuildJob.result || null,
        obf: !!(cascadeBuildJob.opts && cascadeBuildJob.opts.obf && Object.keys(cascadeBuildJob.opts.obf).length)
    };
}

// Параметры обфускации для каскада: из Архитектора, свои или из профиля.
// Для выбранной версии AWG оставляем только те ключи, которые она понимает.
function cascadeObfParams(data, version) {
    let params = null;
    const sni = String((data && data.obfSni) || '').trim();
    if (sni && !HOST_RE.test(sni)) throw new Error('некорректный SNI');
    if (data.obfMode === 'architect') {
        const g = awgArchitect.generate({
            version,
            profile: data.obfProfile,
            intensity: data.obfIntensity,
            sni,
            router: !!data.obfRouter,
            randomTrailers: !!data.obfRandomTrailers,
            disableCookies: !!data.obfDisableCookies
        });
        params = g.params;
    } else if (data.obfSource) {
        params = extractObfFromAny(data.obfSource);
    } else if (data.obf && typeof data.obf === 'object') {
        params = data.obf;
    }
    if (!params || !Object.keys(params).length) return null;
    params = validateObf(params);
    const allowed = version === '1.0'
        ? ['Jc', 'Jmin', 'Jmax', 'H1', 'H2', 'H3', 'H4', 'S1', 'S2']
        : version === '1.5'
            ? ['Jc', 'Jmin', 'Jmax', 'H1', 'H2', 'H3', 'H4', 'S1', 'S2', 'I1', 'I2', 'I3', 'I4', 'I5']
            : version === '2.0'
                ? ['Jc', 'Jmin', 'Jmax', 'H1', 'H2', 'H3', 'H4', 'S1', 'S2', 'S3', 'S4', 'I1', 'I2', 'I3', 'I4', 'I5']
                : OBF_ALL_KEYS;
    const out = {};
    for (const k of allowed) if (params[k] !== undefined) out[k] = params[k];
    return Object.keys(out).length ? out : null;
}

// Состояние сборки переживает перезапуск панели (в том числе перезагрузку RU):
// параметры и шаги лежат в файле 0600, на старте сборка продолжается.
const CASCADE_JOB_FILE = path.join(DATA_DIR, '.cascade_job.json');
const C2_CLEAN_FILE = path.join(DATA_DIR, '.cascade2_clean.json');

function saveC2Clean(v) {
    try { writeJson(C2_CLEAN_FILE, v, 0o600); } catch (e) { /* ignore */ }
}
function readC2Clean() {
    const j = readJson(C2_CLEAN_FILE, null);
    return j && typeof j === 'object' ? j : null;
}
function clearC2Clean() {
    try { fs.unlinkSync(C2_CLEAN_FILE); } catch (e) { /* нет файла */ }
}

function saveCascadeJob(job) {
    try {
        writeJson(CASCADE_JOB_FILE, {
            running: !!job.running,
            startedAt: job.startedAt || '',
            finishedAt: job.finishedAt || '',
            role: job.role || '',
            peer: job.peer || '',
            steps: Array.isArray(job.steps) ? job.steps.slice(-300) : [],
            error: job.error || '',
            result: job.result || null,
            params: job.params || null,
            opts: job.opts || null
        }, 0o600);
    } catch (e) { /* не мешаем самой сборке */ }
}

function loadCascadeJob() {
    const j = readJson(CASCADE_JOB_FILE, null);
    return j && typeof j === 'object' ? j : null;
}

function clearCascadeJob() {
    try { fs.unlinkSync(CASCADE_JOB_FILE); } catch (e) { /* файла нет */ }
}

function finishCascadeJob(job, result, error) {
    job.running = false;
    job.finishedAt = new Date().toISOString();
    if (error) job.error = error;
    else job.result = result;
    // Оставляем последнюю сборку для чек-листа после перезагрузки панели,
    // но без пароля и параметров подключения.
    saveCascadeJob({ ...job, params: null, opts: null });

    // Чистая установка каскада 2: после сборки AWG и каскада 1 автоматически
    // переходим к переносу/сборке каскада 2.
    const pending = readC2Clean();
    if (pending && pending.stage === 'build') {
        if (!error && result && result.success) {
            pending.stage = 'migrate';
            pending.builtAt = Date.now();
            saveC2Clean(pending);
            pushC2('Этап 1', 'AWG установлен, каскад 1 собран. Перехожу к каскаду 2…');
            setTimeout(() => startC2MigrationJob(pending), 700);
        } else {
            if (c2MigrateJob) {
                c2MigrateJob.running = false;
                c2MigrateJob.ok = false;
                c2MigrateJob.error = error || 'Сборка AWG не завершилась';
                c2MigrateJob.finishedAt = Date.now();
                pushC2('Ошибка', c2MigrateJob.error);
            }
            clearC2Clean();
        }
    }
}

function pushC2(title, text) {
    if (!c2MigrateJob) return;
    const at = Date.now();
    c2MigrateJob.steps.push({ at, title, text: String(text || '') });
    if (c2MigrateJob.steps.length > 400) c2MigrateJob.steps.splice(0, c2MigrateJob.steps.length - 400);
    c2MigrateJob.log = String(c2MigrateJob.log || '') +
        '[' + new Date().toISOString().slice(11, 19) + '] ' + title + ': ' + text + '\n';
}

// Запуск собственно каскада 2 после установки AWG (или мягкого переноса).
function startC2MigrationJob(pending) {
    if (!pending || !pending.migrate) return;
    if (c2MigrateJob && c2MigrateJob.running && c2MigrateJob.startedMigration) return;
    if (!c2MigrateJob) c2MigrateJob = { running: true, ok: false, error: '', steps: [], log: '', startedAt: Date.now(), finishedAt: null, result: null };
    const job = c2MigrateJob;
    job.running = true;
    job.ok = false;
    job.error = '';
    job.startedMigration = true;
    const push = (title, text) => pushC2(title, text);
    push('Этап 2', 'Собираю каскад 2: EU-выход, туннель RU → EU и релей…');
    (async () => {
        try {
            const result = await cascade2Migrate.migrate({
                ...pending.migrate,
                localIp: cascade2Ip(),
                ruTunnelKeys: x25519Pair(),
                euTunnelKeys: x25519Pair(),
                allowEmpty: true
            }, push);
            cascade2Write({ ...result.state });
            job.ok = true;
            job.result = result;
            push('Итог', 'Каскад 2 собран: клиентов ' + result.peers + ', порты ' + result.ports.join(',') +
                (result.createdClient ? ', создан клиент ' + result.createdClient : ''));
            clearC2Clean();
        } catch (e) {
            job.ok = false;
            job.error = String((e && e.message) || e);
            push('Ошибка', job.error);
            clearC2Clean();
        } finally {
            job.running = false;
            job.finishedAt = Date.now();
        }
    })();
}

function resumeC2Clean() {
    const pending = readC2Clean();
    if (!pending) return;
    if (pending.stage === 'migrate') {
        startC2MigrationJob(pending);
        return;
    }
    if (pending.stage !== 'build') return;
    const saved = loadCascadeJob();
    if (saved && saved.running) return; // resumeCascadeJob уже продолжает сборку
    if (saved && saved.result && saved.result.success) {
        pending.stage = 'migrate';
        saveC2Clean(pending);
        startC2MigrationJob(pending);
        return;
    }
    // Сборка не завершилась (например, панель перезагрузилась до старта).
    startC2CleanBuild(pending);
}

// Полная установка: переустановка AWG на обоих серверах через обычную
// сборку каскада 1 (она умеет переживать перезагрузки), затем каскад 2.
function startC2CleanBuild(pending) {
    if (cascadeBuildJob && cascadeBuildJob.running) return;
    if (!pending || !pending.build || !pending.buildOpts) { clearC2Clean(); return; }
    const job = {
        running: true,
        startedAt: new Date().toISOString(),
        finishedAt: '',
        role: 'ru',
        peer: pending.build.host,
        steps: [],
        error: '',
        result: null,
        params: pending.build,
        opts: pending.buildOpts
    };
    job.c2Mirror = c2MigrateJob;
    cascadeBuildJob = job;
    saveCascadeJob(job);
    runCascadeBuild(job, pending.build, pending.buildOpts)
        .then((result) => finishCascadeJob(job, result, ''))
        .catch((e) => finishCascadeJob(job, null, (e && e.message) || String(e)));
}

function resumeCascadeJob() {
    const saved = loadCascadeJob();
    if (!saved || !saved.running || !saved.params || !saved.opts) return;
    const job = {
        running: true,
        startedAt: saved.startedAt || new Date().toISOString(),
        finishedAt: '',
        role: saved.role || 'ru',
        peer: saved.peer || saved.params.host || '',
        steps: Array.isArray(saved.steps) ? saved.steps : [],
        error: '',
        result: null,
        params: saved.params,
        opts: saved.opts
    };
    job.steps.push({ title: 'Панель', text: 'Продолжаю сборку после перезагрузки панели', at: new Date().toISOString() });
    cascadeBuildJob = job;
    saveCascadeJob(job);
    runCascadeBuild(job, saved.params, saved.opts)
        .then((result) => finishCascadeJob(job, result, ''))
        .catch((e) => finishCascadeJob(job, null, e && e.message ? e.message : String(e)));
}

// Проверяет, есть ли в живом awg0.conf обязательные AWG-параметры.
async function hasAwgObf(conn) {
    const r = await sshRunner.run(conn, 'cat /etc/amnezia/amneziawg/awg0.conf 2>/dev/null', 20000);
    const t = String(r.out || '');
    return ['Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4']
        .every(k => new RegExp('^' + k + '\\s*=', 'm').test(t));
}

// Параметры обфускации из awgsetup_cfg.init (режим «как у установщика»).
async function installerObf(conn) {
    const r = await sshRunner.run(conn,
        "grep -E '^export AWG_(Jc|Jmin|Jmax|S1|S2|S3|S4|H1|H2|H3|H4|I1|I2|I3|I4|I5|CPA|HPK)=' /root/awg/awgsetup_cfg.init 2>/dev/null", 20000);
    const map = { CPA: 'ContentPaddingAddition', HPK: 'HeaderProtectionKey' };
    const out = {};
    for (const line of String(r.out || '').split(/\r?\n/)) {
        const m = /^export AWG_([A-Za-z0-9]+)=(.*)$/.exec(line.trim());
        if (!m) continue;
        let v = m[2].trim();
        if ((v.startsWith("'") && v.endsWith("'")) || (v.startsWith('"') && v.endsWith('"'))) v = v.slice(1, -1);
        if (v) out[map[m[1]] || m[1]] = v;
    }
    return Object.keys(out).length ? out : null;
}

// Принудительно выставляет UDP-порт awg0 на указанной стороне. Нужно, когда
// AWG уже установлен с другим портом: установщик в этом случае не перезапускается.
async function ensureAwg0Port(conn, port, updateClients, label) {
    const p = Number(port);
    if (!(p > 0 && p < 65536)) return 0;
    const conf = '/etc/amnezia/amneziawg/awg0.conf';
    const cur = await sshRunner.run(conn,
        `awk -F= '/^[[:space:]]*ListenPort/{gsub(/[^0-9]/,"",$2); print $2; exit}' ${conf}`, 20000);
    const old = Number(String(cur.out || '').trim()) || 0;
    if (!old) return 0;
    const applyClients = async () => {
        if (!updateClients) {
            // На выходе это конфиг туннельного клиента ru_host — его Endpoint
            // должен указывать на новый порт awg0.
            const ruf = '/root/awg/ru_host.conf';
            await sshRunner.run(conn, `[ -f ${ruf} ] && sed -i -E 's#^(Endpoint[[:space:]]*=[[:space:]]*[^:]+):[0-9]+#\\1:${p}#' ${ruf} || true`, 20000);
            return;
        }
        const upd = `for f in /root/awg/*.conf; do [ -f "$f" ] || continue; case "$f" in */ru_host.conf) continue;; esac; sed -i -E 's#^(Endpoint[[:space:]]*=[[:space:]]*[^:]+):[0-9]+#\\1:${p}#' "$f"; done`;
        await sshRunner.run(conn, upd, 30000);
    };
    if (old === p) {
        // Порт уже верный, но клиентские конфиги могли остаться со старым.
        // Заодно поднимаем awg0, если после очистки он был остановлен.
        await sshRunner.run(conn, `ufw allow ${p}/udp >/dev/null 2>&1 || true; systemctl enable --now awg-quick@awg0 2>/dev/null || true`, 60000);
        await applyClients();
        return old;
    }
    const script = [
        `cp -a ${conf} ${conf}.portbak.$(date +%s) 2>/dev/null || true`,
        `sed -i -E 's/^[[:space:]]*ListenPort[[:space:]]*=.*/ListenPort = ${p}/' ${conf}`,
        'systemctl restart awg-quick@awg0',
        `ufw allow ${p}/udp >/dev/null 2>&1 || true`
    ].join('; ');
    await sshRunner.run(conn, script, 90000);
    // Старый порт закрываем, только если его больше никто не слушает.
    const close = [
        `if ! ss -lunH 2>/dev/null | awk '{print $4}' | grep -qE '[:.]${old}$'; then`,
        `ufw delete allow ${old}/udp >/dev/null 2>&1 || true;`,
        `num=$(ufw status numbered 2>/dev/null | grep -E "^\\[ *[0-9]+\\] ${old}( |$)" | sed -n 's/^\\[ *\\([0-9]*\\)\\].*/\\1/p' | head -1);`,
        `[ -n "$num" ] && yes | ufw delete "$num" >/dev/null 2>&1 || true;`,
        'fi'
    ].join(' ');
    await sshRunner.run(conn, close, 30000);
    await applyClients();
    return old;
}

// Сборка каскада 1 с панели EU: этот сервер — выход, вторая сторона по SSH — вход RU.
async function runCascadeBuildEu(job, remote, opts) {
    const log = (title, text) => {
        job.steps.push({ title, text: String(text || ''), at: new Date().toISOString() });
        if (job.steps.length > 400) job.steps.splice(0, job.steps.length - 400);
        saveCascadeJob(job);
        if (job.c2Mirror) {
            job.c2Mirror.steps.push({ at: Date.now(), title, text: String(text || '') });
            if (job.c2Mirror.steps.length > 400) job.c2Mirror.steps.splice(0, job.c2Mirror.steps.length - 400);
            job.c2Mirror.log = String(job.c2Mirror.log || '') +
                '[' + new Date().toISOString().slice(11, 19) + '] ' + title + ': ' + text + '\n';
        }
    };
    const local = { host: '127.0.0.1' };
    const { version } = opts;
    const exitSubnet = opts.euSubnet || '172.16.61.0/24';
    const entrySubnet = '172.16.17.0/24';
    const port = Number(opts.port) || 3977;
    const run = async (conn, cmd, timeout = 60000, label = '') => {
        const r = await sshRunner.run(conn, cmd, timeout);
        if (r.code !== 0) throw new Error((label ? label + ': ' : '') + String(r.out || '').trim().slice(-500));
        return String(r.out || '');
    };
    const write = async (conn, file, text, mode = '0600') => {
        const data = Buffer.from(String(text || ''), 'utf8').toString('base64');
        await run(conn, 'mkdir -p $(dirname ' + file + ') && : > ' + file, 20000, 'подготовка ' + file);
        for (let i = 0; i < data.length; i += 8000) {
            await run(conn, "printf '%s' '" + data.slice(i, i + 8000) + "' | base64 -d >> " + file, 30000, 'запись ' + file);
        }
        await run(conn, 'chmod ' + mode + ' ' + file, 15000);
    };

    // 1. Вторая сторона (RU): SSH и внешний IP.
    log('SSH', 'Подключаюсь к ' + remote.host + '...');
    const ping = await sshRunner.run(remote, 'hostname; ip -4 route get 1.1.1.1 2>/dev/null | grep -oP "src \\K\\S+" | head -1', 40000);
    if (ping.code !== 0) {
        const online = await sshRunner.waitOnline(remote, 5 * 60 * 1000);
        if (!online) throw new Error('SSH до ' + remote.host + ' не работает: ' + String(ping.out || '').trim().slice(0, 300));
    }
    const ruHost = (String(ping.out).match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$/m) || [])[1] || remote.host;
    const euHost = cascade2Ip() || '';
    log('SSH', 'Вход RU: ' + ruHost + ', выход EU: ' + (euHost || 'этот сервер'));
    if (!euHost) throw new Error('Не удалось определить публичный IP EU');

    let resumeRunning = false;
    for (let i = 0; i < 3; i++) {
        const st = await sshBuild.stopResume(remote, (m) => log('RU', m));
        if (st.running) { resumeRunning = true; break; }
        if (st.stopped) break;
        const back = await sshRunner.waitOnline(remote, 3 * 60 * 1000);
        if (!back) break;
    }

    // 2. AmneziaWG на входе (RU).
    let entry = await sshBuild.awgInfo(remote);
    if (!entry.installed) {
        const waited = await sshBuild.waitForAwg(remote, (resumeRunning ? 50 : 5) * 60 * 1000, (m) => log('RU', m));
        if (waited) {
            entry = waited;
            log('RU', 'AmneziaWG уже установлен — продолжаю после перезагрузки');
        } else {
            entry = await sshBuild.installAwg(remote, {
                version, subnetNet: entrySubnet, port,
                keepPackages: opts.keepPackages !== false,
                onLog: (m) => log('RU', m)
            });
        }
    } else {
        log('RU', 'AmneziaWG уже установлен, UDP-порт ' + (entry.listenPort || '—'));
        await sshBuild.openUdp(remote, entry.listenPort);
        await sshRunner.run(remote,
            'rm -f /etc/cron.d/awg_resume /root/awg_installer_wrapper.sh /root/awg_install_params.env /root/awg/.resume_count',
            30000);
    }
    if (!entry.installed) throw new Error('На ' + remote.host + ' не установился AmneziaWG');
    log('RU', 'AmneziaWG готов: ' + (entry.address || '') + ', порт ' + (entry.listenPort || '—'));
    const oldEntryPort = await ensureAwg0Port(remote, port, true, 'RU');
    if (oldEntryPort && oldEntryPort !== port) {
        entry.listenPort = String(port);
        log('RU', 'порт AWG изменён с ' + oldEntryPort + ' на ' + port + ', клиентские конфиги обновлены');
    }
    if (opts.obf && Object.keys(opts.obf).length) {
        log('RU', 'Применяю параметры обфускации...');
        await sshBuild.applyObf(remote, opts.obf, (m) => log('RU', m));
    } else if (!(await hasAwgObf(remote))) {
        const ip = await installerObf(remote);
        if (ip) {
            log('RU', 'Восстанавливаю обфускацию установщика...');
            await sshBuild.applyObf(remote, ip, (m) => log('RU', m));
        }
    }

    // 3. AmneziaWG на выходе (этот сервер, EU).
    let exit = await sshBuild.awgInfo(local);
    if (!exit.installed) {
        log('EU', 'AmneziaWG на выходе не установлен — ставлю (UDP-порт ' + port + ')');
        const started = await localPost('/api/install/module', {
            module: 'awg', version, route: 'all', ipv6: 'disallow', port: String(port), awgMode: 'single',
            subnet: exitSubnet, keepPackages: opts.keepPackages !== false
        });
        if (!started || started.error) {
            throw new Error('Установка AWG на выходе не запустилась: ' + ((started && started.error) || 'ошибка'));
        }
        let lastStage = '';
        for (let i = 0; i < 180; i++) {
            await new Promise(r => setTimeout(r, 5000));
            exit = await sshBuild.awgInfo(local);
            if (exit.installed) break;
            let st = { step: '', progress: 0 };
            try {
                const li = installProgress(sshBuild.INSTALL_LOG);
                const done = (li.steps || []).filter(s => s.done).map(s => s.title);
                st = { step: done[done.length - 1] || '', progress: li.progress || 0 };
            } catch (e) { /* ignore */ }
            if (st.step && st.step !== lastStage) {
                lastStage = st.step;
                log('EU', 'Этап: ' + st.step + ' · ' + st.progress + '%');
            } else if (i > 0 && i % 24 === 0) {
                log('EU', 'Установка AmneziaWG на выходе продолжается' + (st.progress ? ' (' + st.progress + '%)' : '') + '...');
            }
            const logText = readTextSafe(sshBuild.INSTALL_LOG);
            if (/No space left on device|КРИТИЧЕСКАЯ ОШИБКА|Установка прервана|Не удалось установить/i.test(logText)) {
                const tail = logText.trim().split(/\r?\n/).slice(-6).join(' | ');
                throw new Error('Установка AmneziaWG на выходе прервалась: ' + tail.slice(-500));
            }
        }
        if (!exit.installed) throw new Error('AmneziaWG на выходе не установился за 15 минут');
    }
    await sshBuild.openUdp(local, exit.listenPort);
    log('EU', 'AmneziaWG готов: ' + (exit.address || '') + ', порт ' + (exit.listenPort || '—'));
    const oldExitPort = await ensureAwg0Port(local, port, false, 'EU');
    if (oldExitPort && oldExitPort !== port) {
        exit.listenPort = String(port);
        log('EU', 'порт AWG изменён с ' + oldExitPort + ' на ' + port);
    }

    // 4. Обфускация выхода — до создания ru_host.
    if (opts.obf && Object.keys(opts.obf).length) {
        log('EU', 'Применяю параметры обфускации...');
        await sshBuild.applyObf(local, opts.obf, (m) => log('EU', m));
    } else if (!(await hasAwgObf(local))) {
        const ip = await installerObf(local);
        if (ip) {
            log('EU', 'Восстанавливаю обфускацию установщика...');
            await sshBuild.applyObf(local, ip, (m) => log('EU', m));
        }
    }

    // 5. Клиент ru_host на выходе.
    let ruHostConf = '';
    try { ruHostConf = String(sh('sudo', ['cat', '/root/awg/ru_host.conf']) || ''); } catch (e) { ruHostConf = ''; }
    if (!/\[Interface\]/i.test(ruHostConf)) {
        // Старые ключи ru_host без клиента/пира (например, после переноса на EU)
        // не дают менеджеру создать клиента заново.
        const peers = await run(local, "grep -c '^#_Name = ru_host' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || true", 15000);
        if (!Number(String(peers).trim() || 0)) {
            await run(local, 'rm -f /root/awg/keys/ru_host.private /root/awg/keys/ru_host.public', 15000);
        }
        const created = await localPost('/api/cascade/peer', { name: 'ru_host' }).catch(() => null);
        if (created && created.conf) ruHostConf = created.conf;
    }
    if (!/\[Interface\]/i.test(ruHostConf)) {
        const p = createPeerClient('ru_host');
        if (p && p.conf) ruHostConf = p.conf;
    }
    if (!/\[Interface\]/i.test(ruHostConf)) throw new Error('Не удалось создать клиента ru_host на EU');
    // Менеджер мог собрать конфиг по ещё не перезапущенному интерфейсу.
    // Принудительно ставим ключ текущего awg0.conf и адрес этого EU.
    let exitConfText = '';
    try { exitConfText = String(sh('sudo', ['cat', '/etc/amnezia/amneziawg/awg0.conf']) || ''); } catch (e) { exitConfText = ''; }
    const exitPriv = (exitConfText.match(/^\s*PrivateKey\s*=\s*(.+)$/m) || [])[1] || '';
    const exitPub = exitPriv ? x25519PubFromPriv(exitPriv) : '';
    if (exitPub) ruHostConf = ruHostConf.replace(/^\s*PublicKey\s*=.*$/m, 'PublicKey = ' + exitPub);
    if (euHost) ruHostConf = ruHostConf.replace(/^\s*Endpoint\s*=.*$/m, 'Endpoint = ' + euHost + ':' + (exit.listenPort || port));
    await run(local, 'systemctl restart awg-quick@awg0', 60000, 'awg0 EU');
    await sshBuild.ensureEuExitNat(local, exitSubnet, (m) => log('EU', m));
    const innerMatch = String(ruHostConf).match(/^\s*Address\s*=\s*([0-9.]+)/m);
    const peerInner = (String(ruHostConf).match(/^\s*AllowedIPs\s*=\s*([0-9.]+)/m) || [])[1] || '';
    log('EU', 'Клиент ru_host: ' + (innerMatch ? innerMatch[1] : 'адрес неизвестен'));

    // 6. Обфускация входа (не влияет на туннель, но нужна клиентам RU).
    if (opts.obf && Object.keys(opts.obf).length) {
        log('RU', 'Применяю параметры обфускации...');
        await sshBuild.applyObf(remote, opts.obf, (m) => log('RU', m));
    }

    // 7. awg1 на входе: клиент к этому EU.
    const conf = sshBuild.cascadeConfig(ruHostConf);
    const fixed = euHost
        ? conf.replace(/^Endpoint\s*=.*$/m, 'Endpoint = ' + euHost + ':' + (exit.listenPort || port))
        : conf;
    await write(remote, sshBuild.AWG_CONF, fixed, '0600');
    await write(remote, CASCADE_MARKER, String(Date.now()), '0600');
    log('RU', 'awg1.conf: ' + ((fixed.match(/^Address\s*=.*$/m) || [])[0] || '').trim() +
        ' / ' + ((fixed.match(/^Endpoint\s*=.*$/m) || [])[0] || '').trim());
    await run(remote, 'systemctl enable awg-quick@awg1 >/dev/null 2>&1 || true; systemctl restart awg-quick@awg1', 60000, 'awg1 RU');
    await new Promise(r => setTimeout(r, 3000));
    const up = await run(remote, 'systemctl is-active awg-quick@awg1', 20000);
    if (!/active/.test(up)) {
        const why = await run(remote, 'systemctl status awg-quick@awg1 --no-pager -l 2>&1 | tail -n 8', 30000);
        throw new Error('awg-quick@awg1 на RU не запустился: ' + why.trim().slice(0, 500));
    }
    log('RU', 'туннель awg1 поднят');

    // 8. Маршруты и фильтрация на входе.
    const subnet = sshBuild.clientSubnet(entry.address) || entrySubnet;
    const ifaces = Array.isArray(opts.ifaces) && opts.ifaces.length ? opts.ifaces : ['awg0'];
    const extraRuNets = Array.isArray(opts.extraRuNets) ? opts.extraRuNets : [];
    const script = sshBuild.routingScript(euHost, subnet, ifaces, extraRuNets);
    await write(remote, sshBuild.ROUTING_SCRIPT, script, '0755');
    await write(remote, '/etc/systemd/system/awg-routing.service', sshBuild.ROUTING_SERVICE, '0644');
    await write(remote, '/etc/systemd/system/awg-routing.timer', sshBuild.ROUTING_TIMER, '0644');
    await run(remote, 'systemctl daemon-reload', 30000);
    await run(remote, 'bash ' + sshBuild.ROUTING_SCRIPT, 180000, 'маршруты RU');
    log('RU', 'маршруты и фильтрация применены (клиентская подсеть ' + subnet + ')');
    await run(remote, 'systemctl enable awg-routing >/dev/null 2>&1 || true; systemctl enable --now awg-routing.timer', 60000);

    // 9. Рукопожатия и трафик.
    let euHs = null;
    let ruHs = null;
    for (let i = 0; i < 20; i++) {
        const hsEu = await sshRunner.run(local, "awg show awg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1", 20000);
        const tsEu = parseInt(String(hsEu.out || '').trim(), 10) || 0;
        const hsRu = await sshRunner.run(remote, "awg show awg1 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1", 20000);
        const tsRu = parseInt(String(hsRu.out || '').trim(), 10) || 0;
        const now = Math.floor(Date.now() / 1000);
        euHs = tsEu ? now - tsEu : null;
        ruHs = tsRu ? now - tsRu : null;
        if (euHs !== null && ruHs !== null) break;
        if (i === 5) log('Проверка', 'жду рукопожатие (до 100 секунд)...');
        await new Promise(r => setTimeout(r, 5000));
    }
    log('Проверка', 'EU: ' + (euHs === null ? 'нет рукопожатия' : euHs + ' сек. назад') +
        ', RU: ' + (ruHs === null ? 'нет рукопожатия' : ruHs + ' сек. назад'));
    if (euHs === null || ruHs === null) {
        throw new Error('Туннель поднят, но рукопожатия нет. Проверьте UDP ' +
            (exit.listenPort || port) + ' на этом сервере (UFW и firewall провайдера).');
    }

    const before = Number((await run(remote, "awg show awg1 transfer 2>/dev/null | awk '{s+=$2+$3} END {print s+0}'", 20000)).trim()) || 0;
    try { if (peerInner) await run(remote, 'ping -c 2 -W 2 ' + peerInner + ' >/dev/null 2>&1 || true', 15000); } catch (e) { /* ignore */ }
    await new Promise(r => setTimeout(r, 4000));
    const after = Number((await run(remote, "awg show awg1 transfer 2>/dev/null | awk '{s+=$2+$3} END {print s+0}'", 20000)).trim()) || 0;
    const traffic = after > before ? after - before : after;
    log('Трафик', 'через awg1 прошло ' + traffic + ' байт');

    return {
        success: true,
        role: 'eu',
        endpoint: (euHost || '') + ':' + (exit.listenPort || ''),
        euHandshakeAgo: euHs,
        ruHandshakeAgo: ruHs,
        traffic,
        details: cascadeDetails()
    };
}

async function runCascadeBuild(job, remote, opts) {
    if (opts.role === 'eu') return runCascadeBuildEu(job, remote, opts);
    const log = (title, text) => {
        job.steps.push({ title, text: String(text || ''), at: new Date().toISOString() });
        if (job.steps.length > 400) job.steps.splice(0, job.steps.length - 400);
        saveCascadeJob(job);
        if (job.c2Mirror) {
            job.c2Mirror.steps.push({ at: Date.now(), title, text: String(text || '') });
            if (job.c2Mirror.steps.length > 400) job.c2Mirror.steps.splice(0, job.c2Mirror.steps.length - 400);
            job.c2Mirror.log = String(job.c2Mirror.log || '') +
                '[' + new Date().toISOString().slice(11, 19) + '] ' + title + ': ' + text + '\n';
        }
    };
    const { version, role } = opts;
    const euSubnet = opts.euSubnet || '172.16.61.0/24';

    // 1. Вторая сторона: SSH и внешний IP.
    log('SSH', 'Подключаюсь к ' + remote.host + '...');
    const ping = await sshRunner.run(remote, 'hostname; ip -4 route get 1.1.1.1 2>/dev/null | grep -oP "src \\K\\S+" | head -1', 40000);
    if (ping.code !== 0) {
        const online = await sshRunner.waitOnline(remote, 5 * 60 * 1000);
        if (!online) throw new Error('SSH до ' + remote.host + ' не работает: ' + String(ping.out || '').trim().slice(0, 300));
    }
    const euHost = (String(ping.out).match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$/m) || [])[1] || remote.host;
    log('SSH', 'Вторая сторона доступна: ' + euHost);

    // 1b. Снимаем cron @reboot прошлой установки: иначе EU перезагружается
    // по кругу, и SSH пропадает посреди следующих шагов. Но если установщик
    // реально работает прямо сейчас — не убиваем его, а дожидаемся.
    let resumeRunning = false;
    for (let i = 0; i < 3; i++) {
        const st = await sshBuild.stopResume(remote, (m) => log('EU', m));
        if (st.running) { resumeRunning = true; break; }
        if (st.stopped) break;
        const back = await sshRunner.waitOnline(remote, 3 * 60 * 1000);
        if (!back) break;
    }

    // 2. AmneziaWG на второй стороне.
    let info = await sshBuild.awgInfo(remote);
    if (!info.installed) {
        const waited = await sshBuild.waitForAwg(remote, (resumeRunning ? 50 : 5) * 60 * 1000, (m) => log('EU', m));
        if (waited) {
            info = waited;
            log('EU', 'AmneziaWG уже установлен — продолжаю после перезагрузки');
        } else {
            info = await sshBuild.installAwg(remote, {
                version,
                subnetNet: euSubnet,
                port: opts.port || 3977,
                keepPackages: opts.keepPackages !== false,
                onLog: (m) => log('EU', m)
            });
        }
    } else {
        log('EU', 'AmneziaWG уже установлен, UDP-порт ' + (info.listenPort || '—'));
        await sshBuild.openUdp(remote, info.listenPort);
        // Снимаем возможное автопродолжение прошлой установки: иначе после
        // перезагрузки EU установщик снова попытается переустановить AWG.
        await sshRunner.run(remote,
            'rm -f /etc/cron.d/awg_resume /root/awg_installer_wrapper.sh /root/awg_install_params.env /root/awg/.resume_count',
            30000);
    }
    if (!info.installed) throw new Error('На ' + remote.host + ' не установился AmneziaWG');
    log('EU', 'AmneziaWG готов: ' + (info.address || '') + ', порт ' + (info.listenPort || '—'));
    const oldEuPort = await ensureAwg0Port(remote, opts.port || 3977, false, 'EU');
    if (oldEuPort && oldEuPort !== Number(opts.port || 3977)) {
        info.listenPort = String(opts.port);
        log('EU', 'порт AWG изменён с ' + oldEuPort + ' на ' + opts.port);
    }

    // 2b. Обфускация на второй стороне — до создания ru_host, чтобы клиент
    // получил те же H/S/HeaderProtectionKey, что и сервер.
    if (opts.obf && Object.keys(opts.obf).length) {
        log('EU', 'Применяю параметры обфускации...');
        await sshBuild.applyObf(remote, opts.obf, (m) => log('EU', m));
    } else if (!(await hasAwgObf(remote))) {
        const ip = await installerObf(remote);
        if (ip) {
            log('EU', 'Восстанавливаю обфускацию установщика...');
            await sshBuild.applyObf(remote, ip, (m) => log('EU', m));
        }
    }

    // 3. Клиент ru_host на второй стороне.
    const ruHost = await sshBuild.createRuHost(remote, (m) => log('EU', m));
    // Порт EU мог быть только что изменён — жёстко ставим его в Endpoint.
    const euListenPort = info.listenPort || opts.port || 3977;
    ruHost.conf = String(ruHost.conf || '').replace(/^(Endpoint\s*=\s*[^:]+):\d+/m, '$1:' + euListenPort);
    // Менеджер мог переиспользовать старый ru_host.conf с публичным ключом
    // прошлого awg0. Берём ключ текущего awg0 и правим Peer.PublicKey.
    try {
        const euRead = await sshRunner.run(remote, 'cat ' + sshBuild.AWG0_CONF, 30000);
        const euConf = String((euRead && euRead.out) || '');
        const euPriv = (euConf.match(/^\s*PrivateKey\s*=\s*(.+)$/m) || [])[1] || '';
        const euPub = euPriv ? x25519PubFromPriv(euPriv) : '';
        if (euPub) ruHost.conf = String(ruHost.conf).replace(/^\s*PublicKey\s*=.*$/m, 'PublicKey = ' + euPub);
        if (euHost) ruHost.conf = String(ruHost.conf).replace(/^\s*Endpoint\s*=.*$/m, 'Endpoint = ' + euHost + ':' + euListenPort);
        if (!euPub) log('EU', 'Не удалось вычислить публичный ключ awg0 — оставляю PublicKey из конфига');
    } catch (e) {
        log('EU', 'Не удалось проверить публичный ключ awg0: ' + (e.message || e));
    }
    // Для выхода EU: forwarding/NAT/MSS, иначе handshake есть, а данные не идут.
    await sshBuild.ensureEuExitNat(remote, euSubnet, (m) => log('EU', m));
    const innerMatch = String(ruHost.conf).match(/^\s*Address\s*=\s*([0-9.]+)/m);
    const peerInner = (String(ruHost.conf).match(/^\s*AllowedIPs\s*=\s*([0-9.]+)/m) || [])[1] || '';
    log('EU', 'Клиент ru_host: ' + (innerMatch ? innerMatch[1] : 'адрес неизвестен'));

    // 4. AmneziaWG на этом сервере (вход).
    let local = await sshBuild.awgInfo({ host: '127.0.0.1' });
    // Этап установки из журнала — чтобы в логе были не только «идёт», но и
    // понятные шаги: пакеты, настройка, ключи, завершение.
    const ruStage = () => {
        try {
            const li = installProgress(sshBuild.INSTALL_LOG);
            const done = (li.steps || []).filter(s => s.done).map(s => s.title);
            return { step: done[done.length - 1] || '', progress: li.progress || 0, status: li.status || '' };
        } catch (e) { return { step: '', progress: 0, status: '' }; }
    };
    if (!local.installed) {
        let lastRuStage = '';
        const waited = await sshBuild.waitForAwg({ host: '127.0.0.1' }, 5 * 60 * 1000, (m) => {
            const st = ruStage();
            const extra = st.step ? ' · этап: ' + st.step + ' (' + st.progress + '%)' : '';
            log('RU', m + extra);
            if (st.step) lastRuStage = st.step;
        });
        if (waited) {
            local = waited;
            log('RU', 'AmneziaWG уже установлен — продолжаю после перезагрузки');
        } else {
            log('RU', 'AmneziaWG на входе не установлен — ставлю (UDP-порт ' + (opts.port || 3977) + ')');
            const started = await localPost('/api/install/module', {
                module: 'awg', version, route: 'all', ipv6: 'disallow', port: String(opts.port || 3977), awgMode: 'single',
                subnet: '172.16.17.0/24', keepPackages: opts.keepPackages !== false
            });
            if (!started || started.error) {
                throw new Error('Установка AWG на входе не запустилась: ' + ((started && started.error) || 'ошибка'));
            }
            for (let i = 0; i < 180; i++) {
                await new Promise(r => setTimeout(r, 5000));
                local = await sshBuild.awgInfo({ host: '127.0.0.1' });
                if (local.installed) break;
                const st = ruStage();
                if (st.step && st.step !== lastRuStage) {
                    lastRuStage = st.step;
                    log('RU', 'Этап: ' + st.step + ' · ' + st.progress + '%');
                } else if (i > 0 && i % 24 === 0) {
                    log('RU', 'Установка AmneziaWG на входе продолжается' +
                        (st.progress ? ' (' + st.progress + '%)' : '') + '...');
                }
                const logText = readTextSafe(sshBuild.INSTALL_LOG);
                if (/No space left on device|КРИТИЧЕСКАЯ ОШИБКА|Установка прервана|Не удалось установить/i.test(logText)) {
                    const tail = logText.trim().split(/\r?\n/).slice(-6).join(' | ');
                    throw new Error('Установка AmneziaWG на входе прервалась: ' + tail.slice(-500));
                }
            }
            if (!local.installed) throw new Error('AmneziaWG на входе не установился за 15 минут');
        }
    }
    await sshBuild.openUdp({ host: '127.0.0.1' }, local.listenPort);
    log('RU', 'AmneziaWG готов: ' + (local.address || '') + ', порт ' + (local.listenPort || '—'));
    const oldRuPort = await ensureAwg0Port({ host: '127.0.0.1' }, opts.port || 3977, true, 'RU');
    if (oldRuPort && oldRuPort !== Number(opts.port || 3977)) {
        local.listenPort = String(opts.port);
        log('RU', 'порт AWG изменён с ' + oldRuPort + ' на ' + opts.port + ', клиентские конфиги обновлены');
    }

    // 4b. Обфускация на входе. Клиенты входа получат новые параметры,
    // поэтому перегенерируем их конфиги (manage regen внутри applyObf).
    if (opts.obf && Object.keys(opts.obf).length) {
        log('RU', 'Применяю параметры обфускации...');
        await sshBuild.applyObf({ host: '127.0.0.1' }, opts.obf, (m) => log('RU', m));
    } else if (!(await hasAwgObf({ host: '127.0.0.1' }))) {
        const ip = await installerObf({ host: '127.0.0.1' });
        if (ip) {
            log('RU', 'Восстанавливаю обфускацию установщика...');
            await sshBuild.applyObf({ host: '127.0.0.1' }, ip, (m) => log('RU', m));
        }
    }

    // 5. Конфиг туннеля: ru_host без DNS, Table = off.
    const conf = sshBuild.cascadeConfig(ruHost.conf);
    writeRootFile(sshBuild.AWG_CONF, conf, '0600');
    writeRootFile(CASCADE_MARKER, String(Date.now()), '0600');
    log('RU', 'awg1.conf: ' + ((conf.match(/^Address\s*=.*$/m) || [])[0] || '').trim() +
        ' / ' + ((conf.match(/^Endpoint\s*=.*$/m) || [])[0] || '').trim());

    // 6. Поднимаем туннель ДО маршрутизации: скрипт маршрутов обращается
    // к интерфейсу awg1, и без него падает с «Cannot find device awg1».
    // restart, а не enable --now: при повторной сборке конфиг уже изменился,
    // и активный интерфейс нужно перечитать.
    sh('sudo', ['systemctl', 'enable', 'awg-quick@awg1']);
    sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1']);
    try { sh('sleep', ['3']); } catch (e) { /* ignore */ }
    const up = await sshRunner.run({ host: '127.0.0.1' }, 'systemctl is-active awg-quick@awg1', 20000);
    if (!/active/.test(String(up.out || ''))) {
        const why = await sshRunner.run({ host: '127.0.0.1' }, 'systemctl status awg-quick@awg1 --no-pager -l 2>&1 | tail -n 8', 30000);
        throw new Error('awg-quick@awg1 не запустился: ' + String(why.out || '').trim().slice(0, 500));
    }
    log('RU', 'туннель awg1 поднят');

    // 7. Маршруты и фильтрация.
    const subnet = sshBuild.clientSubnet(local.address) || '172.16.17.0/24';
    const ifaces = Array.isArray(opts.ifaces) && opts.ifaces.length ? opts.ifaces : ['awg0'];
    const extraRuNets = Array.isArray(opts.extraRuNets) ? opts.extraRuNets : [];
    const script = sshBuild.routingScript(euHost, subnet, ifaces, extraRuNets);
    writeRootFile(ROUTING_SCRIPT, script, '0755');
    writeRootFile('/etc/systemd/system/awg-routing.service', sshBuild.ROUTING_SERVICE, '0644');
    writeRootFile('/etc/systemd/system/awg-routing.timer', sshBuild.ROUTING_TIMER, '0644');
    sh('sudo', ['systemctl', 'daemon-reload']);
    const routeRun = await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
    if (routeRun.code !== 0) {
        throw new Error('Маршруты не применились: ' + String(routeRun.out || '').trim().slice(0, 500));
    }
    log('RU', 'маршруты и фильтрация применены (клиентская подсеть ' + subnet + ')');
    sh('sudo', ['systemctl', 'enable', 'awg-routing']);
    sh('sudo', ['systemctl', 'enable', '--now', 'awg-routing.timer']);

    // 8. Рукопожатие на обеих сторонах и трафик.
    let euHs = null;
    let ruHs = null;
    for (let i = 0; i < 20; i++) {
        const hsEu = await sshRunner.run(remote, "awg show awg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1", 20000);
        const tsEu = parseInt(String(hsEu.out || '').trim(), 10) || 0;
        const hsRu = await sshRunner.run({ host: '127.0.0.1' }, "awg show awg1 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1", 20000);
        const tsRu = parseInt(String(hsRu.out || '').trim(), 10) || 0;
        const now = Math.floor(Date.now() / 1000);
        euHs = tsEu ? now - tsEu : null;
        ruHs = tsRu ? now - tsRu : null;
        if (euHs !== null && ruHs !== null) break;
        if (i === 5) log('Проверка', 'жду рукопожатие (до 100 секунд)...');
        await new Promise(r => setTimeout(r, 5000));
    }
    log('Проверка', 'EU: ' + (euHs === null ? 'нет рукопожатия' : euHs + ' сек. назад') +
        ', RU: ' + (ruHs === null ? 'нет рукопожатия' : ruHs + ' сек. назад'));

    if (euHs === null || ruHs === null) {
        throw new Error('Туннель поднят, но рукопожатия нет. Проверьте, что UDP ' +
            (info.listenPort || '3977') + ' открыт на ' + remote.host + ' (UFW и firewall провайдера).');
    }

    const before = Number(sh('sudo', ['bash', '-c', "awg show awg1 transfer 2>/dev/null | awk '{s+=$2+$3} END {print s+0}'"]).trim()) || 0;
    try {
        if (peerInner) sh('sudo', ['bash', '-c', 'ping -c 2 -W 2 ' + peerInner + ' >/dev/null 2>&1 || true']);
    } catch (e) { /* ignore */ }
    await new Promise(r => setTimeout(r, 4000));
    const after = Number(sh('sudo', ['bash', '-c', "awg show awg1 transfer 2>/dev/null | awk '{s+=$2+$3} END {print s+0}'"]).trim()) || 0;
    const traffic = after > before ? after - before : after;
    log('Трафик', 'через awg1 прошло ' + traffic + ' байт');

    return {
        success: true,
        role,
        endpoint: euHost + ':' + (info.listenPort || ''),
        euHandshakeAgo: euHs,
        ruHandshakeAgo: ruHs,
        traffic,
        details: cascadeDetails()
    };
}

app.post('/api/cascade/ssh-install', checkAuth, requireAdmin, (req, res) => {
    const data = req.body || {};
    const role = data.role === 'eu' ? 'eu' : 'ru';
    const version = ['3.1', '2.0', '1.5'].includes(String(data.version)) ? String(data.version) : '2.0';
    const host = String(data.peerHost || '').replace(/^https?:\/\//i, '').replace(/[:/].*$/, '').trim();
    const port = Number(data.peerPort) || 22;
    const user = String(data.peerUser || 'root').trim() || 'root';
    const pass = String(data.peerPass || '');
    const euSubnet = /^(\d{1,3}\.){3}\d{1,3}\/(1[6-9]|2\d|30)$/.test(String(data.euSubnet || ''))
        ? String(data.euSubnet) : '172.16.61.0/24';
    const awgPortNum = Number(data.port);
    const awgPortOk = Number.isInteger(awgPortNum) && awgPortNum >= 1 && awgPortNum <= 65535;
    if (data.port != null && String(data.port).trim() !== '' && !awgPortOk) {
        return res.status(400).json({ error: 'Некорректный UDP-порт AWG: нужен 1–65535' });
    }
    const awgPort = awgPortOk ? awgPortNum : 3977;
    if (!host || !pass) return res.status(400).json({ error: 'Нужны IP второй стороны и пароль root' });
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return res.status(400).json({ error: 'Вторая сторона задаётся по IP' });

    if (cascadeBuildJob && cascadeBuildJob.running) {
        return res.status(409).json({ error: 'Сборка каскада уже идёт', steps: cascadeBuildJob.steps.slice(-50) });
    }

    let obf = null;
    try {
        obf = cascadeObfParams(data, version);
    } catch (e) {
        return res.status(400).json({ error: 'Обфускация: ' + e.message });
    }
    const ifaces = Array.isArray(data.ifaces)
        ? [...new Set(data.ifaces.filter(i => typeof i === 'string' && IFACE_RE.test(i) && !CASCADE_IFACE_RE.test(i)))].slice(0, 16)
        : [];
    const extraRuNets = Array.isArray(data.extraRuNets)
        ? [...new Set(data.extraRuNets.map(String).filter(n => IPV4_RE.test(n) || CIDR_RE.test(n)))].slice(0, 200)
        : [];

    const buildParams = { host, port, user, pass };
    const buildOpts = {
        version, role, euSubnet, obf, ifaces, extraRuNets,
        port: awgPort,
        keepPackages: data.keepPackages !== false
    };
    cascadeBuildJob = {
        running: true,
        startedAt: new Date().toISOString(),
        finishedAt: '',
        role,
        peer: host,
        steps: [],
        error: '',
        result: null,
        params: buildParams,
        opts: buildOpts
    };
    const job = cascadeBuildJob;
    saveCascadeJob(job);
    auditLog(req, 'Запущена сборка каскада по SSH: ' + host);

    runCascadeBuild(job, buildParams, buildOpts)
        .then((result) => finishCascadeJob(job, result, ''))
        .catch((e) => finishCascadeJob(job, null, e && e.message ? e.message : String(e)));

    res.json({ started: true, role, peer: host });
});

app.get('/api/cascade/ssh-progress', checkAuth, requireAdmin, (req, res) => {
    res.json(cascadeJobSnapshot());
});

// Интерфейсы, трафик которых уходит в каскад. Список читается из скрипта
// маршрутизации, поэтому его можно менять после установки без пересборки.
app.get('/api/cascade/interfaces', checkAuth, requireAdmin, (req, res) => {
    const script = readTextSafe(ROUTING_SCRIPT);
    if (!script) {
        return res.json({
            selected: [],
            available: [],
            applicable: false,
            reason: 'Маршрутизация настраивается на входе (RU). На этом сервере скрипта маршрутов нет.'
        });
    }
    const m = script.match(/^CLIENT_IFACES="([^"]*)"/m) || script.match(/^CASC_IFACES=\(([^)]*)\)/m);
    const selected = m ? m[1].replace(/[\\"']/g, '').split(/\s+/).filter(Boolean) : ['awg0'];
    const out = shTry('bash', ['-c',
        "ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(awg|amn)[0-9]+$' || true"
    ], { timeout: 10000 });
    const available = [...new Set(String(out || '').split(/\s+/)
        .filter(i => IFACE_RE.test(i) && !CASCADE_IFACE_RE.test(i)))];
    res.json({ selected, available, applicable: true, script: ROUTING_SCRIPT });
});

function ensureProxyCascadeBlock(script) {
    if (!script) return script;
    const block = sshBuild.PROXY_CASCADE_LINES.join('\n');
    const startMarker = '# --- MTProto-прокси через каскад (Servpanel) ---';
    const endMarker = 'if [ -n "${WAN_GW:-}" ]; then';
    const existing = script.indexOf(startMarker);
    if (existing >= 0) {
        const end = script.indexOf(endMarker, existing);
        if (end > existing) return script.slice(0, existing) + block + '\n' + script.slice(end);
        return script;
    }
    const marker = 'sysctl -w net.ipv4.ip_forward=1';
    const idx = script.indexOf(marker);
    if (idx < 0) return script.replace(/\s*$/, '') + '\n\n' + block + '\n';
    return script.slice(0, idx) + block + '\n\n' + script.slice(idx);
}

// Старые установки содержали цикл ipset add по одной сети — на 8–9 тысяч
// сетей это десятки секунд. Заменяем его на один ipset restore.
function optimizeRoutingIpSet(script) {
    if (!script) return script;
    const oldBlock = [
        'ipset create ru hash:net -exist',
        'ipset create ru_tmp hash:net -exist',
        'ipset flush ru_tmp',
        'while read -r net; do [ -n "$net" ] && ipset add ru_tmp "$net" -exist; done < "$RU_ZONE"',
        'extra_bad=0',
        'set -f',
        'for net in $EXTRA_RU_NETS; do',
        '    ipset add ru_tmp "$net" -exist || { echo "WARN: EXTRA_RU_NETS: не добавил $net" >&2; extra_bad=$((extra_bad+1)); }',
        'done',
        'set +f',
        'ipset swap ru_tmp ru',
        'ipset destroy ru_tmp'
    ].join('\n');
    const newBlock = [
        'ipset create ru hash:net -exist',
        'ipset create ru_tmp hash:net -exist',
        'ipset flush ru_tmp',
        'extra_bad=0',
        '{',
        '    while read -r net; do [ -n "$net" ] && printf "add ru_tmp %s -exist\\n" "$net"; done < "$RU_ZONE"',
        '    set -f',
        '    for net in $EXTRA_RU_NETS; do printf "add ru_tmp %s -exist\\n" "$net"; done',
        '    set +f',
        '} | ipset restore -exist',
        'ipset swap ru_tmp ru',
        'ipset destroy ru_tmp'
    ].join('\n');
    let out = script.includes(oldBlock) ? script.replace(oldBlock, newBlock) : script;
    // Скрипт мог уже быть обновлён предыдущей версией без extra_bad.
    if (!/^extra_bad=0$/m.test(out) && out.includes('ipset flush ru_tmp')) {
        out = out.replace('ipset flush ru_tmp', 'ipset flush ru_tmp\nextra_bad=0');
    }
    return out;
}

function validProxyUsers(list) {
    const out = [];
    for (const u of (Array.isArray(list) ? list : [])) {
        if (!u) continue;
        try {
            if (String(sh('id', ['-u', u], { timeout: 5000 }) || '').trim()) out.push(u);
        } catch (e) { /* ignore */ }
    }
    return [...new Set(out)];
}

function proxyCascadeUsers() {
    const users = new Set();
    try {
        const out = String(sh('ps', ['-eo', 'uid=,comm=,args='], { timeout: 8000 }) || '');
        for (const line of out.split(/\r?\n/)) {
            if (!line || !/telemt|mtproxyl|kvguardd/i.test(line)) continue;
            const parts = line.trim().split(/\s+/);
            const uid = parts[0];
            const comm = parts[1] || '';
            if (!/^\d+$/.test(uid) || uid === '0') continue;
            // Только сам прокси, не его API/меню/обёртки.
            if (!/^(telemt|mtproxyl|kvguardd)(?:\.sh)?$/i.test(comm)) continue;
            let user = '';
            try { user = String(sh('id', ['-nu', uid], { timeout: 5000 }) || '').trim(); } catch (e) { /* ignore */ }
            if (user && user !== 'root') users.add(user);
        }
    } catch (e) { /* ignore */ }
    // Если прокси ещё не запущен, но пользователь уже создан установщиком,
    // оставляем возможность включить каскад заранее.
    if (!users.size) {
        for (const u of ['telemt', 'mtproxyl', 'kvguardd']) {
            try {
                if (String(sh('id', ['-u', u], { timeout: 5000 }) || '').trim()) users.add(u);
            } catch (e) { /* ignore */ }
        }
    }
    return [...users];
}

function proxyCascadeExitIp(iface) {
    const dev = String(iface || 'awg1');
    let ip = '';
    try {
        ip = String(sh('bash', ['-c', `curl -4 -fsS --max-time 8 --interface ${dev} https://api.ipify.org`], { timeout: 12000 }) || '').trim();
    } catch (e) { /* ignore */ }
    if (IPV4_RE.test(ip)) return ip;
    const conf = dev === 'awg1' ? existingCascadeConf() : path.join(AWG_CONF_DIR, dev + '.conf');
    if (conf && fs.existsSync(conf)) {
        try {
            const ini = parseIni(readTextSafe(conf));
            const ep = String((ini.Peer || {}).Endpoint || '');
            const m = ep.match(/^([A-Za-z0-9.\-]+):/);
            if (m) {
                const resolved = resolveHostSync(m[1]);
                if (IPV4_RE.test(resolved)) return resolved;
                if (IPV4_RE.test(m[1])) return m[1];
            }
        } catch (e) { /* ignore */ }
    }
    return '';
}

function cascadeProxyExit() {
    if (!cascadeBalanceEnabled()) return { id: 'primary', iface: 'awg1', name: 'EU-1' };
    const exits = cascadeExitSnapshot(false).filter(e => e.healthy);
    return exits[0] || null;
}

function syncProxyCascadeExit(force) {
    if (!fs.existsSync(PROXY_CASCADE_FLAG_FILE)) return { changed: false, skipped: true };
    const exit = cascadeProxyExit();
    if (!exit) return { changed: false, error: 'нет живого выхода для MTProto' };
    const stateFile = '/root/awg/proxy-cascade.exit';
    const prev = readTextSafe(stateFile).trim();
    if (!force && prev === exit.iface) return { changed: false, iface: exit.iface };
    const ip = proxyCascadeExitIp(exit.iface);
    if (!ip) return { changed: false, iface: exit.iface, error: 'не удалось определить IP через ' + exit.iface };
    applyProxyCascadeNatIp(ip);
    for (const unit of ['telemt', 'kvguardd', 'mtproxyl']) {
        try { sh('systemctl', ['restart', unit]); } catch (e) { /* ignore */ }
    }
    try { writeRootFile(stateFile, exit.iface + '\n', '0600'); } catch (e) { /* ignore */ }
    return { changed: true, iface: exit.iface, exitId: exit.id, ip, reconnected: true };
}

function setNatIpText(text, ip) {
    const line = `middle_proxy_nat_ip = "${ip}"`;
    if (/^\s*middle_proxy_nat_ip\s*=.*$/m.test(text)) {
        return text.replace(/^\s*middle_proxy_nat_ip\s*=.*$/m, line);
    }
    if (/^\[general\]\s*$/m.test(text)) {
        return text.replace(/^\[general\]\s*$/m, `[general]\n${line}`);
    }
    return text.replace(/\s*$/, `\n\n[general]\n${line}\n`);
}

function removeNatIpText(text) {
    return text.replace(/^\s*middle_proxy_nat_ip\s*=.*\r?\n?/m, '');
}

function writeTelemtConfig(cfg, text) {
    let real = cfg;
    try { real = fs.realpathSync(cfg); } catch (e) { /* ignore */ }
    let mode = '0640';
    let uid = null, gid = null;
    try {
        const st = fs.statSync(real);
        mode = '0' + (st.mode & 0o777).toString(8);
        uid = st.uid;
        gid = st.gid;
    } catch (e) { /* ignore */ }
    writeRootFile(real, text, mode);
    if (uid !== null && gid !== null) {
        try { fs.chownSync(real, uid, gid); } catch (e) { /* ignore */ }
    }
}

// При включении каскада ME-хендшейк Telemt должен считать ключи от EU-IP,
// а не от RU-IP. Сохраняем прежнее значение, чтобы вернуть его при выключении.
function applyProxyCascadeNatIp(ip) {
    const paths = (typeof proxyUsers.configPaths === 'function' ? proxyUsers.configPaths() : [])
        .filter(Boolean);
    if (!paths.length) return { changed: [], paths: [] };
    const stateFile = '/root/awg/proxy-cascade.nat.json';
    let state = null;
    try { state = JSON.parse(readTextSafe(stateFile).replace(/^\uFEFF/, '')); } catch (e) { state = null; }
    const previous = {};
    const changed = [];
    for (const cfg of paths) {
        const text = readTextSafe(cfg);
        if (!text) continue;
        const m = text.match(/^\s*middle_proxy_nat_ip\s*=\s*"?([^"\n]*)"?\s*$/m);
        if (state && state.paths && Object.prototype.hasOwnProperty.call(state.paths, cfg)) {
            previous[cfg] = state.paths[cfg];
        } else {
            previous[cfg] = m ? m[1] : null;
        }
        const next = setNatIpText(text, ip);
        if (next !== text) {
            writeTelemtConfig(cfg, next);
            changed.push(cfg);
        }
    }
    if (changed.length) {
        try { writeRootFile(stateFile, JSON.stringify({ paths: previous }, null, 2), '0600'); } catch (e) { /* ignore */ }
    }
    return { changed, paths };
}

function restoreProxyCascadeNatIp() {
    const stateFile = '/root/awg/proxy-cascade.nat.json';
    let state = null;
    try { state = JSON.parse(readTextSafe(stateFile).replace(/^\uFEFF/, '')); } catch (e) { state = null; }
    if (!state || !state.paths) return [];
    const changed = [];
    for (const [cfg, prev] of Object.entries(state.paths)) {
        const text = readTextSafe(cfg);
        if (!text) continue;
        const next = (prev === null || prev === undefined || prev === '')
            ? removeNatIpText(text)
            : setNatIpText(text, prev);
        if (next !== text) {
            writeTelemtConfig(cfg, next);
            changed.push(cfg);
        }
    }
    try { fs.unlinkSync(stateFile); } catch (e) { /* ignore */ }
    return changed;
}

app.get('/api/cascade/proxy', checkAuth, (req, res) => {
    const stored = validProxyUsers(String(readTextSafe(PROXY_CASCADE_UID_FILE) || '').trim().split(/\s+/).filter(Boolean));
    const users = stored.length ? stored : proxyCascadeUsers();
    const uids = users.map(u => String(shTry('id', ['-u', u]) || '').trim()).filter(Boolean);
    res.json({
        enabled: fs.existsSync(PROXY_CASCADE_FLAG_FILE),
        users,
        uids,
        user: users[0] || 'telemt',
        uid: uids[0] || '',
        available: users.length > 0,
        script: fs.existsSync(ROUTING_SCRIPT)
    });
});

app.post('/api/cascade/proxy/sync', checkAuth, requireAdmin, (req, res) => {
    try {
        const result = syncProxyCascadeExit(true);
        auditLog(req, `Каскад: синхронизация прокси через ${result.iface || '—'}`);
        res.json({ success: true, ...result });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось синхронизировать прокси: ' + (e.message || String(e)) });
    }
});

app.post('/api/cascade/proxy', checkAuth, requireAdmin, async (req, res) => {
    const enabled = !!(req.body && req.body.enabled);
    if (!fs.existsSync(ROUTING_SCRIPT)) {
        return res.status(404).json({ error: 'Сначала постройте каскад' });
    }
    const users = proxyCascadeUsers();
    const uids = users.map(u => String(shTry('id', ['-u', u]) || '').trim()).filter(Boolean);
    if (enabled && !users.length) {
        return res.status(400).json({ error: 'Telemt/MTProxyL не найден — сначала установите MTProto-прокси' });
    }
    const exitIp = enabled ? proxyCascadeExitIp() : '';
    if (enabled && !exitIp) {
        return res.status(400).json({ error: 'Не удалось определить EU-IP через awg1. Проверьте каскад и маршрут awg1.' });
    }
    try {
        if (enabled) {
            writeRootFile(PROXY_CASCADE_UID_FILE, users.join(' ') + '\n', '0600');
            writeRootFile(PROXY_CASCADE_FLAG_FILE, '1\n', '0600');
        } else {
            try { fs.unlinkSync(PROXY_CASCADE_FLAG_FILE); } catch (e) { /* уже нет */ }
            if (users.length) writeRootFile(PROXY_CASCADE_UID_FILE, users.join(' ') + '\n', '0600');
        }
        const script = optimizeRoutingIpSet(ensureProxyCascadeBlock(readTextSafe(ROUTING_SCRIPT)));
        if (!script) return res.status(404).json({ error: 'Скрипт маршрутизации не найден' });
        writeRootFile(ROUTING_SCRIPT, script, '0755');
        const r = await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
        if (r.code !== 0) {
            return res.status(500).json({ error: 'Скрипт маршрутизации вернул ошибку', output: String(r.out || '').slice(-1600) });
        }
        if (enabled) applyProxyCascadeNatIp(exitIp);
        else restoreProxyCascadeNatIp();
        // MTProxyL-Telemt может работать как kvguardd, а не как telemt.
        // Без перезапуска реального юнита старые upstream-сокеты остаются
        // в обход новых правил каскада.
        for (const unit of ['telemt', 'kvguardd', 'mtproxyl']) {
            try { sh('systemctl', ['restart', unit]); } catch (e) { /* юнита может не быть */ }
        }
        auditLog(req, enabled
            ? `Каскад: MTProto-прокси (${users.join(', ')}) пущен через EU`
            : 'Каскад: MTProto-прокси возвращён напрямую');
        res.json({ success: true, enabled, users, uids, exitIp, output: String(r.out || '').slice(-1600) });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось переключить прокси: ' + e.message });
    }
});

app.get('/api/cascade/proxy/test', checkAuth, requireAdmin, async (req, res) => {
    const stored = validProxyUsers(String(readTextSafe(PROXY_CASCADE_UID_FILE) || '').trim().split(/\s+/).filter(Boolean));
    const users = stored.length ? stored : proxyCascadeUsers();
    const run = (cmd) => {
        try { return String(sh('bash', ['-c', cmd], { timeout: 30000 }) || '').trim(); }
        catch (e) { return ''; }
    };
    const ru = run('curl -4 -fsS --max-time 8 https://api.ipify.org');
    const eu = run('curl -4 -fsS --max-time 8 --interface awg1 https://api.ipify.org');
    const proxies = users.map(user => ({
        user,
        ip: run(`sudo -u ${user} curl -4 -fsS --max-time 8 https://api.ipify.org`)
    }));
    const telemt = (proxies.find(p => p.user === 'telemt') || {}).ip || '';
    const firstUser = users[0] || 'telemt';
    const tcp = (host, asUser) => run(`${asUser ? `sudo -u ${firstUser} ` : ''}timeout 6 bash -c "cat < /dev/null > /dev/tcp/${host}/443" >/dev/null 2>&1 && echo ok || echo fail`);
    const dcHosts = ['149.154.167.99', '149.154.175.53', '91.108.56.130', '149.154.167.51'];
    const telegram = dcHosts.map(host => ({
        host,
        direct: tcp(host, false),
        telemt: tcp(host, true)
    }));
    res.json({
        ru,
        eu,
        telemt,
        proxies,
        telegram,
        ok: !!eu && proxies.length > 0 && proxies.every(p => p.ip === eu)
    });
});

app.post('/api/cascade/interfaces', checkAuth, requireAdmin, async (req, res) => {
    const list = Array.isArray(req.body && req.body.interfaces) ? req.body.interfaces : [];
    const ifaces = [...new Set(list
        .filter(i => typeof i === 'string' && IFACE_RE.test(i) && !CASCADE_IFACE_RE.test(i)))];
    if (!ifaces.length) return res.status(400).json({ error: 'Выберите хотя бы один интерфейс' });
    const script = readTextSafe(ROUTING_SCRIPT);
    if (!script) return res.status(404).json({ error: 'Сначала постройте каскад' });
    let next;
    if (/^CLIENT_IFACES=/m.test(script)) {
        next = script.replace(/^CLIENT_IFACES="[^"]*"/m, `CLIENT_IFACES="${ifaces.join(' ')}"`);
    } else if (/^CASC_IFACES=\(/m.test(script)) {
        next = script.replace(/^CASC_IFACES=\([^)]*\)/m, `CASC_IFACES=(${ifaces.join(' ')})`);
    } else {
        // Скрипты старых сборок могли не содержать CLIENT_IFACES.
        // Добавляем переменную, чтобы выбор интерфейсов не терялся.
        const line = `CLIENT_IFACES="${ifaces.join(' ')}"`;
        next = /^AWG1_IF=/m.test(script)
            ? script.replace(/^(AWG1_IF=.*)$/m, `$1\n${line}`)
            : line + '\n' + script;
    }
    try {
        writeRootFile(ROUTING_SCRIPT, next, '0755');
        const r = await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
        if (r.code !== 0) {
            return res.status(500).json({ error: 'Скрипт маршрутизации вернул ошибку', output: String(r.out || '').slice(-1200) });
        }
        auditLog(req, 'Каскад: интерфейсы маршрутизации ' + ifaces.join(', '));
        res.json({ success: true, interfaces: ifaces, output: String(r.out || '').slice(-1200) });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось применить интерфейсы: ' + e.message });
    }
});

function routingTimerSeconds() {
    try {
        const text = fs.readFileSync('/etc/systemd/system/awg-routing.timer', 'utf8');
        const m = /OnUnitActiveSec=(\d+)s/.exec(text);
        return m ? Number(m[1]) || 0 : 0;
    } catch (e) { return 0; }
}

app.get('/api/cascade/schedule', checkAuth, requireAdmin, (req, res) => {
    if (!fs.existsSync(ROUTING_SCRIPT)) {
        return res.json({ applicable: false, reason: 'Маршрутизация настраивается на входе (RU).' });
    }
    let active = false;
    try { active = String(shTry('systemctl', ['is-active', 'awg-routing.timer']) || '').trim() === 'active'; } catch (e) { /* ignore */ }
    res.json({ applicable: true, seconds: routingTimerSeconds(), active });
});

app.post('/api/cascade/schedule', checkAuth, requireAdmin, (req, res) => {
    if (!fs.existsSync(ROUTING_SCRIPT)) {
        return res.status(400).json({ error: 'Маршрутизация настраивается на входе (RU).' });
    }
    const intervals = { '5m': 300, '1h': 3600, '6h': 21600, '24h': 86400, off: 0 };
    const key = String((req.body && req.body.interval) || '5m');
    if (!Object.prototype.hasOwnProperty.call(intervals, key)) {
        return res.status(400).json({ error: 'Недопустимый интервал' });
    }
    const seconds = intervals[key];
    try {
        if (!seconds) {
            sh('sudo', ['systemctl', 'disable', '--now', 'awg-routing.timer']);
            auditLog(req, 'Автообновление списков каскада выключено');
            return res.json({ success: true, active: false, seconds: 0 });
        }
        const unit = `[Unit]\nDescription=Refresh AmneziaWG cascade routing\n\n[Timer]\nOnBootSec=30s\nOnUnitActiveSec=${seconds}s\n\n[Install]\nWantedBy=timers.target\n`;
        writeRootFile('/etc/systemd/system/awg-routing.timer', unit, '0644');
        sh('sudo', ['systemctl', 'daemon-reload']);
        sh('sudo', ['systemctl', 'enable', '--now', 'awg-routing.timer']);
        auditLog(req, `Автообновление списков каскада: ${key}`);
        res.json({ success: true, active: true, seconds });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось изменить расписание: ' + e.message });
    }
});

app.post('/api/cascade/teardown', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const removed = [];
    try { if (cascadeBalanceEnabled()) cascadeBalanceCleanup(); } catch (e) { /* ignore */ }
    cascadeBalanceWrite({ mode: 'classic', assignments: {} });
    try { removeSplitAccounting(); } catch (e) { /* ignore */ }
    for (const unit of ['awg-routing.timer', 'awg-routing.service', C2_ROUTING_UNIT, C2_EU_ROUTING_UNIT, C2_LIST_UNIT, C2_EU_LIST_UNIT, C2_LIST_TIMER, C2_EU_LIST_TIMER, 'awg-quick@awg1']) {
        try { sh('sudo', ['systemctl', 'stop', unit]); } catch (e) { /* не запущена */ }
        try { sh('sudo', ['systemctl', 'disable', unit]); } catch (e) { /* ignore */ }
    }
    removed.push('остановлены awg-routing, автозапуск каскада 2 и awg1');
    const safe = (args) => { try { sh('sudo', args); return true; } catch (e) { return false; } };
    safe(['ip', 'rule', 'del', 'fwmark', '0x1', 'table', '100']);
    safe(['ip', 'rule', 'del', 'fwmark', '0x0', 'table', 'main', 'priority', '90']);
    safe(['ip', 'route', 'flush', 'table', '100']);
    // IPv6 kill switch: убираем цепочку и jump, если она создавалась.
    safe(['ip6tables', '-D', 'FORWARD', '-j', 'SERVPANEL_V6']);
    safe(['ip6tables', '-F', 'SERVPANEL_V6']);
    safe(['ip6tables', '-X', 'SERVPANEL_V6']);
    safe(['ipset', 'destroy', 'ru']);
    safe(['ipset', 'destroy', 'ru_tmp']);
    const strip = (table, chain, match) => {
        let out = '';
        try { out = rootShTry('iptables', ['-t', table, '-S', chain]); } catch (e) { return; }
        out.split('\n').forEach(rule => {
            if (!rule.startsWith('-A ' + chain)) return;
            if (!match(rule)) return;
            const args = rule.replace(new RegExp('^-A ' + chain + ' '), '').split(/\s+/).filter(Boolean);
            try { sh('sudo', ['iptables', '-t', table, '-D', chain, ...args]); } catch (e) { /* ignore */ }
        });
    };
    strip('mangle', 'PREROUTING', r => /--set-xmark 0x1|--set-mark 0x1|match-set ru dst/.test(r));
    strip('nat', 'POSTROUTING', r => /-o awg1 .*MASQUERADE/.test(r));

    // Каскад 2: DNAT релея, пометки 0x3001 и таблица 3001. Собираем адреса
    // и порты ДО удаления DNAT, чтобы вычистить связанные FORWARD/MASQUERADE.
    const c2Hosts = new Set();
    const c2Ports = new Set();
    try {
        const c2nat = String(rootShTry('iptables', ['-t', 'nat', '-S', 'PREROUTING']) || '');
        const c2re = /-A PREROUTING\b.*?-p udp(?: -m udp)? --dport (\d+) -j DNAT --to-destination ([\d.]+):(\d+)/g;
        let m;
        while ((m = c2re.exec(c2nat))) {
            if (m[1] === m[3]) { c2Hosts.add(m[2]); c2Ports.add(Number(m[1])); }
        }
    } catch (e) { /* ignore */ }
    const c2state = cascade2Read();
    if (c2state.euHost) c2Hosts.add(c2state.euHost);
    for (const p of (c2state.ports || [])) c2Ports.add(Number(p));
    strip('nat', 'PREROUTING', r => {
        const m = /-p udp(?: -m udp)? --dport (\d+) -j DNAT --to-destination ([\d.]+):(\d+)/.exec(r);
        return !!m && m[1] === m[3];
    });
    strip('filter', 'FORWARD', r => [...c2Hosts].some(h => r.includes('-d ' + h + ' ') || r.includes('-s ' + h + ' ')));
    strip('nat', 'POSTROUTING', r => /MASQUERADE/.test(r) && /-p udp(?: -m udp)? --dport \d+/.test(r) && [...c2Hosts].some(h => r.includes('-d ' + h + ' ')));
    strip('mangle', 'PREROUTING', r => /--set-xmark 0x3001|--set-mark 0x3001/.test(r));
    safe(['ip', 'rule', 'del', 'fwmark', '0x3001', 'table', '3001']);
    safe(['ip', 'route', 'flush', 'table', '3001']);
    safe(['ipset', 'destroy', 'ru_tmp']);
    cascade2Write({ type: 'classic', enabled: false, ports: [], euHost: '', ifaces: ['awg0'] });
    removed.push('удалены правила каскада 2 (DNAT, пометки, ipset)');
    for (const f of [
        ROUTING_SCRIPT,
        '/root/awg/cascade2-relay.sh',
        '/root/awg/awg-routing-eu.sh',
        '/etc/systemd/system/awg-routing.service',
        '/etc/systemd/system/awg-routing.timer',
        path.join(C2_UNIT_DIR, C2_ROUTING_UNIT),
        path.join(C2_UNIT_DIR, C2_EU_ROUTING_UNIT),
        path.join(C2_UNIT_DIR, C2_LIST_UNIT),
        path.join(C2_UNIT_DIR, C2_EU_LIST_UNIT),
        path.join(C2_UNIT_DIR, C2_LIST_TIMER),
        path.join(C2_UNIT_DIR, C2_EU_LIST_TIMER),
        CASCADE_MARKER,
        path.join(AWG_DIR, 'ru.zone'),
        path.join(AWG_DIR, 'ru-restore.txt')
    ]) {
        try { fs.unlinkSync(f); } catch (e) { /* нет файла */ }
    }
    for (const svc of ['telemt', 'mtproxyl', 'kvguardd']) {
        try { fs.unlinkSync(path.join(C2_UNIT_DIR, svc + '.service.d', 'cascade2.conf')); } catch (e) { /* ignore */ }
    }
    removed.push('удалены скрипты маршрутов, автозапуск и юниты');
    try { sh('sudo', ['systemctl', 'daemon-reload']); } catch (e) { /* ignore */ }
    if (body.removeClient !== false) {
        const name = String(body.peerClient || 'ru_host').replace(/[^A-Za-z0-9_-]/g, '');
        if (name) {
            // Сначала убираем пира из awg0.conf через штатный менеджер,
            // иначе в конфиге остаётся [Peer] и ключи в текстовом виде.
            try {
                rootSh('bash', [MANAGE, 'remove', name, '--yes', '--json'], { timeout: 60000 });
                removed.push('пир ' + name + ' удалён из awg0.conf');
            } catch (e) { /* менеджера может не быть */ }
            for (const ext of ['.conf', '.png', '.vpnuri', '.vpnuri.png', '.ovpn']) {
                try { sh('sudo', ['rm', '-f', path.join(AWG_DIR, name + ext)]); } catch (e) { /* ignore */ }
            }
            removed.push('удалён клиент ' + name);
        }
    }
    if (body.removeTunnel !== false) {
        const conf = existingCascadeConf();
        if (conf) { try { sh('sudo', ['rm', '-f', conf]); removed.push('удалён awg1.conf'); } catch (e) { /* ignore */ } }
        try { sh('sudo', ['ip', 'link', 'delete', 'awg1']); } catch (e) { /* уже нет */ }
    }
    try { fs.unlinkSync(path.join(AWG_DIR, 'ru.zone')); } catch (e) { /* ignore */ }
    auditLog(req, 'Каскад удалён: ' + removed.join('; '));
    res.json({ success: true, removed });
});

app.post('/api/cascade/auto', checkAuth, requireAdmin, async (req, res) => {
    const data = req.body || {};
    // Роль берём ИЗ МАСТЕРА, а не угадываем по конфигам: серверы часто
    // остаются с чужими конфигами после переноса.
    const role = data.role === 'eu' ? 'eu' : 'ru';
    const version = ['3.1', '2.0', '1.5'].includes(String(data.version)) ? String(data.version) : '2.0';
    const host = String(data.peerHost || '').trim();
    const user = String(data.peerUser || '').trim();
    const pass = String(data.peerPass || '');
    const peerClient = String(data.peerClient || 'ru_host').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || 'ru_host';
    if (!host || !user) return res.status(400).json({ error: 'Укажите адрес и логин второй панели' });
    const steps = [];
    const log = (title, text) => steps.push({ title, text, at: new Date().toISOString() });
    try {
        const remote = new Panel(host, user, pass);
        const login = await remote.login();
        if (!login.ok) throw new Error('Не удалось войти во вторую панель: ' + login.error);
        log('Проверка второй панели', 'вход выполнен');
        await ensureAwg(remote, role === 'ru' ? 'eu' : 'ru', version, log);

        // Клиент каскада создаём на ВЫХОДЕ и переносим на вход.
        let conf = '';
        if (role === 'ru') {
            const created = await remote.post('/api/cascade/peer', { name: peerClient });
            if (created.status !== 200 || !created.json || !created.json.conf) {
                throw new Error('Вторая панель не создала клиента ' + peerClient + ': ' + ((created.json && created.json.error) || 'HTTP ' + created.status));
            }
            conf = created.json.conf;
            log('Клиент для каскада', 'создан на выходе: ' + peerClient);
        } else {
            const created = createPeerClient(peerClient);
            if (!created) throw new Error('Не удалось создать клиента ' + peerClient + ' на этом сервере');
            conf = created.conf;
            log('Клиент для каскада', 'создан здесь: ' + peerClient);
        }

        // 1. Настраиваем ВЫХОД: туннель без маршрутов (клиентских сетей там нет).
        if (role === 'ru') {
            const exitSetup = await remote.post('/api/cascade/setup', { config: conf, ifaces: [], peerClient, role: 'eu' }, 300000);
            if (exitSetup.status !== 200) {
                throw new Error('Выход не настроился: ' + ((exitSetup.json && exitSetup.json.error) || 'HTTP ' + exitSetup.status));
            }
            log('Выход', 'туннель поднят');
        } else {
            const exitSetup = await localPost('/api/cascade/setup', { config: conf, ifaces: [], peerClient, role: 'eu' });
            if (!exitSetup || exitSetup.error) throw new Error('Выход не настроился: ' + ((exitSetup && exitSetup.error) || 'ошибка'));
            log('Выход', 'туннель поднят здесь');
        }

        // 2. Вход: конфиг выхода + маршруты к нему.
        const entryBody = { config: conf, ifaces: data.ifaces, extraRuNets: data.extraRuNets, peerClient, role: 'ru' };
        const entrySetup = role === 'ru'
            ? await localPost('/api/cascade/setup', entryBody)
            : await remote.post('/api/cascade/setup', entryBody, 300000);
        if (role === 'ru') {
            if (!entrySetup || entrySetup.error) throw new Error('Вход не настроился: ' + ((entrySetup && entrySetup.error) || 'ошибка'));
            log('Вход', 'туннель и маршруты подняты здесь');
        } else {
            if (entrySetup.status !== 200) throw new Error('Вход не настроился: ' + ((entrySetup.json && entrySetup.json.error) || 'HTTP ' + entrySetup.status));
            log('Вход', 'туннель и маршруты подняты на второй панели');
        }

        // 3. Ждём рукопожатие.
        let handshake = null;
        for (let i = 0; i < 12; i++) {
            await new Promise(r => setTimeout(r, 2500));
            const st = cascadeDetails();
            handshake = st.handshakeAgo;
            if (st.handshakeAgo !== null) break;
        }
        auditLog(req, 'Каскад собран автоматически (' + role.toUpperCase() + '): ' + host);
        res.json({ success: true, role, steps, handshakeAgo: handshake, details: cascadeDetails() });
    } catch (e) {
        res.status(500).json({ error: e.message || 'неизвестная ошибка', steps });
    }
});// Готовность каскада: роль, публичный адрес и что уже настроено.
app.get('/api/cascade/ready', checkAuth, async (req, res) => {
    try {
        const own = parseIni(readTextSafe(path.join(AWG_CONF_DIR, 'awg0.conf'))).Interface || {};
        const conf = existingCascadeConf();
        res.json({
            role: cascadeRole(),
            ownPort: own.ListenPort || '',
            ownAddress: own.Address || '',
            publicHost: await cascadePublicHost(),
            configured: !!conf,
            confRole: conf ? cascadeRoleFrom(readTextSafe(conf)) : ''
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/cascade/config', checkAuth, (req, res) => {
    const conf = existingCascadeConf();
    if (!conf) return res.status(404).json({ error: 'Конфиг туннеля не найден' });
    try {
        res.json({ content: fs.readFileSync(conf, 'utf8'), file: conf });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения' }); }
});

// Сохранение awg1.conf: перезапускаем туннель, пересобираем маршруты и,
// если MTProto уже пущен через EU, переподключаем прокси к новому туннелю.
app.post('/api/cascade/config', checkAuth, requireAdmin, async (req, res) => {
    const content = String((req.body && req.body.content) || '');
    if (!content.trim()) return res.status(400).json({ error: 'Пустой конфиг' });
    if (content.length > 256 * 1024) return res.status(400).json({ error: 'Конфиг слишком большой' });
    if (!/^\s*\[Interface\]/im.test(content)) return res.status(400).json({ error: 'В конфиге нет секции [Interface]' });
    if (!/^\s*\[Peer\]/im.test(content)) return res.status(400).json({ error: 'В конфиге нет секции [Peer]' });

    const conf = existingCascadeConf();
    if (!conf) return res.status(400).json({ error: 'Каскад не настроен — сначала постройте каскад' });
    const backup = readTextSafe(conf);
    const restore = () => {
        try {
            if (backup) writeRootFile(conf, backup, '0600');
            else if (fs.existsSync(conf)) fs.unlinkSync(conf);
            sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1']);
        } catch (e) { /* ignore */ }
    };

    try {
        writeRootFile(conf, content, '0600');
        await sshRunner.run({ host: '127.0.0.1' }, 'systemctl restart awg-quick@awg1', 60000);
        const st = await sshRunner.run({ host: '127.0.0.1' }, 'sleep 2; systemctl is-active awg-quick@awg1', 30000);
        if (!/active/.test(String(st.out || ''))) {
            const why = await sshRunner.run({ host: '127.0.0.1' },
                'systemctl status awg-quick@awg1 --no-pager -l 2>&1 | tail -n 12', 30000);
            restore();
            return res.status(500).json({
                error: 'awg1 не запустился, возвращён прежний конфиг',
                output: String(why.out || '').trim().slice(0, 1200)
            });
        }

        // Маршруты могли ссылаться на старый Endpoint — пересобираем.
        let routed = false;
        let routeError = '';
        if (fs.existsSync(ROUTING_SCRIPT)) {
            const rr = await sshRunner.run({ host: '127.0.0.1' }, 'bash ' + ROUTING_SCRIPT, 180000);
            routed = rr.code === 0;
            if (!routed) routeError = String(rr.out || '').slice(-800);
        }

        // MTProto через EU: обновляем NAT-IP и перезапускаем прокси,
        // чтобы он переподключился уже через новый awg1.
        let proxyReconnected = false;
        let exitIp = '';
        let proxyError = '';
        if (fs.existsSync(PROXY_CASCADE_FLAG_FILE)) {
            try {
                exitIp = proxyCascadeExitIp();
                if (exitIp) {
                    applyProxyCascadeNatIp(exitIp);
                    for (const unit of ['telemt', 'kvguardd', 'mtproxyl']) {
                        try { sh('systemctl', ['restart', unit]); } catch (e) { /* юнита может не быть */ }
                    }
                    proxyReconnected = true;
                } else {
                    proxyError = 'не удалось определить EU-IP через новый awg1';
                }
            } catch (e) {
                proxyError = e.message || String(e);
            }
        }

        auditLog(req, 'Изменён awg1.conf, туннель перезапущен' + (proxyReconnected ? ', MTProto переподключён через EU' : ''));
        res.json({
            success: true,
            routed,
            routeError,
            proxyReconnected,
            exitIp,
            proxyError
        });
    } catch (e) {
        restore();
        res.status(500).json({ error: 'Не удалось сохранить awg1.conf: ' + (e.message || String(e)) });
    }
});

// --- Резервные серверы и настройки автопереключения ------------------------
app.post('/api/cascade/backups', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    if (cascadeRole() !== 'ru') return res.status(400).json({ error: 'Резервирование настраивается на RU-входе' });
    if (!existingCascadeConf()) return res.status(400).json({ error: 'Сначала постройте каскад' });
    const name = String(body.name || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 40);
    const rawConfig = String(body.config || '');
    if (!name) return res.status(400).json({ error: 'Укажите название резерва' });
    if (!rawConfig || rawConfig.length > 256 * 1024) return res.status(400).json({ error: 'Пустой или слишком большой конфиг' });
    if (!/^\s*\[Interface\]/im.test(rawConfig) || !/^\s*\[Peer\]/im.test(rawConfig)) {
        return res.status(400).json({ error: 'Конфиг должен содержать [Interface] и [Peer]' });
    }
    const config = prepareCascadeBackupConf(rawConfig);
    const endpoint = cascadeEndpointFromText(config);
    if (!/^[A-Za-z0-9.\-\[\]:]+:\d{1,5}$/.test(endpoint)) {
        return res.status(400).json({ error: 'В конфиге нет корректного Endpoint' });
    }
    const list = cascadeBackupsRead();
    if (list.length >= 8) return res.status(400).json({ error: 'Максимум 8 резервных серверов' });
    const id = crypto.randomBytes(4).toString('hex');
    list.push({
        id,
        name,
        endpoint,
        config_enc: cascadeEncrypt(config),
        createdAt: new Date().toISOString()
    });
    cascadeBackupsWrite(list);
    if (cascadeFailoverStateRead().active === 'primary') ensureCascadePrimaryCopy(false);
    let balance = null;
    if (cascadeBalanceEnabled()) {
        try { balance = await cascadeBalanceApply(); }
        catch (e) { return res.status(500).json({ error: 'Резерв сохранён, но выход не поднялся: ' + e.message }); }
    }
    auditLog(req, 'Каскад: добавлен резервный сервер ' + name + ' (' + endpoint + ')');
    res.json({ success: true, id, status: cascadeFailoverStatus(), balance });
});

app.delete('/api/cascade/backups/:id', checkAuth, requireAdmin, async (req, res) => {
    const id = String(req.params.id || '');
    const state = cascadeFailoverStateRead();
    if (state.active === id) return res.status(400).json({ error: 'Сначала вернитесь на основной сервер' });
    const list = cascadeBackupsRead();
    const index = list.findIndex(b => b.id === id);
    const next = list.filter(b => b.id !== id);
    if (next.length === list.length) return res.status(404).json({ error: 'Резерв не найден' });
    cascadeBackupsWrite(next);
    if (cascadeBalanceEnabled() && index >= 0) {
        const iface = 'awg' + (index + 2);
        try { sh('sudo', ['systemctl', 'stop', 'awg-quick@' + iface]); } catch (e) { /* ignore */ }
        try { sh('sudo', ['systemctl', 'disable', 'awg-quick@' + iface]); } catch (e) { /* ignore */ }
        try { await cascadeBalanceApply(); }
        catch (e) { return res.status(500).json({ error: 'Резерв удалён, но маршруты не пересобрались: ' + e.message }); }
    }
    auditLog(req, 'Каскад: удалён резервный сервер ' + id);
    res.json({ success: true, status: cascadeFailoverStatus() });
});

app.post('/api/cascade/failover/settings', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const domains = cascadeHostList(body.domains);
    if (!domains.length) return res.status(400).json({ error: 'Укажите хотя бы один зарубежный домен для проверки' });
    const settings = cascadeFailoverSettingsWrite({
        enabled: !!body.enabled,
        domains,
        interval: body.interval,
        timeout: body.timeout,
        failures: body.failures
    });
    auditLog(req, 'Каскад: резервирование ' + (settings.enabled ? 'включено' : 'выключено') +
        ' · ' + domains.join(', ') + ' · каждые ' + settings.interval + ' с');
    res.json({ success: true, settings, status: cascadeFailoverStatus() });
});

app.post('/api/cascade/failover/switch', checkAuth, requireAdmin, async (req, res) => {
    try {
        const target = String((req.body && req.body.target) || '');
        if (!target) return res.status(400).json({ error: 'Не указан резерв' });
        const result = await switchCascadeTarget(target, req);
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: 'Не удалось переключить каскад: ' + (e.message || String(e)) });
    }
});

app.post('/api/cascade/failover/check', checkAuth, requireAdmin, async (req, res) => {
    try {
        const settings = cascadeFailoverSettingsRead();
        const check = await checkCascadeDomains(settings);
        const state = cascadeFailoverStateRead();
        state.lastCheck = Date.now();
        state.failures = check.ok ? 0 : (state.failures || 0) + 1;
        state.lastError = check.ok ? '' : 'все проверки недоступны';
        cascadeFailoverStateWrite(state);
        res.json({ ...check, settings, state });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка проверки: ' + (e.message || String(e)) });
    }
});

app.get('/api/cascade/balance', checkAuth, (req, res) => {
    try { res.json({ success: true, ...cascadeBalanceStatus(false) }); }
    catch (e) { res.status(500).json({ error: e.message || 'Ошибка чтения балансировки' }); }
});

// Ручной запуск суточной перетасовки (та же логика, что в 00:00 MSK).
app.post('/api/cascade/balance/rebalance', checkAuth, requireAdmin, async (req, res) => {
    try {
        const result = await cascadeDailyRebalance(true);
        if (result && result.skipped) {
            return res.status(409).json({ error: 'Перетасовка недоступна: ' + result.skipped, ...result });
        }
        auditLog(req, 'Каскад: ручная перетасовка клиентов по нагрузке');
        res.json({ success: true, ...result, status: cascadeBalanceStatus(true) });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось перераспределить: ' + (e.message || String(e)) });
    }
});

app.get('/api/cascade/balance/diag', checkAuth, requireAdmin, (req, res) => {
    const run = (cmd, args) => {
        try { return String(sh('sudo', [cmd, ...(args || [])], { timeout: 30000 }) || ''); }
        catch (e) { return String((e.stdout || '') + (e.stderr || '') || e.message || '').trim(); }
    };
    res.json({
        mangle: run('bash', ['-c', "iptables-save -c -t mangle 2>/dev/null | grep -E 'AWG_POLICY|AWG_BALANCE|PREROUTING' | head -100"]),
        rules: run('ip', ['rule', 'show']),
        table1: run('ip', ['route', 'show', 'table', '2001']),
        table2: run('ip', ['route', 'show', 'table', '2002']),
        awg1: run('awg', ['show', 'awg1', 'transfer']),
        awg2: run('awg', ['show', 'awg2', 'transfer']),
        policy: run('iptables', ['-t', 'mangle', '-L', 'AWG_POLICY', '-v', '-n', '-x']),
        addr0: run('ip', ['-o', '-f', 'inet', 'addr', 'show', 'awg0']),
        addrAmn: run('ip', ['-o', '-f', 'inet', 'addr', 'show', 'amn0'])
    });
});

app.get('/api/cascade/script', checkAuth, requireAdmin, (req, res) => {
    try {
        res.json({
            file: ROUTING_SCRIPT,
            content: readTextSafe(ROUTING_SCRIPT).slice(0, 256 * 1024),
            error: readTextSafe('/root/awg/balance-error.log').slice(-8000)
        });
    } catch (e) { res.status(500).json({ error: e.message || 'Ошибка чтения скрипта' }); }
});

app.post('/api/cascade/balance/mode', checkAuth, requireAdmin, async (req, res) => {
    const mode = String((req.body && req.body.mode) || '') === 'balance' ? 'balance' : 'classic';
    try {
        const result = mode === 'balance' ? await cascadeBalanceApply() : await cascadeBalanceDisable();
        auditLog(req, 'Каскад: режим ' + (mode === 'balance' ? 'балансировка выходов' : 'обычный'));
        if (mode === 'balance' && result && result.method === 'bandwidth') {
            setTimeout(() => { cascadeCapacityTick(true).catch(() => {}); }, 3000).unref();
        }
        res.json({ success: true, mode, ...result });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось изменить режим: ' + (e.message || String(e)) });
    }
});

app.post('/api/cascade/balance/settings', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const state = cascadeBalanceRead();
    const prevMethod = state.method;
    state.method = body.method === 'bandwidth' ? 'bandwidth' : 'clients';
    state.intervalHours = Math.max(1, Math.min(168, Number(body.intervalHours) || 24));
    if (body.checkSec !== undefined) {
        state.checkSec = Math.max(10, Math.min(600, Number(body.checkSec) || 30));
    }
    if (body.pingTargets !== undefined) {
        const targets = normalizePingTargets(body.pingTargets);
        if (!targets.length) {
            return res.status(400).json({ error: 'Укажите хотя бы один корректный адрес для проверки (IP или домен)' });
        }
        state.pingTargets = targets;
    }
    if (state.method !== prevMethod) state.capacityCheckedAt = 0;
    cascadeBalanceWrite(state);
    // Новый интервал/адреса проверки применяются сразу, без ожидания кэша.
    cascadeExitProbeCache.clear();
    auditLog(req, `Каскад: метод ${state.method}, проверка ${state.checkSec} с (${state.pingTargets.join(', ')}), ширина канала ${state.intervalHours} ч`);
    if (state.method === 'bandwidth' && state.mode === 'balance') {
        setTimeout(() => { cascadeCapacityTick(true).catch(() => {}); }, 3000).unref();
    }
    res.json({ success: true, ...cascadeBalanceStatus(false) });
});

app.post('/api/cascade/balance/client', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    try {
        const result = await cascadeBalanceSwitchClient(body.ip, body.exitId);
        auditLog(req, 'Каскад: клиент ' + body.ip + ' → ' + (body.exitId || 'balance'));
        res.json({ success: true, ...result });
    } catch (e) {
        res.status(400).json({ error: e.message || 'Не удалось изменить выход клиента' });
    }
});

// Совместимость со старым вызовом из вкладки «Защита и Cron»
app.post('/api/tools/cascade', checkAuth, async (req, res) => {
    const { ifaces, enable } = req.body || {};
    if (enable) {
        if (!existingCascadeConf()) {
            return res.status(400).json({ error: 'Каскад не настроен. Сначала укажите конфиг EU-сервера на вкладке «Каскад».' });
        }
        if (!validIfaces(ifaces)) return res.json({ error: 'Выберите существующие интерфейсы' });
        try {
            const extra = parseCidrList('') || [];
            await installRouting(ifaces, extra);
            auditLog(req, `Маршруты каскада применены: ${ifaces.join(', ')}`);
            res.json({ success: true });
        } catch (e) { res.json({ error: 'Ошибка настройки каскада: ' + e.message }); }
    } else {
        try { sh('sudo', ['systemctl', 'stop', 'awg-routing.timer', 'awg-routing.service']); } catch (e) { /* ignore */ }
        auditLog(req, 'Маршруты каскада остановлены');
        res.json({ success: true });
    }
});

// ---------------------------------------------------------------------------
// Службы
// ---------------------------------------------------------------------------
function serviceList() {
    const base = [
        { name: 'AdGuardHome', desc: 'DNS-фильтр AdGuard' },
        { name: 'nginx', desc: 'Веб-сервер / панель' },
        { name: 'sshd', desc: 'SSH-доступ' },
        { name: 'cron', desc: 'Планировщик задач' },
        { name: 'awg-routing.timer', desc: 'Обновление маршрутов каскада' }
    ];
    // Показываем WARP/Xray только если они действительно установлены.
    if (fs.existsSync('/usr/local/etc/xray/config.json') || fs.existsSync('/usr/local/bin/xray') ||
        fs.existsSync('/etc/systemd/system/xray.service') || fs.existsSync('/lib/systemd/system/xray.service')) {
        base.push({ name: 'xray', desc: 'Xray — WARP для AdGuard' });
    }
    if (fs.existsSync('/usr/bin/warp-cli') || fs.existsSync('/usr/local/bin/warp-cli') ||
        fs.existsSync('/lib/systemd/system/warp-svc.service') || fs.existsSync('/etc/systemd/system/warp-svc.service')) {
        base.push({ name: 'warp-svc', desc: 'Cloudflare WARP' });
    }
    let cascadeIfaces = ['awg1'];
    try { cascadeIfaces = cascadeExitList().map(e => e.iface); } catch (e) { /* ignore */ }
    for (const iface of [...new Set(['awg0', 'amn0', ...cascadeIfaces])]) {
        if (fs.existsSync(path.join(AWG_CONF_DIR, iface + '.conf'))) {
            base.push({ name: `awg-quick@${iface}`, desc: `AmneziaWG туннель ${iface}` });
        }
    }
    return base.map(s => {
        const act = isActive(s.name);
        return {
            name: s.name,
            desc: s.desc,
            status: act === 'active' ? 'running' : 'stopped',
            state: act,
            enabled: isEnabled(s.name) === 'enabled'
        };
    });
}

app.get('/api/services', checkAuth, (req, res) => {
    try { res.json(serviceList()); }
    catch (e) { res.status(500).json({ error: 'Ошибка чтения служб' }); }
});

app.post('/api/services/restart', checkAuth, (req, res) => {
    const name = String((req.body && req.body.name) || '');
    const allowed = serviceList().map(s => s.name);
    if (!SERVICE_RE.test(name) || !allowed.includes(name)) {
        return res.status(400).json({ error: 'Неверное имя службы' });
    }
    try {
        sh('sudo', ['systemctl', 'restart', name]);
        auditLog(req, `Перезапуск службы ${name}`);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Ошибка перезапуска' }); }
});
// ---------------------------------------------------------------------------
// AdGuard Home: прокси к API (Basic-auth). Наружу отдаём только нужные вызовы.
// ---------------------------------------------------------------------------
const AG_ACTIONS = {
    status: { m: 'GET', p: '/control/status' },
    stats: { m: 'GET', p: '/control/stats', q: ['recent'] },
    clients: { m: 'GET', p: '/control/clients' },
    client_add: { m: 'POST', p: '/control/clients/add' },
    client_update: { m: 'POST', p: '/control/clients/update' },
    client_delete: { m: 'POST', p: '/control/clients/delete' },
    filtering: { m: 'GET', p: '/control/filtering/status' },
    filter_add: { m: 'POST', p: '/control/filtering/add_url' },
    filter_remove: { m: 'POST', p: '/control/filtering/remove_url' },
    filter_refresh: { m: 'POST', p: '/control/filtering/refresh' },
    filter_rules: { m: 'POST', p: '/control/filtering/set_rules' },
    querylog: { m: 'GET', p: '/control/querylog', q: ['limit', 'search', 'older_than', 'offset'] },
    querylog_clear: { m: 'POST', p: '/control/querylog_clear' },
    rewrites: { m: 'GET', p: '/control/rewrite/list' },
    rewrite_add: { m: 'POST', p: '/control/rewrite/add' },
    rewrite_delete: { m: 'POST', p: '/control/rewrite/delete' },
    protection: { m: 'POST', p: '/control/protection' },
    safebrowsing: { m: 'GET', p: '/control/safebrowsing/status' },
    safebrowsing_enable: { m: 'POST', p: '/control/safebrowsing/enable' },
    parental: { m: 'GET', p: '/control/parental/status' },
    parental_enable: { m: 'POST', p: '/control/parental/enable' },
    version: { m: 'POST', p: '/control/version.json' }
};

function normalizeAgUrl(u) {
    let s = String(u || '').trim();
    if (!s || /\s/.test(s)) return null;
    const scheme = s.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    if (scheme) {
        if (!/^https?$/i.test(scheme[1])) return null;
    } else {
        if (s.includes('://')) return null;
        s = (/:(443|4443)\b/.test(s) ? 'https://' : 'http://') + s;
    }
    try {
        const p = new URL(s);
        if (p.protocol !== 'http:' && p.protocol !== 'https:') return null;
        return (p.origin + p.pathname.replace(/\/+$/, '')).replace(/\/+$/, '');
    } catch (e) { return null; }
}

app.post('/api/adguard/proxy', checkAuth, async (req, res) => {
    const body = req.body || {};
    const base = normalizeAgUrl(body.url);
    if (!base) return res.status(400).json({ error: 'Некорректный URL AdGuard' });
    const action = Object.prototype.hasOwnProperty.call(AG_ACTIONS, body.action) ? AG_ACTIONS[body.action] : null;
    if (!action) return res.status(400).json({ error: 'Неизвестное действие' });

    let target = base + action.p;
    if (action.q) {
        const qs = new URLSearchParams();
        for (const key of action.q) {
            const v = body.params && body.params[key];
            if (v !== undefined && v !== null && v !== '') qs.set(key, String(v));
        }
        const s = qs.toString();
        if (s) target += '?' + s;
    }

    const headers = { 'Accept': 'application/json' };
    if (body.user && body.pass) {
        headers['Authorization'] = 'Basic ' + Buffer.from(String(body.user) + ':' + String(body.pass)).toString('base64');
    }

    const opts = { method: action.m, headers };
    if (body.payload && action.m !== 'GET') {
        headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body.payload);
    }

    try {
        const response = await fetchInsecure(target, opts, 10000);
        const text = await response.text();
        let data = null;
        if (text) { try { data = JSON.parse(text); } catch (e) { data = { raw: text.slice(0, 4096) }; } }
        if (!response.ok) {
            return res.status(200).json({ ok: false, httpStatus: response.status, data });
        }
        return res.json({ ok: true, httpStatus: response.status, data });
    } catch (e) {
        return res.status(200).json({ ok: false, error: 'Не удалось подключиться к AdGuard: ' + e.message });
    }
});

// Совместимость со старым вызовом (вкладка «Службы»)
app.post('/api/adguard/stats', checkAuth, async (req, res) => {
    const { url, user, pass } = req.body || {};
    const base = normalizeAgUrl(url);
    if (!base) return res.status(400).json({ error: 'Укажите URL API' });
    const headers = { 'Accept': 'application/json' };
    if (user && pass) headers['Authorization'] = 'Basic ' + Buffer.from(String(user) + ':' + String(pass)).toString('base64');
    try {
        const response = await fetchInsecure(base + '/control/stats', { headers }, 8000);
        if (!response.ok) throw new Error('HTTP ' + response.status);
        res.json(await response.json());
    } catch (e) {
        res.status(500).json({ error: 'Не удалось подключиться к AdGuard: ' + e.message });
    }
});

// Автопоиск AdGuard Home. Сначала пробуем порты из его конфига (http.bind_port
// / http.address и tls.port), затем типовые. /control/status отвечает 200 без
// пароля и 401 с паролем — оба ответа означают, что это AdGuard. Старый поиск
// стучался только в /control/stats, который всегда требует авторизацию, и
// поэтому «не находил» уже установленный AdGuard.
app.get('/api/adguard/autodetect', checkAuth, async (req, res) => {
    const info = adguardInfo();
    const fromConfig = [];
    if (info.tlsPort) fromConfig.push('https://127.0.0.1:' + info.tlsPort);
    if (info.httpPort) fromConfig.push('http://127.0.0.1:' + info.httpPort);
    const candidates = [...new Set([
        ...fromConfig,
        'http://127.0.0.1:3000',
        'http://127.0.0.1:3001',
        'https://127.0.0.1:4443',
        'http://172.17.0.1:4443',
        'https://172.17.0.1:4443',
        'http://127.0.0.1:8090'
    ])];
    const results = await Promise.all(candidates.map(async url => {
        try {
            const response = await fetchInsecure(url + '/control/status', { headers: { 'Accept': 'application/json' } }, 2500);
            if (response.status === 401) return { url, needsAuth: true, stats: null };
            if (!response.ok) return null;
            let stats = null;
            try { stats = await response.json(); } catch (e) { stats = null; }
            return { url, needsAuth: false, stats };
        } catch (e) { return null; }
    }));
    const found = results.find(Boolean);
    if (!found) return res.json({ found: false, tried: candidates });
    res.json({ found: true, ...found, tried: candidates });
});

// ---------------------------------------------------------------------------
// WARP + Xray для AdGuard (опционально)
// ---------------------------------------------------------------------------
app.get('/api/warp/status', checkAuth, (req, res) => {
    const cfg = warpConfig();
    const selected = warpServiceIds();
    const routes = warpRoutes();
    const selectedDomains = warpSelectedDomains();
    const adguard = warpAdguardState();

    if (TEST_MODE || DEMO_MODE) {
        return res.json({
            ...cfg,
            installed: false,
            warpActive: false,
            xrayActive: false,
            connected: false,
            warpStatus: 'demo',
            domains: selectedDomains.length,
            selectedDomains: selectedDomains.length,
            selectedServices: selected,
            services: warpCatalog().map(s => ({ ...s, selected: routes[s.id] === 'warp', route: routes[s.id] })),
            checks: [
                { id: 'warp', title: 'WARP установлен', ok: false, detail: 'демо-режим' },
                { id: 'connected', title: 'WARP подключён', ok: false, detail: 'демо-режим' },
                { id: 'xray', title: 'Xray активен', ok: false, detail: 'демо-режим' },
                { id: 'routing', title: 'Маршрутизация Xray', ok: false, detail: 'демо-режим' },
                { id: 'port', title: 'Порт 443', ok: false, detail: 'демо-режим' },
                { id: 'socks', title: 'SOCKS5 WARP', ok: false, detail: 'демо-режим' },
                { id: 'services', title: 'Сервисы выбраны', ok: selectedDomains.length > 0, detail: `${selected.length} сервисов` }
            ],
            adguard,
            testMode: true
        });
    }

    let warpActive = false, xrayActive = false, connected = false, warpStatus = '';
    let xrayProcesses = 0;
    try { warpActive = isActive('warp-svc') === 'active'; } catch (e) { /* ignore */ }
    try { xrayActive = isActive('xray') === 'active'; } catch (e) { /* ignore */ }
    try {
        xrayProcesses = Number(String(shTry('bash', ['-c', "pgrep -c -f '[x]ray run -config' || true"], { timeout: 5000 }) || '').trim()) || 0;
    } catch (e) { /* ignore */ }
    try {
        warpStatus = String(shTry('bash', ['-c', 'warp-cli --accept-tos status 2>&1'], { timeout: 8000 }) || '').trim();
        connected = /(^|\s)Connected(\s|$)/i.test(warpStatus) && !/Disconnected/i.test(warpStatus);
    } catch (e) { /* ignore */ }

    const configText = readTextSafe('/usr/local/etc/xray/config.json');
    const hasRouting = /"routing"\s*:/.test(configText);
    const hasWarpOut = /"tag"\s*:\s*"warp"/.test(configText);
    const hasDirectRoute = /"outboundTag"\s*:\s*"direct"/.test(configText);
    const defaultDirect = /"network"\s*:\s*"tcp,udp"[\s\S]*?"outboundTag"\s*:\s*"direct"/.test(configText);
    const routingOk = cfg.mode === 'v1'
        ? (hasWarpOut && !hasRouting)
        : (hasWarpOut && hasRouting && hasDirectRoute && defaultDirect);
    const routingDetail = cfg.mode === 'v1'
        ? 'весь трафик через WARP (первая инструкция)'
        : 'Google и остальное direct, AI через WARP (вторая инструкция)';
    const portListening = xrayActive && new RegExp(`:${cfg.listenPort}\\b`).test(shTry('ss', ['-ltn'], { timeout: 8000 }));
    let socksOk = false;
    if (warpActive && connected) {
        const out = String(shTry('curl', ['-fsS', '--max-time', '5', '-x', `socks5h://127.0.0.1:${cfg.socksPort}`, 'https://api.ipify.org'], { timeout: 9000 }) || '').trim();
        socksOk = IPV4_RE.test(out);
    }
    const checks = [
        { id: 'warp', title: 'WARP установлен', ok: !!(cfg.installed || warpActive), detail: cfg.installed ? 'пакет установлен' : warpActive ? 'служба запущена' : 'не установлен' },
        { id: 'connected', title: 'WARP подключён', ok: connected, detail: connected ? 'Connected' : 'нет соединения' },
        { id: 'xray', title: 'Xray активен', ok: xrayActive, detail: xrayActive ? 'active' : 'inactive' },
        { id: 'xray-procs', title: 'Процессы Xray', ok: xrayProcesses <= 1, detail: xrayProcesses + ' ' + (xrayProcesses === 1 ? 'процесс' : 'процессов') + (xrayProcesses > 1 ? ' — есть дубли' : '') },
        { id: 'routing', title: 'Маршрутизация Xray', ok: routingOk, detail: routingOk ? routingDetail : 'конфиг не совпадает с выбранным вариантом' },
        { id: 'port', title: `Порт ${cfg.listenPort}`, ok: !!portListening, detail: portListening ? `слушает Xray` : 'не слушается' },
        { id: 'socks', title: 'SOCKS5 WARP', ok: socksOk, detail: socksOk ? `127.0.0.1:${cfg.socksPort} отвечает` : 'проверка не прошла' },
        { id: 'services', title: 'Сервисы выбраны', ok: selectedDomains.length > 0, detail: `${selected.length} сервисов` }
    ];

    res.json({
        ...cfg,
        installed: cfg.installed || warpActive,
        warpActive,
        xrayActive,
        xrayProcesses,
        connected,
        warpStatus: warpStatus.slice(0, 2000),
        domains: selectedDomains.length,
        selectedDomains: selectedDomains.length,
        selectedServices: selected,
        services: warpCatalog().map(s => ({ ...s, selected: routes[s.id] === 'warp', route: routes[s.id] })),
        checks,
        adguard
    });
});

app.get('/api/warp/test', checkAuth, requireAdmin, (req, res) => {
    let target = 'https://gemini.google.com/';
    if (req.query.url) {
        try {
            const u = new URL(String(req.query.url));
            if (u.protocol === 'http:' || u.protocol === 'https:') target = u.toString();
        } catch (e) { /* ignore */ }
    }
    const wantBody = String(req.query.body || '') === '1';
    const socks = 'socks5h://127.0.0.1:' + (warpConfig().socksPort || '40000');
    const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    const run = args => String(shTry('curl', args, { timeout: 30000 }) || '');
    const fetchTarget = extra => {
        const args = ['-4', '-sS', '-L', '--max-time', '20', '-A', ua,
            '-H', 'Accept-Language: en-US,en;q=0.9', ...extra,
            '-w', '\n__META__%{http_code} %{url_effective}', target];
        const raw = run(args);
        const idx = raw.lastIndexOf('__META__');
        const body = idx >= 0 ? raw.slice(0, idx) : raw;
        const meta = idx >= 0 ? raw.slice(idx + 8).trim() : '';
        return { meta, body };
    };
    const blockedRe = /(not available in your country|not available in your region|unavailable in your country|isn't available|is not available|country isn't supported|region isn't supported)/i;
    const direct = fetchTarget([]);
    const warp = fetchTarget(['-x', socks]);
    const ipInfo = extra => {
        const raw = run(['-4', '-sS', '--max-time', '10', ...extra, 'https://ipinfo.io/json']).trim();
        try {
            const j = JSON.parse(raw);
            return { ip: j.ip || '', country: j.country || '', org: j.org || '' };
        } catch (e) {
            return { raw: raw.slice(0, 200) };
        }
    };
    const out = {
        target,
        direct: direct.meta,
        warp: warp.meta,
        directBlocked: blockedRe.test(direct.body),
        warpBlocked: blockedRe.test(warp.body),
        directIp: ipInfo([]),
        warpIp: ipInfo(['-x', socks])
    };
    if (wantBody) {
        out.directBody = direct.body.slice(0, 4000);
        out.warpBody = warp.body.slice(0, 4000);
    }
    res.json(out);
});

app.get('/api/warp/config', checkAuth, requireAdmin, (req, res) => {
    const file = '/usr/local/etc/xray/config.json';
    const text = readTextSafe(file);
    if (!text) return res.status(404).json({ error: 'Конфиг Xray не найден' });
    let cfg;
    try { cfg = JSON.parse(text); } catch (e) { return res.status(500).json({ error: 'Конфиг Xray повреждён' }); }
    const mask = (value, key = '') => {
        if (Array.isArray(value)) return value.map(v => mask(v, key));
        if (value && typeof value === 'object') {
            return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mask(v, k)]));
        }
        if (typeof value === 'string' && /^(uuid|id|password|secret|private|key|token|auth|email|user)$/i.test(key)) return '***';
        return value;
    };
    res.json({ file, config: mask(cfg) });
});

app.get('/api/warp/domains', checkAuth, (req, res) => {
    const domains = warpDomainList();
    res.json({ count: domains.length, domains });
});

app.get('/api/warp/services', checkAuth, (req, res) => {
    const selected = warpServiceIds();
    const routes = warpRoutes();
    res.json({
        selected,
        services: warpCatalog().map(s => ({ ...s, selected: routes[s.id] === 'warp', route: routes[s.id] })),
        domains: warpSelectedDomains()
    });
});

app.post('/api/warp/services', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const ids = Array.isArray(body.services) ? body.services : [];
    const selected = writeWarpServiceIds(ids);
    auditLog(req, `WARP: выбраны сервисы ${selected.join(', ') || '—'}`);
    res.json({ success: true, selected, domains: warpSelectedDomains() });
});

app.get('/api/warp/routes', checkAuth, (req, res) => {
    const routes = warpRoutes();
    res.json({
        routes,
        custom: warpCustomCatalog(),
        services: warpCatalog().map(s => ({ ...s, selected: routes[s.id] === 'warp', route: routes[s.id] }))
    });
});

app.post('/api/warp/routes', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const routes = writeWarpRoutes(body.routes || {});
    auditLog(req, 'WARP: маршруты сервисов обновлены');
    res.json({
        success: true,
        routes,
        domains: warpSelectedDomains(),
        services: warpCatalog().map(s => ({ ...s, selected: routes[s.id] === 'warp', route: routes[s.id] }))
    });
});

app.post('/api/warp/custom', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const label = String(body.label || '').trim().slice(0, 80);
    if (!label) return res.status(400).json({ error: 'Укажите название сервиса' });
    const domains = normalizeWarpDomains(String(body.domains || '').split(/[\s,;]+/));
    if (!domains.length) return res.status(400).json({ error: 'Укажите хотя бы один домен' });
    if (domains.length > 200) return res.status(400).json({ error: 'Слишком много доменов (максимум 200)' });
    let raw = {};
    try { raw = JSON.parse(fs.readFileSync(WARP_ROUTES_FILE, 'utf8').replace(/^\uFEFF/, '')); } catch (e) { raw = {}; }
    const custom = Array.isArray(raw.custom) ? raw.custom : [];
    let id = String(body.id || '').trim();
    if (id && !id.startsWith('custom-')) {
        const base = WARP_SERVICE_CATALOG.find(s => s.id === id);
        if (!base) return res.status(404).json({ error: 'Сервис не найден' });
        const overrides = warpOverrides();
        overrides[id] = { label, domains };
        const routes = warpRoutes();
        if (!routes[id]) routes[id] = 'direct';
        writeJson(WARP_ROUTES_FILE, { routes, custom: warpCustomCatalog().map(c => ({ id: c.id, label: c.label, domains: c.domains })), overrides, updatedAt: new Date().toISOString() }, 0o600);
        auditLog(req, `WARP: изменён сервис ${label} (${domains.length} доменов)`);
        return res.json({ success: true, id, label, domains, overridden: true });
    }
    if (!id) {
        const base = 'custom-' + (label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'service');
        id = base;
        let n = 2;
        while (custom.some(c => c.id === id)) id = base + '-' + n++;
    }
    if (!/^custom-[a-z0-9-]{1,60}$/.test(id)) return res.status(400).json({ error: 'Некорректный идентификатор сервиса' });
    const found = custom.find(c => c.id === id);
    if (found) { found.label = label; found.domains = domains; }
    else custom.push({ id, label, domains });
    const routes = warpRoutes();
    if (!routes[id]) routes[id] = 'direct';
    writeJson(WARP_ROUTES_FILE, { routes, custom, overrides: warpOverrides(), updatedAt: new Date().toISOString() }, 0o600);
    auditLog(req, `WARP: свой сервис ${label} (${domains.length} доменов)`);
    res.json({ success: true, id, label, domains });
});

app.delete('/api/warp/custom/:id', checkAuth, requireAdmin, (req, res) => {
    const id = String(req.params.id || '');
    if (!/^custom-[a-z0-9-]{1,60}$/.test(id)) return res.status(400).json({ error: 'Некорректный идентификатор сервиса' });
    let raw = {};
    try { raw = JSON.parse(fs.readFileSync(WARP_ROUTES_FILE, 'utf8').replace(/^\uFEFF/, '')); } catch (e) { raw = {}; }
    const custom = (Array.isArray(raw.custom) ? raw.custom : []).filter(c => c.id !== id);
    const routes = warpRoutes();
    delete routes[id];
    writeJson(WARP_ROUTES_FILE, { routes, custom, overrides: warpOverrides(), updatedAt: new Date().toISOString() }, 0o600);
    auditLog(req, `WARP: удалён свой сервис ${id}`);
    res.json({ success: true });
});

app.delete('/api/warp/override/:id', checkAuth, requireAdmin, (req, res) => {
    const id = String(req.params.id || '');
    if (!WARP_SERVICE_CATALOG.some(s => s.id === id)) return res.status(404).json({ error: 'Сервис не найден' });
    const overrides = warpOverrides();
    delete overrides[id];
    const routes = warpRoutes();
    writeJson(WARP_ROUTES_FILE, { routes, custom: warpCustomCatalog().map(c => ({ id: c.id, label: c.label, domains: c.domains })), overrides, updatedAt: new Date().toISOString() }, 0o600);
    auditLog(req, `WARP: сброшен сервис ${id}`);
    res.json({ success: true });
});

app.get('/api/warp/instructions', checkAuth, (req, res) => {
    const cfg = warpConfig();
    const selected = warpServiceIds();
    const routes = warpRoutes();
    const selectedDomains = warpSelectedDomains();
    const allDomains = warpDomainList();
    const publicIp = rustdeskPublicIp() || 'IP_СЕРВЕРА';
    const rule = d => `||${d}^$dnsrewrite=NOERROR;A;${publicIp}`;
    const selectedRules = selectedDomains.map(rule).join('\n');
    const allRules = allDomains.map(rule).join('\n');
    const routingDomains = selectedDomains;
    const routingDomainsJson = routingDomains.map(d => `"domain:${d}"`).join(', ');
    const blockedDomains = warpBlockedDomains();
    const blockedJson = blockedDomains.map(d => `"domain:${d}"`).join(', ');
    const googleDirect = routes['gemini'] !== 'warp';
    const v2Rules = [
        blockedJson ? `{"type":"field","domain":[${blockedJson}],"outboundTag":"block"}` : '',
        googleDirect ? `{"type":"field","domain":["domain:google.com","domain:googleapis.com","domain:gstatic.com","domain:googleusercontent.com","domain:gvt1.com","domain:google-analytics.com","domain:googletagmanager.com","domain:gemini.google","domain:deepmind.google"],"outboundTag":"direct"}` : '',
        routingDomainsJson ? `{"type":"field","domain":[${routingDomainsJson}],"outboundTag":"warp"}` : '',
        `{"type":"field","network":"tcp,udp","outboundTag":"direct"}`
    ].filter(Boolean).join(',\n      ');
    const serviceNames = warpCatalog()
        .filter(s => selected.includes(s.id))
        .map(s => s.label)
        .join(', ') || 'не выбраны';
    const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const listenLine = cfg.listenIp && cfg.listenIp !== '0.0.0.0'
        ? `      "listen": "${cfg.listenIp}",\n`
        : '';
    const v1Config = `{
  "log": {
    "loglevel": "info",
    "access": "/var/log/xray/access.log"
  },
  "dns": {
    "servers": ["1.1.1.1", "8.8.8.8"],
    "queryStrategy": "UseIPv4"
  },
  "inbounds": [
    {
${listenLine}      "port": ${cfg.listenPort},
      "protocol": "dokodemo-door",
      "settings": {
        "address": "1.1.1.1",
        "port": 443,
        "network": "tcp"
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["tls"]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "warp-raw",
      "protocol": "socks",
      "settings": {
        "servers": [
          {
            "address": "127.0.0.1",
            "port": ${cfg.socksPort}
          }
        ]
      }
    },
    {
      "tag": "warp",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      },
      "streamSettings": {
        "sockopt": {
          "dialerProxy": "warp-raw"
        }
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      }
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    }
  ]
}`;
    const v2Config = `{
  "log": {
    "loglevel": "info",
    "access": "/var/log/xray/access.log"
  },
  "dns": {
    "servers": ["1.1.1.1", "8.8.8.8"],
    "queryStrategy": "UseIPv4"
  },
  "inbounds": [
    {
${listenLine}      "port": ${cfg.listenPort},
      "protocol": "dokodemo-door",
      "settings": {
        "address": "1.1.1.1",
        "port": 443,
        "network": "tcp"
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["tls"]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "warp-raw",
      "protocol": "socks",
      "settings": {
        "servers": [
          {
            "address": "127.0.0.1",
            "port": ${cfg.socksPort}
          }
        ]
      }
    },
    {
      "tag": "warp",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      },
      "streamSettings": {
        "sockopt": {
          "dialerProxy": "warp-raw"
        }
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      }
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [${v2Rules}]
  }
}`;

    res.type('html').send(`<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>WARP + Xray + AdGuard — инструкции</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:20px;line-height:1.55}
.card{max-width:860px;margin:0 auto;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px}
h1{font-size:24px;margin:0 0 8px;color:#fff}h2{font-size:18px;margin:26px 0 8px;color:#fff}h3{font-size:14px;margin:18px 0 6px;color:#e6edf3}
p,li{font-size:13px;color:#b9c6d8}code,pre{font-family:ui-monospace,Consolas,monospace;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:6px}
code{padding:2px 5px}pre{padding:12px;overflow:auto;font-size:12px;white-space:pre-wrap;line-height:1.45}
.muted{color:#8b949e;font-size:12px}.warn{background:rgba(255,127,80,.08);border:1px solid #ff7b72;border-radius:8px;padding:12px;color:#ffb3ad;margin:16px 0}
.ok{background:rgba(63,185,80,.08);border:1px solid #3fb950;border-radius:8px;padding:12px;color:#7ee787;margin:16px 0}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:12px}td,th{border-bottom:1px solid #30363d;padding:7px;text-align:left}th{color:#fff}
details{margin:10px 0;border:1px solid #30363d;border-radius:8px;padding:10px}summary{cursor:pointer;color:#e6edf3;font-size:13px}
</style></head><body><div class="card">
<h1>WARP + Xray + AdGuard</h1>
<p class="muted">Две инструкции: базовая (вариант 1) и с разделением Google/AI (вариант 2). Панель настраивает WARP и Xray, а правила AdGuard вы копируете вручную.</p>

<h2>Зачем это нужно</h2>
<p>Провайдер блокирует часть зарубежных сервисов. На VPS поднимается Xray, который принимает TLS на порту ${esc(cfg.listenPort)} и по SNI понимает, куда идёт запрос. WARP работает как локальный SOCKS5-прокси <code>127.0.0.1:${esc(cfg.socksPort)}</code>. AdGuard подменяет A-записи выбранных сервисов на публичный IP сервера, поэтому клиенты с DoH AdGuard попадают в Xray.</p>

<div class="warn"><b>Правила AdGuard панель не записывает.</b> Скопируйте готовый список из раздела «Правила AdGuard» ниже в AdGuard Home → Filters → Custom filtering rules. Так вы контролируете, какие сервисы подменяются, и не зависите от пароля AdGuard.</div>

<h2>Как это работает</h2>
<pre>Клиент (DoH AdGuard)
   │  A-запись выбранного сервиса = ${esc(publicIp)}
   ▼
VPS :${esc(cfg.listenPort)}  Xray dokodemo-door + sniffing TLS (SNI)
   ├── вариант 1: весь трафик → WARP
   └── вариант 2: Google → direct (IP VPS), AI → WARP
                         │
                         ▼
              Cloudflare WARP SOCKS5 127.0.0.1:${esc(cfg.socksPort)}</pre>

<h2>Вариант 1 — первая инструкция: всё через WARP</h2>
<p>Подходит, когда нужно просто разблокировать зарубежные сервисы. WARP и Xray ставятся с нуля, Xray отправляет весь трафик в WARP. Google тоже идёт через WARP.</p>
<h3>1. Установка WARP</h3>
<pre>curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $(lsb_release -cs) main" > /etc/apt/sources.list.d/cloudflare-client.list
apt update && apt install -y cloudflare-warp

warp-cli registration new
warp-cli mode proxy
warp-cli proxy port ${esc(cfg.socksPort)}
warp-cli connect
curl -x socks5h://127.0.0.1:${esc(cfg.socksPort)} https://ipinfo.io/json</pre>
<p>В ответе <code>ipinfo.io</code> должен быть IP Cloudflare (например, <code>104.28.x.x</code>), а не IP сервера.</p>
<h3>2. Установка Xray</h3>
<pre>bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install</pre>
<h3>3. Конфиг Xray</h3>
<pre>nano /usr/local/etc/xray/config.json</pre>
<pre>${esc(v1Config)}</pre>
<p>В этом конфиге нет <code>routing</code>: первый outbound — <code>warp</code>, поэтому весь трафик идёт через Cloudflare WARP.</p>
<h3>4. Запуск и проверка</h3>
<pre>systemctl restart xray
systemctl status xray --no-pager
curl -s https://ipinfo.io/json
curl -s "https://www.google.com/search?q=test&amp;hl=en" | grep -o '&lt;html lang="[^"]*"'</pre>

<h2>Вариант 2 — вторая инструкция: Google напрямую, AI через WARP</h2>
<p>Подходит, если Google/Gemini должны видеть французский IP VPS, а AI-сервисы — выходить через Cloudflare WARP. WARP и Xray можно не переустанавливать: панель обновит конфиг Xray.</p>
<h3>1. Проверка WARP</h3>
<pre>warp-cli status
warp-cli settings | grep -i mode
curl -s -x socks5h://127.0.0.1:${esc(cfg.socksPort)} https://ipinfo.io/json</pre>
<p>Ожидаемо: <code>Connected</code>, режим <code>proxy</code>, IP Cloudflare.</p>
<h3>2. Конфиг Xray</h3>
<pre>cp /usr/local/etc/xray/config.json /usr/local/etc/xray/config.json.bak.$(date +%Y%m%d-%H%M%S)
nano /usr/local/etc/xray/config.json</pre>
<pre>${esc(v2Config)}</pre>
<p>Правила: AI-сервисы и Gemini → <code>warp</code>, всё остальное → <code>direct</code>. Google/Gemini можно пустить <code>direct</code>, только если Google считает IP сервера «своим» регионом — проверяйте кнопкой «Проверить WARP» (регион Google). На большинстве хостеров Google определяет IP как российский, и тогда Gemini без WARP показывает «недоступно в стране».</p>
<h3>3. Запуск и проверка</h3>
<pre>/usr/local/bin/xray -test -config /usr/local/etc/xray/config.json
systemctl restart xray
systemctl status xray --no-pager
curl -s https://www.youtube.com/ | grep -o '"GL":"[A-Z][A-Z]"' | head -n1</pre>
<p>Это регион, которым Google видит выход. Если <code>"GL":"RU"</code> или <code>"GL":"IR"</code> — Gemini через этот выход работать не будет, нужен WARP или другой IP.</p>

<h2>Правила AdGuard</h2>
<p>Откройте AdGuard Home → <b>Filters</b> → <b>Custom filtering rules</b> и вставьте правила. Панель их не записывает: так вы можете проверить список и не хранить пароль AdGuard.</p>
<p class="warn">Если WARP/Xray установлен на другом сервере (например, EU), замените IP в правилах на публичный IP того сервера. Ниже указан IP текущего сервера — это правильно только при локальной установке.</p>
<p><b>Выбранные сервисы:</b> ${esc(serviceNames)}. Правил: <b>${selectedDomains.length}</b>. Публичный IP для подмены: <code>${esc(publicIp)}</code>.</p>
<pre>${esc(selectedRules)}</pre>
<p class="muted">Если IP сервера изменился, замените его в правилах. После изменения правил очистите кэш AdGuard и DNS на клиенте: <code>ipconfig /flushdns</code>.</p>
<details>
<summary>Полный список из первой инструкции (${allDomains.length} правил)</summary>
<pre>${esc(allRules)}</pre>
</details>
<p class="muted">Для Android-клиентов и браузеров с IPv6 можно добавить правила <code>$dnstype=AAAA</code> и <code>$dnstype=HTTPS</code>, чтобы они не уходили на IPv6/SVCB. Это не обязательно, если у клиента нет IPv6.</p>

<h2>Проверка на клиенте (Windows)</h2>
<pre>Resolve-DnsName www.google.com -Type A | ft Name,IPAddress
Resolve-DnsName gemini.gstatic.com -Type A | ft Name,TTL,IPAddress
curl.exe -s https://ipinfo.io/json
curl.exe -s "https://www.google.com/search?q=test&amp;hl=en"</pre>
<table><tr><th>Проверка</th><th>Что должно быть</th></tr>
<tr><td>WARP установлен</td><td><code>warp-cli --version</code> отвечает</td></tr>
<tr><td>WARP подключён</td><td><code>warp-cli status</code> → Connected</td></tr>
<tr><td>Xray активен</td><td><code>systemctl is-active xray</code> → active</td></tr>
<tr><td>Порт ${esc(cfg.listenPort)}</td><td><code>ss -lntp | grep :${esc(cfg.listenPort)}</code> показывает xray</td></tr>
<tr><td>SOCKS5</td><td><code>curl -x socks5h://127.0.0.1:${esc(cfg.socksPort)} https://ipinfo.io/json</code></td></tr>
<tr><td>Маршрутизация</td><td>вариант 1 — без routing; вариант 2 — Google и остальное direct, AI warp</td></tr>
<tr><td>AdGuard</td><td>правила из этого раздела вставлены в Custom filtering rules</td></tr>
<tr><td>Клиент</td><td><code>Resolve-DnsName chatgpt.com</code> → ${esc(publicIp)}</td></tr></table>

<h2>Откат</h2>
<pre># вернуть предыдущий конфиг Xray
CFG=/usr/local/etc/xray/config.json
cp "$(ls -t "$CFG".bak.* | head -1)" "$CFG"
/usr/local/bin/xray -test -config "$CFG"
systemctl restart xray

# удалить правила AdGuard из Custom filtering rules

# остановить WARP (если больше не нужен)
warp-cli disconnect
systemctl disable --now warp-svc
apt purge -y cloudflare-warp</pre>

<h2>Важно</h2>
<ul>
<li>Порт ${esc(cfg.listenPort)} должен быть свободен. Если на нём уже работает MTProto/nginx, Xray не запустится.</li>
<li>Клиенты должны использовать AdGuard Home как DoH/DoT DNS, иначе подмена A-записей не сработает.</li>
<li>TTL у AdGuard около часа; после изменений очистите кэш AdGuard и DNS на клиенте.</li>
<li>Если WARP уже используется как системный VPN, не ставьте его повторно — используйте вариант 2 и не переводите WARP в proxy-режим повторно.</li>
<li>Панель не перезаписывает чужой <code>config.json</code> Xray без подтверждения.</li>
</ul>
<p class="muted">Команды выполняются от root. Текущий режим панели: <b>${cfg.mode === 'v1' ? 'вариант 1 (всё через WARP)' : 'вариант 2 (Google direct)'}</b>.</p>
</div></body></html>`);
});

app.post('/api/warp/power', checkAuth, requireAdmin, (req, res) => {
    const enable = !!(req.body && req.body.enable);
    if (TEST_MODE || DEMO_MODE) return res.json({ success: true, enabled: enable, demo: true });
    try {
        if (enable) {
            // VLESS-сервис панели и прозрачный AI-прокси оба слушают 443.
            // Для схемы WARP нужен прозрачный прокси, поэтому VLESS убираем.
            try { sh('sudo', ['systemctl', 'disable', '--now', 'servpanel-xray'], { timeout: 20000 }); } catch (e) { /* ignore */ }
            // Убираем осиротевшие процессы xray от прошлых запусков:
            // иначе они копятся и каждый ест память/CPU.
            try { sh('sudo', ['systemctl', 'stop', 'xray'], { timeout: 20000 }); } catch (e) { /* ignore */ }
            try { sh('sudo', ['bash', '-c', "pkill -f '[x]ray run -config' || true"], { timeout: 10000 }); } catch (e) { /* ignore */ }
            try { sh('sleep', ['1']); } catch (e) { /* ignore */ }
            // Свой DNS у Xray: иначе при AdGuard в роли системного резолвера
            // dnsrewrite заворачивает AI-домены на этот же сервер и Xray
            // соединяется сам с собой.
            const xp = xrayDnsPatch();
            if (xp && xp.changed) {
                try {
                    writeRootFile(XRAY_CONFIG, xp.content, '0640');
                    sh('sudo', ['chown', 'root:xray', XRAY_CONFIG]);
                } catch (e) { /* ignore */ }
            }
            // Старые конфиги держали warp как SOCKS-выход с hostname: WARP
            // резолвил Google сам и TLS не проходил. Переводим на freedom
            // с собственным DNS + dialerProxy.
            const wp = xrayWarpOutboundPatch();
            if (wp && wp.changed) {
                try {
                    writeRootFile(XRAY_CONFIG, wp.content, '0640');
                    sh('sudo', ['chown', 'root:xray', XRAY_CONFIG]);
                } catch (e) { /* ignore */ }
            }
            sh('sudo', ['systemctl', 'enable', '--now', 'xray'], { timeout: 30000 });
            sh('sudo', ['warp-cli', '--accept-tos', 'connect'], { timeout: 30000 });
        } else {
            try { sh('sudo', ['warp-cli', '--accept-tos', 'disconnect'], { timeout: 30000 }); } catch (e) { /* ignore */ }
            sh('sudo', ['systemctl', 'disable', '--now', 'xray'], { timeout: 30000 });
        }
        auditLog(req, enable ? 'WARP/Xray включены' : 'WARP/Xray выключены');
        res.json({ success: true, enabled: enable });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось переключить WARP/Xray: ' + (e.stderr || e.message || 'ошибка') });
    }
});

// Проверка выхода WARP: где нас видит Cloudflare/GeoIP и, главное, где нас
// видит Google. Именно регион Google решает, откроется ли Gemini.
const GEMINI_BLOCKED = ['RU', 'IR', 'KP', 'CN', 'SY', 'BY', 'CU', 'TM'];

function curlViaProxy(proxy, url, extra, timeoutMs) {
    return new Promise(resolve => {
        const args = ['-fsS', '--max-time', String(Math.round((timeoutMs || 25000) / 1000)),
            '-x', proxy, ...(extra || []), url];
        execFile('curl', args, { timeout: timeoutMs || 25000, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
            resolve({ ok: !err, out: String(stdout || ''), err: String(stderr || (err && err.message) || '') });
        });
    });
}

app.post('/api/warp/test', checkAuth, requireAdmin, async (req, res) => {
    const cfg = warpConfig();
    const body = req.body || {};
    const socksPort = isPort(body.socksPort) ? String(Number(body.socksPort)) : cfg.socksPort;
    if (TEST_MODE || DEMO_MODE) {
        return res.json({
            ok: true, demo: true, ip: '203.0.113.10', org: 'Cloudflare, Inc.',
            country: 'NL', city: 'Amsterdam', googleCountry: 'NL', mismatch: false,
            geminiRisk: false, verdict: 'ok', message: 'Google видит регион NL — Gemini доступен (демо).'
        });
    }
    const proxy = `socks5h://127.0.0.1:${socksPort}`;
    const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

    const info = await curlViaProxy(proxy, 'https://ipinfo.io/json', [], 25000);
    if (!info.ok) {
        return res.json({ ok: false, error: 'WARP не ответил через SOCKS ' + socksPort + ': ' + info.err.slice(0, 500) });
    }
    let data = {};
    try { data = JSON.parse(info.out); } catch (e) {
        return res.json({ ok: false, error: 'WARP вернул не JSON', raw: info.out.slice(0, 500) });
    }

    // YouTube отдаёт в HTML регион, который Google считает для нашего IP ("GL").
    const yt = await curlViaProxy(proxy, 'https://www.youtube.com/', [
        '-A', ua, '-H', 'Accept-Language: ru-RU,ru;q=0.9'
    ], 30000);
    const m = yt.ok ? yt.out.match(/"GL":"([A-Z]{2})"/) : null;
    const googleCountry = m ? m[1] : '';
    const country = String(data.country || '').toUpperCase();
    const mismatch = !!(googleCountry && country && googleCountry !== country);
    const geminiRisk = GEMINI_BLOCKED.includes(googleCountry) || GEMINI_BLOCKED.includes(country);

    let verdict = 'ok';
    let message = 'Выход WARP: ' + (country || '?') + (googleCountry ? ', Google считает регион ' + googleCountry : '');
    if (geminiRisk) {
        verdict = 'blocked';
        message = 'Gemini блокируется: Google определяет регион ' + (googleCountry || country) + '. Переподключите WARP или смените выход.';
    } else if (mismatch) {
        verdict = 'warn';
        message = 'GeoIP говорит ' + country + ', а Google — ' + googleCountry + '. Возможны сбои Gemini: ориентируйтесь на регион Google.';
    } else if (googleCountry) {
        message += ' — Gemini должен быть доступен.';
    }

    res.json({
        ok: true,
        ip: data.ip || '',
        org: data.org || '',
        city: data.city || '',
        country,
        googleCountry,
        mismatch,
        geminiRisk,
        verdict,
        message
    });
});

// Записывает правила dnsrewrite в пользовательские правила AdGuard.
// Старый блок панели удаляется по маркерам, остальные правила не затрагиваются.
app.post('/api/warp/adguard', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const base = normalizeAgUrl(body.url);
    if (!base) return res.status(400).json({ error: 'Укажите корректный URL AdGuard API' });

    // Обычный режим: Xray на этом же сервере (127.0.0.1). IP туннеля нужен,
    // только когда AdGuard стоит на другом сервере или Xray слушает awg0.
    const cfg = warpConfig();
    let rewriteIp = String(body.rewriteIp || '').trim();
    if (!rewriteIp || rewriteIp === '0.0.0.0') rewriteIp = String(cfg.listenIp || '127.0.0.1').trim();
    if (rewriteIp === '0.0.0.0') rewriteIp = '127.0.0.1';
    if (!IPV4_RE.test(rewriteIp)) {
        return res.status(400).json({ error: 'Укажите корректный IP для dnsrewrite (обычно 127.0.0.1)' });
    }

    let domains;
    if (Array.isArray(body.domains)) domains = body.domains;
    else if (typeof body.domains === 'string' && body.domains.trim()) {
        domains = body.domains.split(/[\s,;]+/);
    } else {
        domains = warpDomainList();
    }
    domains = [...new Set(domains
        .map(d => String(d).trim().toLowerCase())
        .filter(d => d && !d.startsWith('#') && HOST_RE.test(d)))];
    if (!domains.length) return res.status(400).json({ error: 'Список доменов пуст' });
    if (TEST_MODE || DEMO_MODE) {
        return res.json({
            success: true, demo: true, count: domains.length,
            totalRules: domains.length, rewriteIp, syncedAt: new Date().toISOString()
        });
    }

    const headers = { 'Accept': 'application/json' };
    if (body.user) {
        headers['Authorization'] = 'Basic ' + Buffer.from(String(body.user) + ':' + String(body.pass || '')).toString('base64');
    }

    const BEGIN = '# BEGIN SERVEPANEL WARP';
    const END = '# END SERVEPANEL WARP';
    try {
        // AdGuard Home почти всегда отдаёт HTTPS с самоподписанным сертификатом,
        // поэтому обычный fetch падает с «fetch failed». Ходим через fetchInsecure.
        const cur = await fetchInsecure(base + '/control/filtering/status', { headers }, 10000);
        if (cur.status === 401) {
            throw new Error('AdGuard требует логин и пароль (HTTP 401). Укажите их в разделе «Службы и DNS» → AdGuard.');
        }
        if (cur.status === 404) {
            throw new Error('по адресу ' + base + ' нет API AdGuard (HTTP 404). Проверьте порт и URL.');
        }
        if (!cur.ok) throw new Error('AdGuard HTTP ' + cur.status);
        const data = await cur.json();
        const current = Array.isArray(data.user_rules) ? data.user_rules : [];

        const kept = [];
        const hasBegin = current.some(rule => String(rule).trim() === BEGIN);
        const hasEnd = current.some(rule => String(rule).trim() === END);
        if (hasBegin && hasEnd) {
            let inBlock = false;
            for (const rule of current) {
                const t = String(rule).trim();
                if (t === BEGIN) { inBlock = true; continue; }
                if (t === END) { inBlock = false; continue; }
                if (!inBlock) kept.push(rule);
            }
        } else {
            kept.push(...current);
        }

        const block = [
            BEGIN,
            ...domains.map(d => `||${d}^$dnsrewrite=NOERROR;A;${rewriteIp}`),
            END
        ];
        const next = [...kept, ...block];
        const set = await fetchInsecure(base + '/control/filtering/set_rules', {
            method: 'POST',
            headers: { ...headers, 'Content-Type': 'application/json' },
            body: JSON.stringify({ rules: next })
        }, 10000);
        if (!set.ok) throw new Error('AdGuard set_rules HTTP ' + set.status);

        const syncedAt = new Date().toISOString();
        if (!TEST_MODE) {
            try {
                writeRootFile(WARP_STATE_FILE, JSON.stringify({
                    syncedAt, count: domains.length, rewriteIp, totalRules: next.length
                }, null, 2), '0600');
            } catch (e) { /* статус не критичен */ }
        }
        auditLog(req, `WARP: правила AdGuard обновлены (${domains.length} правил -> ${rewriteIp})`);
        res.json({ success: true, count: domains.length, totalRules: next.length, rewriteIp, syncedAt });
    } catch (e) {
        res.status(502).json({ error: 'Не удалось обновить AdGuard: ' + e.message });
    }
});

// ---------------------------------------------------------------------------
// Клиенты: создание
// ---------------------------------------------------------------------------
function domainInfo() {
    try {
        if (fs.existsSync('/root/awg_domain.txt')) {
            const d = fs.readFileSync('/root/awg_domain.txt', 'utf8').trim();
            if (d && HOST_RE.test(d)) return { domain: d, source: 'awg' };
        }
        const nginx = shTry('cat', ['/etc/nginx/sites-available/awg-admin']);
        const m = nginx.match(/server_name\s+([^;]+);/);
        // server_name может содержать несколько имён («домен www.домен») —
        // берём первое, иначе проверка HOST_RE не проходит из-за пробела.
        const first = m && m[1] ? m[1].trim().split(/\s+/).find(n => n && n !== '_') : '';
        if (first && HOST_RE.test(first)) return { domain: first, source: 'panel' };
    } catch (e) { /* ignore */ }
    return { domain: '', source: '' };
}

function guessDomain() {
    return domainInfo().domain;
}

function replaceEndpointWithDomain(confPath, domain) {
    const d = String(domain || '').trim() || guessDomain();
    if (!d || !HOST_RE.test(d)) return;
    try {
        sh('sudo', ['sed', '-i', '-E', `s/Endpoint = [0-9.]+(:[0-9]+)/Endpoint = ${d}\\1/g`, confPath]);
    } catch (e) { /* ignore */ }
}

// Endpoint для клиентского конфига: явный домен, вход каскада (RU) или домен панели.
// Вход каскада важнее домена панели: на EU клиент должен идти на RU, а не на EU.
// Endpoint, который должен стоять в клиентском конфиге.
// Каскад 2: вход RU. Каскад 1 на RU: собственный публичный IP и порт awg0.
function effectiveClientEndpoint() {
    try {
        // На RU клиент всегда входит на сам RU — и в каскаде 1, и в каскаде 2.
        if (cascadeRole() === 'ru') {
            const c2st = cascade2Read() || {};
            // Порт из состояния каскада 2 берём только если релей реально включён.
            // Иначе там остаётся старый ruPort (например 3977) после удаления.
            let port = (c2st.type === 'relay' && c2st.enabled) ? (Number(c2st.ruPort) || 0) : 0;
            if (!port) {
                try {
                    const t = fs.readFileSync('/etc/amnezia/amneziawg/awg0.conf', 'utf8');
                    port = Number((t.match(/^ListenPort\s*=\s*(\d+)/m) || [])[1]) || 0;
                } catch (e) { /* default */ }
            }
            const ip = cascade2Ip();
            if (ip) return ip + ':' + (port || 3977);
            return '';
        }
        const det = cascade2Detect();
        const hasRu = !!String(shTry('sudo', ['ipset', 'list', 'ru']) || '').trim();
        const relay = det.relay || (det.role === 'eu' && det.ruIp && hasRu);
        if (relay) return cascade2ClientEndpoint();
    } catch (e) { /* ignore */ }
    return '';
}

function patchClientEndpoint(confPath, epType, epDomain) {
    if (epType === 'domain') {
        replaceEndpointWithDomain(confPath, epDomain);
        return;
    }
    const cep = effectiveClientEndpoint();
    if (cep) {
        try { sh('sudo', ['sed', '-i', '-E', 's/^Endpoint = .*/Endpoint = ' + cep + '/', confPath]); } catch (e) { /* ignore */ }
        return;
    }
    if (!epType) replaceEndpointWithDomain(confPath);
}

// Подмена Endpoint в тексте конфига при выдаче (скачивание/ZIP/экспорт).
// Заодно чиним PublicKey сервера: он мог остаться от прежнего awg0.conf
// (например, после переноса каскада 2), и тогда handshake молча не идёт.
function withCascadeEndpoint(text) {
    const cep = effectiveClientEndpoint();
    const src = String(text == null ? '' : text);
    const withEp = cep ? src.replace(/^Endpoint\s*=.*$/m, 'Endpoint = ' + cep) : src;
    return patchClientServerKey(withEp);
}

// Домен для endpoint клиента: из настроек AmneziaWG или из «Домен и SSL».
app.get('/api/clients/domain', checkAuth, (req, res) => {
    try { res.json(domainInfo()); }
    catch (e) { res.json({ domain: '', source: '' }); }
});

app.post('/api/create', checkAuth, (req, res) => {
    const { name, expires, endpointType, domain } = req.body || {};
    if (!name || !NAME_RE.test(name)) return res.status(400).json({ error: 'Недопустимое имя' });
    const epType = endpointType === 'domain' ? 'domain' : endpointType === 'ip' ? 'ip' : '';
    const epDomain = String(domain || '').trim();
    if (epType === 'domain' && !HOST_RE.test(epDomain)) {
        return res.status(400).json({ error: 'Укажите корректный домен для endpoint' });
    }
    if (DEMO_MODE) {
        if (demoClients.some(c => c.name === name)) return res.status(409).json({ error: 'Клиент с таким именем уже есть' });
        const ip = '10.8.1.' + (10 + demoClients.length);
        demoClients.push({ name, ip, status: 'Активен', status_code: 'active', rx: 0, tx: 0, last_handshake: Math.floor(Date.now() / 1000) });
        auditLog(req, `[DEMO] Создан клиент ${name}`);
        return res.attachment(`${serverFileBase()}_${name}.conf`).type('text/plain').send(demoClientConf(name, ip));
    }
    const args = ['add', name];
    if (expires && /^[0-9]+[hdw]$/.test(expires)) args.push(`--expires=${expires}`);
    // manage_amneziawg.sh берёт PublicKey сервера из кэша server_public.key:
    // если он устарел, новый клиент сразу получит нерабочий конфиг.
    try { ensureServerPublicKey({ regen: false }); } catch (e) { /* ignore */ }
    execFile('sudo', ['bash', MANAGE, ...args, '--json'], { maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
        try {
            const response = JSON.parse(String(stdout || ''));
            if (!response.ok) return res.status(500).json({ error: response.error || 'Ошибка создания' });
            const r = (response.results || [])[0];
            if (!r || !r.conf) return res.status(500).json({ error: 'Скрипт не вернул путь к конфигу' });
            patchClientEndpoint(r.conf, epType, epDomain);
            syncClient31Params(name);
            applyStoredClientMtu(name);
            auditLog(req, `Создан клиент ${name}`);
            res.attachment(`${serverFileBase()}_${name}.conf`).type('text/plain')
                .send(withCascadeEndpoint(sh('sudo', ['cat', r.conf])));
        } catch (e) { res.status(500).json({ error: 'Ошибка обработки' }); }
    });
});

app.post('/api/create-bulk', checkAuth, (req, res) => {
    const { prefix, count, expires, endpointType, domain } = req.body || {};
    const n = parseInt(count, 10);
    if (!prefix || !NAME_RE.test(prefix) || !Number.isInteger(n) || n < 1 || n > 100) {
        return res.status(400).json({ error: 'Недопустимые параметры' });
    }
    const epType = endpointType === 'domain' ? 'domain' : endpointType === 'ip' ? 'ip' : '';
    const epDomain = String(domain || '').trim();
    if (epType === 'domain' && !HOST_RE.test(epDomain)) {
        return res.status(400).json({ error: 'Укажите корректный домен для endpoint' });
    }
    const generated = [];
    try { ensureServerPublicKey({ regen: false }); } catch (e) { /* ignore */ }
    for (let i = 1; i <= n; i++) {
        const clientName = `${prefix}-${i}`;
        const args = ['add', clientName];
        if (expires && /^[0-9]+[hdw]$/.test(expires)) args.push(`--expires=${expires}`);
        try {
            const result = sh('sudo', ['bash', MANAGE, ...args, '--json'], { maxBuffer: 16 * 1024 * 1024 });
            const response = JSON.parse(result);
            const r = (response.results || [])[0];
            if (response.ok && r && r.conf) {
                patchClientEndpoint(r.conf, epType, epDomain);
                syncClient31Params(clientName);
                applyStoredClientMtu(clientName);
                generated.push({ name: clientName, content: withCascadeEndpoint(sh('sudo', ['cat', r.conf])) });
            }
        } catch (e) { /* пропускаем неудачные */ }
    }
    auditLog(req, `Массовое создание клиентов: ${prefix}-1..${n}`);
    res.json({ success: true, configs: generated });
});

// ---------------------------------------------------------------------------
// Клиенты: список (list + stats), ключ vpn://, переименование, удаление
// ---------------------------------------------------------------------------
app.get('/api/clients', checkAuth, async (req, res) => {
    if (DEMO_MODE) {
        return res.json(demoClients.map(c => ({
            name: c.name, ip: c.ip, client_ipv6: '', status: c.status, status_code: c.status_code,
            expires_at: null, rx: c.rx, tx: c.tx, last_handshake: c.last_handshake, has_vpnuri: true
        })));
    }
    try {
        const [list, stats] = await Promise.all([manageListAsync(), manageStatsAsync()]);
        const byName = {};
        stats.forEach(s => { byName[s.name] = s; });
        const merged = list.map(l => {
            const s = byName[l.name] || {};
            return {
                name: l.name,
                ip: l.ip || s.ip || '',
                client_ipv6: l.client_ipv6 || '',
                status: l.status || s.status || '',
                status_code: l.status_code || s.status_code || 'inactive',
                expires_at: l.expires_at !== undefined ? l.expires_at : null,
                rx: s.rx || 0,
                tx: s.tx || 0,
                last_handshake: s.last_handshake || 0,
                has_vpnuri: fs.existsSync(path.join(AWG_DIR, l.name + '.vpnuri'))
            };
        });
        const limits = readClientLimits();
        const isolation = readClientIsolation();
        const ruBlockMap = readClientRuBlock();
        const withLimits = merged.map(c => {
            const l = limits[c.ip] || {};
            const quota = Number(l.quota) || 0;
            const iso = isolation[c.ip];
            const isoMode = iso === true ? 'isolated' : iso === false ? 'open' : iso && typeof iso === 'object' && iso.mode === 'open-plus' ? 'open-plus' : 'default';
            const isoPeers = iso && typeof iso === 'object' && Array.isArray(iso.peers) ? iso.peers.filter(p => IPV4_RE.test(String(p))) : [];
            return {
                ...c,
                rate_limit_mbps: Number(l.rate) || 0,
                quota_bytes: quota,
                quota_used_bytes: quota ? Math.max(0, totalClientBytes(c) - (Number(l.baseline) || 0)) : 0,
                quota_blocked: !!l.blocked,
                isolation_mode: isoMode,
                isolation_peers: isoPeers,
                block_ru: ruBlockMap[c.ip] === true
            };
        });
        res.json(applyTrafficBaselineToClients(applyClientDisabled(attachClientSpeeds(attachClientSplit(withLimits)))));
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения клиентов' }); }
});

app.get('/api/clients/:name/key', checkAuth, async (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).json({ error: 'Invalid name' });
    if (DEMO_MODE) {
        const c = demoClients.find(x => x.name === name);
        const uri = buildVpnUriFromConf(name, demoClientConf(name, c ? c.ip : '10.8.1.99'));
        let qr = '';
        try { qr = await qrDataUrl(uri); } catch (e) { qr = ''; }
        return res.json({ name, uri, qr });
    }
    const uriPath = path.join(AWG_DIR, name + '.vpnuri');
    const pngPath = path.join(AWG_DIR, name + '.vpnuri.png');
    try {
        let uri = '';
        let conf = '';
        const confPath = path.join(AWG_DIR, name + '.conf');
        try { ensureServerPublicKey(); } catch (e) { /* ignore */ }
        try { syncClient31Params(name); } catch (e) { /* ignore */ }
        try { if (fs.existsSync(confPath)) conf = sh('sudo', ['cat', confPath]); } catch (e) { conf = ''; }
        conf = patchClientServerKey(conf);
        if (conf) {
            // Endpoint уже записан в конфиг при создании клиента (IP или домен).
            // Не переписываем его здесь, иначе выбор «Endpoint: IP» теряется.
            uri = buildVpnUriFromConf(name, conf);
        }
        if (!uri && fs.existsSync(uriPath)) uri = sh('sudo', ['cat', uriPath]).trim();
        if (!uri) return res.status(404).json({ error: 'Не удалось получить ключ (нет .conf/.vpnuri)' });
        const qr = await qrDataUrl(uri);
        auditLog(req, `Просмотр ключа клиента ${name}`);
        res.json({ name, uri, qr, conf });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения ключа' }); }
});

function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Один файл на клиента: инструкция + QR + vpn:// + .conf.
// Открывается локально (в т.ч. на телефоне) без доступа к панели.
app.get('/api/clients/:name/export', checkAuth, requireAdmin, async (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).json({ error: 'Неверное имя' });
    const confPath = path.join(AWG_DIR, name + '.conf');
    const uriPath = path.join(AWG_DIR, name + '.vpnuri');
    const pngPath = path.join(AWG_DIR, name + '.vpnuri.png');
    try {
        let conf = '';
        try { if (fs.existsSync(confPath)) conf = sh('sudo', ['cat', confPath]); } catch (e) { conf = ''; }
        if (!conf) return res.status(404).json({ error: 'Конфиг клиента не найден' });
    // Каскад 2: клиент должен подключаться к российскому входу.
    // Конфиг клиента всегда отдаём с endpoint входа каскада (RU), если он есть.
    const cep = effectiveClientEndpoint();
    if (cep) conf = conf.replace(/^Endpoint\s*=.*$/m, 'Endpoint = ' + cep);
    // PublicKey сервера — из фактического awg0.conf (кэш мог устареть).
    conf = patchClientServerKey(conf);

        let uri = '';
        // Сначала собираем ключ из актуального .conf: в нём Endpoint выбран
        // при создании (IP или домен). Старый .vpnuri мог сохранить домен.
        try { uri = buildVpnUriFromConf(name, conf); } catch (e) { uri = ''; }
        if (!uri) {
            try { if (fs.existsSync(uriPath)) uri = sh('sudo', ['cat', uriPath]).trim(); } catch (e) { uri = ''; }
        }

        let qr = '';
        try {
            if (fs.existsSync(pngPath)) qr = 'data:image/png;base64,' + sh('sudo', ['base64', '-w', '0', pngPath]).trim();
        } catch (e) { /* ignore */ }
        if (!qr) qr = await qrDataUrl(uri);

        if (String(req.query.format || '') === 'txt') {
            res.setHeader('Content-Disposition', `attachment; filename="${serverFileBase()}_${name}.txt"`);
            return res.type('text/plain').send(
                `Клиент: ${name}\n\nСсылка для AmneziaVPN:\n${uri}\n\nКонфигурация:\n${conf}\n`
            );
        }

        const safeName = escapeHtml(name);
        const safeUri = escapeHtml(uri);
        const safeConf = escapeHtml(conf);
        const html = `<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Подключение ${safeName}</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:20px;}
 .card{max-width:640px;margin:0 auto;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:22px;}
 h1{font-size:20px;margin:0 0 6px;color:#fff;} .muted{color:#8b949e;font-size:13px;}
 img{background:#fff;padding:10px;border-radius:10px;display:block;margin:16px auto;width:240px;height:240px;}
 textarea{width:100%;box-sizing:border-box;font-family:monospace;font-size:11px;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:10px;resize:vertical;}
 button{background:#2f81f7;color:#fff;border:0;border-radius:8px;padding:10px 16px;font-weight:600;cursor:pointer;margin:6px 6px 0 0;}
 pre{white-space:pre-wrap;word-break:break-all;background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px;font-size:11px;}
 .warn{background:rgba(255,127,80,.08);border:1px solid #ff7b72;border-radius:8px;padding:10px;font-size:12px;color:#ffb3ad;margin-top:14px;}
</style></head><body><div class="card">
<h1>Подключение: ${safeName}</h1>
<p class="muted">Файл содержит всё, что нужно для настройки. Ключи действительны, пока клиент не удалён на сервере.</p>
${qr ? `<img src="${qr}" alt="QR-код подключения">` : '<p class="muted">QR-код недоступен — используйте ссылку ниже.</p>'}
<p class="muted"><b>Способ 1.</b> AmneziaVPN → «+» → «Импорт из ссылки» (или сканируйте QR).</p>
<textarea id="uri" readonly rows="4">${safeUri}</textarea>
<button onclick="navigator.clipboard.writeText(document.getElementById('uri').value)">Скопировать vpn://</button>
<button onclick="navigator.clipboard.writeText(document.getElementById('conf').value)">Скопировать .conf</button>
<p class="muted" style="margin-top:18px;"><b>Способ 2.</b> Импорт файла конфигурации:</p>
<textarea id="conf" readonly rows="10">${safeConf}</textarea>
<div class="warn">Не передавайте этот файл посторонним: он даёт доступ к вашему VPN. При утечке удалите клиента в панели и создайте нового.</div>
</div></body></html>`;
        res.setHeader('Content-Disposition', `attachment; filename="${serverFileBase()}_${name}.html"`);
        res.type('text/html').send(html);
        auditLog(req, `Экспорт клиента ${name} в один файл`);
    } catch (e) {
        res.status(500).json({ error: 'Ошибка экспорта клиента' });
    }
});

function runRename(oldName, newName) {
    const out = sh('sudo', ['bash', RENAME_SCRIPT, oldName, newName], { timeout: 60000, maxBuffer: 8 * 1024 * 1024 });
    return JSON.parse(out.trim().split('\n').pop() || '{}');
}

app.post('/api/clients/:name/rename', checkAuth, (req, res) => {
    const oldName = String(req.params.name);
    const newName = String((req.body && req.body.newName) || '').trim();
    if (!NAME_RE.test(oldName) || !NAME_RE.test(newName)) return res.status(400).json({ error: 'Недопустимое имя (A-Z, a-z, 0-9, _-, до 63 символов)' });
    if (oldName === newName) return res.json({ success: true });
    try {
        writeRootFile(RENAME_SCRIPT, RENAME_BASH, '0755');
    } catch (e) {
        return res.status(500).json({ error: 'Не удалось подготовить скрипт переименования' });
    }
    try {
        const r = runRename(oldName, newName);
        if (!r.ok) {
            const map = {
                name_exists: 'Клиент с таким именем уже существует',
                file_exists: 'Файл с таким именем уже существует',
                not_found: 'Клиент не найден'
            };
            return res.status(409).json({ error: map[r.error] || ('Не удалось переименовать: ' + r.error) });
        }
        if (historyData[oldName]) { historyData[newName] = historyData[oldName]; delete historyData[oldName]; }
        if (lastHistoryStats[oldName]) { lastHistoryStats[newName] = lastHistoryStats[oldName]; delete lastHistoryStats[oldName]; }
        try {
            const store = readClientMtuStore();
            if (store.clients[oldName] !== undefined) {
                store.clients[newName] = store.clients[oldName];
                delete store.clients[oldName];
                writeClientMtuStore(store);
            }
        } catch (e) { /* ignore */ }
        try { applyStoredClientMtu(newName); } catch (e) { /* ignore */ }
        // Выключенный клиент отсутствует в awg0.conf — переносим его профиль
        // в файле состояния на новое имя.
        try {
            const dis = readClientDisabled();
            if (dis[oldName]) {
                const rec = dis[oldName];
                rec.block = String(rec.block || '').replace(/^(\s*#_Name\s*=\s*)\S+/m, '$1' + newName);
                dis[newName] = rec;
                delete dis[oldName];
                writeClientDisabled(dis);
            }
        } catch (e) { /* ignore */ }
        invalidateClientState();
        auditLog(req, `Клиент ${oldName} переименован в ${newName}`);
        res.json({ success: true, name: newName });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка переименования: ' + (e.stdout || e.message) });
    }
});

app.post('/api/clients/:name/disabled', checkAuth, requireAdmin, (req, res) => {
    try {
        const disabled = !!(req.body && req.body.disabled);
        const r = setClientDisabled(req.params.name, disabled);
        auditLog(req, `Клиент ${r.name}: ${disabled ? 'выключен' : 'включён'}`);
        res.json({ success: true, ...r, clients: applyClientDisabled([]) });
    } catch (e) {
        res.status(400).json({ error: e.message || 'Не удалось изменить состояние клиента' });
    }
});

app.post('/api/clients/rename-bulk', checkAuth, (req, res) => {
    const search = String((req.body && req.body.search) || '');
    const replace = String((req.body && req.body.replace) || '');
    if (!search || search.length > 63) return res.status(400).json({ error: 'Укажите что искать в именах' });
    if (replace.length > 32 || /[^A-Za-z0-9_-]/.test(replace)) return res.status(400).json({ error: 'Недопустимые символы в замене' });
    try {
        writeRootFile(RENAME_SCRIPT, RENAME_BASH, '0755');
    } catch (e) { return res.status(500).json({ error: 'Не удалось подготовить скрипт' }); }

    let names = [];
    try {
        names = JSON.parse(sh('sudo', ['bash', MANAGE, 'list', '--json'], { maxBuffer: 16 * 1024 * 1024 })).map(c => c.name);
    } catch (e) { return res.status(500).json({ error: 'Не удалось получить список клиентов' }); }

    const renamed = [], skipped = [];
    for (const oldName of names) {
        if (!oldName.toLowerCase().includes(search.toLowerCase())) continue;
        let newName = oldName.split(new RegExp(search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')).join(replace);
        newName = newName.replace(/^[-_]+|[-_]+$/g, '');
        if (!NAME_RE.test(newName)) { skipped.push({ name: oldName, reason: 'итоговое имя некорректно' }); continue; }
        if (newName === oldName) { skipped.push({ name: oldName, reason: 'имя не изменилось' }); continue; }
        try {
            const r = runRename(oldName, newName);
            if (r.ok) { renamed.push({ from: oldName, to: newName }); }
            else skipped.push({ name: oldName, reason: r.error });
        } catch (e) { skipped.push({ name: oldName, reason: 'ошибка' }); }
    }
    auditLog(req, `Массовое переименование «${search}» -> «${replace}»: ${renamed.length} шт.`);
    res.json({ success: true, renamed, skipped });
});

app.get('/api/download/:name', checkAuth, (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).send('Invalid name');
    if (DEMO_MODE) {
        const c = demoClients.find(x => x.name === name);
        if (!c) return res.status(404).send('Конфиг не найден');
        return res.attachment(`${serverFileBase()}_${name}.conf`).type('text/plain').send(demoClientConf(name, c.ip));
    }
    const filePath = path.join(AWG_DIR, `${name}.conf`);
    if (fs.existsSync(filePath)) {
        try { syncClient31Params(name); } catch (e) { /* ignore */ }
        // Отдаём конфиг с endpoint входа каскада (RU), если релей настроен.
        const content = withCascadeEndpoint(fs.readFileSync(filePath, 'utf8'));
        res.attachment(`${serverFileBase()}_${name}.conf`).type('text/plain').send(content);
    } else res.status(404).send('Конфиг не найден');
});

// ---------------------------------------------------------------------------
// ZIP без внешних зависимостей (store): несколько .conf одним архивом.
// ---------------------------------------------------------------------------
const ZIP_CRC_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        table[n] = c >>> 0;
    }
    return table;
})();

function zipCrc32(buf) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < buf.length; i++) c = ZIP_CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
}

function buildZipStore(entries) {
    const now = new Date();
    const dosTime = ((now.getHours() & 31) << 11) | ((now.getMinutes() & 63) << 5) | ((Math.floor(now.getSeconds() / 2)) & 31);
    const dosDate = (((now.getFullYear() - 1980) & 127) << 9) | (((now.getMonth() + 1) & 15) << 5) | (now.getDate() & 31);
    const localParts = [];
    const centralParts = [];
    let offset = 0;
    for (const entry of entries) {
        const name = Buffer.from(String(entry.name), 'utf8');
        const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
        const crc = zipCrc32(data);
        const local = Buffer.alloc(30);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4);
        local.writeUInt16LE(0x0800, 6); // UTF-8 имена
        local.writeUInt16LE(0, 8);      // без сжатия
        local.writeUInt16LE(dosTime, 10);
        local.writeUInt16LE(dosDate, 12);
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(data.length, 18);
        local.writeUInt32LE(data.length, 22);
        local.writeUInt16LE(name.length, 26);
        local.writeUInt16LE(0, 28);
        localParts.push(local, name, data);

        const central = Buffer.alloc(46);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE(20, 4);
        central.writeUInt16LE(20, 6);
        central.writeUInt16LE(0x0800, 8);
        central.writeUInt16LE(0, 10);
        central.writeUInt16LE(dosTime, 12);
        central.writeUInt16LE(dosDate, 14);
        central.writeUInt32LE(crc, 16);
        central.writeUInt32LE(data.length, 20);
        central.writeUInt32LE(data.length, 24);
        central.writeUInt16LE(name.length, 28);
        central.writeUInt16LE(0, 30);
        central.writeUInt16LE(0, 32);
        central.writeUInt16LE(0, 34);
        central.writeUInt16LE(0, 36);
        central.writeUInt32LE(0, 38);
        central.writeUInt32LE(offset, 42);
        centralParts.push(central, name);
        offset += local.length + name.length + data.length;
    }
    const centralBuf = Buffer.concat(centralParts);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(0, 4);
    end.writeUInt16LE(0, 6);
    end.writeUInt16LE(entries.length, 8);
    end.writeUInt16LE(entries.length, 10);
    end.writeUInt32LE(centralBuf.length, 12);
    end.writeUInt32LE(offset, 16);
    end.writeUInt16LE(0, 20);
    return Buffer.concat([...localParts, centralBuf, end]);
}

// Скачать несколько готовых клиентских конфигов одним ZIP.
app.post('/api/download-bulk', checkAuth, (req, res) => {
    const names = Array.isArray(req.body && req.body.names) ? req.body.names : [];
    if (!names.length || names.length > 200) {
        return res.status(400).json({ error: 'Передайте от 1 до 200 имён клиентов' });
    }
    const base = serverFileBase();
    const entries = [];
    try { ensureServerPublicKey(); } catch (e) { /* ignore */ }
    for (const raw of names) {
        const name = String(raw || '');
        if (!NAME_RE.test(name)) continue;
        const filePath = path.join(AWG_DIR, name + '.conf');
        if (!fs.existsSync(filePath)) continue;
        try { syncClient31Params(name); } catch (e) { /* ignore */ }
        try {
            entries.push({ name: `${base}_${name}.conf`, data: Buffer.from(withCascadeEndpoint(fs.readFileSync(filePath, 'utf8')), 'utf8') });
        } catch (e) { /* пропускаем недоступный файл */ }
    }
    if (!entries.length) return res.status(404).json({ error: 'Конфиги не найдены' });
    const stamp = new Date().toISOString().slice(0, 10);
    res.attachment(`${base}_configs_${stamp}.zip`).type('application/zip').send(buildZipStore(entries));
});

app.delete('/api/delete/:name', checkAuth, (req, res) => {
    const name = String(req.params.name);
    if (!NAME_RE.test(name)) return res.status(400).send('Invalid name');
    try {
        const c = findClientByName(name);
        if (c && c.ip) {
            const limits = readClientLimits();
            if (limits[c.ip]) {
                setQuotaBlock(c.ip, false);
                delete limits[c.ip];
                writeClientLimits(limits);
            }
            const isolation = readClientIsolation();
            if (Object.prototype.hasOwnProperty.call(isolation, c.ip)) {
                delete isolation[c.ip];
                writeClientIsolation(isolation);
                syncClientIsolation();
            }
        }
    } catch (e) { /* ignore */ }
    execFile('sudo', ['bash', MANAGE, 'remove', name, '--yes', '--json'], { maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
        try {
            const response = JSON.parse(String(stdout || ''));
            if (!response.ok) return res.status(500).json({ error: response.error || 'Ошибка удаления' });
            delete historyData[name]; delete lastHistoryStats[name];
            auditLog(req, 'Удален клиент ' + name);
            res.json({ success: true });
        } catch (e) {
            // Скрипт мог вернуть не-JSON (старая версия) — считаем успехом, если нет ошибки
            if (error) return res.status(500).json({ error: 'Ошибка при удалении' });
            delete historyData[name]; delete lastHistoryStats[name];
            res.json({ success: true });
        }
    });
});

function readClientDisabled() {
    try {
        const j = JSON.parse(fs.readFileSync(CLIENT_DISABLED_FILE, 'utf8').replace(/^\uFEFF/, ''));
        return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
    } catch (e) { return {}; }
}

function writeClientDisabled(value) {
    try { writeJson(CLIENT_DISABLED_FILE, value || {}, 0o600); } catch (e) { /* ignore */ }
}

// Помечает выключенных клиентов в списках и обнуляет их счётчики: пира на
// интерфейсе нет, handshake и трафик показывать нечего.
function applyClientDisabled(list) {
    const disabled = readClientDisabled();
    const items = Array.isArray(list) ? list.map(c => ({ ...c })) : [];
    const names = new Set(items.map(c => String(c && c.name || '')));
    for (const [name, rec] of Object.entries(disabled)) {
        const item = items.find(c => c && c.name === name);
        if (item) {
            item.disabled = true;
            item.status = 'Выключен';
            item.status_code = 'disabled';
            item.rx = 0;
            item.tx = 0;
            item.last_handshake = 0;
            item.rx_speed = 0;
            item.tx_speed = 0;
            item.total_speed = 0;
        } else if (!names.has(name)) {
            items.push({
                name,
                ip: String((rec && rec.ip) || ''),
                client_ipv6: '',
                status: 'Выключен',
                status_code: 'disabled',
                disabled: true,
                rx: 0,
                tx: 0,
                last_handshake: 0,
                rx_speed: 0,
                tx_speed: 0,
                total_speed: 0,
                has_vpnuri: fs.existsSync(path.join(AWG_DIR, name + '.vpnuri'))
            });
            names.add(name);
        }
    }
    return items;
}

// Выключение/включение клиента: пир убирается из awg0.conf (профиль клиента
// сохраняется в .client_disabled.json) либо возвращается обратно. Интерфейс
// перечитывает конфигурацию через syncconf, остальные клиенты не рвутся.
function setClientDisabled(name, disabled) {
    const safe = String(name || '');
    if (!/^[A-Za-z0-9_-]{1,63}$/.test(safe)) throw new Error('Некорректное имя клиента');
    if (/^ru_host/i.test(safe)) throw new Error('Транспортный клиент каскада выключать нельзя');
    const confPath = path.join(AWG_CONF_DIR, 'awg0.conf');
    const text = readTextSafe(confPath);
    if (!text) throw new Error('awg0.conf не найден');
    const parts = text.split(/(?=^\[Peer\]\s*$)/m);
    const meta = readClientDisabled();
    const idx = parts.findIndex(part => {
        if (!/^\[Peer\]\s*$/m.test(part)) return false;
        const nm = (part.match(/^\s*#_Name\s*=\s*(\S+)\s*$/m) || [])[1];
        return nm === safe;
    });
    let ip = '';
    if (disabled) {
        if (idx < 0) {
            if (meta[safe]) return { name: safe, disabled: true, changed: false, ip: String(meta[safe].ip || '') };
            throw new Error('Клиент не найден на интерфейсе awg0');
        }
        const block = parts[idx].trimEnd();
        ip = (block.match(/^\s*AllowedIPs\s*=\s*([0-9.]+)/m) || [])[1] || '';
        meta[safe] = { block, ip, at: Date.now() };
        parts.splice(idx, 1);
    } else {
        const rec = meta[safe];
        if (!rec) return { name: safe, disabled: false, changed: false, ip: '' };
        const block = String(rec.block || '');
        if (!/^\[Peer\]/m.test(block)) throw new Error('Сохранённый профиль клиента повреждён');
        ip = String(rec.ip || '');
        // Пока клиент был выключен, его адрес мог занять новый клиент.
        // Включать с тем же IP нельзя — получится конфликт в awg0.conf.
        if (ip) {
            const clash = parts.some(part => /^\[Peer\]\s*$/m.test(part)
                && new RegExp('^\\s*AllowedIPs\\s*=\\s*' + ip.replace(/\./g, '\\.') + '/', 'm').test(part));
            if (clash) {
                throw new Error('Адрес ' + ip + ' уже занят другим клиентом. Пересоздайте профиль или освободите адрес.');
            }
        }
        parts.push('\n' + block + '\n');
        delete meta[safe];
    }
    const next = parts.join('').replace(/\n{3,}/g, '\n\n');
    writeRootFile(confPath, next, '0600');
    writeClientDisabled(meta);
    try {
        sh('sudo', ['bash', '-c',
            'awg-quick strip awg0 > /tmp/awg0.clientstate && awg syncconf awg0 /tmp/awg0.clientstate; rm -f /tmp/awg0.clientstate']);
    } catch (e) { /* конфиг сохранён, применится при рестарте */ }
    invalidateClientState();
    return { name: safe, disabled: !!disabled, changed: true, ip };
}

function readClientLimits() {
    try {
        const j = JSON.parse(fs.readFileSync(CLIENT_LIMITS_FILE, 'utf8').replace(/^\uFEFF/, ''));
        return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
    } catch (e) { return {}; }
}

function writeClientLimits(limits) {
    try { writeJson(CLIENT_LIMITS_FILE, limits || {}, 0o600); } catch (e) { /* ignore */ }
}

// Точечная изоляция клиентов AWG. В файле хранится IP -> true/false:
// true  — клиент изолирован от других клиентов;
// false — клиенту разрешено общаться с другими клиентами (даже если
//         глобальная изоляция включена при установке);
// нет записи — поведение по умолчанию (как настроено на сервере).
const ISOLATION_CHAIN = 'SERVPANEL_ISOLATION';
const ISOLATION_COMMENT = 'servpanel-isol';
let isolationSyncing = false;
let isolationLastError = '';

// Блокировка российских адресов для отдельных клиентов: в файле IP -> true.
// Такой клиент не получает RU-трафик ни напрямую с входа, ни через выход —
// пакеты к адресам из ipset `ru` просто отбрасываются в mangle PREROUTING.
const CLIENT_RUBLOCK_FILE = path.join(DATA_DIR, '.client_rublock.json');

function readClientRuBlock() {
    try {
        const j = JSON.parse(fs.readFileSync(CLIENT_RUBLOCK_FILE, 'utf8').replace(/^\uFEFF/, ''));
        return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
    } catch (e) { return {}; }
}

function writeClientRuBlock(map) {
    try { writeJson(CLIENT_RUBLOCK_FILE, map || {}, 0o600); } catch (e) { /* ignore */ }
}

function clientRuBlockIps() {
    return Object.entries(readClientRuBlock())
        .filter(([ip, v]) => v === true && IPV4_RE.test(String(ip)))
        .map(([ip]) => ip);
}

// Пересобрать правила маршрутизации после смены блокировки RU.
async function reapplyRoutingForRuBlock() {
    try {
        if (cascadeBalanceEnabled()) {
            await cascadeBalanceReapply({ keepExisting: true });
            return true;
        }
        const plan = await cascadeEndpointPlanAsync();
        if (!plan) return false;
        const script = buildRoutingScript(cascadeScriptIfaces(), cascadeScriptExtraNets(), plan);
        writeRootFile(ROUTING_SCRIPT, script, '0755');
        const run = await runScriptAsync('sudo', [ROUTING_SCRIPT], { timeout: 180000 });
        return run.ok;
    } catch (e) { return false; }
}

function readClientIsolation() {
    try {
        const j = JSON.parse(fs.readFileSync(CLIENT_ISOLATION_FILE, 'utf8').replace(/^\uFEFF/, ''));
        return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
    } catch (e) { return {}; }
}

function writeClientIsolation(map) {
    try { writeJson(CLIENT_ISOLATION_FILE, map || {}, 0o600); } catch (e) { /* ignore */ }
}

function clientIsolationIface() {
    try {
        const ifaces = existingIfaces();
        return ifaces.find(i => i === 'awg0') || ifaces.find(i => i === 'amn0') || '';
    } catch (e) { return ''; }
}

function clientIsolationMode(ip) {
    const map = readClientIsolation();
    const value = map[ip];
    if (value === true) return 'isolated';
    if (value === false) return 'open';
    if (value && typeof value === 'object' && value.mode === 'open-plus' && Array.isArray(value.peers)) return 'open-plus';
    return 'default';
}

function clientIsolationPeers(ip) {
    const value = readClientIsolation()[ip];
    if (!value || typeof value !== 'object' || !Array.isArray(value.peers)) return [];
    return value.peers.filter(p => IPV4_RE.test(String(p)));
}

// Перестраивает цепочку SERVPANEL_ISOLATION и вставляет её перед глобальным
// правилом изоляции (или перед общим ACCEPT для awg0). Так точечные
// исключения не обходят квоты и GeoIP: те правила остаются выше.
function syncClientIsolation() {
    if (DEMO_MODE || TEST_MODE || isolationSyncing) return;
    isolationSyncing = true;
    try {
        const iface = clientIsolationIface();
        if (!iface) {
            isolationLastError = 'Интерфейс AWG не найден';
            return;
        }
        const map = readClientIsolation();
        const isolated = [];
        const open = [];
        const openPlus = [];
        for (const [ip, value] of Object.entries(map)) {
            if (!IPV4_RE.test(String(ip))) continue;
            if (value === true) isolated.push(ip);
            else if (value === false) open.push(ip);
            else if (value && typeof value === 'object' && value.mode === 'open-plus' && Array.isArray(value.peers)) {
                const peers = value.peers.filter(p => IPV4_RE.test(String(p)) && String(p) !== String(ip));
                openPlus.push({ ip, peers });
            }
        }

        // Ищем глобальное правило изоляции и общий ACCEPT для интерфейса.
        const rules = String(rootShTry('iptables', ['-w', '-S', 'FORWARD']) || '')
            .split('\n')
            .map(s => s.trim())
            .filter(s => s.startsWith('-A FORWARD '));
        let globalDropLine = 0;
        let generalAcceptLine = 0;
        for (let i = 0; i < rules.length; i++) {
            const s = rules[i];
            if (!globalDropLine && s.includes('-i ' + iface) && s.includes('-o ' + iface) && /-j DROP\s*$/.test(s)) {
                globalDropLine = i + 1;
            }
            if (!generalAcceptLine && s.includes('-i ' + iface) && /-j (ACCEPT|RETURN)\s*$/.test(s) && !s.includes('-o ')) {
                generalAcceptLine = i + 1;
            }
        }

        if (!iptRun(['-w', '-n', '-L', ISOLATION_CHAIN])) {
            iptRun(['-w', '-N', ISOLATION_CHAIN]);
        }
        // Убираем старый jump, чтобы переставить его по актуальному месту.
        for (let i = 0; i < 10; i++) {
            if (!iptRun(['-w', '-D', 'FORWARD', '-j', ISOLATION_CHAIN])) break;
        }
        if (!iptRun(['-w', '-F', ISOLATION_CHAIN])) {
            isolationLastError = 'Нет доступа к iptables';
            return;
        }

        let ok = true;
        for (const ip of isolated) {
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-s', ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'DROP']) && ok;
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-d', ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'DROP']) && ok;
        }
        // «Открытый+»: сначала закрываем клиента от всех, затем точечно
        // разрешаем только выбранные пары. Полностью изолированные клиенты
        // остаются закрытыми — их DROP стоит выше.
        for (const item of openPlus) {
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-s', item.ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'DROP']) && ok;
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-d', item.ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'DROP']) && ok;
        }
        for (const item of openPlus) {
            for (const peer of item.peers) {
                ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-s', item.ip, '-d', peer, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'ACCEPT']) && ok;
                ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-s', peer, '-d', item.ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'ACCEPT']) && ok;
            }
        }
        for (const ip of open) {
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-s', ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'ACCEPT']) && ok;
            ok = iptRun(['-w', '-A', ISOLATION_CHAIN, '-i', iface, '-o', iface, '-d', ip, '-m', 'comment', '--comment', ISOLATION_COMMENT, '-j', 'ACCEPT']) && ok;
        }

        // Ставим jump перед глобальной изоляцией (или перед общим ACCEPT awg0).
        // Правила квот и GeoIP остаются выше и не обходятся.
        let line = globalDropLine || generalAcceptLine;
        if (!line && (isolated.length || openPlus.length)) line = 1;
        if (line) ok = iptRun(['-w', '-I', 'FORWARD', String(line), '-j', ISOLATION_CHAIN]) && ok;
        isolationLastError = ok ? '' : 'Не удалось применить правила iptables';
    } catch (e) {
        isolationLastError = e.message || 'Ошибка iptables';
    } finally {
        isolationSyncing = false;
    }
}

function totalClientBytes(c) {
    return (Number(c && c.rx) || 0) + (Number(c && c.tx) || 0);
}

// Текущая скорость клиента по дельтам счётчиков между запросами.
// Один общий кэш для /api/stats и /api/clients, чтобы частые запросы
// не сбрасывали окно измерения.
const clientSpeedState = new Map();
function attachClientSpeeds(clients) {
    const list = Array.isArray(clients) ? clients : [];
    const now = Date.now();
    return list.map(c => {
        const name = String(c.name || '');
        const rx = Number(c.rx) || 0;
        const tx = Number(c.tx) || 0;
        const prev = clientSpeedState.get(name);
        let rxSpeed = 0;
        let txSpeed = 0;
        if (prev && now - prev.at >= 1000 && rx >= prev.rx && tx >= prev.tx) {
            const dt = (now - prev.at) / 1000;
            rxSpeed = (rx - prev.rx) / dt;
            txSpeed = (tx - prev.tx) / dt;
            clientSpeedState.set(name, { rx, tx, at: now, rx_speed: rxSpeed, tx_speed: txSpeed });
        } else if (prev) {
            rxSpeed = Number(prev.rx_speed) || 0;
            txSpeed = Number(prev.tx_speed) || 0;
            if (rx < prev.rx || tx < prev.tx) {
                clientSpeedState.set(name, { rx, tx, at: now, rx_speed: 0, tx_speed: 0 });
                rxSpeed = 0;
                txSpeed = 0;
            }
        } else {
            clientSpeedState.set(name, { rx, tx, at: now, rx_speed: 0, tx_speed: 0 });
        }
        return {
            ...c,
            rx_speed: Math.round(rxSpeed),
            tx_speed: Math.round(txSpeed),
            total_speed: Math.round(rxSpeed + txSpeed)
        };
    });
}

function parseManageList(text) {
    try {
        const j = JSON.parse(String(text || ''));
        return Array.isArray(j) ? j : [];
    } catch (e) { return []; }
}

function parseManageStats(text) {
    const s = String(text || '');
    const i = s.indexOf('[');
    if (i === -1) return [];
    try {
        const j = JSON.parse(s.substring(i));
        return Array.isArray(j) ? j : [];
    } catch (e) { return []; }
}

const MANAGE_CACHE_MS = 4000;
const manageCacheState = { list: null, listAt: 0, stats: null, statsAt: 0 };

function invalidateManageCache() {
    manageCacheState.listAt = 0;
    manageCacheState.statsAt = 0;
}

// После изменения состава клиентов снимок и кэш `manage` не должны
// показывать старое состояние: иначе включённый клиент «не появляется».
function invalidateClientState() {
    invalidateManageCache();
    lastClientsSnapshot = [];
}

function manageListSync(force) {
    if (!force && manageCacheState.list && Date.now() - manageCacheState.listAt < MANAGE_CACHE_MS) {
        return manageCacheState.list;
    }
    let list = [];
    try {
        list = parseManageList(sh('sudo', ['bash', MANAGE, 'list', '--json'], { maxBuffer: 16 * 1024 * 1024 }));
    } catch (e) { list = []; }
    manageCacheState.list = list;
    manageCacheState.listAt = Date.now();
    return list;
}

function manageStatsSync(force) {
    if (!force && manageCacheState.stats && Date.now() - manageCacheState.statsAt < MANAGE_CACHE_MS) {
        return manageCacheState.stats;
    }
    let stats = [];
    try {
        stats = parseManageStats(sh('sudo', ['bash', MANAGE, 'stats', '--json'], { maxBuffer: 16 * 1024 * 1024 }));
    } catch (e) { stats = []; }
    manageCacheState.stats = stats;
    manageCacheState.statsAt = Date.now();
    return stats;
}

function manageExecAsync(args) {
    return new Promise(resolve => {
        execFile('sudo', ['bash', MANAGE, ...args], {
            encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 60000
        }, (error, stdout) => resolve(String(stdout || '')));
    });
}

async function manageListAsync(force) {
    if (!force && manageCacheState.list && Date.now() - manageCacheState.listAt < MANAGE_CACHE_MS) {
        return manageCacheState.list;
    }
    const list = parseManageList(await manageExecAsync(['list', '--json']));
    manageCacheState.list = list;
    manageCacheState.listAt = Date.now();
    return list;
}

async function manageStatsAsync(force) {
    if (!force && manageCacheState.stats && Date.now() - manageCacheState.statsAt < MANAGE_CACHE_MS) {
        return manageCacheState.stats;
    }
    const stats = parseManageStats(await manageExecAsync(['stats', '--json']));
    manageCacheState.stats = stats;
    manageCacheState.statsAt = Date.now();
    return stats;
}

function findClientByName(name) {
    const n = String(name || '');
    const c = (Array.isArray(lastClientsSnapshot) ? lastClientsSnapshot : []).find(x => x && x.name === n);
    if (c && c.ip) return c;
    const list = manageListSync();
    const item = (Array.isArray(list) ? list : []).find(x => x && x.name === n) || null;
    if (!item) {
        // Выключенный клиент убран с интерфейса, но его профиль и IP
        // сохранены — остальные настройки должны продолжать работать.
        try {
            const rec = readClientDisabled()[n];
            if (rec && IPV4_RE.test(String(rec.ip || ''))) {
                return { name: n, ip: String(rec.ip), status: 'Выключен', status_code: 'disabled', rx: 0, tx: 0, last_handshake: 0 };
            }
        } catch (e) { /* ignore */ }
        return null;
    }
    const st = manageStatsSync().find(x => x && x.name === n);
    if (st) return { ...item, ...st, ip: item.ip || st.ip || '' };
    return item;
}

// ---------------------------------------------------------------------------
// MTU клиентских конфигов.
//
// Клиентский туннель должен иметь MTU не больше узкого места пути (обычно это
// внутренний туннель каскада, 1200). Если поставить больше, пакеты такого
// размера не влезают в туннель выхода и теряются: TCP частично прикрывает
// клампинг MSS, а QUIC/UDP — нет.
// ---------------------------------------------------------------------------
function readClientMtuStore() {
    try {
        const j = JSON.parse(fs.readFileSync(CLIENT_MTU_FILE, 'utf8').replace(/^\uFEFF/, ''));
        if (!j || typeof j !== 'object' || Array.isArray(j)) return { default: 0, clients: {} };
        const clients = {};
        const src = (j.clients && typeof j.clients === 'object' && !Array.isArray(j.clients)) ? j.clients : j;
        for (const name of Object.keys(src)) {
            const mtu = Number(src[name]);
            if (Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500) clients[String(name)] = mtu;
        }
        const def = Number(j.default);
        return {
            default: Number.isInteger(def) && def >= 576 && def <= 1500 ? def : 0,
            clients
        };
    } catch (e) { return { default: 0, clients: {} }; }
}

function writeClientMtuStore(store) {
    const clients = {};
    const src = (store && store.clients) || {};
    for (const name of Object.keys(src)) {
        const mtu = Number(src[name]);
        if (Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500) clients[name] = mtu;
    }
    const def = Number(store && store.default);
    try {
        writeJson(CLIENT_MTU_FILE, {
            default: Number.isInteger(def) && def >= 576 && def <= 1500 ? def : 0,
            clients
        }, 0o600);
    } catch (e) { /* ignore */ }
}

function clientConfPath(name) {
    const n = String(name || '');
    if (!NAME_RE.test(n)) return '';
    return path.join(AWG_DIR, n + '.conf');
}

function clientConfMtuOf(name) {
    const file = clientConfPath(name);
    if (!file) return 0;
    const m = readTextSafe(file).match(/^\s*MTU\s*=\s*(\d+)/im);
    return m ? Number(m[1]) : 0;
}

// 0 — убрать строку MTU (вернуть значение установщика).
function setClientConfMtu(name, mtu) {
    const file = clientConfPath(name);
    if (!file) throw new Error('Неверное имя клиента');
    if (!fs.existsSync(file)) throw new Error('Конфиг клиента не найден');
    const value = Number(mtu) || 0;
    if (value && (value < 576 || value > 1500)) throw new Error('MTU должен быть 576…1500');
    const lines = readTextSafe(file).split(/\r?\n/);
    if (!lines.some(l => /^\s*\[Interface\]\s*$/i.test(l))) throw new Error('В конфиге нет секции [Interface]');
    const out = lines.filter(l => !/^\s*MTU\s*=/i.test(l));
    if (value) {
        const idx = out.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
        out.splice(idx + 1, 0, 'MTU = ' + value);
    }
    writeRootFile(file, out.join('\n').trim() + '\n', '0600');
    return value;
}

// MTU, который стоит ставить клиентским конфигам: минимум по интерфейсам
// каскада (именно туда уходит трафик клиентов), иначе MTU клиентского.
function clientPathMtu() {
    let items = [];
    try { items = mtuLocalReport(); } catch (e) { items = []; }
    const up = items.map(i => Number(i.mtu) || 0).filter(v => v > 0);
    if (up.length) return Math.min(...up);
    const iface = clientIsolationIface();
    return (iface && ifaceMtuOf(iface)) || 1280;
}

function clientMtuAdvice(mtu, suggested) {
    const cur = Number(mtu) || 0;
    const need = Number(suggested) || 0;
    if (!need) return { ok: true, level: 'ok', message: 'MTU пути неизвестен — оставьте значение установщика.' };
    if (!cur) return { ok: false, level: 'warn', message: `В конфиге нет MTU. Рекомендуется ${need} (по узкому месту пути).` };
    if (cur > need) return { ok: false, level: 'error', message: `MTU ${cur} больше пути ${need}: пакеты ${need + 1}…${cur} байт будут теряться. Поставьте ${need}.` };
    return { ok: true, level: 'ok', message: `MTU ${cur} не больше пути ${need} — корректно.` };
}

function clientNamesOnDisk() {
    try {
        return fs.readdirSync(AWG_DIR)
            .filter(f => f.endsWith('.conf'))
            .map(f => f.slice(0, -5))
            .filter(n => NAME_RE.test(n));
    } catch (e) { return []; }
}

function clientMtuReport() {
    const suggested = clientPathMtu();
    const store = readClientMtuStore();
    const names = clientNamesOnDisk();
    const clients = names.map(name => {
        const mtu = clientConfMtuOf(name);
        const rec = clientMtuAdvice(mtu, suggested);
        return {
            name,
            mtu,
            // Пир каскада (ru_host) — не клиентский профиль: у него MTU туннеля.
            peer: name === 'ru_host',
            remembered: Number(store.clients[name]) || 0,
            ok: rec.ok,
            level: rec.level,
            advice: rec.message
        };
    }).sort((a, b) => a.name.localeCompare(b.name));
    const mismatched = clients.filter(c => !c.ok && !c.peer);
    return {
        suggested,
        default: Number(store.default) || 0,
        total: clients.length,
        ok: mismatched.length === 0,
        mismatched: mismatched.map(c => ({ name: c.name, mtu: c.mtu, advice: c.advice })),
        clients
    };
}

// Возвращает сохранённый MTU в конфиги после regen/rename установщика.
// Пир каскада (ru_host) не трогаем: у него свой MTU, равный MTU туннеля.
function applyStoredClientMtu(onlyName) {
    if (DEMO_MODE || TEST_MODE || process.platform === 'win32') return { applied: 0, simulated: true };
    const store = readClientMtuStore();
    const names = clientNamesOnDisk();
    let applied = 0;
    for (const name of names) {
        if (onlyName && name !== onlyName) continue;
        if (!NAME_RE.test(name) || name === 'ru_host') continue;
        const want = Number(store.clients[name]) || Number(store.default) || 0;
        if (!want) continue;
        try {
            if (clientConfMtuOf(name) !== want) {
                setClientConfMtu(name, want);
                applied++;
            }
        } catch (e) { /* пропускаем клиента */ }
    }
    return { applied };
}

const AWG_LIMIT_SCRIPT = '/root/awg-limit.sh';
const AWG_LIMIT_SCRIPT_TEXT = [
    '#!/bin/bash',
    'set -euo pipefail',
    'IFACE="${AWG_LIMIT_IFACE:-awg0}"',
    'IP="${1:-}"',
    'RATE="${2:-}"',
    'case "$IP" in *[!0-9.]*|"") echo "bad ip" >&2; exit 2 ;; esac',
    'case "$RATE" in *[!0-9]*|"") echo "bad rate" >&2; exit 2 ;; esac',
    'LAST="${IP##*.}"',
    'CLASS="1:${LAST}"',
    'PRIO="${LAST}"',
    'if ! tc qdisc show dev "$IFACE" | grep -q "htb 1:"; then',
    '    tc qdisc replace dev "$IFACE" root handle 1: htb default 999',
    '    tc class replace dev "$IFACE" parent 1: classid 1:999 htb rate 10000mbit ceil 10000mbit || true',
    'fi',
    'if ! tc qdisc show dev "$IFACE" | grep -q "ingress ffff:"; then',
    '    tc qdisc add dev "$IFACE" handle ffff: ingress || true',
    'fi',
    'while tc filter del dev "$IFACE" parent 1: protocol ip prio "$PRIO" 2>/dev/null; do :; done',
    'tc class del dev "$IFACE" classid "$CLASS" 2>/dev/null || true',
    'while tc filter del dev "$IFACE" parent ffff: protocol ip prio "$PRIO" 2>/dev/null; do :; done',
    'if [ "$RATE" -gt 0 ]; then',
    '    tc class add dev "$IFACE" parent 1: classid "$CLASS" htb rate "${RATE}mbit" ceil "${RATE}mbit"',
    '    tc filter add dev "$IFACE" parent 1: protocol ip prio "$PRIO" u32 match ip dst "$IP/32" flowid "$CLASS"',
    '    tc filter add dev "$IFACE" parent ffff: protocol ip prio "$PRIO" u32 match ip src "$IP/32" police rate "${RATE}mbit" burst 1m drop',
    'fi',
    'echo "OK: $IP ${RATE} Mbit/s"',
    ''
].join('\n');

function ensureAwgLimitScript() {
    try {
        if (fs.existsSync(AWG_LIMIT_SCRIPT)) return;
        writeRootFile(AWG_LIMIT_SCRIPT, AWG_LIMIT_SCRIPT_TEXT, '0755');
    } catch (e) { /* ignore */ }
}

function applyClientRate(ip, rate) {
    ensureAwgLimitScript();
    return new Promise((resolve, reject) => {
        execFile('sudo', ['bash', AWG_LIMIT_SCRIPT, String(ip), String(rate)], {
            maxBuffer: 8 * 1024 * 1024,
            timeout: 30000
        }, (error, stdout, stderr) => {
            if (error) return reject(new Error(String(stderr || stdout || error.message || 'Ошибка TC').trim().slice(0, 200)));
            resolve(String(stdout || '').trim());
        });
    });
}

function iptRun(args) {
    try { sh('iptables', args, { timeout: 10000 }); return true; }
    catch (e) {
        try { sh('sudo', ['iptables', ...args], { timeout: 10000 }); return true; }
        catch (e2) { return false; }
    }
}

function setQuotaBlock(ip, block) {
    const specs = [['-s', ip], ['-d', ip]];
    let ok = true;
    for (const spec of specs) {
        const rule = ['-w', '5', ...spec, '-m', 'comment', '--comment', 'servpanel-quota', '-j', 'DROP'];
        if (block) {
            if (!iptRun(['-w', '5', '-C', 'FORWARD', ...rule.slice(2)])) {
                if (!iptRun(['-w', '5', '-I', 'FORWARD', ...rule.slice(2)])) ok = false;
            }
        } else {
            for (let i = 0; i < 10; i++) {
                if (!iptRun(['-w', '5', '-D', 'FORWARD', ...rule.slice(2)])) break;
            }
        }
    }
    return ok;
}

let limitsRestored = false;
let quotaEnforcing = false;

async function enforceClientQuotas() {
    if (DEMO_MODE || TEST_MODE || quotaEnforcing) return;
    quotaEnforcing = true;
    try {
        const limits = readClientLimits();
        const byIp = {};
        for (const c of (Array.isArray(lastClientsSnapshot) ? lastClientsSnapshot : [])) {
            if (c && c.ip) byIp[c.ip] = c;
        }
        let changed = false;
        if (!limitsRestored) {
            limitsRestored = true;
            for (const [ip, l] of Object.entries(limits)) {
                if (l && Number(l.rate) > 0) {
                    try { await applyClientRate(ip, Number(l.rate)); } catch (e) { /* ignore */ }
                }
            }
        }
        for (const [ip, l] of Object.entries(limits)) {
            if (!l || typeof l !== 'object') continue;
            const quota = Number(l.quota) || 0;
            const c = byIp[ip];
            if (!quota) {
                if (l.blocked && setQuotaBlock(ip, false)) { l.blocked = false; changed = true; }
                continue;
            }
            if (!c) continue;
            const used = Math.max(0, totalClientBytes(c) - (Number(l.baseline) || 0));
            const over = used >= quota;
            if (over !== !!l.blocked && setQuotaBlock(ip, over)) {
                l.blocked = over;
                changed = true;
            }
        }
        if (changed) writeClientLimits(limits);
    } catch (e) { /* ignore */ } finally {
        quotaEnforcing = false;
    }
}

if (!TEST_MODE) {
    setTimeout(enforceClientQuotas, 15000);
    setInterval(enforceClientQuotas, 60000);
    setTimeout(syncClientIsolation, 20000);
    setInterval(syncClientIsolation, 60000);
}

app.get('/api/clients/:name/limits', checkAuth, (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    const l = readClientLimits()[c.ip] || {};
    const total = totalClientBytes(c);
    const baseline = Number(l.baseline) || 0;
    res.json({
        name: c.name,
        ip: c.ip,
        rate: Number(l.rate) || 0,
        quota_bytes: Number(l.quota) || 0,
        baseline,
        used_bytes: Math.max(0, total - baseline),
        total_bytes: total,
        blocked: !!l.blocked
    });
});

app.post('/api/clients/:name/limits', checkAuth, requireAdmin, async (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    const body = req.body || {};
    const rate = Math.max(0, Math.min(100000, Math.round(Number(body.rate) || 0)));
    const quota = Math.max(0, Math.round(Number(body.quota_bytes) || 0));
    const reset = !!body.reset;
    const ip = c.ip;
    const limits = readClientLimits();
    const prev = limits[ip] || {};
    const total = totalClientBytes(c);
    const next = {
        rate,
        quota,
        baseline: Number(prev.baseline) || 0,
        blocked: !!prev.blocked
    };
    if (!quota) next.baseline = 0;
    else if (reset || !Number(prev.quota)) next.baseline = total;
    limits[ip] = next;
    writeClientLimits(limits);
    let warning = '';
    try { await applyClientRate(ip, rate); }
    catch (e) { if (rate > 0) warning = 'Скорость: ' + e.message; }
    const used = Math.max(0, total - next.baseline);
    const over = quota > 0 && used >= quota;
    const blockOk = setQuotaBlock(ip, over);
    if (over && !blockOk) warning = (warning ? warning + ' ' : '') + 'Не удалось применить блокировку по трафику.';
    next.blocked = over && blockOk;
    writeClientLimits(limits);
    auditLog(req, `Клиент ${c.name}: скорость ${rate} Мбит/с, лимит трафика ${quota ? Math.round(quota / (1024 ** 3)) + ' ГБ' : 'нет'}`);
    res.json({ success: true, name: c.name, ip, rate, quota_bytes: quota, baseline: next.baseline, used_bytes: used, blocked: next.blocked, warning });
});

// Точечная изоляция клиента от других клиентов AWG.
app.get('/api/clients/:name/isolation', checkAuth, (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    res.json({
        name: c.name,
        ip: c.ip,
        interface: clientIsolationIface() || null,
        mode: clientIsolationMode(c.ip),
        peers: clientIsolationPeers(c.ip),
        isolated: readClientIsolation()[c.ip] === true,
        warning: isolationLastError || ''
    });
});

app.post('/api/clients/:name/isolation', checkAuth, requireAdmin, (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    const body = req.body || {};
    let mode = String(body.mode || '').trim();
    if (!mode) {
        const raw = body.isolated;
        if (raw === true || raw === 'true' || raw === 'isolated') mode = 'isolated';
        else if (raw === false || raw === 'false' || raw === 'open' || raw === 'shared') mode = 'open';
        else if (raw === null || raw === undefined || raw === '' || raw === 'default') mode = 'default';
    }
    if (mode === 'shared') mode = 'open';
    if (!['default', 'isolated', 'open', 'open-plus'].includes(mode)) {
        return res.status(400).json({ error: 'mode: default, isolated, open или open-plus' });
    }
    let peers = [];
    if (mode === 'open-plus') {
        const raw = Array.isArray(body.peers) ? body.peers : [];
        peers = [...new Set(raw.map(p => String(p || '').trim()).filter(p => IPV4_RE.test(p) && p !== c.ip))].slice(0, 256);
        if (!peers.length) return res.status(400).json({ error: 'Для «Открытый+» выберите хотя бы одного клиента' });
    }

    const map = readClientIsolation();
    if (mode === 'default') delete map[c.ip];
    else if (mode === 'isolated') map[c.ip] = true;
    else if (mode === 'open') map[c.ip] = false;
    else map[c.ip] = { mode: 'open-plus', peers };
    writeClientIsolation(map);
    syncClientIsolation();
    const label = mode === 'isolated' ? 'включена' : mode === 'open' ? 'открыт для всех' : mode === 'open-plus' ? 'открыт для выбранных' : 'по умолчанию';
    auditLog(req, `Клиент ${c.name}: изоляция ${label}`);
    res.json({ success: true, name: c.name, ip: c.ip, mode, peers, isolated: mode === 'isolated', warning: isolationLastError || '' });
});

// Блокировка RU-адресов для конкретного клиента.
app.get('/api/clients/:name/rublock', checkAuth, (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    res.json({ name: c.name, ip: c.ip, enabled: readClientRuBlock()[c.ip] === true });
});

app.post('/api/clients/:name/rublock', checkAuth, requireAdmin, async (req, res) => {
    const c = findClientByName(String(req.params.name || ''));
    if (!c || !c.ip) return res.status(404).json({ error: 'Клиент не найден' });
    const enabled = !!(req.body && (req.body.enabled === true || req.body.enabled === 'true' || req.body.enabled === 1));
    const map = readClientRuBlock();
    if (enabled) map[c.ip] = true;
    else delete map[c.ip];
    writeClientRuBlock(map);
    auditLog(req, `Клиент ${c.name}: блокировка RU ${enabled ? 'включена' : 'выключена'}`);
    const applied = await reapplyRoutingForRuBlock();
    res.json({ success: true, name: c.name, ip: c.ip, enabled, applied });
});

app.post('/api/limit', checkAuth, (req, res) => {
    const { ip, rate } = req.body || {};
    const r = parseInt(rate, 10);
    if (!IPV4_RE.test(String(ip || '')) || !Number.isInteger(r) || r < 0 || r > 100000) {
        return res.status(400).json({ error: 'Некорректный IP или скорость' });
    }
    execFile('sudo', ['bash', '/root/awg-limit.sh', String(ip), String(r)], { maxBuffer: 8 * 1024 * 1024 }, (error, stdout) => {
        if (error) return res.status(500).json({ error: 'Ошибка TC скрипта' });
        auditLog(req, `Лимит ${r} Мбит/с для ${ip}`);
        res.json({ success: true, message: String(stdout || '') });
    });
});
// ---------------------------------------------------------------------------
// Статистика клиентов (для таблицы на дашборде)
// ---------------------------------------------------------------------------
app.get('/api/stats', checkAuth, async (req, res) => {
    if (DEMO_MODE) {
        const now = Math.floor(Date.now() / 1000);
        return res.json(attachClientSpeeds(demoClients.map(c => ({ ...c, latest_handshake: c.last_handshake || now - 60 }))));
    }
    try {
        let data = await manageStatsAsync();
        if (!Array.isArray(data) || !data.length) data = await manageListAsync(true);
        data = data.map(client => {
            let sc = client.status_code;
            if (!sc) {
                const st = String(client.status || '').toLowerCase();
                if (st.includes('актив') && !st.includes('неактив') && !st.includes('нет актив')) sc = 'active';
                else if (st.includes('недавно')) sc = 'recent';
                else sc = 'inactive';
            }
            return { ...client, status_code: sc };
        });
        const isolation = readClientIsolation();
        const withIsolation = attachClientSplit(data).map(c => {
            const iso = isolation[c.ip];
            const isoMode = iso === true ? 'isolated' : iso === false ? 'open' : iso && typeof iso === 'object' && iso.mode === 'open-plus' ? 'open-plus' : 'default';
            const isoPeers = iso && typeof iso === 'object' && Array.isArray(iso.peers) ? iso.peers.filter(p => IPV4_RE.test(String(p))) : [];
            return { ...c, isolation_mode: isoMode, isolation_peers: isoPeers };
        });
        res.json(applyTrafficBaselineToClients(applyClientDisabled(attachClientSpeeds(withIsolation))));
    } catch (e) { res.status(500).json({ error: 'Ошибка парсинга' }); }
});

// ---------------------------------------------------------------------------
// Обфускация AmneziaWG: чтение/применение/экспорт (интеграция с Архитектором)
// ---------------------------------------------------------------------------
const OBF_INT_RANGES = {
    Jc: [0, 128], Jmin: [0, 1280], Jmax: [0, 1280],
    S1: [0, 1280], S2: [0, 1280], S3: [0, 1280], S4: [0, 32]
};
// Поля, которые в AWG 2.0+ могут быть диапазоном "min-max" (каждый пакет
// получает случайное значение из диапазона). Именно так их отдаёт Архитектор.
const OBF_RANGE_LIMITS = {
    H1: [0, 4294967295], H2: [0, 4294967295], H3: [0, 4294967295], H4: [0, 4294967295],
    ContentPaddingAddition: [0, 65535],
    RekeyAfterTime: [0, 86400], RekeyTimeout: [0, 3600], RejectAfterTime: [0, 86400],
    KeepaliveTimeout: [0, 3600], MaxHandshakeAttempts: [0, 100]
};
const OBF_I_KEYS = ['I1', 'I2', 'I3', 'I4', 'I5'];
const OBF_FLAG_KEYS = ['RandomTrailers', 'DisableCookies'];
const OBF_STR_KEYS = ['HeaderProtectionKey', ...OBF_FLAG_KEYS];
const OBF_ALL_KEYS = [
    ...Object.keys(OBF_INT_RANGES), ...Object.keys(OBF_RANGE_LIMITS),
    ...OBF_I_KEYS, ...OBF_STR_KEYS
];
// Общие параметры обязаны совпадать на сервере и у клиентов. Остальные —
// клиентские/локальные: их можно менять, не ломая туннель.
const OBF_SHARED_KEYS = ['H1', 'H2', 'H3', 'H4', 'S1', 'S2', 'S3', 'S4', 'HeaderProtectionKey', 'RandomTrailers'];
const OBF_VALUE_RE = /^[A-Za-z0-9+/=_.:<>\- ]{0,8192}$/;

function readObfFromConf(confText) {
    const ini = parseIni(confText);
    const sec = ini.Interface || {};
    const out = {};
    for (const k of OBF_ALL_KEYS) if (sec[k] !== undefined) out[k] = String(sec[k]).trim();
    return out;
}

function parseObfRange(value) {
    const m = /^(\d{1,10})(?:\s*-\s*(\d{1,10}))?$/.exec(String(value == null ? '' : value).trim());
    if (!m) return null;
    const a = Number(m[1]);
    const b = m[2] === undefined ? a : Number(m[2]);
    return { min: a, max: b, single: m[2] === undefined };
}

function detectObfVersion(params) {
    const p = params || {};
    const has = k => p[k] !== undefined && String(p[k]).trim() !== '';
    if (has('RandomTrailers') || has('DisableCookies')) return '3.1';
    if (has('HeaderProtectionKey') || has('ContentPaddingAddition') || has('RekeyAfterTime') ||
        has('RekeyTimeout') || has('RejectAfterTime') || has('KeepaliveTimeout') || has('MaxHandshakeAttempts')) return '3.0';
    if (has('S3') || has('S4')) return '2.0';
    if (OBF_I_KEYS.some(has)) return '1.5';
    if (has('Jc') || has('Jmin') || has('Jmax') || has('H1') || has('S1')) return '1.0';
    return 'unknown';
}

function extractObfFromAny(text) {
    const raw = String(text || '').replace(/^\uFEFF/, '').trim();
    let obj = null;
    if (raw.startsWith('{')) {
        try { obj = JSON.parse(raw); } catch (e) { obj = null; }
    } else if (/^vpn:\/\//i.test(raw)) {
        try { obj = vpnDecode(raw); } catch (e) { obj = null; }
    }

    if (obj && typeof obj === 'object') {
        let body = null;
        if (Array.isArray(obj.containers) && obj.containers.length) {
            const c = obj.containers[0] || {};
            body = c.awg || c.wireguard || null;
        } else if (obj.awg) {
            body = obj.awg;
        } else if (obj.wireguard) {
            body = obj.wireguard;
        } else if (obj.Jc !== undefined || obj.Jmin !== undefined || obj.H1 !== undefined ||
            obj.last_config !== undefined || obj.config !== undefined) {
            body = obj;
        }
        const out = {};
        const put = (src) => {
            if (!src || typeof src !== 'object') return;
            for (const k of OBF_ALL_KEYS) {
                if (src[k] !== undefined && src[k] !== null && out[k] === undefined) out[k] = String(src[k]).trim();
            }
        };
        put(body);
        // Amnezia хранит полный набор в last_config (строкой JSON).
        let lc = body && body.last_config;
        if (typeof lc === 'string') { try { lc = JSON.parse(lc); } catch (e) { lc = null; } }
        put(lc);
        // Архитектор кладёт полный текст конфига в awg.config.
        if (body && typeof body.config === 'string') put(readObfFromConf(body.config));
        if (Object.keys(out).length) return out;
    }
    // Обычный .conf (в том числе вывод Архитектора).
    return readObfFromConf(raw);
}

function splitObfBatch(text) {
    const raw = String(text || '').replace(/^\uFEFF/, '').trim();
    const parts = raw.split(/^[ \t]*={20,}[ \t]*$/m).map(s => s.trim()).filter(Boolean);
    return parts.length ? parts : [raw];
}

function parseObfInput(text) {
    const raw = String(text || '').replace(/^\uFEFF/, '').trim();
    if (!raw) throw new Error('Пустой ввод: вставьте .conf, JSON или vpn:// из Архитектора');
    if (raw.length > 256 * 1024) throw new Error('Слишком большой текст (максимум 256 КБ)');
    const parts = /^vpn:\/\//i.test(raw) ? [raw] : splitObfBatch(raw);
    const first = parts[0];
    let format = 'conf';
    if (/^vpn:\/\//i.test(first)) format = 'vpn';
    else if (first.startsWith('{')) {
        let j = null;
        try { j = JSON.parse(first); } catch (e) { j = null; }
        format = j && Array.isArray(j.containers) ? 'amnezia-json' : 'json';
    } else if (/^#\s*AmneziaWG\s+3\./im.test(first)) format = 'architect-conf';
    if (parts.length > 1) format = 'architect-batch';

    const params = extractObfFromAny(first);
    if (!Object.keys(params).length) {
        throw new Error('В тексте не найдены параметры обфускации (Jc/Jmin/Jmax, H1-H4, S1-S4, I1-I5, HeaderProtectionKey)');
    }
    const version = detectObfVersion(params);
    const warnings = [];
    if (parts.length > 1) {
        warnings.push(`Найдено конфигураций: ${parts.length}. Использована первая — остальные являются альтернативами для других устройств.`);
    }
    if ((version === '3.0' || version === '3.1') && !params.HeaderProtectionKey) {
        warnings.push('В конфиге нет HeaderProtectionKey. Для AWG 3.x это означает, что заголовки не шифруются: включите опцию в Архитекторе или в приложении Amnezia VPN.');
    }
    if (OBF_I_KEYS.every(k => !params[k])) {
        warnings.push('Нет цепочки I1–I5 (CPS-мимикрия). Это один из самых заметных признаков для DPI — по возможности используйте профиль Архитектора с имитацией QUIC/TLS.');
    }
    if (params.H1 && parseObfRange(params.H1) && parseObfRange(params.H1).single) {
        warnings.push('H1–H4 заданы одним числом. Начиная с AWG 2.0 лучше использовать диапазоны — тогда заголовок меняется от пакета к пакету.');
    }
    return { params, format, version, alternatives: parts.length, warnings, bytes: raw.length };
}

function validateObf(params) {
    const clean = {};
    const provided = new Set();
    for (const [k, vRaw] of Object.entries(params || {})) {
        if (!OBF_ALL_KEYS.includes(k)) continue;
        const v = String(vRaw == null ? '' : vRaw).trim();
        if (!OBF_VALUE_RE.test(v)) throw new Error(`Недопустимое значение параметра ${k}`);

        if (OBF_INT_RANGES[k]) {
            if (!/^\d{1,10}$/.test(v)) throw new Error(`${k} должен быть целым числом`);
            const n = Number(v);
            const [min, max] = OBF_INT_RANGES[k];
            if (!Number.isInteger(n) || n < min || n > max) throw new Error(`${k} должен быть числом ${min}..${max}`);
            clean[k] = String(n);
        } else if (OBF_RANGE_LIMITS[k]) {
            const r = parseObfRange(v);
            if (!r) throw new Error(`${k}: ожидается число или диапазон вида 100-200`);
            const [min, max] = OBF_RANGE_LIMITS[k];
            if (r.min < min || r.max > max) throw new Error(`${k} должен быть в пределах ${min}..${max}`);
            if (r.max < r.min) throw new Error(`${k}: начало диапазона больше конца`);
            clean[k] = r.single ? String(r.min) : `${r.min}-${r.max}`;
        } else if (OBF_I_KEYS.includes(k)) {
            clean[k] = v; // пустая строка = удалить цепочку
        } else if (k === 'HeaderProtectionKey') {
            if (v) {
                if (!/^[A-Za-z0-9+/=_-]{40,48}$/.test(v)) throw new Error('HeaderProtectionKey должен быть base64 на 32 байта');
                const buf = Buffer.from(v, 'base64');
                if (buf.length !== 32) throw new Error('HeaderProtectionKey должен быть base64 на 32 байта');
            }
            clean[k] = v;
        } else if (OBF_FLAG_KEYS.includes(k)) {
            if (!['', '0', '1', 'true', 'false'].includes(v.toLowerCase())) {
                throw new Error(`${k} должен быть 0 или 1`);
            }
            const low = v.toLowerCase();
            clean[k] = low === 'true' ? '1' : low === 'false' ? '0' : low;
        }
        provided.add(k);
    }

    if (clean.Jmin !== undefined && clean.Jmax !== undefined &&
        Number(clean.Jmin) > Number(clean.Jmax)) {
        throw new Error('Jmin не может быть больше Jmax');
    }

    const iTotal = OBF_I_KEYS.reduce((sum, k) => sum + (clean[k] ? clean[k].length : 0), 0);
    if (iTotal > 3200) {
        throw new Error(`Суммарная длина I1–I5 — ${iTotal} символов. Ядро Linux принимает не больше 3200: сократите цепочку.`);
    }

    // Пересекающиеся диапазоны H делают тип пакета неоднозначным.
    const hRanges = ['H1', 'H2', 'H3', 'H4']
        .filter(k => provided.has(k) && clean[k])
        .map(k => ({ k, r: parseObfRange(clean[k]) }))
        .filter(x => x.r);
    for (let i = 0; i < hRanges.length; i++) {
        for (let j = i + 1; j < hRanges.length; j++) {
            const a = hRanges[i], b = hRanges[j];
            if (a.r.min <= b.r.max && b.r.min <= a.r.max) {
                throw new Error(`Диапазоны ${a.k} и ${b.k} пересекаются — приёмник не сможет различить типы пакетов`);
            }
        }
    }
    return clean;
}

// Оценка устойчивости к DPI/ТСПУ. Это эвристика, а не гарантия обхода:
// она показывает, какие параметры выдают стандартный AmneziaWG.
function auditObf(params) {
    const p = params || {};
    const findings = [];
    const has = k => p[k] !== undefined && String(p[k]).trim() !== '';
    const rng = k => parseObfRange(p[k]);
    const add = (level, id, title, detail, fix) => findings.push({ level, id, title, detail, fix });
    let score = 100;

    const version = detectObfVersion(p);

    // --- H1-H4: статические/маленькие заголовки — главная сигнатура AWG 1.0 ---
    const hKeys = ['H1', 'H2', 'H3', 'H4'];
    const hPresent = hKeys.filter(has);
    const hVals = hPresent.map(k => ({ k, r: rng(k) })).filter(x => x.r);
    if (!hPresent.length) {
        score -= 30;
        add('error', 'h-missing', 'Заголовки H1–H4 не заданы',
            'Без них пакеты AmneziaWG используют стандартные магические заголовки — DPI опознаёт протокол по первому пакету.',
            'Сгенерируйте конфиг в Архитекторе (версия 2.0+) и импортируйте его.');
    } else {
        if (hPresent.length < 4) {
            score -= 10;
            add('warn', 'h-partial', `Задано только ${hPresent.length} из 4 заголовков`,
                'Незаданные H используют значения по умолчанию.', 'Заполните все H1–H4.');
        }
        const reserved = hVals.filter(x => x.r.min <= 4 && x.r.max <= 4);
        if (reserved.length) {
            score -= 15;
            add('error', 'h-reserved', 'H1–H4 в диапазоне 1–4',
                'Значения 1–4 совпадают с типами сообщений обычного WireGuard — такой трафик распознаётся почти безошибочно.',
                'Используйте большие непересекающиеся диапазоны (Архитектор делает это автоматически).');
        }
        const singles = hVals.filter(x => x.r.single);
        if (hVals.length && singles.length === hVals.length) {
            score -= 12;
            add('warn', 'h-static', 'Все H1–H4 — фиксированные числа',
                'Заголовок одинаков во всех пакетах. Статистический анализ быстро находит такую сигнатуру.',
                'Включите диапазоны H1–H4 (AWG 2.0+) или сгенерируйте конфиг в Архитекторе.');
        } else if (singles.length) {
            score -= 5;
            add('info', 'h-mixed', `${singles.length} из ${hVals.length} заголовков без диапазона`,
                'Часть заголовков всё ещё фиксирована.', 'Переведите все H1–H4 в диапазоны.');
        }
        const narrow = hVals.filter(x => !x.r.single && (x.r.max - x.r.min) < 512);
        if (narrow.length) {
            score -= 4;
            add('info', 'h-narrow', 'Слишком узкие диапазоны H',
                `У ${narrow.map(x => x.k).join(', ')} диапазон меньше 512 значений — случайность почти не заметна.`,
                'Расширьте диапазоны до нескольких тысяч значений.');
        }
        for (let i = 0; i < hVals.length; i++) {
            for (let j = i + 1; j < hVals.length; j++) {
                const a = hVals[i], b = hVals[j];
                if (a.r.min <= b.r.max && b.r.min <= a.r.max) {
                    score -= 20;
                    add('error', 'h-overlap', `Пересечение ${a.k} и ${b.k}`,
                        'Приёмник не сможет однозначно определить тип пакета, а DPI получит простой шаблон.',
                        'Сгенерируйте непересекающиеся диапазоны в Архитекторе.');
                }
            }
        }
    }

    // --- S1-S4: паддинг и nonce для HeaderProtectionKey ---
    const sKeys = ['S1', 'S2', 'S3', 'S4'];
    const sPresent = sKeys.filter(has);
    const sVal = k => has(k) ? Number(p[k]) : null;
    if (!sPresent.length) {
        score -= 20;
        add('error', 's-missing', 'Паддинг S1–S4 не задан',
            'Размеры пакетов остаются предсказуемыми (148/92 байта), что является готовой сигнатурой WireGuard.',
            'Импортируйте конфиг Архитектора с S1–S4.');
    } else {
        if (sPresent.length < 4) {
            score -= 6;
            add('warn', 's-partial', `Задано только ${sPresent.length} из 4 размеров S`,
                'Незаданные S остаются стандартными.', 'Заполните S1–S4.');
        }
        if (has('S4') && sVal('S4') > 32) {
            score -= 10;
            add('error', 's4-max', 'S4 больше 32',
                'Ядро AmneziaWG не принимает S4 > 32 — интерфейс может не подняться.', 'Уменьшите S4 до 12–32.');
        }
        if (has('HeaderProtectionKey') && sPresent.some(k => sVal(k) < 12)) {
            score -= 18;
            add('error', 's-hpk-nonce', 'S меньше 12 при включённом HeaderProtectionKey',
                'Из S-паддинга берётся nonce для шифрования заголовка; при S < 12 его не хватает.',
                'Поднимите S1–S4 минимум до 12.');
        }
        if (has('S1') && has('S2') && sVal('S2') === sVal('S1') + 56) {
            score -= 4;
            add('info', 's-collision', 'S2 = S1 + 56',
                'Размеры пакетов могут совпасть и выдать протокол.', 'Измените S2 или S1.');
        }
    }

    // --- Jc/Jmin/Jmax: мусорные пакеты перед рукопожатием ---
    const jc = has('Jc') ? Number(p.Jc) : null;
    const jmin = has('Jmin') ? Number(p.Jmin) : null;
    const jmax = has('Jmax') ? Number(p.Jmax) : null;
    if (jc === null || jc === 0) {
        score -= 18;
        add('error', 'junk-missing', 'Нет мусорных пакетов (Jc = 0)',
            'Перед рукопожатием не отправляется ничего необычного — DPI видит чистый WireGuard handshake.',
            'Задайте Jc 3–8 и Jmin/Jmax с разбросом.');
    } else {
        if (jc < 3) {
            score -= 5;
            add('warn', 'junk-low', 'Мало мусорных пакетов',
                `Jc = ${jc}: для маскировки обычно нужно 3–8.`, 'Увеличьте Jc.');
        }
        if (jmin === null || jmax === null) {
            score -= 8;
            add('warn', 'junk-range-missing', 'Не задан Jmin или Jmax',
                'Размер мусорных пакетов будет фиксированным.', 'Задайте оба значения.');
        } else if (jmin >= jmax) {
            score -= 10;
            add('error', 'junk-range-bad', 'Jmin ≥ Jmax',
                'Диапазон размеров пуст — мусорные пакеты будут одинаковыми.', 'Сделайте Jmax больше Jmin.');
        } else if (jmax - jmin < 64) {
            score -= 5;
            add('warn', 'junk-range-narrow', 'Узкий разброс Jmin–Jmax',
                `Разница всего ${jmax - jmin} байт.`, 'Расширьте диапазон до сотен байт.');
        }
    }

    // --- I1-I5: CPS-мимикрия (клиентская сторона) ---
    const iPresent = OBF_I_KEYS.filter(has);
    const iTotal = iPresent.reduce((sum, k) => sum + String(p[k]).length, 0);
    if (!iPresent.length) {
        score -= 20;
        add('warn', 'cps-missing', 'Нет цепочки I1–I5 (CPS)',
            'AmneziaWG не имитирует чужой протокол. Для ТСПУ это один из самых устойчивых признаков: случайный UDP-поток без сигнатуры.',
            'Сгенерируйте профиль с имитацией QUIC/TLS в Архитекторе.');
    } else {
        if (iPresent.length < 3) {
            score -= 6;
            add('info', 'cps-partial', `Заполнено ${iPresent.length} из 5 цепочек I`,
                'Меньше вариантов мимикрии — шаблон заметнее.', 'Используйте все I1–I5.');
        }
        if (iTotal < 128) {
            score -= 5;
            add('info', 'cps-short', 'Короткая CPS-цепочка',
                `Суммарно ${iTotal} символов — имитация выглядит бедно.`, 'Сгенерируйте цепочку в Архитекторе.');
        }
        if (iTotal > 3200) {
            score -= 15;
            add('error', 'cps-long', 'CPS-цепочка длиннее 3200 символов',
                'Модуль ядра Linux не примет такой конфиг («Message too long»).', 'Сократите цепочку.');
        }
    }

    // --- HeaderProtectionKey ---
    if (has('HeaderProtectionKey')) {
        const buf = Buffer.from(String(p.HeaderProtectionKey), 'base64');
        if (buf.length !== 32) {
            score -= 20;
            add('error', 'hpk-bad', 'Некорректный HeaderProtectionKey',
                'Ключ должен быть base64 на 32 байта.', 'Перегенерируйте конфиг в Архитекторе.');
        } else {
            add('ok', 'hpk-ok', 'Заголовки шифруются (HeaderProtectionKey)',
                'ChaCha20 скрывает типы сообщений от DPI.', '');
        }
    } else if (version === '3.0' || version === '3.1') {
        score -= 25;
        add('error', 'hpk-missing', 'HeaderProtectionKey отсутствует',
            'Для AWG 3.x это значит, что заголовки не шифруются — версия 3.0 работает вхолостую.',
            'Включите HeaderProtectionKey в Архитекторе (или в настройках протокола Amnezia VPN).');
    } else {
        score -= 6;
        add('info', 'hpk-old', 'Нет HeaderProtectionKey (версия ниже 3.0)',
            'Шифрование заголовков появилось в AWG 3.0.', 'Для защиты от статистического анализа используйте 3.0/3.1.');
    }

    // --- Таймеры ---
    const timerKeys = ['RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts'];
    const tPresent = timerKeys.filter(has);
    if ((version === '3.0' || version === '3.1') && !tPresent.length) {
        score -= 6;
        add('warn', 'timers-missing', 'Таймеры не рандомизированы',
            'Фиксированные интервалы — ещё один канал статистического анализа.', 'Импортируйте таймеры из Архитектора.');
    } else if (tPresent.length) {
        const fixed = tPresent.filter(k => !String(p[k]).includes('-'));
        if (fixed.length === tPresent.length) {
            score -= 8;
            add('warn', 'timers-fixed', 'Все таймеры — фиксированные числа',
                'Одинаковые интервалы выдают протокол при длительном наблюдении.', 'Используйте диапазоны вида 110-130.');
        } else if (fixed.length) {
            score -= 3;
            add('info', 'timers-mixed', `${fixed.length} таймер(ов) без диапазона`,
                'Часть интервалов остаётся постоянной.', 'Переведите все таймеры в диапазоны.');
        }
    }

    // --- Флаги 3.1 ---
    const flagOn = k => has(k) && ['1', 'true', 'yes', 'on'].includes(String(p[k]).trim().toLowerCase());
    if (version === '3.1' && !flagOn('RandomTrailers')) {
        score -= 4;
        add('info', 'trailers-missing', 'RandomTrailers не включён',
            'Случайный хвост пакета усложняет анализ размеров.', 'Включите RandomTrailers = 1 в Архитекторе.');
    }
    if (version === '3.1' && !flagOn('DisableCookies')) {
        score -= 2;
        add('info', 'cookies-enabled', 'DisableCookies не включён',
            'Cookie-ответы имеют характерный размер и поведение.', 'Включите DisableCookies = 1, если клиенты поддерживают 3.1.');
    }

    score = Math.max(0, Math.min(100, score));
    const level = score >= 85 ? 'strong' : score >= 65 ? 'good' : score >= 35 ? 'weak' : 'critical';
    if (score >= 85) {
        add('ok', 'overall', 'Профиль выглядит устойчивым',
            'Диапазоны, паддинг, CPS и шифрование заголовков включены. Это не гарантия: при блокировке по IP обфускация не поможет.',
            '');
    }
    return {
        score, level, version,
        findings,
        summary: {
            shared: OBF_SHARED_KEYS.filter(has).length + '/' + OBF_SHARED_KEYS.length,
            client: (['Jc', 'Jmin', 'Jmax', 'I1', 'I2', 'I3', 'I4', 'I5', 'ContentPaddingAddition']).filter(has).length + '/9',
            cps: iPresent.length,
            hpk: has('HeaderProtectionKey')
        },
        checkedAt: new Date().toISOString()
    };
}

function applyObfToConf(content, params, opts = {}) {
    const lines = String(content || '').split(/\r?\n/);
    let start = lines.findIndex(l => /^\s*\[Interface\]\s*$/i.test(l));
    if (start === -1) throw new Error('В конфиге нет секции [Interface]');
    let end = lines.length;
    for (let i = start + 1; i < lines.length; i++) {
        if (/^\s*\[.+\]\s*$/.test(lines[i].trim())) { end = i; break; }
    }

    const keys = Object.keys(params);
    const remove = opts.removeMissing
        ? new Set(OBF_ALL_KEYS.filter(k => params[k] === undefined))
        : new Set();
    const used = new Set();
    const body = [];
    for (let i = start + 1; i < end; i++) {
        const line = lines[i];
        const m = line.match(/^\s*([A-Za-z0-9_]+)\s*=/);
        if (m) {
            const k = m[1];
            if (keys.includes(k)) {
                used.add(k);
                if (String(params[k]) === '') continue; // пустое значение = удалить строку
                body.push(`${k} = ${params[k]}`);
                continue;
            }
            if (remove.has(k)) continue;
        }
        body.push(line);
    }
    const missing = keys.filter(k => !used.has(k) && String(params[k]) !== '');
    if (missing.length) body.push(...missing.map(k => `${k} = ${params[k]}`));

    return [...lines.slice(0, start + 1), ...body, ...lines.slice(end)].join('\n');
}

app.get('/api/obf/current', checkAuth, (req, res) => {
    const confPath = serverConfPath();
    if (!confPath) return res.status(404).json({ error: 'Конфиг сервера не найден' });
    try {
        const content = fs.readFileSync(confPath, 'utf8');
        const params = readObfFromConf(content);
        res.json({
            file: confPath,
            params,
            version: detectObfVersion(params),
            audit: auditObf(params)
        });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения конфига' }); }
});

app.post('/api/obf/analyze', checkAuth, (req, res) => {
    const { source, params: paramsIn } = req.body || {};
    try {
        let parsed;
        if (paramsIn && typeof paramsIn === 'object') {
            const clean = validateObf(paramsIn);
            parsed = {
                params: clean, format: 'params', version: detectObfVersion(clean),
                alternatives: 1, warnings: [], bytes: 0
            };
        } else {
            parsed = parseObfInput(source);
            parsed.params = validateObf(parsed.params);
            parsed.version = detectObfVersion(parsed.params);
        }
        if (!Object.keys(parsed.params).length) throw new Error('Параметры обфускации не найдены');
        parsed.audit = auditObf(parsed.params);
        res.json(parsed);
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

function reloadAwgInterface(iface) {
    if (DEMO_MODE || TEST_MODE || process.platform === 'win32') {
        return { ok: true, simulated: true };
    }
    try {
        try {
            sh('systemctl', ['restart', `awg-quick@${iface}`]);
        } catch (e) {
            // Панель может работать не от root: тогда нужен sudo.
            if (!/permission|access|not permitted|denied/i.test(String(e.stderr || e.message || ''))) throw e;
            sh('sudo', ['systemctl', 'restart', `awg-quick@${iface}`]);
        }
    } catch (e) {
        return { ok: false, error: String(e.stderr || e.message || 'systemctl restart failed').trim() };
    }
    const state = isActive(`awg-quick@${iface}`);
    return state === 'active'
        ? { ok: true, state }
        : { ok: false, state, error: `интерфейс ${iface} не активен (${state})` };
}

function syncClient31Params(onlyName) {
    const serverConf = serverConfPath();
    if (!serverConf) return;
    const text = readTextSafe(serverConf);
    const keys = ['HeaderProtectionKey', 'ContentPaddingAddition', 'RekeyAfterTime', 'RekeyTimeout',
        'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts', 'RandomTrailers', 'DisableCookies'];
    const vals = {};
    for (const key of keys) {
        const m = text.match(new RegExp('^' + key + '\\s*=\\s*(.*)$', 'm'));
        if (m && m[1].trim()) vals[key] = m[1].trim();
    }
    if (!Object.keys(vals).length) return;
    let files = [];
    try {
        files = fs.readdirSync(AWG_DIR)
            .filter(f => f.endsWith('.conf') && (!onlyName || f === onlyName + '.conf'))
            .map(f => path.join(AWG_DIR, f));
    } catch (e) { return; }
    for (const file of files) {
        try {
            let conf = fs.readFileSync(file, 'utf8');
            let changed = false;
            for (const key of Object.keys(vals)) {
                if (new RegExp('^' + key + '\\s*=', 'm').test(conf)) continue;
                conf = conf.replace(/^\[Peer\]/m, `${key} = ${vals[key]}\n\n[Peer]`);
                changed = true;
            }
            if (changed) fs.writeFileSync(file, conf, { mode: 0o600 });
        } catch (e) { /* пропускаем клиента */ }
    }
}

function regenClientsSafe() {
    if (DEMO_MODE || TEST_MODE || process.platform === 'win32') {
        return { regenerated: 3, simulated: true };
    }
    const out = sh('sudo', ['bash', MANAGE, 'regen', '--json'], { maxBuffer: 32 * 1024 * 1024 });
    const data = JSON.parse(out);
    syncClient31Params();
    // Установщик пересобирает конфиги со своим MTU (обычно 1280) — возвращаем
    // сохранённое значение, иначе правка «жила» бы до первого regen.
    const mtu = applyStoredClientMtu();
    return { regenerated: data.regenerated, simulated: false, mtuApplied: mtu.applied };
}

// manage_amneziawg.sh сверяет server_hpk.key с awg0.conf. После смены
// HeaderProtectionKey (обфускация/SNI) файл нужно обновить, иначе regen
// отказывается работать: «ключ не совпадает».
function syncServerHpk(confText) {
    const hpkPath = path.join(AWG_DIR, 'server_hpk.key');
    const m = String(confText || '').match(/HeaderProtectionKey\s*=\s*([^\r\n]+)/);
    if (m && m[1].trim()) {
        writeRootFile(hpkPath, m[1].trim() + '\n', '0600');
        return;
    }
    try { fs.unlinkSync(hpkPath); } catch (e) { /* ключа нет — и не надо */ }
}

// server_public.key — кэш публичного ключа сервера, которым генератор клиентов
// подписывает Peer.PublicKey. После переноса каскада 2 awg0 на EU получает ключ
// RU, а файл остаётся от прежней установки: новые клиенты уходят с чужим ключом
// сервера, handshake молча не поднимается (клиент шлёт, сервер дропает).
// Поэтому всегда сверяем кэш с фактическим PrivateKey из awg0.conf.
const SERVER_PUB_CACHE = path.join(AWG_DIR, 'server_public.key');

function actualServerPublicKey() {
    const confPath = serverConfPath();
    if (!confPath) return '';
    let text = '';
    try { text = fs.readFileSync(confPath, 'utf8'); } catch (e) { return ''; }
    const m = text.match(/^\s*PrivateKey\s*=\s*(.+)$/m);
    if (!m) return '';
    try {
        return String(sh('awg', ['pubkey'], { input: m[1].trim() + '\n', timeout: 15000 })).trim();
    } catch (e) { return ''; }
}

function patchClientServerKey(confText) {
    const want = actualServerPublicKey();
    if (!want) return String(confText || '');
    return String(confText || '').replace(/^PublicKey\s*=.*$/m, 'PublicKey = ' + want);
}

function ensureServerPublicKey(opts = {}) {
    const regen = opts.regen !== false;
    if (DEMO_MODE || TEST_MODE || process.platform === 'win32') return false;
    const want = actualServerPublicKey();
    if (!want) return false;
    let have = '';
    try { have = String(fs.readFileSync(SERVER_PUB_CACHE, 'utf8')).trim(); } catch (e) { have = ''; }
    if (have === want) return false;
    try { writeRootFile(SERVER_PUB_CACHE, want + '\n', '0600'); }
    catch (e) { return false; }
    if (regen) {
        try { regenClientsSafe(); } catch (e) { /* перегенерируем при следующем запросе */ }
    }
    try {
        auditLog({ headers: {}, session: { user: 'system' } }, 'server_public.key синхронизирован с awg0.conf' +
            (regen ? ', клиенты перегенерированы' : ''));
    } catch (e) { /* ignore */ }
    return true;
}

function applyObfParams(req, res, paramsIn, options = {}) {
    const opts = typeof options === 'boolean' ? { regenClients: options } : options;
    const regenClients = !!opts.regenClients;
    const removeMissing = opts.removeMissing !== false;

    let params;
    try {
        params = validateObf(paramsIn);
    } catch (e) {
        return res.status(400).json({ error: 'Не удалось разобрать параметры: ' + e.message });
    }
    if (!Object.keys(params).length) return res.status(400).json({ error: 'Параметры обфускации не найдены' });

    const confPath = serverConfPath();
    if (!confPath) return res.status(404).json({ error: 'Конфиг сервера не найден' });

    let original = '';
    let backup = '';
    try {
        original = fs.readFileSync(confPath, 'utf8');
        backup = `${confPath}.bak_${Date.now()}`;
        writeRootFile(backup, original, '0600');

        const updated = applyObfToConf(original, params, { removeMissing });
        writeRootFile(confPath, updated, '0600');
        syncServerHpk(updated);
        // regen ниже печатает клиентам Peer.PublicKey из server_public.key.
        // Если файл остался от прежнего awg0 (бывает после переноса каскада 2),
        // клиенты получат чужой ключ и handshake не поднимется.
        try { ensureServerPublicKey({ force: true, regen: false }); } catch (e) { /* ignore */ }

        const iface = path.basename(confPath, '.conf');
        const restart = reloadAwgInterface(iface);
        if (!restart.ok) {
            // Не оставляем сервер с конфигом, который не поднимается.
            writeRootFile(confPath, original, '0600');
            syncServerHpk(original);
            reloadAwgInterface(iface);
            return res.status(500).json({
                error: 'Интерфейс не поднялся после применения параметров — изменения откатены. ' +
                    (restart.error || ''),
                rollback: true,
                backup
            });
        }

        let regen = null;
        if (regenClients) {
            try {
                regen = regenClientsSafe();
            } catch (e) {
                // Клиенты остались бы со старыми параметрами и потеряли связь.
                writeRootFile(confPath, original, '0600');
                syncServerHpk(original);
                reloadAwgInterface(iface);
                try { regenClientsSafe(); } catch (e2) { /* ignore */ }
                return res.status(500).json({
                    error: 'Не удалось перегенерировать клиентов — изменения откатены. ' + e.message,
                    rollback: true,
                    backup
                });
            }
        }

        const appliedParams = readObfFromConf(fs.readFileSync(confPath, 'utf8'));
        const audit = auditObf(appliedParams);
        const removed = removeMissing
            ? OBF_ALL_KEYS.filter(k => params[k] === undefined && original.match(new RegExp(`^\\s*${k}\\s*=`, 'm')))
            : [];
        auditLog(req, `Применены параметры обфускации: ${Object.keys(params).join(', ')}` +
            ` (клиенты regen: ${regenClients ? 'да' : 'нет'}, удалено: ${removed.length})`);
        res.json({
            success: true,
            applied: Object.keys(params).length,
            removed,
            file: confPath,
            backup,
            regenerated: regen ? regen.regenerated : null,
            simulated: DEMO_MODE || TEST_MODE || process.platform === 'win32',
            audit,
            version: detectObfVersion(appliedParams)
        });
    } catch (e) {
        // Если запись уже успела произойти — пытаемся вернуть исходный конфиг.
        try {
            if (original) {
                writeRootFile(confPath, original, '0600');
                syncServerHpk(original);
                reloadAwgInterface(path.basename(confPath, '.conf'));
            }
        } catch (e2) { /* ignore */ }
        res.status(500).json({ error: 'Ошибка применения: ' + e.message, rollback: !!original });
    }
}

app.post('/api/obf/apply', checkAuth, (req, res) => {
    const body = req.body || {};
    let params;
    try {
        params = body.params && typeof body.params === 'object'
            ? body.params
            : parseObfInput(body.source).params;
    } catch (e) {
        return res.status(400).json({ error: 'Не удалось разобрать параметры: ' + e.message });
    }
    return applyObfParams(req, res, params, {
        regenClients: !!body.regenClients,
        removeMissing: body.removeMissing !== false
    });
});

// Чинит рассинхрон после ручной правки/неудачного restore: берём
// HeaderProtectionKey из действующего awg0.conf и записываем в server_hpk.key.
app.post('/api/obf/sync-hpk', checkAuth, requireAdmin, (req, res) => {
    try {
        const confPath = serverConfPath();
        if (!confPath) return res.status(404).json({ error: 'Конфиг сервера не найден' });
        const text = fs.readFileSync(confPath, 'utf8');
        const m = text.match(/HeaderProtectionKey\s*=\s*([^\r\n]+)/);
        if (!m || !m[1].trim()) {
            return res.status(400).json({ error: 'В конфиге нет HeaderProtectionKey' });
        }
        syncServerHpk(text);
        auditLog(req, 'Синхронизирован server_hpk.key с awg0.conf');
        res.json({ success: true, file: confPath });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось синхронизировать ключ: ' + e.message });
    }
});

// ---------------------------------------------------------------------------
// Профили обфускации: встроенные + сохранённые пользователем
// ---------------------------------------------------------------------------
const OBF_BUILTIN_PROFILES = {
    default: {
        title: 'Стандарт AWG 1.0 (совместимость)',
        level: 'weak',
        note: 'H1–H4 = 1–4 — сигнатура обычного WireGuard. Годится только для проверки совместимости, не для обхода ТСПУ.',
        params: { Jc: 4, Jmin: 40, Jmax: 70, S1: 50, S2: 100, H1: 1, H2: 2, H3: 3, H4: 4 }
    },
    mobile: {
        title: 'Мобильные операторы (МТС/Билайн/МегаФон)',
        level: 'weak',
        note: 'Фиксированные H и нет CPS/HPK: лучше стандарта, но современный DPI всё ещё видит шаблон.',
        params: { Jc: 3, Jmin: 10, Jmax: 50, S1: 30, S2: 60, H1: 1234567, H2: 2345678, H3: 3456789, H4: 4567890 }
    },
    aggressive: {
        title: 'Агрессивный (много шума, AWG 2.0)',
        level: 'weak',
        note: 'Больше мусора и паддинга, но H1–H4 остаются фиксированными. Для ТСПУ используйте профиль из Архитектора.',
        params: { Jc: 6, Jmin: 50, Jmax: 200, S1: 100, S2: 200, H1: 987654321, H2: 876543210, H3: 765432100, H4: 654321000 }
    }
};

// Шаблоны CPS-цепочек (формат ядра AmneziaWG). Случайные hex-байты внутри
// шаблона делают профиль уникальным, но сохраняют проверенную структуру тегов.
const OBF_CPS_TEMPLATES = [
    '<b 0xc200000001135bf9a6a22674b9cb6f926ccddf15ae5ff710430797226ea41175dd0a02cae804df38bb9b577b40b25bba82><rc 17><t><r 154>',
    '<b 0xccd0e656><t><rc 5><r 414><rd 5>',
    '<t><b 0xff7ff55bd5096330c97c08071cc9><r 10><rc 8><rd 8>',
    '<b 0xae040965><t><rc 5><r 14><rd 8>',
    '<r 26><rc 6><b 0x561ff6b71d76b5a8c88c7e><t><rd 7>'
];

function obfRandomInt(min, max) {
    return crypto.randomInt(min, max + 1);
}
function obfRandomHex(chars) {
    return crypto.randomBytes(Math.ceil(chars / 2)).toString('hex').slice(0, chars);
}
function obfRandomizeCps(template) {
    return String(template).replace(/0x([0-9a-f]+)/gi, (m, hex) => '0x' + obfRandomHex(hex.length));
}

/**
 * Генерирует готовый профиль обфускации без Архитектора.
 * max      — AWG 3.1: все I1–I5, HPK, таймеры, флаги;
 * balanced — AWG 3.1: три цепочки, меньше нагрузки;
 * compat   — AWG 2.0: без HPK/таймеров/флагов, для старых клиентов.
 */
function generateObfProfile(preset, sni) {
    const mode = ['max', 'balanced', 'compat'].includes(preset) ? preset : 'balanced';
    const p = {};

    // Четыре непересекающихся диапазона H. Базы разнесены на 1e9, поэтому
    // даже максимальная ширина 8192 не создаёт пересечений.
    const bases = [1000000, 1100000000, 2100000000, 3100000000];
    for (let i = 0; i < 4; i++) {
        const width = obfRandomInt(4096, 8192);
        const start = bases[i] + obfRandomInt(0, 1000000);
        p['H' + (i + 1)] = `${start}-${start + width}`;
    }

    // S1–S3 не меньше 12 (nonce для HeaderProtectionKey), S4 не больше 32.
    const s1 = obfRandomInt(24, 96);
    let s2 = obfRandomInt(24, 96);
    if (s2 === s1 + 56) s2 = s1 + 55;
    p.S1 = String(s1);
    p.S2 = String(s2);
    p.S3 = String(obfRandomInt(24, 96));
    p.S4 = String(obfRandomInt(16, 32));

    const jmin = obfRandomInt(64, 256);
    p.Jmin = String(jmin);
    p.Jmax = String(jmin + obfRandomInt(160, 420));
    p.Jc = String(obfRandomInt(4, 10));

    const chains = mode === 'max' ? 5 : 3;
    for (let i = 0; i < chains; i++) p['I' + (i + 1)] = obfRandomizeCps(OBF_CPS_TEMPLATES[i]);
    if (sni && HOST_RE.test(String(sni))) {
        p.I1 = `<b 0x${awgArchitect.tlsClientHelloHex(String(sni))}><r ${obfRandomInt(40, 120)}>`;
    }

    if (mode !== 'compat') {
        p.HeaderProtectionKey = crypto.randomBytes(32).toString('base64');
        const cp = obfRandomInt(24, 80);
        p.ContentPaddingAddition = `${cp}-${cp + obfRandomInt(20, 80)}`;
        const ra = obfRandomInt(100, 110);
        p.RekeyAfterTime = `${ra}-${ra + obfRandomInt(10, 18)}`;
        const rt = obfRandomInt(4, 5);
        p.RekeyTimeout = `${rt}-${rt + obfRandomInt(1, 2)}`;
        const rj = obfRandomInt(170, 185);
        p.RejectAfterTime = `${rj}-${rj + obfRandomInt(8, 18)}`;
        const ka = obfRandomInt(8, 12);
        p.KeepaliveTimeout = `${ka}-${ka + obfRandomInt(3, 6)}`;
        const mh = obfRandomInt(8, 12);
        p.MaxHandshakeAttempts = `${mh}-${mh + obfRandomInt(2, 5)}`;
        p.RandomTrailers = '1';
        p.DisableCookies = '1';
    }

    return validateObf(p);
}

app.post('/api/obf/generate', checkAuth, (req, res) => {
    try {
        const body = req.body || {};
        const sni = String(body.sni || '').trim();
        if (sni && !HOST_RE.test(sni)) {
            return res.status(400).json({ error: 'Некорректный SNI-домен' });
        }
        if (body.version) {
            const g = awgArchitect.generate({
                version: body.version,
                profile: body.profile,
                intensity: body.intensity,
                sni,
                router: !!body.router,
                noHpk: !!body.noHpk,
                noPadding: !!body.noPadding,
                noTimers: !!body.noTimers,
                randomTrailers: !!body.randomTrailers,
                disableCookies: !!body.disableCookies
            });
            const params = validateObf(g.params);
            return res.json({
                engine: 'architect',
                version: g.version,
                profile: g.profile,
                intensity: g.intensity,
                sni: g.sni,
                params,
                versionDetected: detectObfVersion(params),
                audit: auditObf(params)
            });
        }
        const preset = body.preset || 'balanced';
        const params = generateObfProfile(preset, sni);
        res.json({
            preset: ['max', 'balanced', 'compat'].includes(preset) ? preset : 'balanced',
            sni,
            params,
            version: detectObfVersion(params),
            audit: auditObf(params)
        });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сгенерировать профиль: ' + e.message });
    }
});

function loadObfProfiles() {
    const j = readJson(OBF_PROFILES_FILE, { profiles: [] });
    return Array.isArray(j.profiles) ? j.profiles.filter(p => p && typeof p.name === 'string' && p.params) : [];
}
function saveObfProfiles(list) {
    ensureDir(DATA_DIR);
    writeJson(OBF_PROFILES_FILE, { profiles: list }, 0o600);
}

app.get('/api/obf/profiles', checkAuth, (req, res) => {
    let current = {};
    try {
        const confPath = serverConfPath();
        if (confPath && fs.existsSync(confPath)) current = readObfFromConf(fs.readFileSync(confPath, 'utf8'));
    } catch (e) { current = {}; }
    res.json({
        builtin: Object.entries(OBF_BUILTIN_PROFILES).map(([name, p]) => {
            const a = auditObf(p.params);
            return {
                name, title: p.title, params: p.params, builtin: true,
                level: p.level || a.level, score: a.score, note: p.note || ''
            };
        }),
        custom: loadObfProfiles().map(p => {
            const a = auditObf(p.params);
            return {
                name: p.name, title: p.title || p.name, params: p.params, builtin: false,
                level: a.level, score: a.score, note: a.version !== 'unknown' ? `AWG ${a.version}` : ''
            };
        }),
        current,
        currentAudit: auditObf(current)
    });
});

app.post('/api/obf/profiles', checkAuth, (req, res) => {
    const name = String((req.body && req.body.name) || '').trim();
    if (!/^[A-Za-z0-9А-Яа-яЁё _.-]{2,40}$/.test(name)) return res.status(400).json({ error: 'Имя профиля: 2–40 символов' });
    let params;
    try {
        params = validateObf((req.body && req.body.params) || extractObfFromAny(req.body && req.body.source));
    } catch (e) { return res.status(400).json({ error: e.message }); }
    if (!Object.keys(params).length) return res.status(400).json({ error: 'Нет параметров для сохранения' });
    const list = loadObfProfiles();
    const existing = list.find(p => p.name.toLowerCase() === name.toLowerCase());
    if (existing) { existing.params = params; existing.title = name; existing.updatedAt = new Date().toISOString(); }
    else list.push({ name, title: name, params, createdAt: new Date().toISOString() });
    saveObfProfiles(list);
    auditLog(req, `Сохранён профиль обфускации «${name}»`);
    res.json({ success: true, name, params });
});

app.delete('/api/obf/profiles/:name', checkAuth, (req, res) => {
    const name = String(req.params.name);
    const list = loadObfProfiles();
    const next = list.filter(p => p.name !== name);
    if (next.length === list.length) return res.status(404).json({ error: 'Профиль не найден' });
    saveObfProfiles(next);
    auditLog(req, `Удалён профиль обфускации «${name}»`);
    res.json({ success: true });
});

app.post('/api/obf/profiles/:name/apply', checkAuth, (req, res) => {
    const name = String(req.params.name);
    const builtin = OBF_BUILTIN_PROFILES[name];
    const custom = loadObfProfiles().find(p => p.name === name);
    const src = builtin ? builtin.params : (custom && custom.params);
    if (!src) return res.status(404).json({ error: 'Профиль не найден' });
    return applyObfParams(req, res, src, {
        regenClients: !!(req.body && req.body.regenClients),
        removeMissing: !!(req.body && req.body.removeMissing)
    });
});

app.get('/api/obf/export', checkAuth, (req, res) => {
    const confPath = serverConfPath();
    if (!confPath) return res.status(404).send('Конфиг сервера не найден');
    let content = '';
    try { content = fs.readFileSync(confPath, 'utf8'); } catch (e) { return res.status(500).send('Ошибка чтения'); }
    const obf = readObfFromConf(content);
    const ini = parseIni(content);
    const format = String(req.query.format || 'conf');

    if (format === 'json') {
        // Совместимо с импортом сайта-архитектора (Amnezia VpnConfig)
        const body = { ...obf, last_config: JSON.stringify({ ...obf, hostName: (ini.Peer && (ini.Peer || {}).Endpoint || '').split(':')[0] }) };
        const cfg = {
            containers: [{ container: 'amnezia-awg', awg: body }],
            defaultContainer: 'amnezia-awg',
            description: 'Servpanel obfuscation export',
            hostName: (ini.Peer && (ini.Peer || {}).Endpoint || '').split(':')[0] || ''
        };
        res.setHeader('Content-Disposition', 'attachment; filename="obfuscation.json"');
        return res.type('application/json').send(JSON.stringify(cfg, null, 4));
    }

    const lines = ['[Interface]', 'Address = 10.0.0.2/32', 'PrivateKey = <ВСТАВЬТЕ_СВОЙ_КЛЮЧ>'];
    for (const k of OBF_ALL_KEYS) if (obf[k] !== undefined) lines.push(`${k} = ${obf[k]}`);
    lines.push('', '[Peer]', 'PublicKey = <ПУБЛИЧНЫЙ_КЛЮЧ_СЕРВЕРА>',
        'AllowedIPs = 0.0.0.0/0, ::/0', 'Endpoint = <IP_СЕРВЕРА>:<ПОРТ>', 'PersistentKeepalive = 25', '');
    res.setHeader('Content-Disposition', 'attachment; filename="obfuscation-template.conf"');
    res.type('text/plain').send(lines.join('\n'));
});

// ---------------------------------------------------------------------------
// Конфиг AmneziaWG
// ---------------------------------------------------------------------------
app.get('/api/awg/server-name', checkAuth, (req, res) => {
    res.json({ name: serverDisplayName(), fileBase: serverFileBase() });
});

app.post('/api/awg/server-name', checkAuth, requireAdmin, (req, res) => {
    const name = String((req.body && req.body.name) || '').trim();
    if (!name || name.length > 64 || /[\r\n\t]/.test(name)) {
        return res.status(400).json({ error: 'Имя сервера: 1–64 символа, без переводов строк' });
    }
    try {
        fs.writeFileSync(AWG_SERVER_NAME_FILE, name + '\n', { mode: 0o600 });
        auditLog(req, `Имя сервера AWG: ${name}`);
        res.json({ success: true, name, fileBase: serverFileBase() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сохранить имя сервера: ' + e.message });
    }
});

app.get('/api/awg/config', checkAuth, (req, res) => {
    try {
        let confPath = null;
        if (req.query.file) {
            if (!EDITABLE_CONF.has(String(req.query.file))) return res.status(400).json({ error: 'Недопустимый путь' });
            if (fs.existsSync(String(req.query.file))) confPath = String(req.query.file);
        }
        if (!confPath) confPath = serverConfPath() || existingCascadeConf();
        if (!confPath) return res.status(404).json({ error: 'Конфиг не найден' });
        res.json({ content: fs.readFileSync(confPath, 'utf8'), file: confPath });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения конфига' }); }
});

app.post('/api/awg/config', checkAuth, (req, res) => {
    const { content, file } = req.body || {};
    if (!content || !file) return res.status(400).json({ error: 'Пустой конфиг' });
    if (!EDITABLE_CONF.has(String(file))) return res.status(400).json({ error: 'Недопустимый путь конфига' });
    if (String(content).length > 256 * 1024) return res.status(400).json({ error: 'Конфиг слишком большой' });
    if (!/^\s*\[Interface\]/im.test(content)) return res.status(400).json({ error: 'Конфиг должен содержать [Interface]' });
    try {
        auditLog(req, `Изменение конфигурации AWG: ${file}`);
        if (fs.existsSync(file)) writeRootFile(`${file}.bak_${Date.now()}`, fs.readFileSync(file, 'utf8'), '0600');
        writeRootFile(file, content, '0600');

        // Синхронизация ключей сервера (без shell-инъекций)
        try {
            const hpk = content.match(/HeaderProtectionKey\s*=\s*([^\r\n]+)/);
            const priv = content.match(/PrivateKey\s*=\s*([^\r\n]+)/);
            if (hpk) writeRootFile(path.join(AWG_DIR, 'server_hpk.key'), hpk[1].trim() + '\n', '0600');
            if (priv) {
                const cleanPriv = priv[1].trim();
                if (/^[A-Za-z0-9+/=]{20,128}$/.test(cleanPriv)) {
                    writeRootFile(path.join(AWG_DIR, 'server_priv.key'), cleanPriv + '\n', '0600');
                    try {
                        const privTmp = path.join(os.tmpdir(), 'panel-priv-' + crypto.randomBytes(6).toString('hex'));
                        fs.writeFileSync(privTmp, cleanPriv + '\n', { mode: 0o600 });
                        const pub = execFileSync('sudo', ['bash', '-c', `awg pubkey < ${privTmp}`], { encoding: 'utf8' }).trim();
                        try { fs.unlinkSync(privTmp); } catch (e2) { /* ignore */ }
                        if (pub) writeRootFile(path.join(AWG_DIR, 'server_pub.key'), pub + '\n', '0600');
                    } catch (e) { /* ignore */ }
                }
            }
        } catch (e) { /* ignore */ }

        const iface = path.basename(file, '.conf');
        try { sh('sudo', ['systemctl', 'restart', `awg-quick@${iface}`]); }
        catch (e) {
            try { sh('sudo', ['docker', 'restart', 'amnezia-awg']); } catch (e2) { /* ignore */ }
        }
        // Если правили awg1, возвращаем маршруты и переподключаем
        // «MTProto через EU» к новому туннелю.
        let cascade = null;
        if (String(file) === CASCADE_CONF || String(file) === CASCADE_CONF_LEGACY) {
            cascade = { routed: false, proxyReconnected: false, exitIp: '' };
            try {
                if (fs.existsSync(ROUTING_SCRIPT)) {
                    sh('sudo', ['bash', ROUTING_SCRIPT], { timeout: 180000 });
                    cascade.routed = true;
                }
            } catch (e) { cascade.routeError = e.message || String(e); }
            try {
                if (fs.existsSync(PROXY_CASCADE_FLAG_FILE)) {
                    const ip = proxyCascadeExitIp();
                    if (ip) {
                        applyProxyCascadeNatIp(ip);
                        for (const unit of ['telemt', 'kvguardd', 'mtproxyl']) {
                            try { sh('systemctl', ['restart', unit]); } catch (e) { /* ignore */ }
                        }
                        cascade.proxyReconnected = true;
                        cascade.exitIp = ip;
                    }
                }
            } catch (e) { cascade.proxyError = e.message || String(e); }
        }
        // Правка серверного awg0.conf может менять PrivateKey: кэш публичного
        // ключа и клиентские конфиги должны обновиться сразу.
        try { if (String(file) === String(serverConfPath())) ensureServerPublicKey({ force: true }); } catch (e) { /* ignore */ }
        res.json({ success: true, cascade });
    } catch (e) { res.status(500).json({ error: 'Ошибка сохранения конфига' }); }
});

// ---------------------------------------------------------------------------
// Каскад 2: релей без расшифровки на входе
// ---------------------------------------------------------------------------
const CASCADE2_FILE = path.join(DATA_DIR, '.cascade2.json');
const CASCADE2_SUBNET = '172.16.61.0/24';

function cascade2Read() {
    const j = readJson(CASCADE2_FILE, null) || {};
    const ruPort = Math.max(1, Math.min(65535, Number(j.ruPort) || 3977));
    return {
        type: j.type === 'relay' ? 'relay' : 'classic',
        enabled: !!j.enabled,
        ruPort,
        ruExitPort: Math.max(1, Math.min(65535, Number(j.ruExitPort) || (ruPort + 1))),
        ports: Array.isArray(j.ports) && j.ports.length ? j.ports.map(Number).filter(n => n > 0 && n < 65536) : [ruPort],
        euHost: String(j.euHost || ''),
        ruIp: String(j.ruIp || ''),
        ifaces: Array.isArray(j.ifaces) && j.ifaces.length ? j.ifaces : ['awg0'],
        updatedAt: Number(j.updatedAt) || 0
    };
}

function cascade2Write(patch) {
    const next = { ...cascade2Read(), ...(patch || {}), updatedAt: Date.now() };
    try { writeJson(CASCADE2_FILE, next, 0o600); } catch (e) { /* ignore */ }
    return next;
}

// Определяем тип каскада по факту: правила релея, пир eu_host, пометка ipset.
function cascade2Detect() {
    const out = { relay: false, role: '', euHost: '', ruIp: '', ports: [], ruPort: 0, ruExitPort: 0, ifaces: [] };

    // Вход RU: DNAT на UDP-порты в сторону удалённого адреса.
    try {
        const nat = String(shTry('sudo', ['iptables', '-t', 'nat', '-S', 'PREROUTING']) || '');
        const re = /-A PREROUTING(?: -i \S+)?(?: -s \S+)? -p udp(?: -m udp)? --dport (\d+) -j DNAT --to-destination ([\d.]+):(\d+)/g;
        let m;
        const byIp = new Map();
        while ((m = re.exec(nat))) {
            const port = Number(m[1]), ip = m[2], tport = Number(m[3]);
            if (port !== tport) continue;
            if (!byIp.has(ip)) byIp.set(ip, []);
            byIp.get(ip).push(port);
        }
        if (byIp.size) {
            const ip = [...byIp.keys()][0];
            out.euHost = ip;
            out.ports = byIp.get(ip).sort((a, b) => a - b);
            out.ruPort = out.ports[0];
            out.role = 'ru';
        }
    } catch (e) { /* ignore */ }

    // RU: интерфейс awg1 с пиром eu_host.
    let ruConf = '';
    try { ruConf = fs.readFileSync('/etc/amnezia/amneziawg/awg1.conf', 'utf8'); } catch (e) { ruConf = ''; }
    if (ruConf && !/^Endpoint\s*=/m.test(ruConf) && /#_Name\s*=\s*eu_host/.test(ruConf)) {
        out.role = out.role || 'ru';
        out.ruExitPort = Number((ruConf.match(/^ListenPort\s*=\s*(\d+)/m) || [])[1]) || out.ruExitPort;
    }

    // EU: пометка российских адресов на интерфейсах.
    try {
        const mangle = String(shTry('sudo', ['iptables', '-t', 'mangle', '-S', 'PREROUTING']) || '');
        const re = /-A PREROUTING -i (\S+) -m conntrack --ctstate [A-Z,]+ -m set --match-set ru dst -j MARK/g;
        let m;
        const list = [];
        while ((m = re.exec(mangle))) list.push(m[1]);
        if (list.length) {
            out.role = out.role || 'eu';
            out.ifaces = [...new Set(list)];
        }
    } catch (e) { /* ignore */ }

    // EU: клиентский awg1 с Endpoint на RU и таблица 3001 в сторону туннеля.
    // Вариант A каскада 2 (RU-клиент → EU-сервер) тоже имеет Endpoint, но
    // пир называется eu_host: это не EU-клиент, ruIp брать из Endpoint нельзя.
    if (ruConf && /^Endpoint\s*=/m.test(ruConf) &&
        !/#_Name\s*=\s*eu_host\b/.test(ruConf) && out.role !== 'ru') {
        const ep = ruConf.match(/^Endpoint\s*=\s*([\d.]+):(\d+)/m);
        if (ep) {
            out.role = out.role || 'eu';
            out.ruIp = ep[1];
            out.ruExitPort = Number(ep[2]) || out.ruExitPort;
        }
    }
    // EU: признак релея — клиентский awg1, не-RU локация и правило пометки.
    const notRu = !cascade2IpInRu(cascade2Ip());
    out.relay = !!out.euHost || (out.role === 'eu' && out.ifaces.length > 0) || (!!out.ruIp && notRu && out.ifaces.length > 0);
    return out;
}

function cascade2Ip() {
    try {
        const out = String(shTry('ip', ['-4', 'route', 'get', '1.1.1.1']) || '');
        return (out.match(/\bsrc\s+(\d+\.\d+\.\d+\.\d+)/) || [])[1] || '';
    } catch (e) { return ''; }
}

function cascade2Nets() {
    try { return Number(String(shTry('sudo', ['bash', '-c', "ipset list ru 2>/dev/null | grep -c '^[0-9]' || true"]) || '').trim()) || 0; }
    catch (e) { return 0; }
}

const C2_ROUTING_UNIT = 'cascade2-routing.service';
const C2_EU_ROUTING_UNIT = 'cascade2-routing-eu.service';
const C2_LIST_UNIT = 'cascade2-list.service';
const C2_EU_LIST_UNIT = 'cascade2-list-eu.service';
const C2_LIST_TIMER = 'cascade2-list.timer';
const C2_EU_LIST_TIMER = 'cascade2-list-eu.timer';
const C2_UNIT_DIR = '/etc/systemd/system';

// Роль каскада 2 по конфигу туннеля. Не зависит от iptables: после
// перезагрузки правила ещё не существуют, а конфиг awg1 уже на месте.
function cascade2LocalRole() {
    let awg1 = '';
    try { awg1 = fs.readFileSync('/etc/amnezia/amneziawg/awg1.conf', 'utf8'); } catch (e) { awg1 = ''; }
    if (!awg1) return '';
    if (/^Endpoint\s*=/m.test(awg1)) {
        // RU-клиент каскада 2: Endpoint на EU и пир eu_host.
        // EU-клиент старой схемы: Endpoint на RU и пир ru_host.
        return /#_Name\s*=\s*ru_host\b/.test(awg1) ? 'eu' : 'ru';
    }
    if (/^ListenPort\s*=/m.test(awg1) && /#_Name\s*=\s*ru_host\b/.test(awg1)) {
        // EU-сервер каскада 2: принимает RU-клиента.
        return 'eu';
    }
    return '';
}

function c2UnitState(name) {
    const file = path.join(C2_UNIT_DIR, name);
    return {
        unit: name,
        file: fs.existsSync(file),
        enabled: String(rootShTry('systemctl', ['is-enabled', name]) || '').trim() === 'enabled',
        active: ['active', 'activating'].includes(String(rootShTry('systemctl', ['is-active', name]) || '').trim())
    };
}

function c2RemoveUnit(name) {
    try { rootShTry('systemctl', ['disable', '--now', name], { timeout: 20000 }); } catch (e) { /* ignore */ }
    try { fs.unlinkSync(path.join(C2_UNIT_DIR, name)); } catch (e) { /* ignore */ }
}

function c2TimerSeconds(name) {
    try {
        const text = fs.readFileSync(path.join(C2_UNIT_DIR, name), 'utf8');
        const m = /OnUnitActiveSec=(\d+)s/.exec(text);
        return m ? Number(m[1]) || 0 : 0;
    } catch (e) { return 0; }
}

function c2ScheduleInfo() {
    const role = cascade2LocalRole() || cascadeRole();
    const isEu = role === 'eu';
    const timer = isEu ? C2_EU_LIST_TIMER : C2_LIST_TIMER;
    const service = isEu ? C2_EU_LIST_UNIT : C2_LIST_UNIT;
    const applicable = !!role && fs.existsSync(path.join(C2_UNIT_DIR, service));
    const active = applicable && String(rootShTry('systemctl', ['is-active', timer]) || '').trim() === 'active';
    return {
        applicable, role, timer, service,
        seconds: applicable ? c2TimerSeconds(timer) : 0,
        active
    };
}

function c2ZoneLines() {
    try {
        const text = fs.readFileSync('/root/awg/ru.zone', 'utf8');
        return text.split(/\s+/).filter(x => /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(x)).length;
    } catch (e) { return 0; }
}

function c2ProxyDropIns() {
    // Прокси должен стартовать после туннеля и после восстановления маршрутов,
    // иначе первые upstream-соединения уйдут напрямую с RU.
    const text = '[Unit]\nAfter=awg-quick@awg1.service cascade2-routing.service\n';
    for (const svc of ['telemt', 'mtproxyl', 'kvguardd']) {
        try { writeRootFile(path.join(C2_UNIT_DIR, svc + '.service.d', 'cascade2.conf'), text, '0644'); }
        catch (e) { /* юнита может не быть */ }
    }
}

// Идемпотентно создаёт и включает автозапуск каскада 2 на текущей стороне.
// Вызывается при старте панели, из миграции и по кнопке/API.
function ensureCascade2Persistence() {
    const st = cascade2Read();
    if (!st || !st.enabled) {
        for (const unit of [C2_ROUTING_UNIT, C2_EU_ROUTING_UNIT, C2_LIST_UNIT, C2_EU_LIST_UNIT, C2_LIST_TIMER, C2_EU_LIST_TIMER]) {
            c2RemoveUnit(unit);
        }
        try { fs.unlinkSync('/root/awg/cascade2-relay.sh'); } catch (e) { /* ignore */ }
        try { fs.unlinkSync('/root/awg/awg-routing-eu.sh'); } catch (e) { /* ignore */ }
        try { rootSh('systemctl', ['daemon-reload'], { timeout: 20000 }); } catch (e) { /* ignore */ }
        return { cascade: false, role: '', unit: '', file: false, unitEnabled: false, unitActive: false };
    }

    let role = cascade2LocalRole();
    if (!role) role = cascadeRole();
    if (!role) return { cascade: true, role: '', unit: '', error: 'не удалось определить роль каскада 2' };

    const det = cascade2Detect();
    if (role === 'ru') {
        c2RemoveUnit(C2_EU_ROUTING_UNIT);
        c2RemoveUnit(C2_EU_LIST_UNIT);
        c2RemoveUnit(C2_EU_LIST_TIMER);
        const ports = [...new Set([...(st.ports || []), ...(det.ports || [])]
            .map(Number).filter(n => n > 0 && n < 65536))];
        const euHost = String(st.euHost || det.euHost || '').trim();
        const euPort = Number(st.euPort) || ports[0] || 0;
        const ruExitPort = Number(st.ruExitPort) || Number(det.ruExitPort) || 0;
        const relayScript = cascade2Migrate.ruRelayScript({ euHost, ports, euPort, ruExitPort });
        let changed = true;
        try { changed = fs.readFileSync('/root/awg/cascade2-relay.sh', 'utf8') !== relayScript; } catch (e) { changed = true; }
        writeRootFile('/root/awg/cascade2-relay.sh', relayScript, '0755');
        if (!fs.existsSync(ROUTING_SCRIPT) && euHost) {
            writeRootFile(ROUTING_SCRIPT, sshBuild.routingScript(euHost, '172.16.17.0/24', [''], []), '0755');
            changed = true;
        }
        c2ProxyDropIns();
        writeRootFile(path.join(C2_UNIT_DIR, C2_ROUTING_UNIT), cascade2Migrate.routingUnit('ru'), '0644');
        writeRootFile(path.join(C2_UNIT_DIR, C2_LIST_UNIT), cascade2Migrate.listRefreshUnit('ru'), '0644');
        try {
            rootSh('systemctl', ['daemon-reload'], { timeout: 20000 });
            rootSh('systemctl', ['enable', C2_ROUTING_UNIT], { timeout: 20000 });
            const active = c2UnitState(C2_ROUTING_UNIT).active;
            if (active && changed) {
                rootSh('systemctl', ['restart', '--no-block', C2_ROUTING_UNIT], { timeout: 20000 });
            } else if (!active) {
                rootSh('systemctl', ['start', '--no-block', C2_ROUTING_UNIT], { timeout: 20000 });
            }
        } catch (e) {
            return { cascade: true, role, unit: C2_ROUTING_UNIT, error: e.message };
        }
        const u = c2UnitState(C2_ROUTING_UNIT);
        return { cascade: true, role, unit: u.unit, file: u.file, unitEnabled: u.enabled, unitActive: u.active };
    }

    c2RemoveUnit(C2_ROUTING_UNIT);
    c2RemoveUnit(C2_LIST_UNIT);
    c2RemoveUnit(C2_LIST_TIMER);
    const ifaces = [...new Set([...(st.ifaces || []), ...(det.ifaces || [])].filter(Boolean))];
    const euScript = cascade2Migrate.euRoutingScript(ifaces);
    let changed = true;
    try { changed = fs.readFileSync('/root/awg/awg-routing-eu.sh', 'utf8') !== euScript; } catch (e) { changed = true; }
    writeRootFile('/root/awg/awg-routing-eu.sh', euScript, '0755');
    writeRootFile(path.join(C2_UNIT_DIR, C2_EU_ROUTING_UNIT), cascade2Migrate.routingUnit('eu'), '0644');
    writeRootFile(path.join(C2_UNIT_DIR, C2_EU_LIST_UNIT), cascade2Migrate.listRefreshUnit('eu'), '0644');
    try {
        rootSh('systemctl', ['daemon-reload'], { timeout: 20000 });
        rootSh('systemctl', ['enable', C2_EU_ROUTING_UNIT], { timeout: 20000 });
        const active = c2UnitState(C2_EU_ROUTING_UNIT).active;
        if (active && changed) {
            rootSh('systemctl', ['restart', '--no-block', C2_EU_ROUTING_UNIT], { timeout: 20000 });
        } else if (!active) {
            rootSh('systemctl', ['start', '--no-block', C2_EU_ROUTING_UNIT], { timeout: 20000 });
        }
    } catch (e) {
        return { cascade: true, role, unit: C2_EU_ROUTING_UNIT, error: e.message };
    }
    const u = c2UnitState(C2_EU_ROUTING_UNIT);
    return { cascade: true, role, unit: u.unit, file: u.file, unitEnabled: u.enabled, unitActive: u.active };
}

function cascade2Counters(iface) {
    const out = { ruBytes: 0, ruPackets: 0, totalRx: 0, totalTx: 0, euBytes: 0 };
    try {
        const m = String(shTry('sudo', ['iptables', '-t', 'mangle', '-L', 'PREROUTING', '-v', '-n', '-x']) || '');
        for (const line of m.split('\n')) {
            if (!line.includes('match-set ru dst') || !line.includes('MARK')) continue;
            const t = line.trim().split(/\s+/);
            out.ruPackets = Number(t[0]) || 0;
            out.ruBytes = Number(t[1]) || 0;
        }
    } catch (e) { /* ignore */ }
    try { out.totalRx = Number(String(shTry('sudo', ['cat', '/sys/class/net/' + iface + '/statistics/rx_bytes']) || '0').trim()) || 0; } catch (e) { /* ignore */ }
    try { out.totalTx = Number(String(shTry('sudo', ['cat', '/sys/class/net/' + iface + '/statistics/tx_bytes']) || '0').trim()) || 0; } catch (e) { /* ignore */ }
    // На входе нет клиентского интерфейса: берём DNAT-счётчики входа.
    if (!out.totalRx) {
        try {
            const nat = String(shTry('sudo', ['iptables', '-t', 'nat', '-L', 'PREROUTING', '-v', '-n', '-x']) || '');
            let bytes = 0, pkts = 0;
            for (const line of nat.split('\n')) {
                if (!line.includes('DNAT') || !line.includes('to:')) continue;
                const t = line.trim().split(/\s+/);
                pkts += Number(t[0]) || 0;
                bytes += Number(t[1]) || 0;
            }
            out.totalRx = bytes;
            out.ruBytes = bytes;
            out.ruPackets = pkts;
        } catch (e) { /* ignore */ }
    }
    // На входе (RU) показатели другие: «На EU» — прошедшее через релей (DNAT),
    // «Выход с RU» — байты интерфейса российского выхода.
    if (cascadeRole() !== 'eu') {
        let dnatBytes = 0, dnatPkts = 0;
        try {
            const nat = String(shTry('sudo', ['iptables', '-t', 'nat', '-L', 'PREROUTING', '-v', '-n', '-x']) || '');
            for (const line of nat.split('\n')) {
                if (!line.includes('DNAT') || !line.includes('to:')) continue;
                const t = line.trim().split(/\s+/);
                dnatPkts += Number(t[0]) || 0;
                dnatBytes += Number(t[1]) || 0;
            }
        } catch (e) { /* ignore */ }
        const exit = readIfaceBytes('awg1') || readIfaceBytes('awg0') || { rx: 0, tx: 0 };
        const curExit = (Number(exit.rx) || 0) + (Number(exit.tx) || 0);
        let exitBase = Number(cascade2Read().exitBase) || 0;
        if (!exitBase) { cascade2Write({ exitBase: curExit }); exitBase = curExit; }
        out.euBytes = dnatBytes;
        out.ruBytes = Math.max(0, curExit - exitBase);
        out.totalRx = dnatBytes;
        out.totalTx = out.ruBytes;
        out.ruPackets = dnatPkts;
        return out;
    }
    out.euBytes = Math.max(0, out.totalRx - out.ruBytes);
    return out;
}

function cascade2HandshakeAge(iface) {
    try {
        const out = String(shTry('sudo', ['bash', '-c', 'awg show ' + iface + ' latest-handshakes 2>/dev/null || true']) || '');
        let last = 0;
        for (const line of out.split('\n')) {
            const ts = Number((line.trim().split(/\s+/) || [])[1]) || 0;
            if (ts > last) last = ts;
        }
        return last ? Math.max(0, Math.floor(Date.now() / 1000) - last) : -1;
    } catch (e) { return -1; }
}

function cascade2IpInRu(ip) {
    if (!ip) return false;
    try { return /is in set ru/i.test(String(shTry('sudo', ['ipset', 'test', 'ru', ip]) || '')); }
    catch (e) { return false; }
}

function cascade2ClientEndpoint() {
    const st = cascade2Read();
    if (st.clientEndpoint) return st.clientEndpoint;
    if (st.ruIp && st.ruPort) return st.ruIp + ':' + st.ruPort;
    const det = cascade2Detect();
    if (det.role === 'eu' && det.ruIp) return det.ruIp + ':' + (st.ruPort || det.ruPort || 3977);
    // На RU клиенты входят в релей по адресу самого RU, а не EU.
    if (det.role === 'ru' && (det.euHost || det.relay)) return cascade2Ip() + ':' + (st.ruPort || det.ruPort || 3977);
    return '';
}

function cascade2ObfFrom(text) {
    const lines = String(text || '').split('\n').filter(l => /^(H[1-4]|S[1-4]|Jc|Jmin|Jmax|I[1-5])\s*=/.test(l.trim()));
    if (lines.length >= 8) return lines.join('\n');
    return [
        'H1 = 548988581-549025541', 'H2 = 1051695478-1051732125',
        'H3 = 1641923967-1641930321', 'H4 = 1878594145-1878643809',
        'S1 = 23', 'S2 = 8', 'S3 = 7', 'S4 = 1', 'Jc = 6', 'Jmin = 380', 'Jmax = 628',
        'I1 = <b 0xc00000000108943869e5><rc 20><r 44>',
        'I2 = <rc 6><b 0xf2f6ffc3><r 39><rd 4>',
        'I3 = <rc 16><b 0xc8d3807026><r 30><rd 4>',
        'I4 = <rc 13><b 0xa05c1e><r 95><rd 6>',
        'I5 = <rc 12><b 0x1a59915755><r 116><rd 8>'
    ].join('\n');
}

function x25519Pair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    return {
        priv: privateKey.export({ format: 'der', type: 'pkcs8' }).slice(-32).toString('base64'),
        pub: publicKey.export({ format: 'der', type: 'spki' }).slice(-32).toString('base64')
    };
}

function x25519PubFromPriv(priv) {
    try {
        const raw = Buffer.from(String(priv || '').trim(), 'base64');
        if (raw.length !== 32) return '';
        const der = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]);
        const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
        return crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).slice(-32).toString('base64');
    } catch (e) { return ''; }
}

async function cascade2Peer(base, user, pass, pathname, body) {
    const root = base.replace(/\/$/, '');
    const login = await fetch(root + '/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: user, password: pass })
    });
    if (!login.ok) throw new Error('EU: логин ' + login.status);
    const cookie = (login.headers.getSetCookie ? login.headers.getSetCookie() : [login.headers.get('set-cookie')])
        .filter(Boolean).map(c => c.split(';')[0]).join('; ');
    const r = await fetch(root + pathname, {
        method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
        body: JSON.stringify(body || {})
    });
    const t = await r.text();
    if (!r.ok) throw new Error('EU: ' + r.status + ' ' + t.slice(0, 200));
    try { return JSON.parse(t); } catch (e) { return { raw: t }; }
}

// Диагностика правил каскада 2: nat/mangle/ip rule без изменения состояния.
app.get('/api/cascade2/rules', checkAuth, requireAdmin, (req, res) => {
    const sh = (cmd, args) => String(shTry('sudo', [cmd, ...args]) || '');
    try {
        res.json({
            success: true,
            natPrerouting: sh('iptables', ['-t', 'nat', '-S', 'PREROUTING']),
            natPostrouting: sh('iptables', ['-t', 'nat', '-S', 'POSTROUTING']),
            forward: sh('iptables', ['-S', 'FORWARD']),
            mangle: sh('iptables', ['-t', 'mangle', '-S', 'PREROUTING']),
            iprule: sh('ip', ['rule', 'show']),
            table3001: sh('ip', ['route', 'show', 'table', '3001']),
            ipforward: sh('sysctl', ['-n', 'net.ipv4.ip_forward']).trim(),
            awg0Listen: sh('awg', ['show', 'awg0', 'listen-port']).trim(),
            awg1Listen: sh('awg', ['show', 'awg1', 'listen-port']).trim(),
            splitEu: sh('iptables', ['-t', 'mangle', '-S', 'AWG_SPLIT_EU'])
        });
    } catch (e) {
        res.status(500).json({ error: 'rules: ' + (e.message || e) });
    }
});

// Ремонт правил релея на RU: убираем устаревшие DNAT на те же порты
// (например, 3977 -> EU:443) и заново ставим корректные DNAT/FORWARD/MASQUERADE.
app.post('/api/cascade2/repair', checkAuth, requireAdmin, (req, res) => {
    try {
        const st = cascade2Read();
        const det = cascade2Detect();
        if (det.role !== 'ru' || !det.euHost) throw new Error('Это не RU-сторона релея');
        const euHost = det.euHost;
        const ports = [...new Set([...(st.ports || []), ...(det.ports || [])])]
            .map(Number).filter(p => p > 0 && p < 65536);
        if (!ports.length) throw new Error('Нет портов релея');
        const targetPort = Number((req.body || {}).targetPort) || ports[0];

        const ipt = (args, table) => {
            const full = table ? ['-t', table, ...args] : args;
            try { sh('sudo', ['iptables', ...full]); return true; } catch (e) { return false; }
        };
        const ensure = (table, spec) => {
            const del = ['-C', ...spec];
            if (!ipt(del, table)) ipt(['-A', ...spec], table);
        };

        // 1. Удаляем все DNAT/REDIRECT на порты релея (включая старые 3977 -> EU:443).
        const listed = String(shTry('sudo', ['iptables', '-t', 'nat', '-S', 'PREROUTING']) || '').split(/\r?\n/);
        let removed = 0;
        for (const line of listed) {
            const m = /--dport (\d+)\b/.exec(line);
            if (!m || !/ -j (DNAT|REDIRECT)\b/.test(line)) continue;
            if (!ports.includes(Number(m[1]))) continue;
            const tail = line.replace(/^-A PREROUTING\s+/, '').split(/\s+/).filter(Boolean);
            if (ipt(['-D', 'PREROUTING', ...tail], 'nat')) removed++;
        }

        // 2. Ставим корректные DNAT/FORWARD/MASQUERADE.
        for (const pt of ports) {
            ensure('nat', ['PREROUTING', '-p', 'udp', '--dport', String(pt), '-j', 'DNAT', '--to-destination', euHost + ':' + targetPort]);
            ensure(null, ['FORWARD', '-d', euHost, '-p', 'udp', '--dport', String(pt), '-j', 'ACCEPT']);
            ensure(null, ['FORWARD', '-s', euHost, '-p', 'udp', '--sport', String(pt), '-j', 'ACCEPT']);
            ensure('nat', ['POSTROUTING', '-p', 'udp', '-d', euHost, '--dport', String(pt), '-j', 'MASQUERADE']);
        }
        auditLog(req, 'Каскад 2: правила релея пересобраны (' + ports.join(',') + '), удалено старых: ' + removed);
        res.json({ success: true, ports, euHost, removed });
    } catch (e) {
        res.status(500).json({ error: 'Ремонт релея: ' + (e.message || e) });
    }
});

// Мягкий перенос каскада 1 → 2 по SSH (вариант 2).
let c2MigrateJob = null;
app.post('/api/cascade2/migrate-ssh', checkAuth, requireAdmin, (req, res) => {
    if (c2MigrateJob && c2MigrateJob.running) return res.status(409).json({ error: 'Миграция уже выполняется' });
    const b = req.body || {};
    const mode = b.mode === 'clean' ? 'clean' : (b.mode === 'reuse' ? 'reuse' : 'soft');
    const role = b.role === 'eu' ? 'eu' : 'ru';
    const version = ['3.1', '2.0', '1.5'].includes(String(b.version)) ? String(b.version) : '2.0';
    const awgPortNum = Number(b.port);
    const awgPort = Number.isInteger(awgPortNum) && awgPortNum >= 1 && awgPortNum <= 65535 ? awgPortNum : 3977;
    const savedC2 = cascade2Read();
    const relayPorts = [...new Set((Array.isArray(b.relayPorts) ? b.relayPorts : [])
        .map(Number).filter(n => n > 0 && n < 65536))];
    if (!relayPorts.length && savedC2.type === 'relay' && savedC2.enabled) {
        for (const p of (savedC2.ports || [])) if (!relayPorts.includes(Number(p))) relayPorts.push(Number(p));
    }
    const tunnelPort = Number(b.tunnelPort) || 0;
    const oldPorts = [...new Set([
        ...(savedC2.ports || []).map(Number),
        Number(savedC2.ruExitPort) || 0
    ].filter(n => n > 0 && n < 65536))];
    const ifaces = Array.isArray(b.ifaces) ? b.ifaces.filter(Boolean) : ['awg0'];
    const host = String(b.peerHost || '').replace(/^https?:\/\//i, '').replace(/[:/].*$/, '').trim();
    const port = Number(b.peerPort) || 22;
    const user = String(b.peerUser || 'root').trim() || 'root';
    const pass = String(b.peerPass || '');
    if (!host || !pass) return res.status(400).json({ error: 'Нужны IP второй стороны и пароль root' });

    const job = { running: true, ok: false, error: '', steps: [], log: '', startedAt: Date.now(), finishedAt: null, result: null };
    c2MigrateJob = job;
    const push = (title, text) => {
        job.steps.push({ at: Date.now(), title, text: String(text || '') });
        job.log += '[' + new Date().toISOString().slice(11, 19) + '] ' + title + ': ' + text + '\n';
    };

    if (mode === 'clean' || mode === 'reuse') {
        // Полную установку запускаем только с панели входа: она ставит AWG на
        // обе стороны и собирает каскад 1, который умеет переживать перезагрузки.
        if (role !== 'ru') {
            c2MigrateJob = null;
            return res.status(400).json({ error: 'Полную установку запускайте с панели RU-входа' });
        }
        // После полной очистки порты берём из свежего awg0, а не из старого состояния.
        if (mode === 'clean') relayPorts.length = 0;
        let obf = null;
        if (mode === 'clean') {
            try {
                obf = cascadeObfParams(b, version);
            } catch (e) {
                c2MigrateJob = null;
                return res.status(400).json({ error: 'Обфускация: ' + e.message });
            }
        }
        const pending = {
            stage: 'build',
            createdAt: Date.now(),
            build: { host, port, user, pass },
            buildOpts: {
                version, role: 'ru', euSubnet: '172.16.61.0/24', obf,
                ifaces: ifaces.filter(i => IFACE_RE.test(i)), extraRuNets: [],
                port: awgPort, keepPackages: true
            },
            migrate: {
                role, peerHost: host, peerPort: port, peerUser: user, peerPass: pass,
                relayPorts, tunnelPort, ifaces, oldPorts,
                createClient: String(b.createClient || '').trim(),
                cleanRu: mode === 'clean'
            }
        };
        push(mode === 'clean' ? 'Очистка' : 'Проверка',
            mode === 'clean'
                ? 'Удаляю AWG и правила каскада на второй стороне…'
                : 'Пакеты AWG сохраняются: проверяю и доустанавливаю конфигурацию без purge…');
        (async () => {
            try {
                if (mode === 'clean') {
                    await sshRunner.run({ host, port, user, pass }, cascade2Migrate.PURGE_AWG, 600000);
                    push('Очистка', 'AWG удалён на ' + host + '. Удаляю на этом сервере…');
                    rootSh('bash', ['-c', cascade2Migrate.PURGE_AWG], { timeout: 600000 });
                    cascade2Write({ type: 'classic', enabled: false, ports: [], euHost: '', ruIp: '' });
                }
                push('Установка', (mode === 'clean' ? 'Ставлю AWG ' : 'Использую/доустанавливаю AWG ') + version + ' и собираю каскад 1 на обоих серверах…');
                saveC2Clean(pending);
                startC2CleanBuild(pending);
            } catch (e) {
                job.running = false;
                job.ok = false;
                job.error = String((e && e.message) || e);
                push('Ошибка', job.error);
                clearC2Clean();
            }
        })();
        auditLog(req, 'Каскад 2: ' + (mode === 'clean' ? 'полная установка' : 'установка с сохранением пакетов') + ' (AWG ' + version + ', порт ' + awgPort + ')');
        return res.json({ success: true, running: true, mode });
    }

    (async () => {
        try {
            const result = await cascade2Migrate.migrate({
                role,
                peerHost: b.peerHost,
                peerPort: b.peerPort,
                peerUser: b.peerUser,
                peerPass: b.peerPass,
                relayPorts: relayPorts,
                tunnelPort: tunnelPort,
                oldPorts: oldPorts,
                ifaces: b.ifaces,
                allowEmpty: b.allowEmpty === true || (savedC2.type === 'relay' && savedC2.enabled),
                createClient: String(b.createClient || '').trim(),
                cleanRu: b.cleanRu === true,
                localIp: cascade2Ip(),
                ruTunnelKeys: x25519Pair(),
                euTunnelKeys: x25519Pair()
            }, push);
            cascade2Write({ ...result.state });
            job.ok = true;
            job.result = result;
            push('Итог', 'Перенос завершён: клиентов ' + result.peers + ', порты ' + result.ports.join(',') +
                (result.createdClient ? ', создан клиент ' + result.createdClient : ''));
            auditLog(req, 'Каскад 2: мягкий перенос выполнен, порты ' + result.ports.join(','));
        } catch (e) {
            job.ok = false;
            job.error = String((e && e.message) || e);
            push('Ошибка', job.error);
        } finally {
            job.running = false;
            job.finishedAt = Date.now();
        }
    })();
    res.json({ success: true, running: true });
});

app.get('/api/cascade2/migrate-ssh/status', checkAuth, requireAdmin, (req, res) => {
    const j = c2MigrateJob;
    res.json({
        success: true,
        job: j ? {
            running: j.running, ok: j.ok, error: j.error, steps: j.steps,
            log: String(j.log || '').slice(-8000),
            startedAt: j.startedAt, finishedAt: j.finishedAt, result: j.result
        } : null
    });
});

app.get('/api/cascade2/status', checkAuth, (req, res) => {
    const saved = cascade2Read();
    const det = cascade2Detect();
    const st = { ...saved };
    if (det.relay) {
        st.type = 'relay';
        st.enabled = true;
        if (det.ports.length) { st.ports = det.ports; st.ruPort = det.ports[0]; }
        if (det.euHost) st.euHost = det.euHost;
        if (det.ruIp) st.ruIp = det.ruIp;
        if (det.ruExitPort) st.ruExitPort = det.ruExitPort;
        if (det.ifaces.length) st.ifaces = det.ifaces;
        if (det.role === 'ru') st.ifaces = [];
    }
    const iface = st.ifaces[0] || 'awg0';
    const role = cascade2LocalRole() || det.role || cascadeRole();
    const persistUnit = role === 'eu' ? C2_EU_ROUTING_UNIT : C2_ROUTING_UNIT;
    const payload = {
        success: true, state: st, role, detected: det,
        euIfaces: cascadeRole() === 'eu' ? existingIfaces() : (st.euIfaces || []),
        clientEndpoint: cascade2ClientEndpoint(),
        counters: cascade2Counters(iface), nets: cascade2Nets(),
        tunnel: { iface: 'awg1', age: cascade2HandshakeAge('awg1') },
        persistence: c2UnitState(persistUnit)
    };
    if (!isAdminSession(req)) {
        st.euHost = '';
        st.ruIp = '';
        st.clientEndpoint = '';
        det.euHost = '';
        det.ruIp = '';
        payload.clientEndpoint = '';
    }
    res.json(payload);
});

app.post('/api/cascade2/persist', checkAuth, requireAdmin, (req, res) => {
    try {
        const r = ensureCascade2Persistence();
        if (r.error) return res.status(400).json({ success: false, error: r.error, ...r });
        const unit = r.unit || '';
        const u = unit ? c2UnitState(unit) : null;
        auditLog(req, 'Каскад 2: автозапуск ' + (unit || '—'));
        res.json({ success: true, ...r, persistence: u });
    } catch (e) {
        res.status(500).json({ error: 'Автозапуск каскада 2: ' + (e.message || e) });
    }
});

app.get('/api/cascade2/schedule', checkAuth, requireAdmin, (req, res) => {
    try {
        res.json({ success: true, ...c2ScheduleInfo() });
    } catch (e) {
        res.status(500).json({ error: 'Расписание каскада 2: ' + (e.message || e) });
    }
});

app.post('/api/cascade2/schedule', checkAuth, requireAdmin, (req, res) => {
    const intervals = { '5m': 300, '1h': 3600, '6h': 21600, '24h': 86400, off: 0 };
    const key = String((req.body && req.body.interval) || '24h');
    if (!Object.prototype.hasOwnProperty.call(intervals, key)) {
        return res.status(400).json({ error: 'Недопустимый интервал' });
    }
    try {
        let info = c2ScheduleInfo();
        if (!info.applicable) {
            try { ensureCascade2Persistence(); } catch (e) { /* ignore */ }
            info = c2ScheduleInfo();
        }
        if (!info.applicable) return res.status(400).json({ error: 'Автозапуск каскада 2 не настроен' });
        const seconds = intervals[key];
        if (!seconds) {
            rootShTry('systemctl', ['disable', '--now', info.timer], { timeout: 20000 });
            try { fs.unlinkSync(path.join(C2_UNIT_DIR, info.timer)); } catch (e) { /* ignore */ }
            try { rootSh('systemctl', ['daemon-reload'], { timeout: 20000 }); } catch (e) { /* ignore */ }
            auditLog(req, 'Каскад 2: автообновление списка RU выключено');
            return res.json({ success: true, ...c2ScheduleInfo() });
        }
        const timerText = [
            '[Unit]',
            'Description=Servpanel cascade 2 list refresh (' + (info.role === 'eu' ? 'EU' : 'RU') + ')',
            '',
            '[Timer]',
            'OnBootSec=300s',
            'OnUnitActiveSec=' + seconds + 's',
            'Unit=' + info.service,
            '',
            '[Install]',
            'WantedBy=timers.target',
            ''
        ].join('\n');
        writeRootFile(path.join(C2_UNIT_DIR, info.timer), timerText, '0644');
        rootSh('systemctl', ['daemon-reload'], { timeout: 20000 });
        rootSh('systemctl', ['enable', '--now', info.timer], { timeout: 20000 });
        // Перезапуск применяет новый интервал, если таймер уже был активен.
        rootSh('systemctl', ['restart', info.timer], { timeout: 20000 });
        // Сразу обновляем список, не дожидаясь первого срабатывания таймера.
        rootSh('systemctl', ['start', '--no-block', info.service], { timeout: 20000 });
        auditLog(req, 'Каскад 2: автообновление списка RU — ' + key);
        res.json({ success: true, ...c2ScheduleInfo() });
    } catch (e) {
        res.status(500).json({ error: 'Расписание каскада 2: ' + (e.message || e) });
    }
});

app.post('/api/cascade2/refresh', checkAuth, requireAdmin, (req, res) => {
    try {
        const info = c2ScheduleInfo();
        if (!info.applicable) return res.status(400).json({ error: 'Автозапуск каскада 2 не настроен' });
        const before = cascade2Nets();
        try {
            rootSh('systemctl', ['restart', info.service], { timeout: 240000 });
        } catch (e) {
            return res.status(500).json({ error: 'Не удалось обновить список RU: ' + (e.message || e) });
        }
        const count = cascade2Nets();
        const zoneLines = c2ZoneLines();
        res.json({
            success: true, role: info.role, count, zoneLines,
            added: Math.max(0, count - before),
            removed: Math.max(0, before - count),
            before
        });
    } catch (e) {
        res.status(500).json({ error: 'Обновление списка RU: ' + (e.message || e) });
    }
});

// EU: принять клиентов со входа, поднять туннель к RU, фильтровать RU-адреса.
app.post('/api/cascade2/apply', checkAuth, requireAdmin, (req, res) => {
    const b = req.body || {};
    try {
        const ruHost = String(b.ruHost || '').trim();
        const ruExitPort = Math.max(1, Math.min(65535, Number(b.ruExitPort) || 3978));
        const euPriv = String(b.euPrivKey || '').trim();
        const ruPub = String(b.ruPubKey || '').trim();
        const obf = cascade2ObfFrom(b.obf);
        const ifaces = (Array.isArray(b.ifaces) ? b.ifaces : ['awg0']).filter(i => existingIfaces().includes(i));
        if (!ruHost || !euPriv || !ruPub) throw new Error('Нужны ruHost, euPrivKey, ruPubKey');
        if (!ifaces.length) throw new Error('Выберите интерфейсы фильтрации');

        // 1. Клиенты со старого каскада: их пиры переезжают на EU как есть.
        let base = '';
        try { base = String(shTry('cat', ['/etc/amnezia/amneziawg/awg0.conf']) || ''); } catch (e) { base = ''; }
        const keepLocal = (base.match(/\[Peer\][\s\S]*?(?=\[Peer\]|$)/g) || [])
            .filter(p => !/172\.16\.17\./.test(p));
        const migrated = (Array.isArray(b.clients) ? b.clients : []).join('\n\n');
        const ifacePart = base.split(/\[Peer\]/)[0].replace(/^ListenPort\s*=.*$/m, 'ListenPort = ' + (Number(b.euPort) || 3977));
        const newConf = ifacePart.trimEnd() + '\n\n' +
            (keepLocal.join('\n\n') ? keepLocal.join('\n\n') + '\n\n' : '') + migrated + '\n';
        writeRootFile('/etc/amnezia/amneziawg/awg0.conf', newConf, '0600');
        try { sh('sudo', ['systemctl', 'restart', 'awg-quick@awg0'], { timeout: 60000 }); } catch (e) { /* ignore */ }

        // 2. Туннель к RU для российского выхода.
        const conf = [
            '[Interface]', obf,
            'PrivateKey = ' + euPriv,
            'Address = 172.16.62.2/24',
            'MTU = 1280',
            'Table = off',
            '',
            '[Peer]',
            'PublicKey = ' + ruPub,
            'Endpoint = ' + ruHost + ':' + ruExitPort,
            'AllowedIPs = 0.0.0.0/0, ::/0',
            'PersistentKeepalive = 25',
            ''
        ].join('\n');
        writeRootFile('/etc/amnezia/amneziawg/awg1.conf', conf, '0600');
        try { sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@awg1'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        try { sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1'], { timeout: 60000 }); } catch (e) { /* ignore */ }

        // 3. Российские сети и пометка (ipset только на новые соединения).
        const zone = '/root/awg/ru.zone';
        if (!fs.existsSync(zone) || fs.statSync(zone).size < 2048) throw new Error('Нет списка российских сетей (ru.zone)');
        const nets = fs.readFileSync(zone, 'utf8').split(/\s+/).filter(x => /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(x));
        writeRootFile('/root/awg/ru-restore.txt', nets.map(n => 'add ru_tmp ' + n).join('\n') + '\n', '0644');
        const markIf = ifaces.map(i => '-i ' + i).join(' ');
        sh('sudo', ['bash', '-c',
            'ipset create ru hash:net -exist; ipset create ru_tmp hash:net -exist; ipset flush ru_tmp; ' +
            'ipset restore -exist < /root/awg/ru-restore.txt; ipset swap ru_tmp ru; ipset destroy ru_tmp; ' +
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate NEW,INVALID -m set --match-set ru dst -j MARK --set-xmark 0x3001/0xffffffff 2>/dev/null || break; done; ' +
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate NEW,INVALID -j CONNMARK --save-mark 2>/dev/null || break; done; ' +
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j CONNMARK --restore-mark 2>/dev/null || break; done; ' +
            'iptables -t mangle -I PREROUTING 1 ' + markIf + ' -m conntrack --ctstate NEW,INVALID -m set --match-set ru dst -j MARK --set-xmark 0x3001/0xffffffff; ' +
            'iptables -t mangle -I PREROUTING 2 ' + markIf + ' -m conntrack --ctstate NEW,INVALID -j CONNMARK --save-mark; ' +
            'iptables -t mangle -I PREROUTING 3 ' + markIf + ' -m conntrack --ctstate ESTABLISHED,RELATED -j CONNMARK --restore-mark; ' +
            'ip rule del fwmark 0x3001 table 3001 2>/dev/null || true; ' +
            'ip rule add fwmark 0x3001 table 3001 priority 9000; ' +
            'ip route replace default dev awg1 table 3001; ' +
            'iptables -C FORWARD -i awg1 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i awg1 -j ACCEPT; ' +
            'iptables -C FORWARD -o awg1 -j ACCEPT 2>/dev/null || iptables -I FORWARD 2 -o awg1 -j ACCEPT; ' +
            'echo OK'], { timeout: 240000 });

        const st = cascade2Write({ type: 'relay', enabled: true, euHost: cascade2Ip(), ifaces });
        try { ensureCascade2Persistence(); } catch (e) { /* автозапуск не должен ломать настройку */ }
        auditLog(req, 'Каскад 2: EU настроен (' + ifaces.join(', ') + ')');
        res.json({ success: true, state: st, nets: cascade2Nets(), tunnel: cascade2HandshakeAge('awg1'), available: existingIfaces() });
    } catch (e) {
        res.status(500).json({ error: 'Каскад 2 (EU): ' + (e.message || e) });
    }
});

// Выключение релея: снимаем правила и возвращаем обычный каскад.
app.post('/api/cascade2/disable', checkAuth, requireAdmin, (req, res) => {
    try {
        const st = cascade2Read();
        let rules = '';
        for (const pt of (st.ports || [])) {
            if (st.euHost) {
                rules += 'iptables -t nat -D PREROUTING -p udp --dport ' + pt + ' -j DNAT --to-destination ' + st.euHost + ':' + pt + ' 2>/dev/null || true; ' +
                    'iptables -D FORWARD -d ' + st.euHost + ' -p udp --dport ' + pt + ' -j ACCEPT 2>/dev/null || true; ' +
                    'iptables -D FORWARD -s ' + st.euHost + ' -p udp --sport ' + pt + ' -j ACCEPT 2>/dev/null || true; ' +
                    'iptables -t nat -D POSTROUTING -p udp -d ' + st.euHost + ' --dport ' + pt + ' -j MASQUERADE 2>/dev/null || true; ';
            }
        }
        rules +=
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate NEW,INVALID -m set --match-set ru dst -j MARK --set-xmark 0x3001/0xffffffff 2>/dev/null || break; done; ' +
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate NEW,INVALID -j CONNMARK --save-mark 2>/dev/null || break; done; ' +
            'for i in $(seq 1 12); do iptables -t mangle -D PREROUTING -i awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j CONNMARK --restore-mark 2>/dev/null || break; done; ' +
            'ip rule del fwmark 0x3001 table 3001 2>/dev/null || true; ip route flush table 3001 2>/dev/null || true; ' +
            'systemctl disable --now cascade2-routing.service cascade2-routing-eu.service cascade2-list.service cascade2-list-eu.service cascade2-list.timer cascade2-list-eu.timer 2>/dev/null || true; ' +
            'rm -f /etc/systemd/system/cascade2-routing.service /etc/systemd/system/cascade2-routing-eu.service /etc/systemd/system/cascade2-list.service /etc/systemd/system/cascade2-list-eu.service /etc/systemd/system/cascade2-list.timer /etc/systemd/system/cascade2-list-eu.timer /root/awg/cascade2-relay.sh /root/awg/awg-routing-eu.sh; systemctl daemon-reload 2>/dev/null || true; ' +
            'systemctl disable --now awg-quick@awg1 2>/dev/null || true; echo OK';
        sh('sudo', ['bash', '-c', rules], { timeout: 60000 });
        const next = cascade2Write({ type: 'classic', enabled: false });
        auditLog(req, 'Каскад 2 выключен');
        res.json({ success: true, state: next });
    } catch (e) {
        res.status(500).json({ error: 'Каскад 2: ' + (e.message || e) });
    }
});

// Ручной конфиг awg1 (туннель релея) с перезапуском интерфейса.
app.get('/api/cascade2/awg1', checkAuth, requireAdmin, (req, res) => {
    try {
        const content = fs.readFileSync('/etc/amnezia/amneziawg/awg1.conf', 'utf8');
        res.json({ success: true, content });
    } catch (e) {
        res.status(500).json({ error: 'awg1: ' + (e.message || e) });
    }
});

app.post('/api/cascade2/awg1', checkAuth, requireAdmin, (req, res) => {
    const content = String((req.body || {}).content || '');
    if (!/^\s*\[Interface\]/m.test(content)) return res.status(400).json({ error: 'Нет секции [Interface]' });
    if (!/^\s*\[Peer\]/m.test(content)) return res.status(400).json({ error: 'Нет секции [Peer]' });
    try {
        writeRootFile('/etc/amnezia/amneziawg/awg1.conf.bak_' + Date.now(), fs.existsSync('/etc/amnezia/amneziawg/awg1.conf') ? fs.readFileSync('/etc/amnezia/amneziawg/awg1.conf', 'utf8') : '', '0600');
        writeRootFile('/etc/amnezia/amneziawg/awg1.conf', content, '0600');
        try { sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@awg1'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1'], { timeout: 60000 });
        auditLog(req, 'Каскад 2: обновлён конфиг awg1');
        res.json({ success: true, running: isActive('awg-quick@awg1') });
    } catch (e) {
        res.status(500).json({ error: 'awg1: ' + (e.message || e) });
    }
});

// Настройки релея: список портов и интерфейсы фильтрации.
app.post('/api/cascade2/config', checkAuth, requireAdmin, (req, res) => {
    const b = req.body || {};
    try {
        const st = cascade2Read();
        const ports = (Array.isArray(b.ports) ? b.ports.map(Number) : st.ports).filter(n => n > 0 && n < 65536);
        if (!ports.length) throw new Error('Нужен хотя бы один порт');
        const det = cascade2Detect();
        const ifaces = (Array.isArray(b.ifaces) ? b.ifaces.filter(Boolean) : st.ifaces);
        const euHost = String(b.euHost || st.euHost || det.euHost || '').replace(/^https?:\/\//, '');
        const relayOn = st.enabled || det.relay;

        // Перестраиваем DNAT под новый список портов.
        if (relayOn && euHost) {
            let rules = '';
            for (const old of st.ports) {
                rules += 'iptables -t nat -D PREROUTING -p udp --dport ' + old + ' -j DNAT --to-destination ' + euHost + ':' + old + ' 2>/dev/null || true; ';
            }
            for (const pt of ports) {
                rules +=
                    'iptables -t nat -D PREROUTING -p udp --dport ' + pt + ' -j DNAT --to-destination ' + euHost + ':' + pt + ' 2>/dev/null || true; ' +
                    'iptables -t nat -A PREROUTING -p udp --dport ' + pt + ' -j DNAT --to-destination ' + euHost + ':' + pt + '; ' +
                    'iptables -C FORWARD -d ' + euHost + ' -p udp --dport ' + pt + ' -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -d ' + euHost + ' -p udp --dport ' + pt + ' -j ACCEPT; ' +
                    'iptables -C FORWARD -s ' + euHost + ' -p udp --sport ' + pt + ' -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -s ' + euHost + ' -p udp --sport ' + pt + ' -j ACCEPT; ' +
                    'iptables -t nat -C POSTROUTING -p udp -d ' + euHost + ' --dport ' + pt + ' -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -p udp -d ' + euHost + ' --dport ' + pt + ' -j MASQUERADE; ';
            }
            sh('sudo', ['bash', '-c', rules + 'echo OK'], { timeout: 60000 });
            for (const pt of ports) { try { sh('sudo', ['ufw', 'allow', pt + '/udp']); } catch (e) { /* ignore */ } }
        }

        const next = cascade2Write({ type: relayOn ? 'relay' : st.type, enabled: relayOn, ports, ifaces, euHost: euHost || st.euHost, clientEndpoint: String(b.clientEndpoint || st.clientEndpoint || '') });
        try { ensureCascade2Persistence(); } catch (e) { /* автозапуск не должен ломать настройку */ }
        auditLog(req, 'Каскад 2: порты ' + ports.join(','));
        res.json({ success: true, state: next });
    } catch (e) {
        res.status(500).json({ error: 'Каскад 2: ' + (e.message || e) });
    }
});

// RU: релей на список портов, сервер awg1 для eu_host, перенос клиентов на EU.
app.post('/api/cascade2/install', checkAuth, requireAdmin, async (req, res) => {
    const b = req.body || {};
    try {
        const ruIp = cascade2Ip();
        const euHost = String(b.euHost || '').trim().replace(/^https?:\/\//, '');
        const ruPort = Math.max(1, Math.min(65535, Number(b.ruPort) || 3977));
        const ruExitPort = Math.max(1, Math.min(65535, Number(b.ruExitPort) || (ruPort + 1)));
        const ports = (Array.isArray(b.ports) ? b.ports.map(Number) : [ruPort]).filter(n => n > 0 && n < 65536);
        if (!ports.length) ports.push(ruPort);
        const ifaces = (Array.isArray(b.ifaces) ? b.ifaces : ['awg0']).filter(Boolean);
        const user = String(b.panelUser || ''), pass = String(b.panelPass || '');
        if (!euHost) throw new Error('Нужен адрес EU');
        if (!user || !pass) throw new Error('Нужны логин и пароль панели EU');

        // Пиры и параметры обфускации со старого каскада.
        const cur = String(shTry('cat', ['/etc/amnezia/amneziawg/awg0.conf']) || '');
        const clients = (cur.match(/\[Peer\][\s\S]*?(?=\[Peer\]|$)/g) || [])
            .map(p => p.trim()).filter(p => /172\.16\.17\./.test(p));
        const obf = cascade2ObfFrom(cur);

        const ruKeys = x25519Pair();
        const euKeys = x25519Pair();

        // Сервер awg1 для eu_host.
        const ruConf = [
            '[Interface]', obf,
            'PrivateKey = ' + ruKeys.priv,
            'Address = 172.16.62.1/24',
            'MTU = 1280',
            'ListenPort = ' + ruExitPort,
            'PostUp = iptables -I FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -s ' + CASCADE2_SUBNET + ' -o ens3 -j MASQUERADE; iptables -t mangle -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu',
            'PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -s ' + CASCADE2_SUBNET + ' -o ens3 -j MASQUERADE',
            '',
            '[Peer]',
            '#_Name = eu_host',
            'PublicKey = ' + euKeys.pub,
            'AllowedIPs = ' + CASCADE2_SUBNET,
            ''
        ].join('\n');
        writeRootFile('/etc/amnezia/amneziawg/awg1.conf', ruConf, '0600');
        try { sh('sudo', ['systemctl', 'enable', '--now', 'awg-quick@awg1'], { timeout: 60000 }); } catch (e) { /* ignore */ }
        try { sh('sudo', ['systemctl', 'restart', 'awg-quick@awg1'], { timeout: 60000 }); } catch (e) { /* ignore */ }

        // Релей: каждый порт — DNAT без расшифровки, плюс обратный NAT.
        sh('sudo', ['sysctl', '-w', 'net.ipv4.ip_forward=1']);
        let rules = '';
        for (const pt of ports) {
            rules +=
                'iptables -t nat -D PREROUTING -p udp --dport ' + pt + ' -j DNAT --to-destination ' + euHost + ':' + pt + ' 2>/dev/null || true; ' +
                'iptables -t nat -A PREROUTING -p udp --dport ' + pt + ' -j DNAT --to-destination ' + euHost + ':' + pt + '; ' +
                'iptables -C FORWARD -d ' + euHost + ' -p udp --dport ' + pt + ' -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -d ' + euHost + ' -p udp --dport ' + pt + ' -j ACCEPT; ' +
                'iptables -C FORWARD -s ' + euHost + ' -p udp --sport ' + pt + ' -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -s ' + euHost + ' -p udp --sport ' + pt + ' -j ACCEPT; ' +
                'iptables -t nat -C POSTROUTING -p udp -d ' + euHost + ' --dport ' + pt + ' -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -p udp -d ' + euHost + ' --dport ' + pt + ' -j MASQUERADE; ';
        }
        sh('sudo', ['bash', '-c', rules + 'echo OK'], { timeout: 120000 });
        for (const pt of ports) { try { sh('sudo', ['ufw', 'allow', pt + '/udp']); } catch (e) { /* ignore */ } }
        try { sh('sudo', ['ufw', 'allow', ruExitPort + '/udp']); } catch (e) { /* ignore */ }

        // Перенос клиентов на EU.
        const euRes = await cascade2Peer('https://' + euHost.replace(/:\d+$/, ''), user, pass, '/api/cascade2/apply', {
            ruHost: ruIp, ruExitPort, ruPort, euPrivKey: euKeys.priv, ruPubKey: ruKeys.pub,
            ifaces, clients, obf
        });

        const euIfaces = (euRes && Array.isArray(euRes.available) && euRes.available.length) ? euRes.available : ifaces;
        const st = cascade2Write({ type: 'relay', enabled: true, ruPort, ruExitPort, ports, euHost, ruIp, ifaces, euIfaces });
        try { ensureCascade2Persistence(); } catch (e) { /* автозапуск не должен ломать настройку */ }
        auditLog(req, 'Каскад 2: установлен, порты ' + ports.join(',') + ' → ' + euHost);
        res.json({ success: true, state: st, migrated: clients.length, eu: euRes });
    } catch (e) {
        res.status(500).json({ error: 'Каскад 2 (RU): ' + (e.message || e) });
    }
});

// ---------------------------------------------------------------------------
// Резервные копии
// ---------------------------------------------------------------------------
const BACKUP_PATHS = [
    '/etc/amnezia/amneziawg', '/root/awg', '/root/servpanel', '/root/awg-admin',
    '/etc/nginx/sites-available/awg-admin', '/etc/nginx/.htpasswd'
];
const RESTORE_ALLOWED_PREFIXES = [
    'etc/amnezia/amneziawg/', 'root/awg/', 'root/servpanel/', 'root/awg-admin',
    'etc/nginx/sites-available/awg-admin', 'etc/nginx/.htpasswd'
];

app.get('/api/backup', checkAuth, (req, res) => {
    const dateStr = new Date().toISOString().replace(/T/, '-').replace(/:/g, '-').slice(0, 16);
    const fileName = `awg-full-backup-${dateStr}.tar.gz`;
    const tempPath = path.join(os.tmpdir(), fileName);
    const args = ['-czf', tempPath, ...BACKUP_PATHS];
    execFile('sudo', ['tar', ...args], { timeout: 180000 }, () => {
        if (!fs.existsSync(tempPath)) return res.status(500).send('Не удалось создать архив');
        auditLog(req, 'Скачивание резервной копии');
        res.download(tempPath, fileName, () => { if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath); });
    });
});

app.post('/api/restore', checkAuth, (req, res) => {
    const { fileData } = req.body || {};
    if (!fileData || typeof fileData !== 'string') return res.status(400).json({ error: 'Нет данных файла' });
    if (fileData.length > 48 * 1024 * 1024) return res.status(400).json({ error: 'Архив слишком большой' });
    let buffer;
    try { buffer = Buffer.from(fileData, 'base64'); }
    catch (e) { return res.status(400).json({ error: 'Некорректный base64' }); }

    const tempPath = path.join(os.tmpdir(), 'restore-' + crypto.randomBytes(6).toString('hex') + '.tar.gz');
    try {
        fs.writeFileSync(tempPath, buffer);
        // Проверяем содержимое архива ДО распаковки (защита от tar-инъекций)
        const listing = sh('tar', ['-tzf', tempPath], { maxBuffer: 32 * 1024 * 1024 });
        for (const raw of listing.split('\n')) {
            const p = raw.replace(/^\.\//, '').trim();
            if (!p || p.endsWith('/')) continue;
            if (p.startsWith('/') || p.split('/').includes('..') || p.includes('\0')) {
                return res.status(400).json({ error: 'Архив содержит недопустимые пути' });
            }
            if (!RESTORE_ALLOWED_PREFIXES.some(pre => p === pre || p.startsWith(pre))) {
                return res.status(400).json({ error: 'Архив содержит файлы вне разрешённых каталогов: ' + p });
            }
        }
        sh('sudo', ['tar', '-xzf', tempPath, '-C', '/'], { timeout: 180000 });
        // В архиве мог быть другой awg0.conf: сверяем кэш ключа и клиентские
        // конфиги сразу, не дожидаясь перезапуска панели.
        try { ensureServerPublicKey({ force: true }); } catch (e) { /* ignore */ }
        auditLog(req, 'Восстановление из резервной копии');
        res.json({ success: true });
        setTimeout(() => {
            try { sh('sudo', ['bash', '-c', 'pm2 restart awg-admin']); } catch (e) { /* ignore */ }
        }, 1000);
    } catch (e) {
        res.status(500).json({ error: 'Ошибка распаковки: ' + e.message });
    } finally {
        try { fs.unlinkSync(tempPath); } catch (e) { /* ignore */ }
    }
});

// ---------------------------------------------------------------------------
// Пароль и информация о сервере
// ---------------------------------------------------------------------------
app.post('/api/change-password', checkAuth, (req, res) => {
    const { newPassword } = req.body || {};
    if (!newPassword || String(newPassword).length < 8) return res.status(400).json({ error: 'Пароль должен быть не короче 8 символов' });
    const me = req.session.user || 'admin';
    try {
        if (me === 'admin') {
            fs.writeFileSync(PASS_FILE, String(newPassword), { mode: 0o600 });
            try { fs.chmodSync(PASS_FILE, 0o600); } catch (e2) { /* ignore */ }
            ADMIN_PASSWORD = String(newPassword);
        } else {
            const users = loadUsers();
            const u = users.find(x => x.username === me);
            if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
            const salt = crypto.randomBytes(16).toString('hex');
            u.salt = salt;
            u.hash = hashPassword(String(newPassword), salt);
            saveUsers(users);
        }
        auditLog(req, `Изменён пароль пользователя ${me}`);
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка изменения пароля' });
    }
});

app.get('/api/server-info', checkAuth, (req, res) => {
    if (DEMO_MODE) {
        const demo = demoCertificate();
        return res.json({
            ip: '203.0.113.10', domain: 'vpn.example.com', country: 'NL',
            cert: { name: demo.name, fullchain: demo.fullchain, privkey: demo.privkey, chain: demo.chain, daysLeft: demo.daysLeft, validTo: demo.validTo }
        });
    }
    try {
        const domain = panelDomain();
        let ip = 'Неизвестно';
        let country = 'UNKNOWN';
        try {
            const out = sh('curl', ['-s', '--max-time', '8', 'https://ipinfo.io/json']);
            const info = JSON.parse(out || '{}');
            ip = info.ip || ip;
            country = info.country || country;
        } catch (e) { /* ignore */ }
        if (ip === 'Неизвестно') {
            try { ip = sh('curl', ['-4s', '--max-time', '8', 'https://ifconfig.me']).trim(); } catch (e) { /* ignore */ }
        }
        res.json({ ip, domain, country, cert: panelCertificateInfo(domain) });
    } catch (e) {
        res.json({ ip: 'Неизвестно', domain: '', country: 'UNKNOWN', cert: null });
    }
});

// ---------------------------------------------------------------------------
// Домены и SSL (Let's Encrypt)
//
// Возможности вкладки «Домены и SSL»:
//   • привязать домен к самой панели (Nginx-прокси на локальный порт Node);
//   • создать отдельный сайт-заглушку в /var/www/<домен>;
//   • выпустить/продлить сертификат Let's Encrypt через certbot;
//   • показать точные пути к сертификату (fullchain.pem) и ключу (privkey.pem).
//
// Безопасность: домен проходит строгую проверку FQDN и только затем
// подставляется в конфиг Nginx; внешние команды вызываются через execFile
// с массивом аргументов (без shell). Перед изменением конфигурации создаётся
// резервная копия, при ошибке `nginx -t` конфиг автоматически откатывается.
// ---------------------------------------------------------------------------
const LE_ROOT = '/etc/letsencrypt';
const LE_LIVE = posixJoin(LE_ROOT, 'live');
const LE_ARCHIVE = posixJoin(LE_ROOT, 'archive');
const LE_RENEWAL = posixJoin(LE_ROOT, 'renewal');
const NGX_AVAILABLE = '/etc/nginx/sites-available';
const NGX_ENABLED = '/etc/nginx/sites-enabled';
const ACME_WEBROOT = '/var/www/html';
const SITES_ROOT = '/var/www';
const PANEL_SITE_NAME = 'awg-admin';
const PANEL_SITE_CONF = posixJoin(NGX_AVAILABLE, PANEL_SITE_NAME);
const SSL_STATE_FILE = path.join(DATA_DIR, '.ssl_sites.json');
// В тестовом и демо-режиме система не трогается: сайты и сертификаты
// хранятся только в памяти процесса.
const NO_SYSTEM = () => TEST_MODE || DEMO_MODE || process.platform === 'win32';
const sslVirtual = { sites: [], certs: [] };

// Пути Linux всегда собираем через «/», чтобы конфиги и подписи были
// одинаковыми и на сервере, и при тестах на Windows.
function posixJoin(...parts) {
    return parts.filter(p => p !== '' && p != null).join('/').replace(/\/{2,}/g, '/');
}

function sslTail(text, size = 900) {
    const s = String(text == null ? '' : text).trim();
    return s.length > size ? '…' + s.slice(-size) : s;
}

function normalizeDomain(value) {
    const d = String(value == null ? '' : value).trim().toLowerCase().replace(/\.$/, '');
    if (!d || d.length > 253) return '';
    // Только FQDN из букв/цифр/дефиса, минимум две метки, каждая до 63 символов.
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) return '';
    return d;
}

function normalizeEmail(value) {
    const e = String(value == null ? '' : value).trim();
    if (e.length < 5 || e.length > 254) return '';
    if (!/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(e)) return '';
    return e;
}

function findCommand(name) {
    if (NO_SYSTEM()) return '';
    const dirs = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'];
    for (const dir of String(process.env.PATH || '').split(path.delimiter)) if (dir) dirs.push(dir);
    for (const dir of dirs) {
        const full = path.join(dir, name);
        try {
            fs.accessSync(full, fs.constants.X_OK);
            return full;
        } catch (e) { /* ищем дальше */ }
    }
    return '';
}

function sslTool(name, versionArgs = ['--version']) {
    const bin = findCommand(name);
    if (!bin) return { installed: false, path: '', version: '' };
    let version = '';
    try {
        // nginx -v пишет версию в stderr, certbot — в stdout: читаем оба потока.
        const run = spawnSync(bin, versionArgs, { encoding: 'utf8', timeout: 10000 });
        version = String((run.stdout || '') + '\n' + (run.stderr || ''))
            .split(/\r?\n/).map(s => s.trim()).filter(Boolean)[0] || '';
    } catch (e) { /* версия не критична */ }
    return { installed: true, path: bin, version };
}

function rootRun(cmd, args = [], opts = {}) {
    return new Promise(resolve => {
        const bin = IS_ROOT ? cmd : 'sudo';
        const argv = IS_ROOT ? args : [cmd, ...args];
        execFile(bin, argv, {
            encoding: 'utf8',
            timeout: opts.timeout || 120000,
            maxBuffer: 8 * 1024 * 1024,
            ...opts
        }, (err, stdout, stderr) => {
            resolve({
                ok: !err,
                stdout: String(stdout || ''),
                stderr: String(stderr || ''),
                error: err ? String(err.message || err) : ''
            });
        });
    });
}

function certPathsFor(name) {
    const dir = posixJoin(LE_LIVE, name);
    return {
        dir,
        cert: posixJoin(dir, 'cert.pem'),
        chain: posixJoin(dir, 'chain.pem'),
        fullchain: posixJoin(dir, 'fullchain.pem'),
        privkey: posixJoin(dir, 'privkey.pem'),
        renewal: posixJoin(LE_RENEWAL, name + '.conf')
    };
}

function readTextMaybeRoot(file) {
    try {
        return fs.readFileSync(file, 'utf8');
    } catch (e) {
        if (NO_SYSTEM() || (e.code !== 'EACCES' && e.code !== 'EPERM')) return '';
    }
    try { return String(rootSh('cat', [file], { timeout: 8000 }) || ''); }
    catch (e) { return ''; }
}

function parseCertificate(pem) {
    try {
        const x = new crypto.X509Certificate(pem);
        const validTo = new Date(x.validTo);
        const validFrom = new Date(x.validFrom);
        const daysLeft = Number.isFinite(validTo.getTime())
            ? Math.floor((validTo.getTime() - Date.now()) / 86400000) : null;
        let domains = [];
        try {
            domains = String(x.subjectAltName || '')
                .split(',')
                .map(s => s.trim().replace(/^DNS:/i, '').replace(/^IP Address:/i, ''))
                .filter(Boolean);
        } catch (e) { /* SAN может отсутствовать */ }
        return {
            parsed: true,
            subject: x.subject,
            issuer: x.issuer,
            validFrom: Number.isFinite(validFrom.getTime()) ? validFrom.toISOString() : '',
            validTo: Number.isFinite(validTo.getTime()) ? validTo.toISOString() : '',
            daysLeft,
            serial: x.serialNumber,
            fingerprint: x.fingerprint256,
            domains
        };
    } catch (e) {
        return { parsed: false };
    }
}

function listCertificates() {
    const result = [];
    let names = [];
    try { names = fs.readdirSync(LE_LIVE); } catch (e) { names = []; }
    for (const name of names.sort()) {
        const p = certPathsFor(name);
        try { if (!fs.statSync(p.dir).isDirectory()) continue; } catch (e) { continue; }
        const pem = readTextMaybeRoot(p.fullchain) || readTextMaybeRoot(p.cert);
        const meta = pem ? parseCertificate(pem) : { parsed: false };
        const renewalText = readTextMaybeRoot(p.renewal);
        const domainsLine = /^domains\s*=\s*(.+)$/m.exec(renewalText || '');
        const renewLine = /^renew_before_expiry\s*=\s*(.+)$/m.exec(renewalText || '');
        const fromRenewal = domainsLine
            ? domainsLine[1].split(',').map(s => s.trim()).filter(Boolean).map(s => s.toLowerCase())
            : [];
        const domains = (meta.domains && meta.domains.length ? meta.domains : fromRenewal.length ? fromRenewal : [name]);
        let keyBytes = null;
        try { keyBytes = fs.statSync(p.privkey).size; } catch (e) { keyBytes = null; }
        result.push({
            name,
            domains: [...new Set(domains.map(d => String(d).toLowerCase()))],
            ...p,
            exists: {
                cert: fs.existsSync(p.cert),
                chain: fs.existsSync(p.chain),
                fullchain: fs.existsSync(p.fullchain),
                privkey: fs.existsSync(p.privkey),
                renewal: fs.existsSync(p.renewal)
            },
            ...meta,
            keyBytes,
            renewBeforeExpiry: renewLine ? renewLine[1].trim() : ''
        });
    }
    return result;
}

function demoCertificate(domain = 'vpn.example.com', altNames = []) {
    const p = certPathsFor(domain);
    const days = 61;
    return {
        name: domain,
        domains: [domain, ...altNames].filter(Boolean),
        ...p,
        exists: { cert: true, chain: true, fullchain: true, privkey: true, renewal: true },
        parsed: true,
        subject: 'CN=' + domain,
        issuer: "C=US, O=Let's Encrypt, CN=R11",
        validFrom: new Date(Date.now() - 29 * 86400000).toISOString(),
        validTo: new Date(Date.now() + days * 86400000).toISOString(),
        daysLeft: days,
        serial: '03A1B2C3D4E5F60718293A4B5C6D7E8F90A1',
        fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
        keyBytes: 2412,
        renewBeforeExpiry: '30 days',
        virtual: true
    };
}

function currentCertificates() {
    if (DEMO_MODE) return sslVirtual.certs.length ? sslVirtual.certs : [demoCertificate()];
    if (TEST_MODE) return sslVirtual.certs;
    return listCertificates();
}

function parseServerNames(text) {
    const names = [];
    const re = /(^|\n)\s*server_name\s+([^;]+);/g;
    let m;
    while ((m = re.exec(String(text || ''))) !== null) {
        for (const part of m[2].trim().split(/\s+/)) {
            const d = normalizeDomain(part);
            if (d) names.push(d);
        }
    }
    return [...new Set(names)];
}

function listNginxSites() {
    const names = new Set();
    for (const dir of [NGX_AVAILABLE, NGX_ENABLED]) {
        try { for (const n of fs.readdirSync(dir)) if (n && !n.startsWith('.')) names.add(n); }
        catch (e) { /* каталога нет */ }
    }
    const state = readSslState();
    const result = [];
    for (const name of [...names].sort()) {
        const file = posixJoin(NGX_AVAILABLE, name);
        const link = posixJoin(NGX_ENABLED, name);
        const enabled = fs.existsSync(link);
        const text = readTextMaybeRoot(file) || (enabled ? readTextMaybeRoot(link) : '');
        if (!text) continue;
        const sslLine = /ssl_certificate\s+([^;]+);/.exec(text);
        const keyLine = /ssl_certificate_key\s+([^;]+);/.exec(text);
        const proxyLine = /proxy_pass\s+http:\/\/127\.0\.0\.1:(\d+)/.exec(text);
        const rootLine = /(^|\n)\s*root\s+([^;]+);/.exec(text);
        result.push({
            name,
            available: file,
            enabled,
            domains: parseServerNames(text),
            ssl: !!sslLine,
            certPath: sslLine ? sslLine[1].trim() : '',
            keyPath: keyLine ? keyLine[1].trim() : '',
            proxyPort: proxyLine ? parseInt(proxyLine[1], 10) : null,
            root: rootLine ? rootLine[2].trim() : '',
            managedByPanel: name === PANEL_SITE_NAME || !!state.sites[name]
        });
    }
    return result;
}

function currentSites() {
    if (NO_SYSTEM()) {
        if (DEMO_MODE && !sslVirtual.sites.length) return [demoVirtualSite()];
        return sslVirtual.sites;
    }
    return listNginxSites();
}

function demoVirtualSite() {
    const p = certPathsFor('vpn.example.com');
    return {
        name: PANEL_SITE_NAME,
        available: PANEL_SITE_CONF,
        enabled: true,
        domains: ['vpn.example.com'],
        ssl: true,
        certPath: p.fullchain,
        keyPath: p.privkey,
        proxyPort: 2999,
        root: '',
        httpsPort: 443,
        managedByPanel: true,
        virtual: true
    };
}

function readSslState() {
    const st = readJson(SSL_STATE_FILE, { sites: {} });
    if (!st.sites || typeof st.sites !== 'object' || Array.isArray(st.sites)) st.sites = {};
    return st;
}
function writeSslState(st) {
    try { writeJson(SSL_STATE_FILE, st, 0o600); } catch (e) { /* не критично */ }
}
function rememberSite(entry) {
    const st = readSslState();
    st.sites[entry.name] = { ...(st.sites[entry.name] || {}), ...entry };
    writeSslState(st);
    if (NO_SYSTEM()) {
        sslVirtual.sites = sslVirtual.sites.filter(s => s.name !== entry.name).concat({ ...entry, virtual: true });
    }
}

function panelDomain() {
    if (DEMO_MODE) return 'vpn.example.com';
    if (TEST_MODE) {
        const site = sslVirtual.sites.find(s => s.name === PANEL_SITE_NAME);
        return site && site.domains && site.domains[0] ? site.domains[0] : '';
    }
    return guessDomain();
}

function defaultPanelEmail() {
    const st = readSslState();
    return st.email || '';
}

function buildSiteConfig(opts) {
    const domain = opts.domain;
    const mode = opts.mode === 'site' ? 'site' : 'panel';
    const names = opts.www ? `${domain} www.${domain}` : domain;
    const httpsPort = Number(opts.httpsPort) || 443;
    const certPath = opts.certPath || '';
    const keyPath = opts.keyPath || '';
    const acme = `    location /.well-known/acme-challenge/ {
        root ${ACME_WEBROOT};
    }`;
    const appBlock = mode === 'site'
        ? `    root ${posixJoin(SITES_ROOT, domain)};
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }`
        : `    location / {
        proxy_pass http://127.0.0.1:${PANEL_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_cache_bypass $http_upgrade;
    }`;
    const header = '# Servpanel: файл создан автоматически (вкладка «Домены и SSL»).\n' +
        '# Ручные правки будут перезаписаны при повторной привязке домена.\n\n';
    const httpBlock = certPath
        ? `server {
    listen 80;
    server_name ${names};

${acme}

    location / {
        return 301 https://$host${httpsPort === 443 ? '' : ':' + httpsPort}$request_uri;
    }
}
`
        : `server {
    listen 80;
    server_name ${names};

    client_max_body_size 512m;

${acme}

${appBlock}
}
`;
    if (!certPath) return header + httpBlock;
    const httpsBlock = `
server {
    listen ${httpsPort} ssl;
    server_name ${names};

    client_max_body_size 512m;

    ssl_certificate ${certPath};
    ssl_certificate_key ${keyPath};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:ServpanelTLS:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000" always;

${appBlock}
}
`;
    return header + httpBlock + httpsBlock;
}

function existingSslPort(text) {
    const m = /listen\s+([0-9]{1,5})\s+ssl/.exec(String(text || ''));
    return m ? parseInt(m[1], 10) : null;
}

// Все порты с флагом ssl в конфиге сайта. Панель может стоять на 443, 4444,
// 8443 или другом порту — фиксировать один нельзя.
function existingSslPorts(text) {
    const ports = [];
    const clean = String(text || '').replace(/#[^\n]*/g, '');
    const re = /listen\s+([^;]+);/g;
    let m;
    while ((m = re.exec(clean)) !== null) {
        const spec = m[1].trim();
        if (!/\bssl\b/.test(spec)) continue;
        const addr = (spec.split(/\s+/)[0] || '');
        const pm = /^(?:\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(addr) || /^(\d{1,5})$/.exec(addr);
        const port = pm ? parseInt(pm[1], 10) : null;
        if (port && !ports.includes(port)) ports.push(port);
    }
    return ports;
}

// Куда ведёт HTTP-редирект конфига панели (по умолчанию 443).
function configRedirectPort(text) {
    const m = /return\s+301\s+https:\/\/\$host(?::(\d+))?/.exec(String(text || ''));
    if (!m) return null;
    return m[1] ? parseInt(m[1], 10) : 443;
}

// Все порты, которые уже слушает конфиг сайта (включая [::]:443).
function existingListenPorts(text) {
    const ports = [];
    // Комментарии убираем, чтобы «# listen 80;» не считался портом.
    const clean = String(text || '').replace(/#[^\n]*/g, '');
    const re = /\blisten\s+([^;]+);/g;
    let m;
    while ((m = re.exec(clean)) !== null) {
        const addr = (m[1].trim().split(/\s+/)[0] || '');
        const pm = /^(?:\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(addr) || /^(\d{1,5})$/.exec(addr);
        const port = pm ? parseInt(pm[1], 10) : null;
        if (port && !ports.includes(port)) ports.push(port);
    }
    return ports;
}

function portListenerInfo(port) {
    if (NO_SYSTEM()) return '';
    try { return String(shTry('ss', ['-H', '-ltnp', `sport = :${port}`], { timeout: 8000 }) || ''); }
    catch (e) { return ''; }
}

function portIsNginxOrFree(port) {
    const info = portListenerInfo(port);
    if (!info.trim()) return true;
    return /nginx/i.test(info);
}

function chooseHttpsPort(mode, siteName) {
    if (NO_SYSTEM()) return mode === 'panel' ? (PANEL_PUBLIC_PORT || 443) : 443;
    let current = '';
    try { current = fs.readFileSync(posixJoin(NGX_AVAILABLE, siteName), 'utf8'); } catch (e) { /* нет файла */ }
    const existing = existingSslPort(current);
    if (existing && existing !== 80 && portIsNginxOrFree(existing)) return existing;
    // Если панель уже открывалась по домену на нестандартном порту (например,
    // 8443), сохраняем этот порт — теперь на нём будет HTTPS, и адрес не изменится.
    const previous = existingListenPorts(current).find(p => p !== 80 && p !== PANEL_PORT);
    if (previous && portIsNginxOrFree(previous)) return previous;
    const candidates = mode === 'panel' ? [443, PANEL_PUBLIC_PORT, 8443] : [443, 8443];
    const tried = new Set();
    for (const port of candidates) {
        // 80 занят HTTP-блоком, PANEL_PORT слушает сам Node — их не предлагаем.
        if (!port || port === 80 || port === PANEL_PORT || tried.has(port)) continue;
        tried.add(port);
        if (portIsNginxOrFree(port)) return port;
    }
    return null;
}

async function applySiteConfig(name, content) {
    const target = posixJoin(NGX_AVAILABLE, name);
    const link = posixJoin(NGX_ENABLED, name);
    const backup = target + '.servpanel-bak';
    const hadTarget = fs.existsSync(target);
    const hadLink = fs.existsSync(link);
    let hadBackup = false;
    if (hadTarget) {
        try { fs.copyFileSync(target, backup); hadBackup = true; }
        catch (e) {
            // Панель может работать не от root — пробуем через sudo.
            rootShTry('cp', ['-f', target, backup], { timeout: 15000 });
            hadBackup = fs.existsSync(backup);
        }
        // Без резервной копии перезаписывать рабочий конфиг нельзя:
        // при ошибке nginx -t откатывать будет нечего.
        if (!hadBackup) return { ok: false, error: 'Не удалось создать резервную копию конфигурации Nginx.' };
    }
    try {
        writeRootFile(target, content, '0644');
        if (!hadLink) rootSh('ln', ['-sf', target, link], { timeout: 10000 });
        const nginxBin = findCommand('nginx') || 'nginx';
        const test = await rootRun(nginxBin, ['-t'], { timeout: 30000 });
        if (!test.ok) throw new Error('nginx -t: ' + sslTail(test.stderr || test.stdout));
        const reload = await rootRun('systemctl', ['reload', 'nginx'], { timeout: 30000 });
        if (!reload.ok) {
            const restart = await rootRun('systemctl', ['restart', 'nginx'], { timeout: 30000 });
            if (!restart.ok) throw new Error('nginx не перезапустился: ' + sslTail(restart.stderr || restart.stdout));
        }
        if (hadBackup) { try { fs.unlinkSync(backup); } catch (e) { rootShTry('rm', ['-f', backup], { timeout: 10000 }); } }
        return { ok: true };
    } catch (e) {
        // Откат к предыдущей версии конфига.
        try {
            if (hadBackup) rootSh('install', ['-m', '0644', backup, target], { timeout: 15000 });
            else if (!hadTarget) rootSh('rm', ['-f', target], { timeout: 15000 });
            if (hadLink) rootSh('ln', ['-sf', target, link], { timeout: 10000 });
            else rootSh('rm', ['-f', link], { timeout: 10000 });
            await rootRun('systemctl', ['reload', 'nginx'], { timeout: 30000 });
        } catch (e2) { /* ignore */ }
        try { if (hadBackup) fs.unlinkSync(backup); } catch (e3) { /* ignore */ }
        return { ok: false, error: String((e && e.message) || e) };
    }
}

async function ensureSiteRoot(domain) {
    const dir = posixJoin(SITES_ROOT, domain);
    const file = posixJoin(dir, 'index.html');
    if (fs.existsSync(file)) return;
    rootSh('mkdir', ['-p', dir], { timeout: 15000 });
    writeRootFile(file, `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${domain}</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center; font-family:system-ui,sans-serif; background:#0d1117; color:#e6edf3; }
  main { max-width:640px; padding:40px; text-align:center; }
  h1 { font-size:28px; margin:0 0 12px; }
  p { color:#8b949e; line-height:1.6; }
  code { background:#161b22; padding:2px 6px; border-radius:6px; color:#58a6ff; }
</style>
</head>
<body>
<main>
  <h1>${domain}</h1>
  <p>Сайт создан из панели Servpanel. HTTPS-сертификат Let's Encrypt установлен, ключи и цепочка
     лежат в <code>/etc/letsencrypt/live/${domain}/</code>.</p>
  <p>Замените файл <code>/var/www/${domain}/index.html</code> содержимым вашего сайта.</p>
</main>
</body>
</html>
`, '0644');
}

async function allowFirewallPorts(ports) {
    if (NO_SYSTEM()) return;
    const ufw = findCommand('ufw');
    if (!ufw) return;
    for (const port of ports) {
        if (!port) continue;
        await rootRun(ufw, ['allow', `${port}/tcp`], { timeout: 15000 });
    }
}

// Выпуск сертификата через webroot: certbot кладёт файл проверки в
// /var/www/html, который уже отдаётся в HTTP-блоке нашего конфига. В отличие
// от `--nginx`, certbot не переписывает конфигурацию Nginx (не добавляет
// listen 443 и не ломает нестандартный порт панели) — конфиг остаётся нашим.
async function issueCertificate(domain, email, www) {
    const args = ['certonly', '--webroot', '-w', ACME_WEBROOT, '-d', domain];
    if (www) args.push('-d', 'www.' + domain);
    args.push('--cert-name', domain, '--non-interactive', '--agree-tos', '-m', email, '--expand', '--keep-until-expiring');
    return rootRun(findCommand('certbot') || 'certbot', args, { timeout: 300000 });
}

function resolveDomain(domain) {
    return new Promise(resolve => {
        let settled = false;
        const finish = list => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(Array.isArray(list) ? list : []);
        };
        const timer = setTimeout(() => finish([]), 6000);
        // Сначала A, затем AAAA: домен может быть только IPv6.
        const try6 = () => dns.promises.resolve6(domain).then(finish).catch(() => finish([]));
        dns.promises.resolve4(domain)
            .then(list => (list && list.length ? finish(list) : try6()))
            .catch(try6);
    });
}

function panelCertificateInfo(domain) {
    if (!domain) return null;
    try {
        const cert = currentCertificates().find(c => c.domains.includes(domain));
        if (!cert) return null;
        return {
            name: cert.name,
            fullchain: cert.fullchain,
            privkey: cert.privkey,
            chain: cert.chain,
            cert: cert.cert,
            daysLeft: cert.daysLeft != null ? cert.daysLeft : null,
            validTo: cert.validTo || ''
        };
    } catch (e) { return null; }
}

let certbotTimerCache = { at: 0, value: { next: '', left: '' } };

function certbotTimerInfo() {
    // systemctl запускается синхронно и стоит ~0.3 с; кэшируем на 30 с,
    // чтобы страница «Домены и SSL» открывалась без задержки.
    if (Date.now() - certbotTimerCache.at < 30000) return certbotTimerCache.value;
    const value = certbotTimerInfoUncached();
    certbotTimerCache = { at: Date.now(), value };
    return value;
}

function certbotTimerInfoUncached() {
    const fallback = () => {
        try {
            const out = String(shTry('systemctl', ['list-timers', 'certbot.timer', '--no-pager'], { timeout: 8000 }) || '');
            const line = out.split(/\r?\n/).find(l => l.includes('certbot.timer'));
            return line ? line.trim().replace(/\s+/g, ' ') : '';
        } catch (e) { return ''; }
    };
    try {
        const raw = String(shTry('systemctl', ['list-timers', 'certbot.timer', '--output=json', '--no-pager'], { timeout: 8000 }) || '').trim();
        const item = JSON.parse(raw || '[]')[0];
        if (!item) return { next: fallback(), left: '' };
        // systemd 255 отдаёт next/left в микросекундах, старые версии — строкой.
        const nextUsec = Number(item.next);
        const leftUsec = Number(item.left);
        let next = String(item.next || '');
        let left = String(item.left || '');
        if (Number.isFinite(nextUsec) && nextUsec > 0) {
            const d = new Date(nextUsec / 1000);
            const parts = {};
            for (const p of new Intl.DateTimeFormat('ru-RU', {
                timeZone: 'Europe/Moscow', day: '2-digit', month: '2-digit',
                year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false
            }).formatToParts(d)) parts[p.type] = p.value;
            next = `${parts.day}.${parts.month}.${parts.year} ${parts.hour}:${parts.minute} MSK`;
        } else {
            next = next.replace(/^[A-Za-z]{3}\s+/, '');
        }
        if (Number.isFinite(nextUsec) && nextUsec > 0) {
            const diffSec = Math.round((nextUsec / 1000 - Date.now()) / 1000);
            if (diffSec > 0) {
                const h = Math.floor(diffSec / 3600);
                const m = Math.round((diffSec % 3600) / 60);
                left = h > 0 ? `${h} ч ${m} мин` : `${m} мин`;
            } else {
                left = 'скоро';
            }
        } else if (Number.isFinite(leftUsec) && leftUsec > 0 && leftUsec < 1e12) {
            // В некоторых версиях systemd left — это длительность в микросекундах.
            const total = Math.round(leftUsec / 1e6);
            const h = Math.floor(total / 3600);
            const m = Math.round((total % 3600) / 60);
            left = h > 0 ? `${h} ч ${m} мин` : `${m} мин`;
        }
        return { next, left };
    } catch (e) {
        return { next: fallback(), left: '' };
    }
}

function sslStatusPayload() {
    const certs = currentCertificates();
    const sites = currentSites();
    const guessed = panelDomain();
    const panelSite = (guessed && sites.find(s => s.domains.includes(guessed))) ||
        sites.find(s => s.name === PANEL_SITE_NAME) || null;
    // Если домен не удалось определить из /root/awg_domain.txt или конфига,
    // показываем домен из сайта панели, чтобы статус не был пустым.
    const domain = guessed || (panelSite && panelSite.domains && panelSite.domains[0]) || '';
    const httpsPort = panelSite
        ? (existingSslPort(readTextMaybeRoot(panelSite.available)) || panelSite.httpsPort || PANEL_PUBLIC_PORT)
        : PANEL_PUBLIC_PORT;
    const cert = certs.find(c => c.domains.includes(domain)) || null;
    const tools = DEMO_MODE
        ? {
            nginx: { installed: true, path: '/usr/sbin/nginx', version: 'nginx/1.24.0 (Ubuntu)', running: true },
            certbot: { installed: true, path: '/usr/bin/certbot', version: 'certbot 2.9.0' },
            openssl: { installed: true }
        }
        : {
            nginx: { ...sslTool('nginx', ['-v']), running: !NO_SYSTEM() && isActive('nginx') === 'active' },
            certbot: sslTool('certbot'),
            openssl: { installed: !!findCommand('openssl') }
        };
    const timer = DEMO_MODE
        ? { active: true, enabled: true, next: 'демо', left: '' }
        : NO_SYSTEM()
            ? { active: false, enabled: false, next: '', left: '' }
            : { active: isActive('certbot.timer') === 'active', enabled: isEnabled('certbot.timer') === 'enabled', ...certbotTimerInfo() };
    const warnings = [];
    if (!tools.nginx.installed) warnings.push('Nginx не установлен — привязка домена недоступна.');
    if (!tools.certbot.installed) warnings.push("Certbot не установлен — сертификат Let's Encrypt выпустить нельзя.");
    if (!domain) warnings.push('Панель открыта по IP. Привяжите домен, чтобы включить HTTPS.');
    else if (!cert && panelSite && !panelSite.ssl) warnings.push('Домен привязан, но сертификат ещё не выпущен.');
    if (cert && cert.daysLeft != null && cert.daysLeft <= 21) {
        warnings.push(`Сертификат ${cert.name} истекает через ${cert.daysLeft} дн. — обновите его.`);
    }
    if (tools.certbot.installed && !timer.active) {
        warnings.push('Таймер автопродления certbot.timer неактивен — сертификат может не обновиться сам.');
    }
    return {
        ok: true,
        demo: DEMO_MODE,
        test: TEST_MODE,
        panel: {
            domain,
            internalPort: PANEL_PORT,
            publicPort: PANEL_PUBLIC_PORT,
            httpsPort,
            scheme: panelSite && panelSite.ssl ? 'https' : 'http',
            url: panelSite && panelSite.ssl
                ? `https://${domain}${httpsPort === 443 ? '' : ':' + httpsPort}`
                : domain ? `http://${domain}` : ''
        },
        tools,
        timer,
        paths: {
            live: LE_LIVE,
            archive: LE_ARCHIVE,
            renewal: LE_RENEWAL,
            nginxAvailable: NGX_AVAILABLE,
            nginxEnabled: NGX_ENABLED,
            panelConfig: PANEL_SITE_CONF,
            acmeWebroot: ACME_WEBROOT,
            siteRoot: SITES_ROOT
        },
        certificates: certs,
        sites,
        email: defaultPanelEmail(),
        warnings
    };
}

function sslError(res, status, message, extra = {}) {
    return res.status(status).json({ error: message, ...extra });
}

// Настроен ли HTTPS для домена панели — в отличие от `https` в
// /api/security/status, который говорит лишь о текущем запросе.
// Приложению и веб-панели нужен именно факт настройки: внутри SSH-туннеля
// запрос всегда приходит по http, хотя сертификат выпущен и работает.
function panelHttpsState() {
    try {
        if (DEMO_MODE) {
            return { configured: true, domain: panelDomain(), port: String(PANEL_PUBLIC_PORT || 443) };
        }
        const conf = readTextMaybeRoot(PANEL_SITE_CONF) || '';
        const configured = /ssl_certificate\s/.test(conf);
        const port = existingSslPort(conf) || PANEL_PUBLIC_PORT;
        return {
            configured,
            domain: configured ? panelDomain() : '',
            port: port ? String(port) : ''
        };
    } catch (e) {
        return { configured: false, domain: '', port: '' };
    }
}

// Статус: сертификаты, сайты, пути и состояние инструментов.
app.get('/api/ssl/status', checkAuth, (req, res) => {
    try { res.json(sslStatusPayload()); }
    catch (e) { res.status(500).json({ error: 'Не удалось прочитать состояние SSL: ' + sslTail(e.message, 200) }); }
});

// Установка nginx/certbot на Debian/Ubuntu (по явной кнопке администратора).
app.post('/api/ssl/install-deps', checkAuth, requireAdmin, async (req, res) => {
    if (NO_SYSTEM()) {
        auditLog(req, '[DEMO] Установка nginx и certbot запрошена');
        return res.json({ success: true, demo: true, packages: ['nginx', 'certbot', 'python3-certbot-nginx'] });
    }
    const apt = findCommand('apt-get');
    if (!apt) return sslError(res, 400, 'Автоустановка поддерживается только на Debian/Ubuntu (нужен apt-get).');
    try {
        const env = { ...process.env, DEBIAN_FRONTEND: 'noninteractive' };
        await rootRun(apt, ['update'], { timeout: 300000, env });
        const install = await rootRun(apt, ['install', '-y', 'nginx', 'certbot', 'python3-certbot-nginx'], { timeout: 600000, env });
        if (!install.ok) {
            return sslError(res, 500, 'Не удалось установить пакеты.', { output: sslTail(install.stderr || install.stdout) });
        }
        await rootRun('systemctl', ['enable', '--now', 'nginx'], { timeout: 60000 });
        // Автопродление: без таймера certbot сертификаты не обновляются сами.
        await rootRun('systemctl', ['enable', '--now', 'certbot.timer'], { timeout: 60000 });
        const timerState = shTry('systemctl', ['is-active', 'certbot.timer']).trim();
        const timerNext = shTry('bash', ['-c', "systemctl list-timers --all 2>/dev/null | grep certbot || true"]).trim();
        auditLog(req, 'Установлены nginx и certbot из панели, certbot.timer: ' + timerState);
        res.json({ success: true, output: sslTail(install.stdout, 1200), certbot: { timer: timerState, next: timerNext } });
    } catch (e) {
        sslError(res, 500, 'Ошибка установки: ' + sslTail(e.message, 300));
    }
});

// Включение автопродления (certbot.timer) без переустановки пакетов.
app.post('/api/ssl/certbot', checkAuth, requireAdmin, async (req, res) => {
    const action = String((req.body || {}).action || 'enable');
    if (action !== 'enable' && action !== 'disable') {
        return sslError(res, 400, 'Неизвестное действие.');
    }
    if (NO_SYSTEM()) {
        auditLog(req, `[DEMO] certbot.timer: ${action}`);
        return res.json({ success: true, demo: true, action, timer: { active: true, enabled: true, next: 'демо' } });
    }
    if (!findCommand('certbot')) return sslError(res, 409, 'Certbot не установлен.', { needDeps: true });
    try {
        const run = await rootRun('systemctl', [action, '--now', 'certbot.timer'], { timeout: 60000 });
        certbotTimerCache = { at: 0, value: { next: '', left: '' } };
        const ok = run.ok;
        const timer = {
            active: isActive('certbot.timer') === 'active',
            enabled: isEnabled('certbot.timer') === 'enabled',
            ...certbotTimerInfo()
        };
        auditLog(req, `certbot.timer ${action}: ${timer.active ? 'active' : 'inactive'}`);
        if (!ok || (action === 'enable' && !timer.active)) {
            return sslError(res, 500, 'Не удалось включить автопродление: ' + sslTail(run.stderr || run.stdout, 300), { timer });
        }
        res.json({ success: true, action, timer });
    } catch (e) {
        sslError(res, 500, 'Ошибка certbot.timer: ' + sslTail(e.message, 300));
    }
});

// Привязка домена и (по умолчанию) выпуск сертификата.
app.post('/api/ssl/site', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const domain = normalizeDomain(body.domain);
    if (!domain) return sslError(res, 400, 'Некорректный домен. Пример: panel.example.com');
    const mode = body.mode === 'site' ? 'site' : 'panel';
    const www = !!body.www;
    const issue = body.issue !== false;
    const useForVpn = mode === 'panel' && body.useForVpn !== false;
    const email = body.email ? normalizeEmail(body.email) : (`admin@${domain}`);
    if (body.email && !email) return sslError(res, 400, "Некорректный email для Let's Encrypt.");

    const siteName = mode === 'panel' ? PANEL_SITE_NAME : domain;
    const existingPanel = panelDomain();
    if (mode === 'site' && existingPanel === domain) {
        return sslError(res, 409, 'Этот домен уже используется панелью. Выберите режим «домен панели».');
    }

    if (NO_SYSTEM()) {
        const httpsPort = DEMO_MODE || mode === 'site' ? 443 : (PANEL_PUBLIC_PORT || 443);
        const site = {
            name: siteName,
            available: posixJoin(NGX_AVAILABLE, siteName),
            enabled: true,
            httpsPort,
            domains: [domain, ...(www ? ['www.' + domain] : [])],
            ssl: issue,
            certPath: issue ? certPathsFor(domain).fullchain : '',
            keyPath: issue ? certPathsFor(domain).privkey : '',
            proxyPort: mode === 'panel' ? PANEL_PORT : null,
            root: mode === 'site' ? posixJoin(SITES_ROOT, domain) : '',
            managedByPanel: true,
            mode,
            virtual: true
        };
        if (issue) {
            sslVirtual.certs = sslVirtual.certs.filter(c => c.name !== domain)
                .concat(demoCertificate(domain, www ? ['www.' + domain] : []));
        }
        rememberSite({ ...site, email, created: new Date().toISOString(), useForVpn });
        auditLog(req, `[DEMO] Домен ${domain} привязан (${mode})${issue ? ', сертификат выпущен' : ''}`);
        return res.json({
            success: true,
            demo: true,
            domain,
            mode,
            www,
            siteName,
            httpsPort,
            url: issue
                ? `https://${domain}${httpsPort === 443 ? '' : ':' + httpsPort}`
                : `http://${domain}`,
            certificates: issue ? certPathsFor(domain) : null,
            dns: ['203.0.113.10'],
            warnings: []
        });
    }

    const tools = { nginx: sslTool('nginx', ['-v']), certbot: sslTool('certbot') };
    if (!tools.nginx.installed) {
        return sslError(res, 409, 'Nginx не установлен. Установите nginx и certbot кнопкой в этой вкладке.', { needDeps: true });
    }
    if (issue && !tools.certbot.installed) {
        return sslError(res, 409, "Certbot не установлен. Установите certbot кнопкой в этой вкладке.", { needDeps: true });
    }
    if (!portIsNginxOrFree(80)) {
        return sslError(res, 409, 'Порт 80 занят другим процессом. Освободите его для проверки домена Let\'s Encrypt.');
    }

    const dns = await resolveDomain(domain);
    if (!dns.length) {
        return sslError(res, 422,
            `Домен ${domain} не резолвится. Создайте A-запись на IP сервера и повторите.`, { dns: [] });
    }
    if (www) {
        const wwwDns = await resolveDomain('www.' + domain);
        if (!wwwDns.length) {
            return sslError(res, 422,
                `Домен www.${domain} не резолвится. Добавьте A-запись для www или снимите галочку «вместе с www».`,
                { dns: [] });
        }
    }

    const httpsPort = chooseHttpsPort(mode, siteName);
    if (!httpsPort) {
        return sslError(res, 409, 'Не удалось подобрать свободный порт для HTTPS. Освободите 443 или укажите другой внешний порт.');
    }

    try {
        if (mode === 'site') await ensureSiteRoot(domain);
        if (issue) await rootRun('mkdir', ['-p', ACME_WEBROOT], { timeout: 15000 });
        const httpConf = buildSiteConfig({ domain, mode, www, httpsPort, certPath: '', keyPath: '' });
        const first = await applySiteConfig(siteName, httpConf);
        if (!first.ok) return sslError(res, 500, 'Конфигурация Nginx отклонена: ' + first.error);

        await allowFirewallPorts([80, httpsPort]);

        let issued = null;
        const warnings = [];
        if (issue) {
            const run = await issueCertificate(domain, email, www);
            if (!run.ok) {
                rememberSite({
                    name: siteName, domain, domains: [domain, ...(www ? ['www.' + domain] : [])],
                    mode, email, created: new Date().toISOString(), ssl: false, useForVpn,
                    lastError: sslTail(run.stderr || run.stdout, 500)
                });
                return sslError(res, 502,
                    'Домен добавлен по HTTP, но сертификат выпустить не удалось. Проверьте A-запись, порт 80 и лимиты Let\'s Encrypt.',
                    { output: sslTail(run.stderr || run.stdout), site: { name: siteName, domain, mode }, dns, needDeps: false });
            }
            const paths = certPathsFor(domain);
            const fullConf = buildSiteConfig({ domain, mode, www, httpsPort, certPath: paths.fullchain, keyPath: paths.privkey });
            const second = await applySiteConfig(siteName, fullConf);
            if (!second.ok) {
                warnings.push('Сертификат выпущен, но HTTPS-конфиг не применился: ' + second.error);
            } else {
                issued = paths;
            }
        }

        if (mode === 'panel' && useForVpn) {
            try { writeRootFile('/root/awg_domain.txt', domain + '\n', '0600'); }
            catch (e) { warnings.push('Не удалось сохранить домен как адрес VPN-клиентов: ' + sslTail(e.message, 120)); }
        }
        if (mode === 'panel') {
            const st = readSslState();
            st.email = email;
            writeSslState(st);
        }
        rememberSite({
            name: siteName, domain, domains: [domain, ...(www ? ['www.' + domain] : [])],
            mode, email, www, created: new Date().toISOString(), ssl: !!issued, useForVpn,
            httpsPort
        });

        auditLog(req, `Домен ${domain} привязан (${mode})${issued ? ', сертификат Let\'s Encrypt выпущен' : ''}`);
        res.json({
            success: true,
            domain,
            mode,
            www,
            siteName,
            httpsPort,
            url: issued
                ? `https://${domain}${httpsPort === 443 ? '' : ':' + httpsPort}`
                : `http://${domain}`,
            certificates: issued,
            dns,
            warnings
        });
    } catch (e) {
        sslError(res, 500, 'Ошибка привязки домена: ' + sslTail(e.message, 400));
    }
});

// Продление сертификата (certbot renew для конкретного имени).
// Без флага --nginx: certbot использует способ проверки, записанный при выпуске
// (/etc/letsencrypt/renewal/<name>.conf), и не переписывает конфиг Nginx.
//
// Certbot при принудительном продлении работает дольше 60 секунд, а nginx
// обрывает такой запрос с 504. Поэтому продление выполняется в фоне, а
// браузер опрашивает /api/ssl/renew/status и показывает реальный результат.
let sslRenewJob = null;

function sslRenewPublic(job) {
    if (!job) return null;
    return {
        name: job.name,
        force: job.force,
        dryRun: !!job.dryRun,
        running: job.running,
        ok: job.ok,
        notDue: job.notDue,
        error: job.error,
        output: sslTail(job.output || '', 2000),
        startedAt: job.startedAt,
        finishedAt: job.finishedAt,
        certificate: job.certificate || null
    };
}

function startSslRenew(name, force, auditReq, dryRun) {
    const job = {
        name: name || 'все сертификаты', force, dryRun: !!dryRun, running: true, ok: false, notDue: false,
        error: '', output: '', startedAt: Date.now(), finishedAt: null, certificate: null
    };
    sslRenewJob = job;
    (async () => {
        try {
            const args = ['renew', '--non-interactive', '--no-random-sleep-on-renew'];
            if (dryRun) args.push('--dry-run');
            if (name) args.push('--cert-name', name);
            if (force) args.push('--force-renewal');
            const run = await rootRun(findCommand('certbot') || 'certbot', args, { timeout: 600000 });
            job.output = String(run.stdout || '') + '\n' + String(run.stderr || '');
            if (!run.ok) {
                const portBusy = /Could not bind TCP port 80|already in use|Address already in use/i.test(job.output);
                const lockBusy = /another instance of certbot|\.certbot-lock|\.certbot\.lock|lock file/i.test(job.output);
                job.error = lockBusy
                    ? 'Certbot уже выполняется. Подождите и повторите.'
                    : portBusy
                        ? 'Certbot не смог занять порт 80: там уже работает nginx. Откройте чек-лист и нажмите «Исправить».'
                        : 'Certbot не смог обновить сертификат.';
                auditLog(auditReq, `${dryRun ? 'Проверка продления' : 'Продление'} ${name || 'все сертификаты'} не удалось: ${sslTail(job.output, 400) || job.error}`);
            } else {
                job.ok = true;
                job.notDue = /not yet due for renewal|No renewals were attempted/i.test(job.output);
                await rootRun('systemctl', ['reload', 'nginx'], { timeout: 30000 });
                if (name) job.certificate = currentCertificates().find(c => c.name === name) || null;
                const what = dryRun ? 'Проверка продления (dry-run)' : (job.notDue ? 'Проверен' : 'Обновлён');
                auditLog(auditReq, `${what}: ${name || 'все сертификаты'}${force ? ' (force)' : ''}`);
            }
        } catch (e) {
            job.error = 'Ошибка продления: ' + sslTail(e.message, 300);
        } finally {
            job.running = false;
            job.finishedAt = Date.now();
        }
    })();
    return job;
}

app.post('/api/ssl/renew', checkAuth, requireAdmin, (req, res) => {
    const name = String((req.body || {}).name || '').trim();
    const force = !!(req.body || {}).force;
    const dryRun = !!(req.body || {}).dryRun;
    const safeName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(name) && !name.includes('..');
    // В dry-run можно не указывать имя: тогда проверяются все сертификаты.
    if (name && !normalizeDomain(name) && !safeName) {
        return sslError(res, 400, 'Некорректное имя сертификата.');
    }
    if (!name && !dryRun) {
        return sslError(res, 400, 'Некорректное имя сертификата.');
    }
    if (NO_SYSTEM()) {
        auditLog(req, `[DEMO] Обновление сертификата ${name || 'все'}`);
        return res.json({ success: true, demo: true, name, notDue: false, forced: force, dryRun, running: false });
    }
    if (!findCommand('certbot')) return sslError(res, 409, 'Certbot не установлен.', { needDeps: true });
    if (sslRenewJob && sslRenewJob.running) {
        return res.status(202).json({
            success: true, started: false, running: true,
            name: sslRenewJob.name, job: sslRenewPublic(sslRenewJob)
        });
    }
    const auditReq = { headers: req.headers, socket: req.socket, session: req.session };
    auditLog(req, `${dryRun ? 'Запущена проверка продления (dry-run)' : 'Запущено продление сертификата'} ${name || 'все сертификаты'}${force ? ' (force)' : ''}`);
    const job = startSslRenew(name, force, auditReq, dryRun);
    res.status(202).json({ success: true, started: true, running: true, name, force, dryRun, job: sslRenewPublic(job) });
});

app.get('/api/ssl/renew/status', checkAuth, (req, res) => {
    const name = String(req.query.name || '').trim();
    if (!sslRenewJob) return res.json({ success: true, none: true, running: false });
    if (name && sslRenewJob.name !== name) {
        return res.json({ success: true, none: true, running: false, current: sslRenewJob.name });
    }
    res.json({ success: true, running: sslRenewJob.running, job: sslRenewPublic(sslRenewJob) });
});

// ---------------------------------------------------------------------------
// Чек-лист выпуска и продления сертификата.
// Показывает по шагам, что мешает Let's Encrypt: DNS, порт 80, ACME-блок
// Nginx, способ проверки certbot (standalone/webroot), TLS на 443 и т.д.
// ---------------------------------------------------------------------------
function renewalParams(name) {
    const file = posixJoin(LE_RENEWAL, name + '.conf');
    const text = readTextMaybeRoot(file);
    const get = key => {
        const m = new RegExp('^' + key + '\\s*=\\s*(.*)$', 'm').exec(text || '');
        return m ? m[1].trim() : '';
    };
    return { file, exists: !!text, text, authenticator: get('authenticator'), installer: get('installer'), webroot: get('webroot_path') };
}

function tlsProbe(host, port, timeout = 5000) {
    return new Promise(resolve => {
        let done = false;
        let sock;
        const finish = out => {
            if (done) return;
            done = true;
            try { if (sock) sock.destroy(); } catch (e) { /* ignore */ }
            resolve(out);
        };
        try {
            sock = tlsModule.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
                finish({ ok: true, protocol: sock.getProtocol() });
            });
            sock.on('error', e => finish({ ok: false, error: e.code || e.message }));
            sock.on('timeout', () => finish({ ok: false, error: 'timeout' }));
        } catch (e) {
            finish({ ok: false, error: e.message });
        }
    });
}

async function serverPublicIp() {
    try {
        const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(5000) });
        if (r.ok) {
            const t = (await r.text()).trim();
            if (/^\d+\.\d+\.\d+\.\d+$/.test(t)) return t;
        }
    } catch (e) { /* внешний сервис недоступен */ }
    try { return String(shTry('bash', ['-c', 'hostname -I 2>/dev/null | awk \'{print $1}\''])).trim(); }
    catch (e) { return ''; }
}

function nginxServerBlocks(dump, domain) {
    const text = String(dump || '');
    const safe = domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const blocks = [];
    const re = /server\s*\{/g;
    let m;
    while ((m = re.exec(text)) !== null) {
        let depth = 1;
        let j = re.lastIndex;
        while (j < text.length && depth > 0) {
            if (text[j] === '{') depth++;
            else if (text[j] === '}') depth--;
            j++;
        }
        const body = text.slice(m.index, j);
        if (!new RegExp('server_name\\s+[^;]*' + safe + '\\b', 'i').test(body)) continue;
        const redirectMatch = /return\s+301\s+([^\s;]+)\s*;/.exec(body);
        blocks.push({
            listen: (body.match(/listen\s+[^;]+/g) || []).map(s => s.replace(/^\s*listen\s+/, '').replace(/\s+/g, ' ').trim()),
            acme: /location\s+[~^=\s]*\/\.well-known\/acme-challenge\//.test(body),
            redirect: !!redirectMatch,
            redirectTo: redirectMatch ? redirectMatch[1] : ''
        });
    }
    return blocks;
}

function certbotLogErrors() {
    try {
        const out = String(rootShTry('bash', ['-c', 'tail -n 400 /var/log/letsencrypt/letsencrypt.log 2>/dev/null']) || '');
        return out.split(/\r?\n/)
            .filter(l => /^\d{4}-\d{2}-\d{2}/.test(l))
            .filter(l => !/DEBUG/i.test(l))
            .filter(l => /Failed|Could not|Problem|error:|ERROR|CRITICAL|Address already in use|timed out|Timeout/i.test(l))
            .slice(-5)
            .map(l => l.replace(/\s+/g, ' ').trim().slice(0, 300));
    } catch (e) { return []; }
}

async function sslChecklist(name, domainHint) {
    const certs = currentCertificates();
    const sites = currentSites();
    const hintDomain = normalizeDomain(domainHint) || '';
    const nameDomain = normalizeDomain(name) || '';
    let site = sites.find(s => (name && (s.name === name || s.domains.includes(name))) || (hintDomain && s.domains.includes(hintDomain))) || null;
    // Домен вычисляем до поиска сертификата: без имени (кнопка в шапке) он
    // берётся из состояния панели, и сертификат находится по домену.
    let domain = hintDomain || (site && site.domains && site.domains[0]) || nameDomain || '';
    if (!domain) domain = panelDomain() || '';
    if (!site && domain) site = sites.find(s => s.domains.includes(domain)) || null;
    const cert = certs.find(c => name && c.name === name) || certs.find(c => c.domains.includes(domain)) || null;
    const certName = (cert && cert.name) || nameDomain || domain || '';
    const steps = [];
    const add = (id, title, status, detail, extra) => steps.push({ id, title, status, detail: detail || '', ...(extra || {}) });

    const certbot = findCommand('certbot');
    add('certbot', 'Certbot установлен', certbot ? 'ok' : 'fail',
        certbot ? sslTool('certbot').version : 'Не найден — нажмите «nginx + certbot» на этой странице.', certbot ? {} : { needDeps: true });

    const nginx = findCommand('nginx');
    const nginxActive = nginx && !NO_SYSTEM() && isActive('nginx') === 'active';
    add('nginx', 'Nginx запущен', nginxActive ? 'ok' : (nginx ? 'fail' : 'fail'),
        nginxActive ? (sslTool('nginx', ['-v']).version || 'active') : (nginx ? 'Служба nginx не активна.' : 'Nginx не установлен.'));

    if (nginx && !NO_SYSTEM()) {
        const test = await rootRun(nginx, ['-t'], { timeout: 20000 });
        const msg = sslTail((test.stderr || '') + '\n' + (test.stdout || ''), 400).split('\n').filter(Boolean).slice(-2).join(' ');
        add('nginx-test', 'Конфигурация Nginx', test.ok ? 'ok' : 'fail', msg || (test.ok ? 'nginx -t: успешно' : 'nginx -t завершился с ошибкой.'));
    }

    if (domain) {
        const serverIp = await serverPublicIp();
        let resolved = [];
        try { resolved = await dns.promises.resolve4(domain); } catch (e) { resolved = []; }
        const dnsOk = resolved.length > 0 && (!serverIp || resolved.includes(serverIp));
        add('dns', 'DNS домена', resolved.length === 0 ? 'fail' : (dnsOk ? 'ok' : 'warn'),
            resolved.length === 0
                ? 'A-запись не найдена: ' + domain
                : 'A: ' + resolved.join(', ') + (serverIp ? ' · сервер: ' + serverIp : ''));

        const info80 = portListenerInfo(80);
        add('port80', 'Порт 80 слушает Nginx', /nginx/i.test(info80) ? 'ok' : (info80.trim() ? 'fail' : 'warn'),
            info80.trim() ? info80.replace(/\s+/g, ' ').slice(0, 220) : 'Порт 80 свободен — для HTTP-проверки его должен слушать Nginx.');

        const dump = await (async () => {
            try { const r = await rootRun(nginx || 'nginx', ['-T'], { timeout: 20000 }); return String(r.stdout || '') + '\n' + String(r.stderr || ''); }
            catch (e) { return ''; }
        })();
        const blocks = nginxServerBlocks(dump, domain);
        const acmeBlock = blocks.find(b => b.acme && b.listen.some(l => /^80\b|:80\b/.test(l)));
        add('nginx-acme', 'ACME-блок в Nginx на :80', acmeBlock ? 'ok' : (blocks.length ? 'fail' : 'warn'),
            acmeBlock
                ? 'Найден: /.well-known/acme-challenge/ → ' + ACME_WEBROOT
                : (blocks.length
                    ? 'Для домена есть блоки (' + blocks.map(b => (b.listen[0] || '?')).join(', ') + '), но без ACME-локации на порту 80.'
                    : 'Блок server_name ' + domain + ' не найден в nginx -T.'),
            acmeBlock ? {} : { repairable: true });

        let challenge = null;
        try {
            const token = 'servpanel-' + crypto.randomBytes(8).toString('hex');
            const dir = posixJoin(ACME_WEBROOT, '.well-known', 'acme-challenge');
            fs.mkdirSync(dir, { recursive: true });
            const file = posixJoin(dir, token);
            fs.writeFileSync(file, token);
            try {
                const r = await fetch('http://' + domain + '/.well-known/acme-challenge/' + token, { redirect: 'manual', signal: AbortSignal.timeout(10000) });
                const body = await r.text().catch(() => '');
                challenge = { status: r.status, location: r.headers.get('location') || '', ok: r.status === 200 && body.trim() === token };
            } finally {
                try { fs.unlinkSync(file); } catch (e) { /* ignore */ }
            }
        } catch (e) {
            challenge = { ok: false, error: e.message };
        }
        add('challenge', 'HTTP-проверка ACME', challenge && challenge.ok ? 'ok' : 'fail',
            challenge
                ? (challenge.ok ? 'Файл проверки отдан по http://' + domain : (challenge.status
                    ? 'Ответ HTTP ' + challenge.status + (challenge.location ? ' → ' + challenge.location : '') + ' вместо файла проверки'
                    : 'Ошибка: ' + (challenge.error || 'нет ответа')))
                : 'Не удалось выполнить проверку.',
            challenge && challenge.ok ? {} : { repairable: true });

        const probe = await tlsProbe(domain, 443, 5000);
        const has443 = blocks.some(b => b.listen.some(l => /\b443\b/.test(l)));
        add('tls443', 'TLS на порту 443', probe.ok ? 'ok' : (has443 ? 'warn' : 'skip'),
            probe.ok
                ? 'Handshake успешен (' + probe.protocol + ')'
                : (has443 ? 'Порт 443 указан в конфиге, но TLS не отвечает: ' + (probe.error || 'нет ответа') : 'Порт 443 не используется этим сайтом'));

        const redirectBlock = blocks.find(b => b.redirect && b.listen.some(l => /^80\b|:80\b/.test(l)));
        if (redirectBlock) {
            // В шаблоне панели адрес записан как https://$host[:порт]$request_uri.
            const hm = /\$host(?::(\d+))?/.exec(redirectBlock.redirectTo || '');
            let targetPort = hm && hm[1] ? parseInt(hm[1], 10) : null;
            if (targetPort == null) {
                const gm = /^https:\/\/[^/:\s]+(?::(\d+))?/.exec(redirectBlock.redirectTo || '');
                targetPort = gm && gm[1] ? parseInt(gm[1], 10) : 443;
            }
            const siteCfg = site ? readTextMaybeRoot(site.available) : '';
            const sslPorts = existingSslPorts(siteCfg);
            const expected = sslPorts[0] || (site && Number(site.httpsPort)) || PANEL_PUBLIC_PORT;
            const redirectOk = targetPort === expected || sslPorts.includes(targetPort);
            const shown = 'https://' + domain + (targetPort === 443 ? '' : ':' + targetPort);
            add('redirect', 'Редирект HTTP → HTTPS', redirectOk ? 'ok' : 'warn',
                shown + (redirectOk ? '' : ' · панель слушает: ' + (sslPorts.join(', ') || expected)),
                redirectOk ? {} : { repairable: !!site });
        }

        const rp = renewalParams(certName);
        if (rp.exists) {
            const standalone = rp.authenticator === 'standalone';
            add('auth', 'Способ проверки certbot', standalone && nginxActive ? 'fail' : 'ok',
                (rp.authenticator || 'не указан') + (rp.webroot ? ' · ' + rp.webroot : '') + (rp.installer ? ' · installer: ' + rp.installer : ''),
                standalone && nginxActive ? { repairable: true } : {});
        } else {
            add('auth', 'Настройки продления certbot', 'warn', 'Файл renewal не найден: ' + certName);
        }
    }

    if (cert) {
        const days = cert.daysLeft;
        add('cert', 'Сертификат', days == null ? 'warn' : (days <= 7 ? 'fail' : (days <= 21 ? 'warn' : 'ok')),
            (cert.validTo ? 'до ' + new Date(cert.validTo).toLocaleDateString('ru-RU') : '') + (days != null ? ' · осталось ' + days + ' дн.' : ''),
            days != null && days <= 30 ? { repairable: false } : {});
    } else {
        add('cert', 'Сертификат', 'fail', 'Сертификат не найден — нужен выпуск.');
    }

    const logErrors = certbotLogErrors();
    add('log', 'Последние ошибки certbot', logErrors.length ? 'warn' : 'ok',
        logErrors.length ? logErrors[logErrors.length - 1] : 'Ошибок в журнале не найдено');

    const failures = steps.filter(s => s.status === 'fail').length;
    return {
        success: true,
        domain,
        name: certName,
        ok: failures === 0,
        failures,
        warnings: steps.filter(s => s.status === 'warn').length,
        repairable: steps.some(s => s.repairable),
        steps,
        logTail: logErrors
    };
}

function writeTextMaybeRoot(file, text) {
    try { fs.writeFileSync(file, text); return true; } catch (e) {
        if (e.code !== 'EACCES' && e.code !== 'EPERM') return false;
    }
    try {
        const r = spawnSync('sudo', ['tee', file], { input: text, encoding: 'utf8', timeout: 20000 });
        return r.status === 0;
    } catch (e) { return false; }
}

function repairRenewalToWebroot(name, domain) {
    const rp = renewalParams(name);
    if (!rp.exists) return null;
    if (rp.authenticator !== 'standalone') return null;
    try { fs.copyFileSync(rp.file, rp.file + '.servpanel-bak'); }
    catch (e) { rootShTry('cp', ['-f', rp.file, rp.file + '.servpanel-bak'], { timeout: 15000 }); }
    let text = rp.text;
    text = text.replace(/^authenticator\s*=.*$/m, 'authenticator = webroot');
    if (!/^webroot_path\s*=/m.test(text)) {
        text = text.replace(/^(authenticator\s*=.*)$/m, '$1\nwebroot_path = ' + ACME_WEBROOT + ',');
    }
    if (!/\[\[webroot_map\]\]/.test(text)) {
        const doms = [];
        for (const d of [domain, name]) {
            const nd = normalizeDomain(d);
            if (nd && !doms.includes(nd)) doms.push(nd);
        }
        text = text.replace(/\s*$/, '\n') + '\n[[webroot_map]]\n' + doms.map(d => d + ' = ' + ACME_WEBROOT).join('\n') + '\n';
    }
    if (!writeTextMaybeRoot(rp.file, text)) throw new Error('Не удалось записать ' + rp.file);
    return rp.file;
}

app.post('/api/ssl/check', checkAuth, requireAdmin, async (req, res) => {
    const name = String((req.body || {}).name || '').trim();
    const domain = String((req.body || {}).domain || '').trim();
    if (NO_SYSTEM()) {
        return res.json({
            success: true, demo: true, domain: domain || 'example.com', name: name || 'example.com', ok: true, failures: 0, warnings: 0,
            repairable: false, logTail: [],
            steps: [
                { id: 'certbot', title: 'Certbot установлен', status: 'ok', detail: 'certbot 2.9.0' },
                { id: 'nginx', title: 'Nginx запущен', status: 'ok', detail: 'active' },
                { id: 'dns', title: 'DNS домена', status: 'ok', detail: 'A: 203.0.113.10' },
                { id: 'challenge', title: 'HTTP-проверка ACME', status: 'ok', detail: 'демо' }
            ]
        });
    }
    try {
        res.json(await sslChecklist(name, domain));
    } catch (e) {
        sslError(res, 500, 'Не удалось выполнить проверку: ' + sslTail(e.message, 300));
    }
});

app.post('/api/ssl/repair', checkAuth, requireAdmin, async (req, res) => {
    const name = String((req.body || {}).name || '').trim();
    if (NO_SYSTEM()) return res.json({ success: true, demo: true, changes: [] });
    const changes = [];
    try {
        const certs = currentCertificates();
        const cert = certs.find(c => c.name === name) || certs.find(c => c.domains.includes(normalizeDomain(name))) || null;
        const certName = (cert && cert.name) || name;
        const domain = (cert && cert.domains && cert.domains[0]) || panelDomain();
        if (!normalizeDomain(domain)) return sslError(res, 400, 'Не удалось определить домен сертификата.');

        // 1) Nginx: у управляемого сайта должна быть ACME-локация на :80.
        const site = currentSites().find(s => s.domains.includes(domain) && s.managedByPanel);
        if (site) {
            let cfg = '';
            try { cfg = fs.readFileSync(site.available, 'utf8'); } catch (e) { cfg = readTextMaybeRoot(site.available); }
            if (cfg) {
                const primary = site.domains[0];
                const sslPorts = existingSslPorts(cfg);
                // Порт берём из конфига: панели могут стоять на 443, 4444, 8443 и других.
                const httpsPort = sslPorts.includes(Number(site.httpsPort)) ? Number(site.httpsPort)
                    : (sslPorts[0] || Number(site.httpsPort) || (site.name === PANEL_SITE_NAME ? PANEL_PUBLIC_PORT : 443));
                const noAcme = !/acme-challenge/.test(cfg);
                const redirectPort = configRedirectPort(cfg);
                const badRedirect = redirectPort !== null && redirectPort !== httpsPort;
                if (noAcme || badRedirect) {
                    const content = buildSiteConfig({
                        domain: primary,
                        mode: site.name === PANEL_SITE_NAME ? 'panel' : 'site',
                        www: site.domains.includes('www.' + primary),
                        httpsPort,
                        certPath: site.certPath,
                        keyPath: site.keyPath
                    });
                    await applySiteConfig(site.name, content);
                    if (noAcme) changes.push('Nginx: добавлена ACME-локация на :80 для ' + primary);
                    if (badRedirect) changes.push('Nginx: редирект HTTP переведён на :' + httpsPort + ' вместо :' + redirectPort);
                }
            }
        }

        // 2) Certbot: standalone не может занять 80 при работающем Nginx.
        const repaired = repairRenewalToWebroot(certName, domain);
        if (repaired) changes.push('Certbot: способ проверки переключён на webroot (' + ACME_WEBROOT + ')');

        auditLog(req, 'Исправление выпуска сертификата ' + certName + (changes.length ? ': ' + changes.join('; ') : ': изменений не потребовалось'));
        res.json({ success: true, name: certName, domain, changes });
    } catch (e) {
        sslError(res, 500, 'Не удалось исправить: ' + sslTail(e.message, 300));
    }
});

// Удаление сайта, созданного из панели (сертификат при этом сохраняется).
app.delete('/api/ssl/site/:name', checkAuth, requireAdmin, async (req, res) => {
    const name = path.basename(String(req.params.name || ''));
    const st = readSslState();
    const entry = st.sites[name];
    if (!entry || entry.mode !== 'site') {
        return sslError(res, 403, 'Удалять можно только дополнительные сайты, созданные из панели.');
    }
    if (NO_SYSTEM()) {
        sslVirtual.sites = sslVirtual.sites.filter(s => s.name !== name);
        delete st.sites[name];
        writeSslState(st);
        auditLog(req, `[DEMO] Удалён сайт ${name}`);
        return res.json({ success: true, demo: true, name });
    }
    const target = posixJoin(NGX_AVAILABLE, name);
    const link = posixJoin(NGX_ENABLED, name);
    const backup = target + '.servpanel-del-bak';
    let hadTarget = false;
    try {
        if (fs.existsSync(target)) { fs.copyFileSync(target, backup); hadTarget = true; }
        rootSh('rm', ['-f', link], { timeout: 15000 });
        rootSh('rm', ['-f', target], { timeout: 15000 });
        const test = await rootRun(findCommand('nginx') || 'nginx', ['-t'], { timeout: 30000 });
        if (!test.ok) throw new Error('nginx -t: ' + sslTail(test.stderr || test.stdout));
        const reload = await rootRun('systemctl', ['reload', 'nginx'], { timeout: 30000 });
        if (!reload.ok) throw new Error('nginx не перезагрузился: ' + sslTail(reload.stderr || reload.stdout));
        delete st.sites[name];
        writeSslState(st);
        auditLog(req, `Удалён сайт ${name} (сертификат сохранён)`);
        res.json({ success: true, name });
    } catch (e) {
        try {
            if (hadTarget) rootSh('install', ['-m', '0644', backup, target], { timeout: 15000 });
            rootSh('ln', ['-sf', target, link], { timeout: 10000 });
            await rootRun('systemctl', ['reload', 'nginx'], { timeout: 30000 });
        } catch (e2) { /* ignore */ }
        sslError(res, 500, 'Не удалось удалить сайт: ' + sslTail(e.message, 300));
    } finally {
        try { fs.unlinkSync(backup); } catch (e) { /* ignore */ }
    }
});

// ---------------------------------------------------------------------------
// Обновление панели (безопасное, с бэкапом и откатом)
//
// Важно: сам процесс обновления выполняется отдельным detached-процессом
// lib/update-worker.js. Он переживает `pm2 restart`, поэтому успевает
// проверить новую версию и откатиться, если она не поднялась.
// Данные, конфиги AWG, каскад, nginx, fail2ban и AdGuard не изменяются.
// ---------------------------------------------------------------------------
const UPDATE_BACKUP_DIR = BACKUP_DIR;
const UPDATE_TMP_PREFIX = '.update-upload-';
const PANEL_RELEASE_REPO = 'AmShaegar-dev/servpanel';

// Установка из архива не содержит .git. Для таких панелей GitHub-кнопка
// должна не падать на git fetch, а обновляться из последнего Release.
async function panelReleaseInfo() {
    const r = await fetchWithTimeout(
        `https://api.github.com/repos/${PANEL_RELEASE_REPO}/releases/latest`,
        { headers: { 'User-Agent': 'Servpanel' } },
        15000
    );
    if (!r.ok) throw new Error('GitHub API: HTTP ' + r.status);
    const j = await r.json();
    const assets = Array.isArray(j.assets) ? j.assets : [];
    const tagVersion = String(j.tag_name || '').replace(/^v/i, '');
    const isTar = a => /^servpanel-.*\.tar\.gz$/i.test(String(a.name || '')) && !/\.sha256$/i.test(String(a.name || ''));
    const tar = assets.find(a => isTar(a) && tagVersion && String(a.name) === `servpanel-${tagVersion}.tar.gz`)
        || assets.find(a => isTar(a) && String(a.name) !== 'servpanel-latest.tar.gz')
        || assets.find(isTar);
    const sha = tar ? assets.find(a => String(a.name) === String(tar.name) + '.sha256') : null;
    return {
        tag: String(j.tag_name || ''),
        name: String(j.name || j.tag_name || ''),
        version: tagVersion,
        htmlUrl: String(j.html_url || ''),
        assetUrl: tar ? String(tar.browser_download_url || '') : '',
        assetName: tar ? String(tar.name || '') : '',
        shaUrl: sha ? String(sha.browser_download_url || '') : ''
    };
}

async function panelReleaseCheck() {
    const rel = await panelReleaseInfo();
    const current = updater.version(APP_DIR);
    const upToDate = !!current && current === rel.version;
    return {
        ok: true,
        mode: 'release',
        current,
        latest: rel.version,
        behind: upToDate ? 0 : 1,
        upToDate,
        commit: (rel.tag + ' ' + rel.name).trim(),
        dirty: [],
        releaseUrl: rel.htmlUrl,
        assetUrl: rel.assetUrl,
        assetName: rel.assetName,
        shaUrl: rel.shaUrl
    };
}

async function startReleaseUpdate(req, res, auditText) {
    try {
        const rel = await panelReleaseInfo();
        if (!rel.assetUrl) throw new Error('В последнем релизе нет .tar.gz');
        const r = await fetchWithTimeout(rel.assetUrl, {}, 120000);
        if (!r.ok) throw new Error('Скачивание релиза: HTTP ' + r.status);
        const len = parseInt(r.headers.get('content-length') || '0', 10);
        if (len > 10 * 1024 * 1024) throw new Error('Архив релиза больше 10 МБ');
        const buf = Buffer.from(await r.arrayBuffer());
        if (buf.length > 10 * 1024 * 1024) throw new Error('Архив релиза больше 10 МБ');
        let sha256 = '';
        if (rel.shaUrl) {
            try {
                const sr = await fetchWithTimeout(rel.shaUrl, {}, 20000);
                if (sr.ok) sha256 = String(await sr.text()).trim().split(/\s+/)[0] || '';
            } catch (e) { /* проверка архива пройдёт без sha */ }
        }
        const archive = path.join(DATA_DIR, UPDATE_TMP_PREFIX + Date.now() + '-' + (rel.assetName || 'release.tar.gz').replace(/[^A-Za-z0-9._-]/g, '_').slice(-80));
        fs.writeFileSync(archive, buf, { mode: 0o600 });
        const started = startUpdateWorker(res, req, {
            mode: 'apply',
            archive,
            sha256,
            cleanupArchive: true
        }, auditText || ('Обновление из релиза ' + (rel.tag || '')));
        if (!started) {
            try { fs.unlinkSync(archive); } catch (e) { /* ignore */ }
        }
    } catch (e) {
        safeUpdateError(res, e);
    }
}

function updateConfig() {
    return {
        appDir: APP_DIR,
        dataDir: DATA_DIR,
        port: PANEL_PORT,
        pm2Name: PM2_NAME,
        backupDir: UPDATE_BACKUP_DIR,
        logFile: UPDATE_LOG
    };
}

function safeUpdateError(res, e) {
    const msg = String((e && e.message) || e || 'Ошибка обновления');
    if (/уже выполняется/.test(msg)) return res.status(409).json({ error: msg });
    return res.status(500).json({ error: msg });
}

// Извлекаем интерфейсы из mangle-правил, чтобы показать в интерфейсе,
// что каскад действительно настроен и обновление его не затрагивает.
function detectedCascadeIfaces() {
    const found = new Set();
    try {
        const out = shTry('sudo', ['iptables', '-t', 'mangle', '-S', 'PREROUTING'], { timeout: 5000 });
        for (const line of String(out).split(/\r?\n/)) {
            if (!/\s-A\s+PREROUTING\s/.test(line)) continue;
            if (!/MARK|RETURN/.test(line)) continue;
            const m = /\s-i\s+([A-Za-z0-9_.:@-]+)/.exec(line);
            if (m) found.add(m[1]);
        }
    } catch (e) { /* ignore */ }
    for (const iface of ['awg0', 'amn0', 'awg1']) {
        if (fs.existsSync(path.join(AWG_CONF_DIR, iface + '.conf'))) found.add(iface);
    }
    return Array.from(found).sort();
}

function updateStatusPayload() {
    const st = updater.readStatus(DATA_DIR);
    let version = '';
    try { version = String(JSON.parse(fs.readFileSync(path.join(APP_DIR, 'package.json'), 'utf8')).version || ''); }
    catch (e) { /* ignore */ }
    return {
        ...st,
        log: Array.isArray(st.log) ? st.log.slice(-80) : [],
        version,
        backups: updater.listBackups(UPDATE_BACKUP_DIR),
        logTail: updater.readLog(UPDATE_LOG, 80)
    };
}

app.get('/api/update/info', checkAuth, requireAdmin, (req, res) => {
    try {
        const info = updater.updateInfo(updateConfig());
        res.json({
            ...info,
            status: updater.readStatus(DATA_DIR),
            backups: updater.listBackups(UPDATE_BACKUP_DIR),
            logTail: updater.readLog(UPDATE_LOG, 120),
            cascadeIfaces: detectedCascadeIfaces(),
            cascadeConf: !!existingCascadeConf(),
            limits: { uploadMb: 10 }
        });
    } catch (e) {
        safeUpdateError(res, e);
    }
});

app.get('/api/update/status', checkAuth, requireAdmin, (req, res) => {
    try { res.json(updateStatusPayload()); }
    catch (e) { safeUpdateError(res, e); }
});

app.get('/api/update/check-git', checkAuth, requireAdmin, async (req, res) => {
    try {
        // Всегда проверяем последний GitHub Release. Это одинаково работает
        // и для git-установок, и для распакованных архивов.
        res.json(await panelReleaseCheck());
    } catch (e) {
        safeUpdateError(res, e);
    }
});

function startUpdateWorker(res, req, opts, auditText) {
    if ((process.env.SERVEPANEL_DEMO === '1' || process.env.SERVPANEL_DEMO === '1')) {
        res.status(400).json({ error: 'В демо-режиме обновление отключено' });
        return false;
    }
    try {
        const worker = updater.startWorker({
            ...updateConfig(),
            ...opts
        });
        auditLog(req, auditText || 'Запущено обновление панели');
        res.json({
            success: true,
            pid: worker && worker.pid ? worker.pid : null,
            unit: worker && worker.unit ? worker.unit : '',
            runner: worker && worker.runner ? worker.runner : ''
        });
        return true;
    } catch (e) {
        safeUpdateError(res, e);
        return false;
    }
}

// Обновление из загруженного .tar.gz (base64 в JSON, без multer).
app.post('/api/update/upload', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const name = String(body.name || 'servpanel.tar.gz').replace(/[^A-Za-z0-9._-]/g, '_').slice(-80);
    const data = String(body.data || '');
    if (!data) return res.status(400).json({ error: 'Файл не передан' });
    if (data.length > 10 * 1024 * 1024 * 1.4) return res.status(413).json({ error: 'Файл больше 10 МБ' });
    let buf;
    try { buf = Buffer.from(data, 'base64'); }
    catch (e) { return res.status(400).json({ error: 'Некорректный base64' }); }
    if (!buf.length) return res.status(400).json({ error: 'Пустой файл' });
    if (buf.length > 10 * 1024 * 1024) return res.status(413).json({ error: 'Файл больше 10 МБ' });

    const archive = path.join(DATA_DIR, UPDATE_TMP_PREFIX + Date.now() + '-' + name);
    try {
        fs.writeFileSync(archive, buf, { mode: 0o600 });
        const started = startUpdateWorker(res, req, {
            mode: 'apply',
            archive,
            sha256: String(body.sha256 || ''),
            cleanupArchive: true
        }, `Загружен релиз панели ${name}`);
        if (!started) {
            try { fs.unlinkSync(archive); } catch (e2) { /* ignore */ }
        }
    } catch (e) {
        try { fs.unlinkSync(archive); } catch (e2) { /* ignore */ }
        safeUpdateError(res, e);
    }
});

// Обновление по URL (например, свой сервер раздачи релизов).
app.post('/api/update/url', checkAuth, requireAdmin, async (req, res) => {
    const raw = String((req.body && req.body.url) || '');
    let u;
    try { u = new URL(raw); } catch (e) { return res.status(400).json({ error: 'Некорректный URL' }); }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return res.status(400).json({ error: 'Разрешены только http/https' });
    let archive = '';
    try {
        const r = await fetchWithTimeout(u.toString(), {}, 60000);
        if (!r.ok) return res.status(502).json({ error: 'Сервер отдал HTTP ' + r.status });
        const len = parseInt(r.headers.get('content-length') || '0', 10);
        if (len > 10 * 1024 * 1024) return res.status(413).json({ error: 'Файл больше 10 МБ' });
        const buf = Buffer.from(await r.arrayBuffer());
        if (buf.length > 10 * 1024 * 1024) return res.status(413).json({ error: 'Файл больше 10 МБ' });
        archive = path.join(DATA_DIR, UPDATE_TMP_PREFIX + Date.now() + '-url.tar.gz');
        fs.writeFileSync(archive, buf, { mode: 0o600 });
        const started = startUpdateWorker(res, req, {
            mode: 'apply',
            archive,
            sha256: String((req.body && req.body.sha256) || ''),
            cleanupArchive: true
        }, 'Запущено обновление панели по URL');
        if (!started) {
            try { fs.unlinkSync(archive); } catch (e2) { /* ignore */ }
        }
    } catch (e) {
        if (archive) {
            try { fs.unlinkSync(archive); } catch (e2) { /* ignore */ }
        }
        safeUpdateError(res, e);
    }
});

// GitHub-обновление: только fast-forward, без reset --hard.
app.post('/api/update/git', checkAuth, requireAdmin, async (req, res) => {
    return startReleaseUpdate(req, res, 'Запущено обновление панели из последнего релиза GitHub');
});

// Оставлено для совместимости со старой панелью: теперь это тоже обновление
// из последнего GitHub Release, без git fetch и сброса локальных файлов.
app.post('/api/update/git-force', checkAuth, requireAdmin, async (req, res) => {
    return startReleaseUpdate(req, res, 'Запущено обновление панели из последнего релиза GitHub');
});

// Старый вызов оставлен совместимым.
app.post('/api/update', checkAuth, requireAdmin, async (req, res) => {
    return startReleaseUpdate(req, res, 'Запущено обновление панели из последнего релиза GitHub');
});

app.post('/api/update/cleanup', checkAuth, requireAdmin, (req, res) => {
    try {
        let removed = 0;
        let files = [];
        try {
            files = fs.readdirSync(UPDATE_BACKUP_DIR)
                .filter(n => /^servpanel-pre-update-.*\.tar\.gz$/.test(n))
                .map(n => {
                    const p = path.join(UPDATE_BACKUP_DIR, n);
                    let t = 0;
                    try { t = fs.statSync(p).mtimeMs; } catch (e) { /* ignore */ }
                    return { p, t };
                })
                .sort((a, b) => b.t - a.t);
        } catch (e) { files = []; }
        for (const f of files.slice(2)) {
            try { fs.unlinkSync(f.p); removed++; } catch (e) { /* ignore */ }
        }
        // Временные каталоги обновлений, оставшиеся после сбоев.
        try {
            for (const n of fs.readdirSync('/root')) {
                if (/^\.servpanel-(update|stage|test)-/.test(n)) {
                    try { fs.rmSync(path.join('/root', n), { recursive: true, force: true }); removed++; } catch (e) { /* ignore */ }
                }
            }
        } catch (e) { /* ignore */ }
        auditLog(req, `Очистка обновлений: удалено ${removed}, бэкапов оставлено 2`);
        res.json({ success: true, removed, kept: Math.min(files.length, 2), free: diskUsageCached().free });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось очистить: ' + e.message });
    }
});

app.post('/api/update/rollback', checkAuth, requireAdmin, (req, res) => {
    try {
        let backup = String((req.body && req.body.backup) || '');
        if (!backup) {
            const list = updater.listBackups(UPDATE_BACKUP_DIR, 1);
            if (!list.length) return res.status(404).json({ error: 'Резервных копий панели нет' });
            backup = list[0].path;
        }
        const resolved = path.resolve(backup);
        if (!resolved.startsWith(path.resolve(UPDATE_BACKUP_DIR) + path.sep)) {
            return res.status(400).json({ error: 'Бэкап вне каталога резервных копий' });
        }
        if (!fs.existsSync(resolved)) return res.status(404).json({ error: 'Бэкап не найден' });
        startUpdateWorker(res, req, { mode: 'rollback', backup: resolved },
            'Запущен откат панели из резервной копии');
    } catch (e) {
        safeUpdateError(res, e);
    }
});

// ---------------------------------------------------------------------------
// Установка модулей с отслеживанием прогресса
// ---------------------------------------------------------------------------
const MODULES = {
    awg: {
        url: 'https://raw.githubusercontent.com/AmShaegar-dev/servpanel/main/install_awg_stateful.sh',
        log: '/var/log/awg_install.log',
        title: 'AmneziaWG'
    },
    mtproto: {
        // Локальный установщик из релиза: не тянем старую закреплённую
        // версию с GitHub, иначе исправления в панели не доходят.
        local: path.join(APP_DIR, 'install_mtproto_silent.sh'),
        log: '/var/log/mtproto_install.log',
        title: 'MTProto'
    },
    mtproxyl: {
        local: path.join(APP_DIR, 'install_mtproxyl_silent.sh'),
        log: '/var/log/mtproxyl_install.log',
        title: 'MTProxyL'
    },
    adguard: {
        url: 'https://raw.githubusercontent.com/AmShaegar-dev/servpanel/main/install_adguard_silent.sh',
        log: '/var/log/adguard_install.log',
        title: 'AdGuard Home'
    },
    warp: {
        local: WARP_INSTALLER,
        log: WARP_LOG,
        title: 'Cloudflare WARP + Xray'
    }
};
const LOG_WHITELIST = [
    '/var/log/awg_install.log', '/var/log/mtproto_install.log', '/var/log/adguard_install.log',
    '/var/log/mtproxyl_install.log',
    '/var/log/awg_uninstall.log', '/var/log/ru-drop.log', '/var/log/awg_audit.log',
    WARP_LOG,
    '/var/log/nginx/error.log', '/var/log/nginx/access.log', '/var/log/auth.log', '/var/log/syslog',
    '/var/log/letsencrypt/letsencrypt.log'
];

function mtprotoHex32(value) {
    const s = String(value || '').trim();
    return /^[0-9a-fA-F]{32}$/.test(s) ? s.toLowerCase() : '';
}

function mtprotoUser(value) {
    const s = String(value || '').trim();
    return /^[A-Za-z0-9_-]{1,64}$/.test(s) ? s : '';
}

function installEnv(data) {
    const env = { ...process.env, PANEL_PORT: String(PANEL_PUBLIC_PORT) };
    // Установщик AWG начинает с чистого листа: снимает состояние и cron
    // автопродолжения от прошлой (в том числе неудачной) попытки.
    env.PANEL_FRESH_INSTALL = '1';
    if (data.domain && HOST_RE.test(String(data.domain))) env.SERVER_PUB_IP = String(data.domain);
    env.AWG_VERSION = ['1.5', '2.0', '3.1'].includes(String(data.version)) ? String(data.version) : '3.1';
    env.AWG_ROUTE = ['all', 'amnezia', 'custom'].includes(String(data.route)) ? String(data.route) : 'all';
    if (data.customRoute) {
        const nets = parseCidrList(data.customRoute);
        if (nets && nets.length) env.AWG_CUSTOM_ROUTE = nets.join(',');
    }
    env.AWG_IPV6 = ['disallow', 'allow', 'tunnel'].includes(String(data.ipv6)) ? String(data.ipv6) : 'disallow';
    if (isPort(data.port)) env.AWG_PORT = String(data.port);
    // Подсеть туннеля для каскада: RU — 172.16.17.0/24, EU — 172.16.61.0/24.
    if (data.subnet && /^(\d{1,3}\.){3}\d{1,3}\/(1[6-9]|2\d|30)$/.test(String(data.subnet))) {
        env.AWG_TUNNEL_SUBNET = String(data.subnet || '172.16.17.0/24');
    }
    env.AWG_ISOLATION = data.isolation === false ? 'off' : 'on';
    env.AWG_KEEP_PACKAGES = data.keepPackages === false ? '0' : '1';
    env.AWG_NO_TWEAKS = data.noTweaks ? '1' : '0';
    env.AWG_MODE = ['single', 'cascade'].includes(String(data.awgMode)) ? String(data.awgMode) : 'single';
    env.CASCADE_ROLE = ['ru', 'eu'].includes(String(data.cascadeRole)) ? String(data.cascadeRole) : 'ru';
    if (data.remoteIp && isIpOrHost(String(data.remoteIp))) env.REMOTE_IP = String(data.remoteIp);
    env.REMOTE_PORT = isPort(data.remotePort) ? String(data.remotePort) : '22';
    if (data.remotePass) env.REMOTE_PASS = String(data.remotePass);
    // Опциональный WARP + Xray. Значения проверяются и здесь, и в скрипте.
    env.WARP_LISTEN_IP = IPV4_RE.test(String(data.listenIp || '')) ? String(data.listenIp) : '127.0.0.1';
    const warpListenPort = Number(data.listenPort);
    const warpSocksPort = Number(data.socksPort);
    env.WARP_LISTEN_PORT = Number.isInteger(warpListenPort) && warpListenPort >= 1 && warpListenPort <= 65535
        ? String(warpListenPort) : '443';
    env.WARP_SOCKS_PORT = Number.isInteger(warpSocksPort) && warpSocksPort >= 1 && warpSocksPort <= 65535
        ? String(warpSocksPort) : '40000';
    env.WARP_MODE = data.warpMode === 'v1' ? 'v1' : 'v2';
    // Список доменов выбранных AI-сервисов для routing Xray (вариант 2).
    // Домены уже провалидированы каталогом, поэтому это безопасная строка.
    env.WARP_AI_DOMAINS = warpSelectedDomains().join(',');
    env.WARP_AI_DOMAINS_FILE = WARP_DOMAINS_FILE;
    env.WARP_BLOCK_DOMAINS = warpBlockedDomains().join(',');
    env.WARP_GOOGLE_DIRECT = warpRoutes()['gemini'] === 'warp' ? '0' : '1';

    // MTProto / WEB-прокси (MEKO). Значения проверяются здесь и в скрипте,
    // чтобы установщик MEKO не задавал ни одного вопроса.
    env.MTPROTO_KIND = ['telemt', 'zig', 'fix', 'mtg'].includes(String(data.kind)) ? String(data.kind) : 'telemt';
    env.MTPROTO_DOMAIN = data.mtDomain && HOST_RE.test(String(data.mtDomain)) ? String(data.mtDomain) : 'ozon.ru';
    env.MTPROTO_PORT = isPort(data.mtPort) ? String(data.mtPort) : '443';
    const mtVersion = String(data.mtVersion || '').trim();
    env.MTPROTO_VERSION = /^[0-9][0-9A-Za-z._-]{0,19}$/.test(mtVersion) ? mtVersion : '';
    env.MTPROTO_FIX_TYPE = ['v2', 'v3', 'v4', 'nft'].includes(String(data.fixType)) ? String(data.fixType) : 'v3';
    env.MTPROTO_FIX_PORT = isPort(data.fixPort) ? String(data.fixPort) : env.MTPROTO_PORT;
    env.MTPROTO_NO_FIX = data.noFix ? '1' : '0';
    const adTag = mtprotoHex32(data.adTag);
    if (adTag) env.MTPROTO_AD_TAG = adTag;
    const mtWeb = data.web === true || data.web === '1';
    const mtUser = mtprotoUser(data.mtUser);
    if (mtUser && !mtWeb) {
        env.MTPROTO_USER = mtUser;
        env.MTPROTO_USER_SECRET = mtprotoHex32(data.mtUserSecret) || crypto.randomBytes(16).toString('hex');
    }
    if (data.publicHost && HOST_RE.test(String(data.publicHost))) {
        env.MTPROTO_PUBLIC_HOST = String(data.publicHost);
    }
    env.MTPROTO_WEB = mtWeb ? '1' : '0';
    if (mtWeb) {
        env.MTPROTO_WEB_HOST = data.webHost && HOST_RE.test(String(data.webHost)) ? String(data.webHost) : '';
        env.MTPROTO_WEB_USER = mtprotoUser(data.webUser) || 'webuser';
        env.MTPROTO_WEB_SECRET = mtprotoHex32(data.webSecret) || crypto.randomBytes(16).toString('hex');
        env.MTPROTO_NGINX = data.nginx === false ? '0' : '1';
    } else {
        env.MTPROTO_NGINX = '0';
    }

    // MTProxyL (Liafanx/MTProxyL). Расширенные возможности: движок, Zapret2,
    // NFT SYN limiter, Selfmask, WEB Proxy, API и встроенный Telegram-бот.
    env.MTPROXYL_MODE = ['manager', 'reanimator'].includes(String(data.mplMode)) ? String(data.mplMode) : 'manager';
    env.MTPROXYL_ENGINE = ['binary', 'docker'].includes(String(data.mplEngine)) ? String(data.mplEngine) : 'binary';
    env.MTPROXYL_PROXY_MODE = ['mtproto', 'web', 'combined'].includes(String(data.mplProxyMode))
        ? String(data.mplProxyMode) : 'mtproto';
    env.MTPROXYL_PORT = isPort(data.mplPort) ? String(data.mplPort) : (isPort(data.mtPort) ? String(data.mtPort) : '443');
    env.MTPROXYL_SNI = data.mplSni && HOST_RE.test(String(data.mplSni))
        ? String(data.mplSni)
        : (data.mtDomain && HOST_RE.test(String(data.mtDomain)) ? String(data.mtDomain) : 'autoscout24.ru');
    if (data.mplHost && HOST_RE.test(String(data.mplHost))) env.MTPROXYL_HOST = String(data.mplHost);
    const mplSecret = mtprotoHex32(data.mplSecret);
    if (mplSecret) env.MTPROXYL_SECRET = mplSecret;
    const mplAdTag = mtprotoHex32(data.mplAdTag) || adTag;
    if (mplAdTag) env.MTPROXYL_AD_TAG = mplAdTag;
    const mplUser = mtprotoUser(data.mplUser);
    if (mplUser) {
        env.MTPROXYL_USER = mplUser;
        env.MTPROXYL_USER_SECRET = mtprotoHex32(data.mplUserSecret) || crypto.randomBytes(16).toString('hex');
    }
    env.MTPROXYL_ZAPRET2 = data.mplZapret2 === false || data.mplZapret2 === 'no' ? 'no' : 'yes';
    env.MTPROXYL_SYN_LIMITER = ['meko', 'classic', 'off'].includes(String(data.mplSynLimiter))
        ? String(data.mplSynLimiter) : 'meko';
    env.MTPROXYL_MEKO = data.mplMeko === false || data.mplMeko === 'no' ? 'no' : 'yes';
    if (data.mplSelfmask && HOST_RE.test(String(data.mplSelfmask))) {
        env.MTPROXYL_SELFMASK = String(data.mplSelfmask);
        env.MTPROXYL_SELFMASK_CERT = ['letsencrypt', 'selfsigned'].includes(String(data.mplSelfmaskCert))
            ? String(data.mplSelfmaskCert) : 'letsencrypt';
        if (data.mplSelfmaskEmail && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(data.mplSelfmaskEmail))) {
            env.MTPROXYL_SELFMASK_EMAIL = String(data.mplSelfmaskEmail);
        }
    }
    const mplWeb = data.mplWeb === true || data.mplWeb === 'yes' || data.mplWeb === '1';
    env.MTPROXYL_WEB = mplWeb ? 'yes' : 'no';
    if (mplWeb) {
        env.MTPROXYL_WEB_DOMAIN = data.mplWebDomain && HOST_RE.test(String(data.mplWebDomain))
            ? String(data.mplWebDomain) : '';
        env.MTPROXYL_WEB_CARRIER = ['https', 'https-lanes', 'websocket', 'websocket-lanes'].includes(String(data.mplWebCarrier))
            ? String(data.mplWebCarrier) : 'https';
    }
    env.MTPROXYL_API = data.mplApi === false || data.mplApi === 'no' ? 'no' : 'yes';
    env.MTPROXYL_API_LISTEN = /^[A-Za-z0-9.:[\]-]{3,64}$/.test(String(data.mplApiListen || ''))
        ? String(data.mplApiListen) : '127.0.0.1:9190';
    if (data.mplTgbotToken && /^\d{5,}:[A-Za-z0-9_-]{20,}$/.test(String(data.mplTgbotToken))) {
        env.MTPROXYL_TGBOT_TOKEN = String(data.mplTgbotToken);
        if (data.mplTgbotAdmin && /^\d{3,20}$/.test(String(data.mplTgbotAdmin))) {
            env.MTPROXYL_TGBOT_ADMIN = String(data.mplTgbotAdmin);
        }
    }
    env.MTPROXYL_FORCE = data.mplForce ? '1' : '0';

    // AdGuard Home: порт веб-интерфейса и API. Если не задан, установщик
    // возьмёт 3000 или первый свободный порт в обход порта панели.
    const agPort = Number(data.agPort);
    env.ADGUARD_PORT = Number.isInteger(agPort) && agPort >= 1 && agPort <= 65535 ? String(agPort) : '';
    return env;
}

app.post('/api/install/module', checkAuth, requireAdmin, (req, res) => {
    const data = req.body || {};
    const module = data.module;
    if (typeof module !== 'string' || !Object.prototype.hasOwnProperty.call(MODULES, module)) {
        return res.status(400).json({ error: 'Неизвестный модуль' });
    }
    const mod = MODULES[module];
    if (module === 'mtproto' && data.publicHost && HOST_RE.test(String(data.publicHost).trim())) {
        const host = String(data.publicHost).trim();
        try {
            const isIp = IPV4_RE.test(host);
            writeProxySettings({ hostType: isIp ? 'ip' : 'domain', domain: isIp ? '' : host });
        } catch (e) { /* настройки не критичны для установки */ }
    }
    if (module === 'awg' && data.awgMode === 'cascade' && (!data.remoteIp || !data.remotePass)) {
        return res.status(400).json({ error: 'Для каскадной установки нужны IP и пароль удалённого сервера' });
    }
    if (module === 'mtproto') {
        const kind = String(data.kind || 'telemt');
        if (kind === 'mtg') {
            return res.status(400).json({ error: 'MEKO пока не поддерживает автоматическую установку MTG. Выберите Telemt, MTProto.zig или только фикс.' });
        }
        if (!['telemt', 'zig', 'fix'].includes(kind)) {
            return res.status(400).json({ error: 'Неизвестный вид MTProto-прокси' });
        }
        const web = data.web === true || data.web === '1';
        if (web && kind !== 'telemt') {
            return res.status(400).json({ error: 'WEB-режим доступен только для Telemt' });
        }
        if (web && (!data.webHost || !HOST_RE.test(String(data.webHost)))) {
            return res.status(400).json({ error: 'Для WEB-режима укажите корректный домен' });
        }
        if (data.mtDomain && !HOST_RE.test(String(data.mtDomain))) {
            return res.status(400).json({ error: 'Некорректный SNI-домен' });
        }
        if (data.mtPort && !isPort(data.mtPort)) {
            return res.status(400).json({ error: 'Некорректный порт прокси' });
        }
        if (data.fixPort && !isPort(data.fixPort)) {
            return res.status(400).json({ error: 'Некорректный порт фикса' });
        }
        if (data.adTag && !mtprotoHex32(data.adTag)) {
            return res.status(400).json({ error: 'ad_tag должен быть 32 hex-символа' });
        }
        if (data.mtUser && !mtprotoUser(data.mtUser)) {
            return res.status(400).json({ error: 'Некорректное имя пользователя' });
        }
        if (data.mtUserSecret && !mtprotoHex32(data.mtUserSecret)) {
            return res.status(400).json({ error: 'Секрет пользователя должен быть 32 hex-символа' });
        }
        if (data.publicHost && !HOST_RE.test(String(data.publicHost))) {
            return res.status(400).json({ error: 'Некорректный public_host' });
        }
    }
    if (module === 'mtproxyl') {
        if (data.mplMode && !['manager', 'reanimator'].includes(String(data.mplMode))) {
            return res.status(400).json({ error: 'Неизвестный режим MTProxyL' });
        }
        if (data.mplEngine && !['binary', 'docker'].includes(String(data.mplEngine))) {
            return res.status(400).json({ error: 'Неизвестный движок MTProxyL' });
        }
        if (data.mplProxyMode && !['mtproto', 'web', 'combined'].includes(String(data.mplProxyMode))) {
            return res.status(400).json({ error: 'Неизвестный режим прокси MTProxyL' });
        }
        if (data.mplPort && !isPort(data.mplPort)) {
            return res.status(400).json({ error: 'Некорректный порт MTProxyL' });
        }
        if (data.mplSni && !HOST_RE.test(String(data.mplSni))) {
            return res.status(400).json({ error: 'Некорректный SNI-домен MTProxyL' });
        }
        if (data.mplHost && !HOST_RE.test(String(data.mplHost))) {
            return res.status(400).json({ error: 'Некорректный публичный адрес MTProxyL' });
        }
        if (data.mplSecret && !mtprotoHex32(data.mplSecret)) {
            return res.status(400).json({ error: 'Секрет MTProxyL должен быть 32 hex-символа' });
        }
        if (data.mplAdTag && !mtprotoHex32(data.mplAdTag)) {
            return res.status(400).json({ error: 'ad_tag MTProxyL должен быть 32 hex-символа' });
        }
        if (data.mplUser && !mtprotoUser(data.mplUser)) {
            return res.status(400).json({ error: 'Некорректное имя пользователя MTProxyL' });
        }
        if (data.mplUserSecret && !mtprotoHex32(data.mplUserSecret)) {
            return res.status(400).json({ error: 'Секрет пользователя MTProxyL должен быть 32 hex-символа' });
        }
        if (data.mplSynLimiter && !['meko', 'classic', 'off'].includes(String(data.mplSynLimiter))) {
            return res.status(400).json({ error: 'Неизвестный SYN limiter' });
        }
        if (data.mplSelfmask && !HOST_RE.test(String(data.mplSelfmask))) {
            return res.status(400).json({ error: 'Некорректный домен Selfmask' });
        }
        const mplWebWanted = data.mplWeb === true || data.mplWeb === 'yes' || data.mplWeb === '1';
        if (mplWebWanted && (!data.mplWebDomain || !HOST_RE.test(String(data.mplWebDomain)))) {
            return res.status(400).json({ error: 'Для WEB Proxy MTProxyL укажите корректный домен' });
        }
        if (data.mplWebCarrier && !['https', 'https-lanes', 'websocket', 'websocket-lanes'].includes(String(data.mplWebCarrier))) {
            return res.status(400).json({ error: 'Неизвестный carrier WEB Proxy' });
        }
        if (data.mplTgbotToken && !/^\d{5,}:[A-Za-z0-9_-]{20,}$/.test(String(data.mplTgbotToken))) {
            return res.status(400).json({ error: 'Некорректный токен Telegram-бота' });
        }
    }
    if (module === 'adguard' && data.agPort !== undefined && data.agPort !== '' && !isPort(data.agPort)) {
        return res.status(400).json({ error: 'Некорректный порт AdGuard' });
    }
    try {
        sh('sudo', ['bash', '-c', `rm -f ${mod.log} && touch ${mod.log} && chmod 666 ${mod.log}`]);

        if (module !== 'warp') {
            if (data.domain && HOST_RE.test(String(data.domain))) {
                try { fs.writeFileSync('/root/awg_domain.txt', String(data.domain)); } catch (e) { /* ignore */ }
            } else {
                try { fs.unlinkSync('/root/awg_domain.txt'); } catch (e) { /* ignore */ }
            }
        }

        const env = installEnv(data);
        const fd = fs.openSync(mod.log, 'a');
        let child;
        if (mod.local) {
            if (!fs.existsSync(mod.local)) {
                fs.closeSync(fd);
                return res.status(500).json({ error: 'Локальный установщик не найден: ' + path.basename(mod.local) });
            }
            child = spawn('bash', [mod.local], {
                env,
                detached: true,
                stdio: ['ignore', fd, fd]
            });
        } else {
            child = spawn('bash', ['-c',
                `curl -fsSL ${mod.url} -o /tmp/panel-installer-${module}.sh && bash /tmp/panel-installer-${module}.sh`
            ], {
                env,
                detached: true,
                stdio: ['ignore', fd, fd]
            });
        }
        child.unref();
        fs.closeSync(fd);

        try {
            fs.writeFileSync(INSTALL_STATE, JSON.stringify({
                module, logFile: mod.log, title: mod.title,
                startedAt: new Date().toISOString()
            }), { mode: 0o644 });
        } catch (e) { /* ignore */ }

        auditLog(req, `Запущена установка модуля ${module}`);
        res.json({ success: true, logFile: mod.log, title: mod.title });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка запуска установки' });
    }
});

// Вызов собственного API панели из кода: каскад настраивает «свою» сторону
// тем же маршрутом, что и вторая панель, поэтому поведение одинаковое.
// Адрес, на котором панель слушает: заполняется при старте.
let localApi = null;
function setLocalApi(v) { localApi = v; }
function localApiTarget() {
    if (localApi) return localApi;
    const host = (!PANEL_HOST || PANEL_HOST === '0.0.0.0' || PANEL_HOST === '::') ? '127.0.0.1' : PANEL_HOST;
    return { host, port: PANEL_PORT };
}

// Вызов собственного API панели: каскад настраивает «свою» сторону тем же
// маршрутом, что и вторая панель, поэтому поведение одинаковое.
async function localPost(apiPath, body) {
    const target = localApiTarget();
    const r = await fetch('http://' + target.host + ':' + target.port + apiPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Panel-Local': LOCAL_ADMIN_TOKEN },
        body: JSON.stringify(body || {}),
        signal: AbortSignal.timeout(180000)
    }).catch(e => ({ json: async () => ({ error: e.message }) }));
    try { return await r.json(); } catch (e) { return { error: 'HTTP ' + r.status }; }
}
function readLogTail(logFile, bytes = 262144) {
    const size = fs.statSync(logFile).size;
    const start = Math.max(0, size - bytes);
    const fd = fs.openSync(logFile, 'r');
    try {
        const buf = Buffer.alloc(size - start);
        fs.readSync(fd, buf, 0, buf.length, start);
        return buf.toString('utf8');
    } finally { fs.closeSync(fd); }
}

const INSTALL_STEPS = [
    { key: 'prepare', title: 'Подготовка', re: /подготов|проверка|начало установки|starting/i },
    { key: 'download', title: 'Загрузка установщика', re: /скачив|download|curl|wget/i },
    { key: 'packages', title: 'Установка пакетов', re: /apt|dpkg|dkms|пакет|установка/i },
    { key: 'config', title: 'Настройка и ключи', re: /настрой|конфигурац|ключ|management|awg0|generate/i },
    { key: 'finish', title: 'Завершение', re: /INSTALLATION DONE|установка завершена|успешно завершена/i }
];

const INSTALL_STEPS_ADGUARD = [
    { key: 'prepare', title: 'Подготовка', re: /\[1\/6\]|подготов/i },
    { key: 'download', title: 'Загрузка AdGuard', re: /\[2\/6\]|загруз/i },
    { key: 'config', title: 'Конфигурация', re: /\[3\/6\]|конфигурац/i },
    { key: 'tls', title: 'TLS и порт 853', re: /\[4\/6\]|853|сертификат/i },
    { key: 'service', title: 'Служба systemd', re: /\[5\/6\]|systemd/i },
    { key: 'ports', title: 'Порты UFW', re: /\[6\/6\]|UFW/i },
    { key: 'finish', title: 'Готово', re: /AdGuard Home готов/i }
];

function installProgress(logFile) {
    const isAdguard = /adguard_install/i.test(String(logFile || ''));
    const defs = isAdguard ? INSTALL_STEPS_ADGUARD : INSTALL_STEPS;
    const emptySteps = defs.map(s => ({ key: s.key, title: s.title, done: false }));
    if (!fs.existsSync(logFile)) {
        return { text: 'Ожидание старта установки...', status: 'waiting', steps: emptySteps, done: false, error: false, progress: 0 };
    }
    const text = readLogTail(logFile);
    const lines = text.split(/\r?\n/);
    const tail = lines.slice(-400).join('\n');
    const tailShort = lines.slice(-15).join('\n');

    const steps = defs.map(s => ({
        key: s.key,
        title: s.title,
        done: false
    }));
    let foundUpTo = -1;
    for (let i = 0; i < defs.length; i++) {
        if (defs[i].re.test(tail)) foundUpTo = i;
    }
    for (let i = 0; i <= foundUpTo; i++) steps[i].done = true;

    const done = isAdguard
        ? /AdGuard Home готов/i.test(tail)
        : /INSTALLATION DONE|установка завершена|успешно завершена/i.test(tail);
    const error = /(^|\n)\s*(\[?ERROR\]?|ОШИБКА|fatal:|Error:|Failed to install|Failed to start)/i.test(tailShort);
    let status = 'running';
    if (done) status = 'done';
    else if (error) status = 'error';

    return { text, status, steps, done, error, progress: done ? 100 : Math.round(((foundUpTo + 1) / defs.length) * 90) };
}

app.get('/api/install/progress', checkAuth, (req, res) => {
    const logFile = String(req.query.file || '');
    if (!LOG_WHITELIST.includes(logFile)) return res.status(400).json({ error: 'Неверный путь' });
    try {
        res.json({ logFile, ...installProgress(logFile) });
    } catch (e) { res.status(500).json({ error: 'Ошибка чтения лога' }); }
});

app.get('/api/install/log', checkAuth, (req, res) => {
    const logFile = String(req.query.file || '');
    if (!LOG_WHITELIST.includes(logFile)) return res.status(400).send('Неверный путь');
    try {
        if (!fs.existsSync(logFile)) return res.send('Ожидание старта установки...');
        const lines = readLogTail(logFile).split(/\r?\n/);
        res.type('text/plain').send(lines.slice(-200).join('\n'));
    } catch (e) { res.send('Ошибка чтения лога...'); }
});

app.get('/api/install/state', checkAuth, (req, res) => {
    try {
        if (!fs.existsSync(INSTALL_STATE)) return res.json({ active: false });
        const st = JSON.parse(fs.readFileSync(INSTALL_STATE, 'utf8'));
        const prog = installProgress(st.logFile);
        res.json({ active: prog.status === 'running', ...st, status: prog.status, steps: prog.steps, progress: prog.progress });
    } catch (e) { res.json({ active: false }); }
});

// Настройки ссылок MTProto: IP или домен, и порт Telemt.
const PROXY_SETTINGS_FILE = path.join(DATA_DIR, '.proxy_settings.json');

function readProxySettings() {
    try {
        const raw = JSON.parse(fs.readFileSync(PROXY_SETTINGS_FILE, 'utf8'));
        return {
            hostType: raw.hostType === 'domain' ? 'domain' : 'ip',
            domain: typeof raw.domain === 'string' ? raw.domain.trim() : ''
        };
    } catch (e) {
        return { hostType: 'ip', domain: '' };
    }
}

function writeProxySettings(value) {
    const data = {
        hostType: value.hostType === 'domain' ? 'domain' : 'ip',
        domain: String(value.domain || '').trim()
    };
    fs.writeFileSync(PROXY_SETTINGS_FILE, JSON.stringify(data, null, 2), { mode: 0o600 });
    return data;
}

function proxyLinkHost(settings) {
    if (!settings || settings.hostType !== 'domain') return '';
    const domain = String(settings.domain || '').trim() || domainInfo().domain;
    return domain && HOST_RE.test(domain) ? domain : '';
}

function rewriteProxyLink(link, host) {
    if (!host) return link;
    return String(link).replace(/([?&]server=)[^&]*/i, `$1${encodeURIComponent(host)}`);
}

function rewriteProxyLinkPort(link, port) {
    if (!port) return link;
    return String(link).replace(/([?&]port=)\d+/i, `$1${port}`);
}

function proxyLinkUsable(link) {
    try {
        const m = String(link).match(/[?&]server=([^&]*)/i);
        if (!m) return true;
        const host = decodeURIComponent(m[1]);
        return !['::', '0.0.0.0', '127.0.0.1', 'localhost'].includes(host);
    } catch (e) {
        return true;
    }
}

function rewriteProxyLinks(links, settings) {
    const host = proxyLinkHost(settings);
    return (Array.isArray(links) ? links : []).map(link => rewriteProxyLink(link, host));
}

function telemtConfigPort(text) {
    let section = '';
    for (const line of String(text || '').split(/\r?\n/)) {
        const t = line.trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        if (section === 'server') {
            const m = t.match(/^port\s*=\s*(\d{1,5})/);
            if (m) return Number(m[1]);
        }
    }
    return null;
}

function telemtConfigSni(text) {
    let section = '';
    for (const line of String(text || '').split(/\r?\n/)) {
        const t = line.trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        if (section === 'censorship') {
            const m = t.match(/^tls_domain\s*=\s*"([^"]+)"/);
            if (m) return m[1];
        }
    }
    return '';
}

function telemtConfigPublicHost(text) {
    let section = '';
    for (const line of String(text || '').split(/\r?\n/)) {
        const t = line.trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        if (section === 'server.links') {
            const m = t.match(/^public_host\s*=\s*"([^"]+)"/);
            if (m) return m[1].trim();
        }
    }
    return '';
}

function setTelemtConfigSni(text, sni) {
    const lines = String(text || '').split(/\r?\n/);
    let section = '';
    let done = false;
    for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        if (section === 'censorship' && /^\s*tls_domain\s*=/.test(lines[i])) {
            lines[i] = `tls_domain = "${sni}"`;
            done = true;
            break;
        }
    }
    if (!done) {
        const idx = lines.findIndex(line => /^\s*\[censorship\]\s*$/.test(line));
        if (idx >= 0) lines.splice(idx + 1, 0, `tls_domain = "${sni}"`);
        else lines.push('', '[censorship]', `tls_domain = "${sni}"`);
    }
    return lines.join('\n');
}

function stripAnsiText(value) {
    return String(value || '').replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '');
}

function proxyFixStatus() {
    const run = (cmd) => {
        try { return String(sh('bash', ['-c', cmd], { timeout: 15000 }) || ''); }
        catch (e) { return ''; }
    };
    const activeSyn = run('systemctl is-active mtpr-synfix.service 2>/dev/null').trim() === 'active';
    const activeNft = run('systemctl is-active mtpr-nft-synfix.service 2>/dev/null').trim() === 'active';
    const activeZapret = run('systemctl is-active mtpr-zapret2.service 2>/dev/null').trim() === 'active';
    const activeMplSyn = run('systemctl is-active mtproxyl-syn-limit.service 2>/dev/null').trim() === 'active';
    const activeMplZapret = run('systemctl is-active mtproxyl-zapret2.service 2>/dev/null').trim() === 'active';
    const chain = run('iptables -S MTPR_SYNFIX 2>/dev/null');
    const nft = run('nft list table inet mtpr_synfix 2>/dev/null');
    const zapretNft = run('nft list table ip MTProto 2>/dev/null');
    const mplNft = run('nft list table inet mtproxyl_limit 2>/dev/null');
    const mplZapretNft = run('nft list table ip MTProtoL 2>/dev/null');
    const mplIos2 = run('nft list table inet mtproxyl_ios2 2>/dev/null');
    const settings = readTextSafe('/opt/mtpr-simple/settings.conf');
    const mplSettings = readTextSafe('/opt/mtproxyl/nft-rules.conf');
    let type = 'none';
    if (activeZapret || zapretNft || /ZAPRET2_APPLIED='true'/.test(settings) ||
        activeMplZapret || mplZapretNft || /ZAPRET2_APPLIED='true'/.test(mplSettings)) type = 'v4';
    else if (nft && /ios_accept/.test(nft)) type = 'v3-nft';
    else if (nft && /classic_drop/.test(nft)) type = 'v2-nft';
    else if (mplNft || activeMplSyn || mplIos2 || /NFT_ENABLED='true'/.test(mplSettings)) type = 'nft';
    else if (chain && /0x400/.test(chain)) type = 'v3';
    else if (chain && /(ttl|length)/.test(chain)) type = 'v2';
    else if (chain || activeSyn) type = 'iptables';
    let port = readTextSafe('/opt/mtpr-simple/port').trim() || '';
    if (!port) {
        try {
            const cfg = proxyUsers.configPath();
            if (cfg) port = String(telemtConfigPort(readTextSafe(cfg)) || '');
        } catch (e) { /* ignore */ }
    }
    return {
        installed: type !== 'none',
        type,
        active: activeSyn || activeNft || activeZapret || activeMplSyn || activeMplZapret,
        services: {
            synfix: activeSyn,
            nftSynfix: activeNft,
            zapret2: activeZapret,
            mtproxylSyn: activeMplSyn,
            mtproxylZapret2: activeMplZapret,
            ios2: !!mplIos2
        },
        port
    };
}

function setTelemtConfigPort(text, port) {
    const lines = String(text || '').split(/\r?\n/);
    let section = '';
    let done = false;
    for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        if (section === 'server' && /^\s*port\s*=/.test(lines[i])) {
            lines[i] = lines[i].replace(/^(\s*port\s*=\s*)\d+/, `$1${port}`);
            done = true;
            break;
        }
    }
    if (!done) {
        const idx = lines.findIndex(line => /^\s*\[server\]\s*$/.test(line));
        if (idx >= 0) lines.splice(idx + 1, 0, `port = ${port}`);
    }
    return lines.join('\n');
}

function sanitizeTelemtConfig(text) {
    let section = '';
    return String(text || '').split(/\r?\n/).map(line => {
        const t = line.trim();
        if (/^\[/.test(t)) {
            section = t.replace(/^\[|\]$/g, '').trim().toLowerCase();
            return line;
        }
        const m = line.match(/^(\s*)([A-Za-z0-9_.-]+)(\s*=\s*)(.*)$/);
        if (!m) return line;
        const key = m[2];
        const secretSection = /^(access\.users|links|server\.links|server\.api)$/.test(section);
        const secretKey = /(secret|token|password|auth_header|private|key|uuid|pass|hash)/i.test(key);
        if (secretSection || secretKey) return `${m[1]}${key}${m[3]}"***"`;
        return line;
    }).join('\n');
}

app.get('/api/proxy/config', checkAuth, requireAdmin, (req, res) => {
    const cfg = proxyUsers.configPath();
    if (!cfg) return res.status(404).json({ error: 'Конфиг telemt не найден' });
    const text = readTextSafe(cfg, 256 * 1024);
    if (!text) return res.status(500).json({ error: 'Не удалось прочитать конфиг' });
    res.json({
        file: cfg,
        port: telemtConfigPort(text),
        apiPort: telemtConfigPorts(text).api,
        sni: telemtConfigSni(text),
        content: sanitizeTelemtConfig(text)
    });
});

app.get('/api/proxy/settings', checkAuth, (req, res) => {
    const settings = readProxySettings();
    const cfg = proxyUsers.configPath();
    let port = null;
    let sni = '';
    try {
        if (cfg) {
            const text = fs.readFileSync(cfg, 'utf8');
            port = telemtConfigPort(text);
            sni = telemtConfigSni(text);
        }
    } catch (e) { /* ignore */ }
    const detected = domainInfo();
    res.json({
        ...settings,
        port,
        sni,
        detectedDomain: detected.domain,
        detectedSource: detected.source
    });
});

app.post('/api/proxy/settings', checkAuth, requireAdmin, async (req, res) => {
    const data = req.body || {};
    const hostType = data.hostType === 'domain' ? 'domain' : 'ip';
    const domain = String(data.domain || '').trim();
    if (hostType === 'domain' && domain && !HOST_RE.test(domain)) {
        return res.status(400).json({ error: 'Некорректный домен для ссылок' });
    }
    let port = null;
    if (data.port !== undefined && data.port !== null && data.port !== '') {
        port = Number(data.port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
            return res.status(400).json({ error: 'Некорректный порт' });
        }
    }
    const sni = String(data.sni || '').trim();
    if (sni && !HOST_RE.test(sni)) {
        return res.status(400).json({ error: 'Некорректный SNI-домен' });
    }
    try {
        let oldPort = null;
        let oldSni = '';
        let changedPort = false;
        let changedSni = false;
        if (port !== null || sni) {
            const detected = await proxyUsers.detect(true);
            if (detected.backend !== 'telemt') {
                return res.status(400).json({ error: 'Порт и SNI меняются только для Telemt' });
            }
            const cfg = proxyUsers.configPath();
            if (!cfg) return res.status(400).json({ error: 'Конфиг telemt не найден' });
            const text = fs.readFileSync(cfg, 'utf8');
            oldPort = telemtConfigPort(text);
            oldSni = telemtConfigSni(text);
            let next = text;
            if (port !== null && oldPort !== port) {
                next = setTelemtConfigPort(next, port);
                changedPort = true;
            }
            if (sni && oldSni !== sni) {
                next = setTelemtConfigSni(next, sni);
                changedSni = true;
            }
            if (next !== text) {
                fs.writeFileSync(cfg, next);
                try {
                    sh('systemctl', ['restart', 'telemt'], { timeout: 30000 });
                } catch (e) {
                    return res.status(500).json({ error: 'Настройки изменены, но служба не перезапустилась: ' + e.message });
                }
                if (changedPort) {
                    try { sh('ufw', ['allow', `${port}/tcp`], { timeout: 15000 }); } catch (e) { /* ignore */ }
                }
                for (let i = 0; i < 8; i++) {
                    await new Promise(resolve => setTimeout(resolve, 800));
                    try {
                        const ready = await proxyUsers.detect(true);
                        if (ready.backend === 'telemt' && !ready.reason) break;
                    } catch (e) { /* ещё поднимается */ }
                }
            }
        }
        const saved = writeProxySettings({ hostType, domain });
        auditLog(req, `Прокси: настройки (${saved.hostType}${saved.domain ? ', ' + saved.domain : ''}${changedPort ? ', порт ' + port : ''}${changedSni ? ', SNI ' + sni : ''})`);
        res.json({
            success: true,
            ...saved,
            port: port === null ? oldPort : port,
            sni: sni || oldSni,
            changedPort,
            changedSni
        });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось сохранить настройки: ' + e.message });
    }
});

app.get('/api/proxy/fix', checkAuth, (req, res) => {
    try { res.json(proxyFixStatus()); }
    catch (e) { res.status(500).json({ error: 'Не удалось проверить фикс: ' + e.message }); }
});

app.post('/api/proxy/fix', checkAuth, requireAdmin, async (req, res) => {
    const type = String((req.body && req.body.type) || '');
    if (!['v2', 'v3', 'v4', 'nft'].includes(type)) {
        return res.status(400).json({ error: 'Неизвестный тип фикса' });
    }
    const cfg = proxyUsers.configPath();
    let port = req.body && req.body.port;
    if (!isPort(port)) {
        try { port = cfg ? telemtConfigPort(fs.readFileSync(cfg, 'utf8')) : null; }
        catch (e) { port = null; }
    }
    port = port || 443;
    const rules = '/opt/mtpr-simple/data/rules.sh';
    if (!fs.existsSync(rules)) {
        let backend = '';
        try { backend = (await proxyUsers.detect(true)).backend; } catch (e) { /* ignore */ }
        if (backend === 'mtproxyl') {
            return res.status(400).json({ error: 'У MTProxyL свой фикс: управляйте им через mtproxyl nft (Zapret2 / SYN limiter)' });
        }
        return res.status(400).json({ error: 'MEKO не установлен — фикс ставится через MEKO' });
    }
    let cmd;
    if (type === 'v4') {
        const zapret = '/opt/mtpr-simple/data/zapret2_fix.sh';
        if (!fs.existsSync(zapret)) return res.status(400).json({ error: 'zapret2_fix.sh не найден' });
        cmd = `source ${rules}; source ${zapret}; install_syn_fix -auto_install -port ${port} -type v4`;
    } else {
        cmd = `bash ${rules} -auto_install -port ${port} -type ${type}`;
    }
    try {
        const out = sh('bash', ['-c', cmd], { timeout: 600000, maxBuffer: 32 * 1024 * 1024 });
        auditLog(req, `Прокси: фикс ${type} на порт ${port}`);
        res.json({ success: true, type, port, output: stripAnsiText(out).slice(-4000), status: proxyFixStatus() });
    } catch (e) {
        res.status(500).json({
            error: 'Не удалось установить фикс: ' + e.message,
            output: stripAnsiText((e && (e.stdout || e.message)) || '').slice(-4000)
        });
    }
});

function proxyOptimizationStatus() {
    const get = (key) => {
        try { return String(sh('sysctl', ['-n', key]) || '').trim(); }
        catch (e) { return ''; }
    };
    return {
        applied: fs.existsSync('/etc/sysctl.d/99-custom.conf') ||
            fs.existsSync('/etc/systemd/system/telemt.service.d/limits.conf') ||
            fs.existsSync('/etc/sysctl.d/99-mtproxyl-meko-opt.conf'),
        sysctl: fs.existsSync('/etc/sysctl.d/99-custom.conf'),
        limits: fs.existsSync('/etc/systemd/system/telemt.service.d/limits.conf'),
        mtproxyl: fs.existsSync('/etc/sysctl.d/99-mtproxyl-meko-opt.conf'),
        snapshot: fs.existsSync('/opt/mtpr-simple/opt-snapshot'),
        congestion: get('net.ipv4.tcp_congestion_control'),
        qdisc: get('net.core.default_qdisc'),
        fastopen: get('net.ipv4.tcp_fastopen'),
        somaxconn: get('net.core.somaxconn')
    };
}

app.get('/api/proxy/optimization', checkAuth, (req, res) => {
    try { res.json(proxyOptimizationStatus()); }
    catch (e) { res.status(500).json({ error: 'Не удалось проверить оптимизацию: ' + e.message }); }
});

app.post('/api/proxy/optimization', checkAuth, requireAdmin, async (req, res) => {
    const action = String((req.body && req.body.action) || '');
    if (!['apply', 'remove'].includes(action)) {
        return res.status(400).json({ error: 'Неизвестное действие' });
    }
    if (!fs.existsSync('/opt/mtpr-simple') && !fs.existsSync('/usr/local/bin/mekopr') && !proxyUsers.configPath()) {
        return res.status(400).json({ error: 'Telemt не установлен — оптимизация доступна после установки MEKO или MTProxyL' });
    }
    const cfg = proxyUsers.configPath() || '/etc/telemt/telemt.toml';
    const applyScript = String.raw`
set -e
SNAP=/opt/mtpr-simple/opt-snapshot
mkdir -p "$SNAP"
if [ ! -f "$SNAP/sysctl.conf" ] && [ ! -f "$SNAP/sysctl.absent" ]; then
  if [ -f /etc/sysctl.d/99-custom.conf ]; then cp -a /etc/sysctl.d/99-custom.conf "$SNAP/sysctl.conf"; else : > "$SNAP/sysctl.absent"; fi
fi
if [ ! -f "$SNAP/limits.conf" ] && [ ! -f "$SNAP/limits.absent" ]; then
  if [ -f /etc/systemd/system/telemt.service.d/limits.conf ]; then cp -a /etc/systemd/system/telemt.service.d/limits.conf "$SNAP/limits.conf"; else : > "$SNAP/limits.absent"; fi
fi
if [ ! -f "$SNAP/sysctl.values" ]; then
  : > "$SNAP/sysctl.values"
  for k in net.ipv4.tcp_fastopen net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.core.netdev_max_backlog fs.file-max net.core.default_qdisc net.ipv4.tcp_congestion_control net.ipv4.tcp_keepalive_time net.ipv4.tcp_keepalive_intvl net.ipv4.tcp_keepalive_probes; do
    v=$(sysctl -n "$k" 2>/dev/null || true)
    [ -n "$v" ] && printf '%s=%s\n' "$k" "$v" >> "$SNAP/sysctl.values"
  done
fi
CFG="__CFG__"
if [ -f "$CFG" ] && [ ! -f "$SNAP/telemt.toml" ]; then
  cp -a "$CFG" "$SNAP/telemt.toml"
  printf '%s\n' "$CFG" > "$SNAP/telemt.path"
fi
cat > /etc/sysctl.d/99-custom.conf <<'EOF'
net.ipv4.tcp_fastopen=3
net.core.somaxconn=65535
net.ipv4.tcp_max_syn_backlog=65535
net.core.netdev_max_backlog=65535
fs.file-max=2097152
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_keepalive_time=45
net.ipv4.tcp_keepalive_intvl=15
net.ipv4.tcp_keepalive_probes=3
EOF
mkdir -p /etc/systemd/system/telemt.service.d
printf '[Service]\nLimitNOFILE=65535\n' > /etc/systemd/system/telemt.service.d/limits.conf
if [ -f "$CFG" ]; then
  systemctl stop telemt >/dev/null 2>&1 || true
  if grep -q '^max_connections[[:space:]]*=' "$CFG"; then
    sed -i 's/^max_connections[[:space:]]*=.*/max_connections = 16384/' "$CFG"
  elif grep -q '^\[server\]' "$CFG"; then
    sed -i '/^\[server\]/a max_connections = 16384' "$CFG"
  fi
  if grep -q '^client_handshake[[:space:]]*=' "$CFG"; then
    sed -i 's/^client_handshake[[:space:]]*=.*/client_handshake = 15/' "$CFG"
  elif grep -q '^\[server\]' "$CFG"; then
    sed -i '/^\[server\]/a client_handshake = 15' "$CFG"
  fi
  systemctl restart telemt >/dev/null 2>&1 || true
fi
sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo "OK: оптимизация применена"
`.replace('__CFG__', cfg);
    const removeScript = String.raw`
set -e
SNAP=/opt/mtpr-simple/opt-snapshot
if [ -f "$SNAP/sysctl.conf" ]; then cp -a "$SNAP/sysctl.conf" /etc/sysctl.d/99-custom.conf 2>/dev/null || true; else rm -f /etc/sysctl.d/99-custom.conf; fi
if [ -f "$SNAP/limits.conf" ]; then mkdir -p /etc/systemd/system/telemt.service.d; cp -a "$SNAP/limits.conf" /etc/systemd/system/telemt.service.d/limits.conf 2>/dev/null || true; else rm -f /etc/systemd/system/telemt.service.d/limits.conf; rmdir /etc/systemd/system/telemt.service.d 2>/dev/null || true; fi
if [ -f "$SNAP/telemt.toml" ] && [ -f "$SNAP/telemt.path" ]; then
  CFG="$(cat "$SNAP/telemt.path" 2>/dev/null || true)"
  if [ -n "$CFG" ] && [ -f "$CFG" ]; then
    systemctl stop telemt >/dev/null 2>&1 || true
    cp -a "$SNAP/telemt.toml" "$CFG" 2>/dev/null || true
    systemctl restart telemt >/dev/null 2>&1 || true
  fi
fi
if [ -f "$SNAP/sysctl.values" ]; then
  while IFS='=' read -r k v; do
    [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1 || true
  done < "$SNAP/sysctl.values"
fi
if [ -f /etc/sysctl.d/99-mtproxyl-meko-opt.conf ]; then
  if [ -f /opt/mtproxyl/nft-rules.conf ]; then
    set +u
    . /opt/mtproxyl/nft-rules.conf 2>/dev/null || true
    [ -n "$MEKO_ORIG_KEEPALIVE_TIME" ] && sysctl -w "net.ipv4.tcp_keepalive_time=$MEKO_ORIG_KEEPALIVE_TIME" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_KEEPALIVE_INTVL" ] && sysctl -w "net.ipv4.tcp_keepalive_intvl=$MEKO_ORIG_KEEPALIVE_INTVL" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_KEEPALIVE_PROBES" ] && sysctl -w "net.ipv4.tcp_keepalive_probes=$MEKO_ORIG_KEEPALIVE_PROBES" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_SOMAXCONN" ] && sysctl -w "net.core.somaxconn=$MEKO_ORIG_SOMAXCONN" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_TCP_MAX_SYN_BACKLOG" ] && sysctl -w "net.ipv4.tcp_max_syn_backlog=$MEKO_ORIG_TCP_MAX_SYN_BACKLOG" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_NETDEV_MAX_BACKLOG" ] && sysctl -w "net.core.netdev_max_backlog=$MEKO_ORIG_NETDEV_MAX_BACKLOG" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_TCP_FASTOPEN" ] && sysctl -w "net.ipv4.tcp_fastopen=$MEKO_ORIG_TCP_FASTOPEN" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_FILE_MAX" ] && sysctl -w "fs.file-max=$MEKO_ORIG_FILE_MAX" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_DEFAULT_QDISC" ] && sysctl -w "net.core.default_qdisc=$MEKO_ORIG_DEFAULT_QDISC" >/dev/null 2>&1 || true
    [ -n "$MEKO_ORIG_TCP_CONGESTION" ] && sysctl -w "net.ipv4.tcp_congestion_control=$MEKO_ORIG_TCP_CONGESTION" >/dev/null 2>&1 || true
    set -u
  fi
  rm -f /etc/sysctl.d/99-mtproxyl-meko-opt.conf
fi
rm -rf "$SNAP"
sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo "OK: оптимизация откатана"
`;
    try {
        const out = sh('bash', ['-c', action === 'apply' ? applyScript : removeScript], { timeout: 180000, maxBuffer: 16 * 1024 * 1024 });
        auditLog(req, action === 'apply' ? 'Прокси: применена оптимизация MEKO' : 'Прокси: откатана оптимизация MEKO');
        res.json({ success: true, action, output: stripAnsiText(out).slice(-2000), status: proxyOptimizationStatus() });
    } catch (e) {
        res.status(500).json({
            error: 'Не удалось выполнить оптимизацию: ' + e.message,
            output: stripAnsiText((e && (e.stdout || e.message)) || '').slice(-2000)
        });
    }
});

app.get('/api/proxy/checklist', checkAuth, async (req, res) => {
    try {
        const st = await proxyUsers.status().catch(e => ({ backend: 'none', error: e.message }));
        const diag = await proxyUsers.diagnose().catch(() => ({ checks: [] }));
        const fix = proxyFixStatus();
        let users = [];
        try { users = await proxyUsers.listUsers(); } catch (e) { /* нет API */ }
        const cfg = proxyUsers.configPath();
        const text = cfg ? readTextSafe(cfg) : '';
        const port = telemtConfigPort(text);
        const sni = telemtConfigSni(text);
        let linkCount = 0;
        if (users.length) {
            const l = await proxyUsers.userLinks(users[0].username).catch(() => null);
            if (l) {
                for (const key of ['tls', 'secure', 'classic', 'web']) {
                    if (Array.isArray(l[key])) linkCount += l[key].length;
                }
            }
        }
        const apiCheck = (diag.checks || []).find(c => /^(MTProxyL API|telemt API)$/.test(c.name)) ||
            (diag.checks || []).find(c => /API/.test(c.name));
        const steps = [
            { key: 'engine', title: 'Движок', ok: !!st.backend && st.backend !== 'none', detail: st.backend || 'не найден' },
            { key: 'service', title: 'Служба', ok: !!st.running, detail: st.running ? 'запущена' : 'не запущена' },
            { key: 'port', title: 'Порт', ok: !!(port || st.port), detail: String(port || st.port || '—') },
            { key: 'api', title: 'API движка', ok: !!(apiCheck && apiCheck.ok), detail: apiCheck ? apiCheck.detail : 'нет данных' },
            { key: 'users', title: 'Пользователи', ok: users.length > 0, detail: String(users.length) },
            { key: 'links', title: 'Ссылки', ok: linkCount > 0, detail: String(linkCount) },
            { key: 'fix', title: 'Фикс', ok: fix.installed, detail: fix.installed ? fix.type : 'не установлен' }
        ];
        if (st.backend === 'mtproxyl') {
            const keyFile = '/etc/mtproxyl-api/servpanel.key';
            steps.splice(4, 0, {
                key: 'key', title: 'Ключ API', ok: fs.existsSync(keyFile),
                detail: fs.existsSync(keyFile) ? keyFile : 'не выдан'
            });
        }
        if (st.backend === 'telemt' || sni) {
            steps.push({ key: 'sni', title: 'SNI (FakeTLS)', ok: !!sni, detail: sni || 'не задан' });
        }
        res.json({ backend: st.backend, steps });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось собрать чек-лист: ' + e.message });
    }
});

// Ссылки Telemt/MTPROTO: сначала живые из API движка, затем файл установщика.
app.get('/api/mtproto/links', checkAuth, async (req, res) => {
    const file = '/root/mtproto_links.txt';
    try {
        let links = [];
        try {
            const detected = await proxyUsers.detect(true);
            if (['telemt', 'mtproxyl', 'demo'].includes(detected.backend)) {
                const users = await proxyUsers.listUsers();
                const flat = [];
                for (const user of users) {
                    const l = await proxyUsers.userLinks(user.username).catch(() => null);
                    if (!l) continue;
                    for (const key of ['tls', 'secure', 'classic', 'web']) {
                        if (Array.isArray(l[key])) flat.push(...l[key]);
                    }
                    if (Array.isArray(l.tls_domains)) {
                        for (const item of l.tls_domains) if (item && item.link) flat.push(item.link);
                    }
                }
                links = [...new Set(flat.filter(Boolean))];
            }
        } catch (e) { /* останется файл */ }
        if (!links.length && fs.existsSync(file)) {
            links = fs.readFileSync(file, 'utf8')
                .split(/\r?\n/)
                .map(s => s.trim())
                .filter(s => /^(tg:\/\/|https:\/\/)/.test(s));
        }
        const settings = readProxySettings();
        const cfg = proxyUsers.configPath();
        let port = null;
        let cfgText = '';
        try { if (cfg) { cfgText = fs.readFileSync(cfg, 'utf8'); port = telemtConfigPort(cfgText); } } catch (e) { /* ignore */ }
        // public_host из Telemt — запасной вариант, если в настройках
        // панели ещё не выбран домен. Иначе ссылки остаются с IP.
        const cfgHost = telemtConfigPublicHost(cfgText);
        const host = proxyLinkHost(settings) ||
            (cfgHost && HOST_RE.test(cfgHost) && !IPV4_RE.test(cfgHost) ? cfgHost : '');
        res.json({
            links: [...new Set(links
                .filter(proxyLinkUsable)
                .map(link => rewriteProxyLinkPort(rewriteProxyLink(link, host), port)))],
            hostType: host ? 'domain' : settings.hostType,
            port
        });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать ссылки MTProto' });
    }
});

// ---------------------------------------------------------------------------
// Прокси: пользователи MTProto (MTProxyL / telemt) и Telegram-бот
// ---------------------------------------------------------------------------
const PROXY_BOT_FILE = path.join(DATA_DIR, '.proxybot.json');
const proxyBot = createProxyBot({
    configFile: PROXY_BOT_FILE,
    users: proxyUsers,
    log: (message) => console.log(message)
});

function proxyUsername(value) {
    const s = String(value || '').trim();
    return /^[A-Za-z0-9_.-]{1,64}$/.test(s) ? s : '';
}

function proxyInt(value, { max = Number.MAX_SAFE_INTEGER } = {}) {
    if (value === null || value === undefined || value === '') return null;
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0 || n > max) return undefined;
    return Math.floor(n);
}

function proxyDate(value) {
    if (value === null || value === undefined || value === '') return null;
    const s = String(value).trim();
    const t = Date.parse(s);
    if (Number.isNaN(t)) return undefined;
    return new Date(t).toISOString().replace(/\.\d{3}Z$/, '+00:00');
}

function proxyUserPatch(body, { create = false } = {}) {
    const src = body && typeof body === 'object' ? body : {};
    const out = {};
    if (create) {
        const username = proxyUsername(src.username);
        if (!username) {
            const e = new Error('Некорректное имя пользователя');
            e.code = 'bad_request';
            throw e;
        }
        out.username = username;
        if (src.secret !== undefined && src.secret !== '') {
            const secret = mtprotoHex32(src.secret);
            if (!secret) {
                const e = new Error('Секрет должен быть 32 hex-символа');
                e.code = 'bad_request';
                throw e;
            }
            out.secret = secret;
        }
    }

    if ('enabled' in src) out.enabled = src.enabled === true || src.enabled === 'true' || src.enabled === 1;

    for (const field of ['max_tcp_conns', 'max_unique_ips', 'data_quota_bytes', 'rate_limit_up_bps', 'rate_limit_down_bps']) {
        if (!(field in src)) continue;
        const value = proxyInt(src[field]);
        if (value === undefined) {
            const e = new Error(`Некорректное значение ${field}`);
            e.code = 'bad_request';
            throw e;
        }
        out[field] = value;
    }

    if ('expiration_rfc3339' in src) {
        const value = proxyDate(src.expiration_rfc3339);
        if (value === undefined) {
            const e = new Error('Некорректная дата окончания');
            e.code = 'bad_request';
            throw e;
        }
        out.expiration_rfc3339 = value;
    }

    if ('user_ad_tag' in src) {
        if (src.user_ad_tag === null || src.user_ad_tag === '') out.user_ad_tag = null;
        else {
            const tag = mtprotoHex32(src.user_ad_tag);
            if (!tag) {
                const e = new Error('ad_tag должен быть 32 hex-символа');
                e.code = 'bad_request';
                throw e;
            }
            out.user_ad_tag = tag;
        }
    }

    if ('notes' in src) {
        const notes = String(src.notes == null ? '' : src.notes).trim().slice(0, 500);
        out.notes = notes || null;
    }

    if (create && src.secret === undefined) {
        out.secret = crypto.randomBytes(16).toString('hex');
    }

    return out;
}

function proxyError(res, e) {
    const code = (e && e.code) || '';
    const map = {
        bad_request: 400,
        user_exists: 409,
        not_found: 404,
        no_backend: 503,
        needs_key: 409,
        unauthorized: 502,
        api_key_failed: 502,
        api_key_save_failed: 500,
        bad_token: 400,
        no_admins: 400
    };
    const status = map[code] || 502;
    const payload = { error: (e && e.message) || 'Ошибка прокси', code };
    if (e && e.key) payload.key = e.key;
    return res.status(status).json(payload);
}

app.get('/api/proxy/status', checkAuth, async (req, res) => {
    try {
        res.json(await proxyUsers.status());
    } catch (e) { proxyError(res, e); }
});

// Диагностика: почему панель не видит прокси. Проверяет файлы ключей,
// адреса API и отвечает ли /v1/health. Помогает на серверах, где прокси
// ставили вручную и API остался выключенным.
app.get('/api/proxy/diag', checkAuth, async (req, res) => {
    try { res.json(await proxyUsers.diagnose()); }
    catch (e) { res.status(500).json({ error: 'Диагностика не удалась: ' + e.message }); }
});

app.get('/api/proxy/users', checkAuth, async (req, res) => {
    try {
        const settings = readProxySettings();
        const users = (await proxyUsers.listUsers()).map(user => {
            if (user && user.links && typeof user.links === 'object') {
                for (const key of ['classic', 'secure', 'tls', 'web']) {
                    if (Array.isArray(user.links[key])) {
                        user.links[key] = rewriteProxyLinks(user.links[key].filter(proxyLinkUsable), settings);
                    }
                }
            }
            return user;
        });
        res.json({ users });
    } catch (e) { proxyError(res, e); }
});

app.post('/api/proxy/users', checkAuth, requireAdmin, async (req, res) => {
    try {
        const payload = proxyUserPatch(req.body, { create: true });
        const created = await proxyUsers.createUser(payload);
        auditLog(req, `Прокси: создан пользователь ${payload.username}`);
        res.json(created);
    } catch (e) { proxyError(res, e); }
});

app.patch('/api/proxy/users/:name', checkAuth, requireAdmin, async (req, res) => {
    const name = proxyUsername(req.params.name);
    if (!name) return res.status(400).json({ error: 'Некорректное имя пользователя' });
    try {
        const patch = proxyUserPatch(req.body);
        if (!Object.keys(patch).length) return res.status(400).json({ error: 'Нет изменений' });
        const user = await proxyUsers.patchUser(name, patch);
        auditLog(req, `Прокси: изменён пользователь ${name}`);
        res.json(user);
    } catch (e) { proxyError(res, e); }
});

app.delete('/api/proxy/users/:name', checkAuth, requireAdmin, async (req, res) => {
    const name = proxyUsername(req.params.name);
    if (!name) return res.status(400).json({ error: 'Некорректное имя пользователя' });
    try {
        const result = await proxyUsers.deleteUser(name);
        auditLog(req, `Прокси: удалён пользователь ${name}`);
        res.json(result);
    } catch (e) { proxyError(res, e); }
});

app.post('/api/proxy/users/:name/:action', checkAuth, requireAdmin, async (req, res) => {
    const name = proxyUsername(req.params.name);
    const action = String(req.params.action || '');
    if (!name) return res.status(400).json({ error: 'Некорректное имя пользователя' });
    if (!['enable', 'disable', 'rotate-secret', 'reset-quota', 'reset-traffic'].includes(action)) {
        return res.status(400).json({ error: 'Неизвестное действие' });
    }
    try {
        let body;
        if (action === 'rotate-secret') {
            const secret = req.body && req.body.secret ? mtprotoHex32(req.body.secret) : '';
            if (req.body && req.body.secret && !secret) {
                return res.status(400).json({ error: 'Секрет должен быть 32 hex-символа' });
            }
            body = { secret: secret || crypto.randomBytes(16).toString('hex') };
        }
        const result = await proxyUsers.userAction(name, action, body);
        auditLog(req, `Прокси: действие ${action} для ${name}`);
        res.json(result);
    } catch (e) { proxyError(res, e); }
});

app.get('/api/proxy/users/:name/links', checkAuth, async (req, res) => {
    const name = proxyUsername(req.params.name);
    if (!name) return res.status(400).json({ error: 'Некорректное имя пользователя' });
    try {
        const links = await proxyUsers.userLinks(name);
        const flat = [];
        for (const key of ['tls', 'secure', 'classic', 'web']) {
            if (Array.isArray(links[key])) flat.push(...links[key]);
        }
        if (Array.isArray(links.tls_domains)) {
            for (const item of links.tls_domains) {
                if (item && item.link) flat.push(item.link);
            }
        }
        const unique = rewriteProxyLinks([...new Set(flat.filter(Boolean))], readProxySettings());
        const cfg = proxyUsers.configPath();
        let port = null;
        try { if (cfg) port = telemtConfigPort(fs.readFileSync(cfg, 'utf8')); } catch (e) { /* ignore */ }
        const linksWithPort = [...new Set(rewriteProxyLinks(unique, readProxySettings())
            .filter(proxyLinkUsable)
            .map(link => rewriteProxyLinkPort(link, port)))];
        let qr = '';
        if (linksWithPort.length) {
            try { qr = await qrDataUrl(linksWithPort[0]); } catch (e) { qr = ''; }
        }
        res.json({ username: name, links: linksWithPort, qr });
    } catch (e) { proxyError(res, e); }
});

// Журнал движка прокси: помогает увидеть ошибки egress/DC, когда Telegram
// висит на «Проверка...».
app.get('/api/proxy/log', checkAuth, requireAdmin, (req, res) => {
    const units = ['telemt', 'mtproxyl', 'cachebridged', 'kvguardd'];
    const out = {};
    for (const unit of units) {
        out[unit] = String(shTry('journalctl', ['-u', unit, '-n', '200', '--no-pager', '--output', 'short-iso'], { timeout: 15000 }) || '');
    }
    out.status = String(shTry('systemctl', ['status', 'telemt', '--no-pager', '-l'], { timeout: 15000 }) || '');
    out.process = String(shTry('ps', ['-eo', 'pid,user,uid,comm,args', '--no-headers'], { timeout: 15000 }) || '')
        .split('\n').filter(line => /kvguardd|telemt|mtproxyl/i.test(line)).join('\n');
    out.unit = String(shTry('systemctl', ['show', 'kvguardd', '-p', 'User', '-p', 'UID', '-p', 'MainPID', '-p', 'ExecStart', '-p', 'FragmentPath'], { timeout: 15000 }) || '');
    out.telemtUnit = String(shTry('systemctl', ['show', 'telemt', '-p', 'User', '-p', 'UID', '-p', 'MainPID', '-p', 'ExecStart', '-p', 'FragmentPath'], { timeout: 15000 }) || '');
    out.unitFile = String(readTextMaybeRoot('/etc/systemd/system/kvguardd.service') || '');
    out.cgroupMatch = String(shTry('iptables', ['-m', 'cgroup', '--help'], { timeout: 10000 }) || '');
    res.json(out);
});

async function proxyRestartHard() {
    let backend = '';
    try { backend = String((await proxyUsers.detect(true)).backend || ''); } catch (e) { backend = ''; }
    if (backend === 'telemt') {
        try {
            sh('systemctl', ['restart', 'telemt'], { timeout: 30000 });
            return { restarted: true, hard: true, backend };
        } catch (e) { /* fall back to API reload */ }
    }
    return await proxyUsers.restart();
}

app.post('/api/proxy/restart', checkAuth, requireAdmin, async (req, res) => {
    try {
        const result = await proxyRestartHard();
        auditLog(req, 'Прокси: перезапуск движка');
        res.json(result || { restarted: true });
    } catch (e) { proxyError(res, e); }
});

// Сторож MTProto-прокси: если служба активна, а API не отвечает несколько
// проверок подряд, перезапускаем движок. После восстановления каскада также
// перезапускаем telemt, чтобы он пересоздал upstream-сокеты через awg1.
const proxyWatch = { fails: 0, cascadeDown: false, lastRestart: 0, tick: 0, busy: false };

async function proxyWatchdog() {
    if (DEMO_MODE || TEST_MODE || proxyWatch.busy) return;
    proxyWatch.busy = true;
    proxyWatch.tick++;
    try {
        const active = ['telemt', 'mtproxyl'].filter(unit => {
            try { return String(sh('systemctl', ['is-active', unit], { timeout: 5000 }) || '').trim() === 'active'; } catch (e) { return false; }
        });
        if (!active.length) {
            proxyWatch.fails = 0;
            proxyWatch.cascadeDown = false;
            return;
        }
        const st = await proxyUsers.status();
        let apiBad = !st || st.running === false || !!st.error;
        if (!apiBad && st.limited && st.backend === 'telemt') {
            let hasApi = false;
            try {
                const cfg = proxyUsers.configPath();
                hasApi = !!(cfg && /\[server\.api\]/.test(fs.readFileSync(cfg, 'utf8')));
            } catch (e) { /* ignore */ }
            apiBad = hasApi;
        }
        proxyWatch.fails = apiBad ? proxyWatch.fails + 1 : 0;
        let needRestart = proxyWatch.fails >= 3;
        if (proxyWatch.tick % 2 === 0) {
            try {
                if (!fs.existsSync(PROXY_CASCADE_FLAG_FILE)) {
                    proxyWatch.cascadeDown = false;
                } else {
                    const h = cascadeHealth();
                    if (h && h.checks && h.checks.config) {
                        if (!h.ok) proxyWatch.cascadeDown = true;
                        else if (proxyWatch.cascadeDown) {
                            proxyWatch.cascadeDown = false;
                            needRestart = true;
                        }
                    } else {
                        proxyWatch.cascadeDown = false;
                    }
                }
            } catch (e) { /* ignore */ }
        }
        if (needRestart && Date.now() - proxyWatch.lastRestart > 5 * 60 * 1000) {
            proxyWatch.fails = 0;
            proxyWatch.lastRestart = Date.now();
            try {
                await proxyRestartHard();
                console.log('[proxy-watchdog] прокси перезапущен после зависания');
            } catch (e) {
                console.error('[proxy-watchdog] перезапуск не удался:', e.message);
            }
        }
    } catch (e) { /* ignore */ } finally {
        proxyWatch.busy = false;
    }
}

if (!TEST_MODE) {
    setTimeout(proxyWatchdog, 30000);
    setInterval(proxyWatchdog, 60000);
}

// Ключ API MTProxyL нельзя прочитать повторно (хранится SHA-256), поэтому
// панель выдаёт новый ключ и сохраняет его у себя.
app.post('/api/proxy/api-key', checkAuth, requireAdmin, async (req, res) => {
    try {
        const detected = await proxyUsers.detect(true);
        if (detected.backend !== 'mtproxyl') {
            return res.status(400).json({
                error: 'Ключ API нужен только для MTProxyL. Telemt работает через локальный API без ключа.'
            });
        }
        const result = proxyUsers.rotatePanelKey();
        auditLog(req, 'Прокси: выдан новый ключ API MTProxyL');
        res.json(result);
    } catch (e) { proxyError(res, e); }
});

app.get('/api/proxy/bot', checkAuth, requireAdmin, (req, res) => {
    const st = proxyBot.status();
    res.json({
        ...st,
        token: st.token ? `${st.token.slice(0, 8)}…${st.token.slice(-4)}` : '',
        configFile: PROXY_BOT_FILE
    });
});

app.post('/api/proxy/bot', checkAuth, requireAdmin, async (req, res) => {
    try {
        const st = await proxyBot.update(req.body || {});
        auditLog(req, `Прокси-бот: ${st.enabled ? 'включён' : 'выключен'}`);
        res.json({ ...st, token: st.token ? `${st.token.slice(0, 8)}…${st.token.slice(-4)}` : '' });
    } catch (e) { proxyError(res, e); }
});

app.post('/api/proxy/bot/test', checkAuth, requireAdmin, async (req, res) => {
    try {
        const result = await proxyBot.sendTest(req.body && req.body.text);
        res.json({ ok: true, ...result });
    } catch (e) { proxyError(res, e); }
});

// ---------------------------------------------------------------------------
// Состояние и удаление модулей (AdGuard Home, WARP + Xray, прокси, AWG)
// ---------------------------------------------------------------------------
// Раньше из панели удалялся только AWG: AdGuard и WARP оставались в системе и
// мешали повторной установке (занятый порт, чужой конфиг Xray). Теперь у
// каждого компонента есть состояние и полное удаление.
const AG_DIR = '/opt/AdGuardHome';
const AG_CONFIG = AG_DIR + '/AdGuardHome.yaml';
const AG_SNAP_DIR = '/var/snap/adguard-home';

// AdGuard Home хранит порты в YAML. В старых версиях это http.bind_port, в
// новых — http.address вида «0.0.0.0:3001»; HTTPS-порт лежит в tls.port.
// Раньше читался только bind_port, поэтому после первого запуска AdGuard
// (он переписывает конфиг) панель показывала пустой порт и «не находила» его.
function yamlBlock(text, name) {
    const lines = String(text || '').split(/\r?\n/);
    const out = [];
    let inBlock = false;
    for (const line of lines) {
        if (/^\S/.test(line)) {
            inBlock = line.trim() === name + ':';
            continue;
        }
        if (inBlock) out.push(line);
    }
    return out.join('\n');
}

function adguardPortsFromConfig() {
    const res = { http: '', tls: '', https: '' };
    const text = readTextSafe(AG_CONFIG);
    if (!text) return res;
    const http = yamlBlock(text, 'http');
    let m = http.match(/^[ \t]*bind_port[ \t]*:[ \t]*(\d{1,5})/m);
    if (!m) m = http.match(/^[ \t]*address[ \t]*:[ \t]*["']?[^"'\s]*:(\d{1,5})["']?/m);
    if (m && isPort(m[1])) res.http = String(Number(m[1]));
    const tls = yamlBlock(text, 'tls');
    m = tls.match(/^[ \t]*port[ \t]*:[ \t]*(\d{1,5})/m);
    if (m && isPort(m[1])) res.tls = String(Number(m[1]));
    if (!res.tls) {
        m = tls.match(/^[ \t]*port_dns_over_tls[ \t]*:[ \t]*(\d{1,5})/m);
        if (m && isPort(m[1])) res.tls = String(Number(m[1]));
    }
    if (!res.tls) {
        m = text.match(/^[ \t]*tls_port[ \t]*:[ \t]*(\d{1,5})/m);
        if (m && isPort(m[1])) res.tls = String(Number(m[1]));
    }
    m = tls.match(/^[ \t]*port_https[ \t]*:[ \t]*(\d{1,5})/m);
    if (m && isPort(m[1]) && Number(m[1]) > 0) res.https = String(Number(m[1]));
    return res;
}

function adguardEnvPort() {
    const text = readTextSafe('/root/awg/adguard.env');
    const m = text.match(/^ADGUARD_PORT[ \t]*=[ \t]*(\d{1,5})/m);
    return m && isPort(m[1]) ? String(Number(m[1])) : '';
}

function adguardUserCount() {
    const text = readTextSafe(AG_CONFIG);
    if (!text) return 0;
    const m = /^users:[ \t]*\r?\n((?:[ \t]+.*\r?\n?)*)/m.exec(text);
    if (!m) return 0;
    return (m[1].match(/^[ \t]+-[ \t]+name:/gm) || []).length;
}

function adguardPublicIp() {
    try {
        const envText = fs.readFileSync('/root/awg/adguard.env', 'utf8');
        const m = /^ADGUARD_PUBLIC_IP=(\S+)/m.exec(envText);
        if (m && /^\d+\.\d+\.\d+\.\d+$/.test(m[1])) return m[1];
    } catch (e) { /* файла нет */ }
    try { return rustdeskPublicIp() || ''; } catch (e) { return ''; }
}

function adguardInfo() {
    const snap = fileExists(AG_SNAP_DIR);
    const config = readTextSafe(AG_CONFIG) ? AG_CONFIG : '';
    const installed = !!config || snap || fileExists('/usr/bin/AdGuardHome') ||
        fileExists('/usr/local/bin/AdGuardHome') || fileExists(AG_DIR + '/AdGuardHome');
    const state = installed ? isActive('AdGuardHome') : 'unknown';
    const ports = adguardPortsFromConfig();
    const httpPort = ports.http || adguardEnvPort();
    let tlsPort = ports.tls;
    if (!tlsPort && installed) {
        // HTTPS-порт AdGuard не всегда попадает в YAML: определяем по тому,
        // что процесс реально слушает, и исключаем DNS-порты и HTTP.
        const dnsPorts = new Set([53, 553, 853, Number(httpPort) || 0]);
        const extra = [...listeningPortsByProc('AdGuardHome')]
            .filter(p => p > 1024 && !dnsPorts.has(p))
            .sort((a, b) => a - b);
        if (extra.length) tlsPort = String(extra[0]);
    }
    return {
        installed,
        running: state === 'active',
        state,
        service: 'AdGuardHome',
        manager: snap ? 'snap' : 'systemd',
        // port — веб-интерфейс по HTTP (первая установка), tlsPort — HTTPS.
        port: httpPort || tlsPort,
        httpPort,
        tlsPort,
        httpsPort: ports.https || '',
        users: adguardUserCount(),
        url: installed && httpPort ? 'http://' + (adguardPublicIp() || '127.0.0.1') + ':' + httpPort + '/' : '',
        configPath: config || (snap ? AG_SNAP_DIR : (installed ? AG_DIR : ''))
    };
}

function warpInfo() {
    const cfg = warpConfig();
    const hasXray = fileExists(XRAY_CONFIG) || fileExists('/usr/local/bin/xray');
    const installed = cfg.installed;
    const active = hasXray ? isActive('xray') === 'active' : false;
    return {
        installed,
        running: installed && (active || isActive('warp-svc') === 'active'),
        state: active ? 'active' : (installed ? 'inactive' : 'unknown'),
        service: hasXray ? 'xray' : 'warp-svc',
        port: cfg.listenPort,
        listenIp: cfg.listenIp,
        socksPort: cfg.socksPort,
        // Отдельно показываем, есть ли Xray: чужой xray без WARP больше не
        // выдаётся за установленный WARP.
        xray: hasXray,
        configPath: fileExists(XRAY_CONFIG) ? XRAY_CONFIG : WARP_ENV_FILE
    };
}

const TELEMT_MODULE_CONFIGS = [
    '/etc/telemt/telemt.toml',
    '/etc/telemt/config.toml',
    '/etc/telemt.toml',
    '/opt/telemt/telemt.toml',
    '/opt/telemt/config.toml',
    // Telemt, которым управляет MTProxyL: своего systemd-юнита у него нет.
    '/opt/mtproxyl/mtproxy/telemt.toml',
    '/opt/mtproxyl/mtproxy/config.toml',
    '/opt/mtproxyl/telemt.toml'
];

function telemtConfigPorts(text) {
    const res = { proxy: '', api: '' };
    const lines = String(text || '').split(/\r?\n/);
    let section = '';
    for (const line of lines) {
        const t = line.trim();
        if (/^\[/.test(t)) { section = t.replace(/^\[|\]$/g, ''); continue; }
        const m = t.match(/^port\s*=\s*(\d{1,5})/);
        if (!m) continue;
        if (section === 'server.api' || section === 'server.admin_api') {
            if (!res.api) res.api = m[1];
        } else if (!res.proxy) {
            res.proxy = m[1];
        }
    }
    return res;
}

function listeningTcpPorts() {
    const set = new Set();
    try {
        const out = String(sh('bash', ['-c', "ss -lntH 2>/dev/null | awk '{print $4}'"]) || '');
        for (const line of out.split('\n')) {
            const m = line.trim().match(/:(\d{1,5})$/);
            if (m) set.add(Number(m[1]));
        }
    } catch (e) { /* ss недоступен — останется проверка по кэшу API */ }
    return set;
}

// Порты, которые слушает конкретный процесс (ss -p). Нужны для AdGuard: его
// HTTPS-порт может быть задан не в YAML, а только фактическим listen.
function listeningPortsByProc(name) {
    const set = new Set();
    try {
        const out = String(sh('bash', ['-c', `ss -lntp 2>/dev/null | grep -i '${name}' || true`]) || '');
        for (const line of out.split('\n')) {
            const fields = line.trim().split(/\s+/);
            const local = fields[3] || '';
            const m = local.match(/:(\d{1,5})$/);
            if (m) set.add(Number(m[1]));
        }
    } catch (e) { /* ignore */ }
    return set;
}

function mtprotoInfo() {
    const d = proxyUsers.detectCached ? proxyUsers.detectCached() : null;
    const backend = d ? d.backend : '';
    const cached = proxyUsers.cachedStatus ? proxyUsers.cachedStatus(120000) : null;
    const telemtCfg = TELEMT_MODULE_CONFIGS.find(fileExists) || '';
    const cfgText = telemtCfg ? readTextSafe(telemtCfg, 256 * 1024) : '';
    const cfgPorts = telemtConfigPorts(cfgText);
    const units = ['telemt', 'mtproto', 'mtproxyl', 'mtproto.zig', 'mtproto-zig', 'mtg'];
    const activeUnit = units.find(u => isActive(u) === 'active') || '';
    const installed = (!!backend && backend !== 'none' && backend !== 'demo') || !!telemtCfg ||
        !!activeUnit || fileExists('/usr/local/bin/telemt') || fileExists('/usr/local/bin/mtproxyl');
    // Telemt из MTProxyL не имеет своего юнита: считаем запущенным, если
    // слушается API-порт из его конфига или панель уже успешно с ним говорила.
    const apiLive = !!(telemtCfg && cfgPorts.api && listeningTcpPorts().has(Number(cfgPorts.api)));
    const cachedLive = !!(cached && cached.running && ['telemt', 'mtproxyl'].includes(cached.backend));
    // Прокси-порт из конфига тоже доказывает, что telemt запущен: так модуль
    // не зависит от того, открывали ли вкладку «Прокси» в этой сессии.
    const proxyLive = !!(telemtCfg && cfgPorts.proxy && listeningTcpPorts().has(Number(cfgPorts.proxy)));
    const running = !!activeUnit || apiLive || proxyLive || cachedLive;
    return {
        installed,
        running,
        state: running ? 'active' : (installed ? 'inactive' : 'unknown'),
        service: activeUnit || (running ? 'telemt' : ''),
        backend,
        port: cfgPorts.proxy || (cached && cached.port ? String(cached.port) : '') || cfgPorts.api || '',
        configPath: telemtCfg
    };
}

function awgModuleInfo() {
    const iface = ['awg0', 'amn0', 'awg1'].find(n => fileExists(path.join(AWG_CONF_DIR, n + '.conf'))) || '';
    return {
        installed: !!iface || fileExists('/usr/bin/awg'),
        running: !!iface && isActive('awg-quick@' + iface) === 'active',
        state: iface ? isActive('awg-quick@' + iface) : 'unknown',
        service: iface ? 'awg-quick@' + iface : '',
        port: '',
        configPath: iface ? path.join(AWG_CONF_DIR, iface + '.conf') : ''
    };
}

const MODULE_DESCRIPTIONS = {
    adguard: 'DNS-фильтр рекламы. Веб-интерфейс и API на своём порту.',
    warp: 'Xray принимает TLS, WARP уводит DNS в SOCKS5.',
    mtproto: 'Telemt, MTProxyL или MTProto.zig с фиксом MEKO.',
    awg: 'VPN-сервер и клиенты.'
};

function modulesSnapshot() {
    if (DEMO_MODE) {
        return [
            { id: 'adguard', title: 'AdGuard Home', installed: true, running: true, state: 'active', service: 'AdGuardHome', manager: 'systemd', port: '3001', configPath: '/opt/AdGuardHome/AdGuardHome.yaml' },
            { id: 'warp', title: 'Cloudflare WARP + Xray', installed: false, running: false, state: 'inactive', service: 'xray', port: '443', listenIp: '127.0.0.1', socksPort: '40000', configPath: '' },
            { id: 'mtproto', title: 'MTProto-прокси', installed: true, running: true, state: 'active', service: 'telemt', backend: 'demo', port: '443', configPath: '/etc/telemt/telemt.toml' },
            { id: 'awg', title: 'AmneziaWG', installed: true, running: true, state: 'active', service: 'awg-quick@awg0', port: '', configPath: path.join(AWG_CONF_DIR, 'awg0.conf') }
        ].map(m => ({ ...m, description: MODULE_DESCRIPTIONS[m.id] }));
    }
    const items = [
        { id: 'adguard', title: 'AdGuard Home', ...adguardInfo() },
        { id: 'warp', title: 'Cloudflare WARP + Xray', ...warpInfo() },
        { id: 'mtproto', title: 'MTProto-прокси', ...mtprotoInfo() },
        { id: 'awg', title: 'AmneziaWG', ...awgModuleInfo() }
    ];
    return items.map(m => ({ ...m, description: MODULE_DESCRIPTIONS[m.id] }));
}

app.get('/api/modules', checkAuth, (req, res) => {
    try { res.json({ modules: modulesSnapshot() }); }
    catch (e) { res.status(500).json({ error: 'Не удалось прочитать состояние модулей' }); }
});


const MODULE_UNINSTALL = {
    adguard: {
        title: 'AdGuard Home',
        log: '/var/log/adguard_uninstall.log',
        bin: 'adguard_uninstall',
        script: String.raw`
AG_DIR=/opt/AdGuardHome
SNAP_DIR=/var/snap/adguard-home

if [ -d "$SNAP_DIR" ]; then
  echo "AdGuard установлен через snap — удаляем snap-пакет."
  snap remove adguard-home >/dev/null 2>&1 || true
fi

for unit in AdGuardHome adguard-home; do
  systemctl stop "$unit" >/dev/null 2>&1 || true
  systemctl disable "$unit" >/dev/null 2>&1 || true
done

if [ -x "$AG_DIR/AdGuardHome" ]; then
  "$AG_DIR/AdGuardHome" --service stop >/dev/null 2>&1 || true
fi
if [ -x "$AG_DIR/uninstall.sh" ]; then
  bash "$AG_DIR/uninstall.sh" --uninstall >/dev/null 2>&1 || true
fi

rm -f /usr/lib/systemd/system/AdGuardHome.service /lib/systemd/system/AdGuardHome.service \
      /etc/systemd/system/AdGuardHome.service /usr/lib/systemd/system/adguard-home.service \
      /etc/systemd/system/adguard-home.service
rm -rf "$AG_DIR" "$SNAP_DIR" /etc/AdGuardHome /etc/adguardhome \
       /root/AdGuardHome /usr/local/AdGuardHome /opt/adguardhome
rm -f /usr/bin/AdGuardHome /usr/local/bin/AdGuardHome
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl reset-failed >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1; then
  for port in $PORTS_LIST; do
    ufw delete allow "$port/tcp" >/dev/null 2>&1 || true
    ufw delete allow "$port/udp" >/dev/null 2>&1 || true
  done
fi
`
    },
    warp: {
        title: 'Cloudflare WARP + Xray',
        log: '/var/log/warp_uninstall.log',
        bin: 'warp_uninstall',
        script: String.raw`
XRAY_CONFIG=/usr/local/etc/xray/config.json
XRAY_OURS=0
if [ -f /root/awg/warp-xray.managed ] || [ -f /root/awg/warp.env ]; then
  XRAY_OURS=1
fi
if [ "$XRAY_OURS" != "1" ] && [ -f "$XRAY_CONFIG" ] \
   && grep -q '"address"[[:space:]]*:[[:space:]]*"1.1.1.1"' "$XRAY_CONFIG" \
   && grep -q '"port"[[:space:]]*:[[:space:]]*40000' "$XRAY_CONFIG"; then
  XRAY_OURS=1
fi

WARP_PORT=""
if [ -f /root/awg/warp.env ]; then
  . /root/awg/warp.env 2>/dev/null || true
  WARP_PORT="\${WARP_LISTEN_PORT:-}"
fi

systemctl stop xray >/dev/null 2>&1 || true
systemctl disable xray >/dev/null 2>&1 || true

if [ "$XRAY_OURS" = "1" ]; then
  echo "Удаляем конфиг Xray, созданный панелью."
  LAST_BAK="$(ls -1t "$XRAY_CONFIG".bak_* 2>/dev/null | head -1 || true)"
  rm -f "$XRAY_CONFIG"
  if [ -n "\${LAST_BAK:-}" ]; then
    cp -a "$LAST_BAK" "$XRAY_CONFIG" && echo "Возвращён предыдущий конфиг Xray: $LAST_BAK"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl start xray >/dev/null 2>&1 || true
  fi
else
  echo "Xray установлен не панелью — оставляем его конфиг как есть."
fi
rm -rf /var/log/xray
find /usr/local/bin /usr/local/share -maxdepth 2 -name 'xray*' -exec rm -rf {} + 2>/dev/null || true

systemctl stop warp-svc >/dev/null 2>&1 || true
systemctl disable warp-svc >/dev/null 2>&1 || true
if command -v warp-cli >/dev/null 2>&1; then
  warp-cli --accept-tos disconnect >/dev/null 2>&1 || true
  warp-cli --accept-tos registration delete >/dev/null 2>&1 || true
fi
if command -v snap >/dev/null 2>&1 && snap list 2>/dev/null | grep -q '^warp-cli'; then
  snap remove warp-cli >/dev/null 2>&1 || true
fi
if command -v dpkg >/dev/null 2>&1 && dpkg -s cloudflare-warp >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get purge -y cloudflare-warp >/dev/null 2>&1 || true
fi
rm -f /etc/apt/sources.list.d/cloudflare-client.list \
      /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg \
      /etc/systemd/system/xray.service /etc/systemd/system/xray@.service \
      /usr/lib/systemd/system/xray.service /lib/systemd/system/xray.service
rm -f /root/awg/warp.env /root/awg/warp-xray.managed /root/awg/warp-adguard.json
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl reset-failed >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1 && [ -n "$WARP_PORT" ]; then
  ufw delete allow "\${WARP_PORT}/tcp" >/dev/null 2>&1 || true
fi
`
    },
    mtproto: {
        title: 'MTProto-прокси',
        log: '/var/log/mtproto_uninstall.log',
        bin: 'mtproto_uninstall',
        script: String.raw`
# 1. Откат базовой оптимизации MEKO (если применялась)
SNAP=/opt/mtpr-simple/opt-snapshot
if [ -f "$SNAP/sysctl.conf" ]; then
  cp -a "$SNAP/sysctl.conf" /etc/sysctl.d/99-custom.conf 2>/dev/null || true
else
  rm -f /etc/sysctl.d/99-custom.conf
fi
if [ -f "$SNAP/limits.conf" ]; then
  mkdir -p /etc/systemd/system/telemt.service.d
  cp -a "$SNAP/limits.conf" /etc/systemd/system/telemt.service.d/limits.conf 2>/dev/null || true
else
  rm -f /etc/systemd/system/telemt.service.d/limits.conf
  rmdir /etc/systemd/system/telemt.service.d 2>/dev/null || true
fi
if [ -f "$SNAP/telemt.toml" ] && [ -f "$SNAP/telemt.path" ]; then
  cfg="$(cat "$SNAP/telemt.path" 2>/dev/null || true)"
  [ -n "$cfg" ] && [ -f "$cfg" ] && cp -a "$SNAP/telemt.toml" "$cfg" 2>/dev/null || true
fi
if [ -f "$SNAP/sysctl.values" ]; then
  while IFS='=' read -r k v; do
    [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1 || true
  done < "$SNAP/sysctl.values"
fi
sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true

# 2. Штатное полное удаление MEKO: менеджер + все фиксы + Telemt
if command -v mekopr >/dev/null 2>&1; then
  echo "Запускаем mekopr remove all -y"
  mekopr remove all -y || true
elif [ -x /opt/mtpr-simple/main.sh ]; then
  echo "Запускаем main.sh remove all -y"
  bash /opt/mtpr-simple/main.sh remove all -y || true
fi

# 3. Добиваем остатки, если MEKO не смог
for unit in mtpr-zapret2-watch mtpr-zapret2 mtpr-nft-synfix mtpr-synfix \
            mtproxyl-bridge-watch mtproxyl-zapret2 mtproxyl-syn-limit mtproxyl-telemt mtproxyl \
            mtproxyl-api mtproto.zig mtproto-zig mtg telemt mtproto kvguardd; do
  if systemctl list-unit-files 2>/dev/null | grep -q "^\${unit}\.service"; then
    echo "Останавливаем \${unit}.service"
    systemctl stop "$unit" >/dev/null 2>&1 || true
    systemctl disable "$unit" >/dev/null 2>&1 || true
  fi
done
pkill -f '/opt/mtproxyl/engine/kvguardd' 2>/dev/null || true
pkill -f 'mtproxyl-zapret' 2>/dev/null || true
pkill -f '/opt/mtproxyl-zapret2/bin/nfqws2' 2>/dev/null || true

if command -v docker >/dev/null 2>&1; then
  for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Ei 'telemt|mtproto|mtg|mtproxyl|zapret' || true); do
    echo "Удаляем контейнер $c"
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
fi

# iptables: SYN-фикс, u32, GEOIP, NAT
iptables -t filter -D INPUT -j MTPR_SYNFIX 2>/dev/null || true
iptables -t filter -F MTPR_SYNFIX 2>/dev/null || true
iptables -t filter -X MTPR_SYNFIX 2>/dev/null || true
iptables -t mangle -S PREROUTING 2>/dev/null | grep -E 'set-mark 0x400|u32|MTPR_SYNFIX' | sed 's/^-A /-D /' | xargs -r -L1 iptables -t mangle 2>/dev/null || true
iptables -S INPUT 2>/dev/null | grep -Ei 'geoip|xt_geoip' | sed 's/^-A /-D /' | xargs -r -L1 iptables 2>/dev/null || true
iptables -t nat -S POSTROUTING 2>/dev/null | grep -Ei 'telemt|mtpr|mtproto' | sed 's/^-A /-D /' | xargs -r -L1 iptables -t nat 2>/dev/null || true

# nftables: SYN-фикс, Zapret2, лимитер, iOS-фикс
nft delete table inet mtpr_synfix 2>/dev/null || true
nft delete table ip MTProto 2>/dev/null || true
nft delete table inet telemt_limit 2>/dev/null || true
nft delete table ip mtpr_ios2_fix 2>/dev/null || true
nft delete table inet mtproxyl_limit 2>/dev/null || true
nft delete table ip MTProtoL 2>/dev/null || true
nft delete table inet mtproxyl_ios2 2>/dev/null || true

# Файлы и службы
rm -rf /opt/mtpr-simple /opt/zapret2 /etc/zapret2 /etc/telemt /opt/telemt \
       /etc/mtproxyl /opt/mtproxyl /etc/mtproxyl-api /opt/mtproto.zig /etc/mtproto.zig \
       /opt/mtproxyl-zapret2 /etc/mtproxyl-zapret2
rm -f /etc/systemd/system/mtpr-*.service /etc/systemd/system/telemt.service \
      /etc/systemd/system/mtproxyl*.service /etc/systemd/system/mtproto*.service \
      /etc/systemd/system/kvguardd.service /etc/systemd/system/kvguardd.service.d/* \
      /etc/sudoers.d/mtproxyl-api
rm -f /usr/local/sbin/mtpr-* /usr/local/sbin/mtproxyl-* /usr/local/bin/mekopr /usr/local/bin/meko /usr/local/bin/mekomanager \
      /usr/local/bin/telemt /usr/local/bin/mtproxyl /usr/local/bin/mtproxyl-api \
      /usr/local/bin/mtg /usr/local/bin/mtproto.zig
rm -f /etc/sysctl.d/99-custom.conf /etc/sysctl.d/99-mtproxyl-*.conf /etc/cron.daily/xt_geoip \
      /etc/cron.d/mtpr* /etc/cron.d/telemt* /etc/cron.d/mtproto* /etc/cron.d/mtproxyl*
rm -f /root/mtproto_links.txt /root/mtproto_links.mtproxyl.txt /root/mtproxyl-links.txt
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl reset-failed >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1; then
  for port in $PORTS_LIST; do
    ufw delete allow "$port/tcp" >/dev/null 2>&1 || true
  done
fi
`
    }
};

function runDetached(title, logFile, script) {
    sh('sudo', ['bash', '-c', `rm -f ${logFile} && touch ${logFile} && chmod 666 ${logFile}`]);
    const file = `/tmp/run_uninstall_${logFile.replace(/\W+/g, '_')}.sh`;
    fs.writeFileSync(file, `#!/bin/bash\nset -u\n${script}\necho "=== УДАЛЕНИЕ ЗАВЕРШЕНО ==="\n`, { mode: 0o700 });
    // Отдельный systemd-юнит: удаление переживает перезапуск панели. Раньше
    // процесс жил в cgroup панели, и её рестарт убивал dpkg посреди работы —
    // пакеты оставались в прерванном состоянии.
    const unit = 'servpanel-uninstall-' + String(title).toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 20);
    const viaSystemd = `if command -v systemd-run >/dev/null 2>&1; then systemd-run --unit=${unit} --collect --quiet --property=Type=oneshot bash ${file}; else setsid bash ${file} </dev/null >>${logFile} 2>&1 & fi`;
    try {
        const child = spawn('bash', ['-c', viaSystemd], { detached: true, stdio: 'ignore' });
        child.unref();
    } catch (e) {
        const fd = fs.openSync(logFile, 'a');
        try {
            const child = spawn('bash', [file], { detached: true, stdio: ['ignore', fd, fd] });
            child.unref();
        } finally {
            fs.closeSync(fd);
        }
    }
    if (!LOG_WHITELIST.includes(logFile)) LOG_WHITELIST.push(logFile);
    return { success: true, title, logFile };
}

const AWG_UNINSTALL_SCRIPT = `#!/bin/bash
LOG=/var/log/awg_uninstall.log
exec >>"$LOG" 2>&1
echo "Начинаем удаление AmneziaWG..."
# 1. Снимаем автопродолжение установки: иначе при следующей перезагрузке
#    сервер снова начнёт ставить AWG (в том числе после неудачной попытки).
rm -f /etc/cron.d/awg_resume /root/awg_installer_wrapper.sh /root/awg_install_params.env /root/awg/.resume_count
pkill -f install_amneziawg.sh 2>/dev/null || true
pkill -f install_awg_stateful.sh 2>/dev/null || true
sleep 1
# 2. Чиним dpkg, если прошлое удаление/установка были прерваны перезагрузкой.
export DEBIAN_FRONTEND=noninteractive
dpkg --configure -a >/dev/null 2>&1 || true
apt-get -f install -y >/dev/null 2>&1 || true
# 3. Штатное удаление установщиком.
if [ -f "/root/install_amneziawg.sh" ]; then
    bash /root/install_amneziawg.sh --uninstall --yes
else
    curl -fsSL https://raw.githubusercontent.com/bivlked/amneziawg-installer/main/install_amneziawg.sh -o /tmp/uninstall_awg.sh
    bash /tmp/uninstall_awg.sh --uninstall --yes
fi
# 4. Если пакеты остались (например, прерванный pre-removal) — добиваем.
for p in amneziawg-dkms amneziawg amneziawg-tools; do
    if dpkg -s "$p" >/dev/null 2>&1; then
        echo "Дочищаю пакет $p"
        apt-get purge -y "$p" || true
    fi
done
dpkg --configure -a >/dev/null 2>&1 || true
apt-get -f install -y >/dev/null 2>&1 || true
systemctl stop awg-routing.timer awg-routing.service 2>/dev/null || true
systemctl disable awg-routing.timer 2>/dev/null || true
rm -f /etc/systemd/system/awg-routing.service /etc/systemd/system/awg-routing.timer
rm -rf /etc/amnezia/amneziawg /root/awg /root/awg_domain.txt
systemctl daemon-reload 2>/dev/null || true
echo "=== УДАЛЕНИЕ ЗАВЕРШЕНО ==="
`;

function awgUninstall() {
    fs.writeFileSync('/tmp/run_uninstall_awg.sh', AWG_UNINSTALL_SCRIPT, { mode: 0o700 });
    // Отдельный юнит systemd: панель может перезапуститься, и тогда dpkg
    // останется прерванным (именно это давало 502 посреди удаления).
    const cmd = 'if command -v systemd-run >/dev/null 2>&1; then ' +
        'systemd-run --unit=servpanel-uninstall-awg --collect --quiet --property=Type=oneshot bash /tmp/run_uninstall_awg.sh; ' +
        'else setsid bash /tmp/run_uninstall_awg.sh </dev/null >>/var/log/awg_uninstall.log 2>&1 & fi';
    const child = spawn('bash', ['-c', cmd], { detached: true, stdio: 'ignore' });
    child.unref();
    return { success: true, title: 'AmneziaWG', logFile: '/var/log/awg_uninstall.log' };
}

// Порты, которые нужно закрыть в UFW при удалении: состояние читаем до
// удаления, потому что после него конфигов уже нет.
function modulePorts(id) {
    const ports = [];
    if (id === 'adguard') {
        const ag = adguardInfo();
        [ag.httpPort, ag.tlsPort, ag.port].filter(Boolean).forEach(p => ports.push(p));
        // 853 — DoT, 53 — резервный обычный DNS без сертификата.
        ports.push('853', '53');
    }
    if (id === 'warp') [warpInfo().port].filter(Boolean).forEach(p => ports.push(p));
    if (id === 'mtproto') [mtprotoInfo().port].filter(Boolean).forEach(p => ports.push(p));
    return [...new Set(ports.filter(isPort))];
}

app.post('/api/modules/uninstall', checkAuth, requireAdmin, (req, res) => {
    const id = String((req.body && req.body.module) || '');
    try {
        if (id === 'awg') {
            const r = awgUninstall();
            auditLog(req, 'Запущено полное удаление AmneziaWG');
            return res.json(r);
        }
        const mod = MODULE_UNINSTALL[id];
        if (!mod) return res.status(400).json({ error: 'Неизвестный модуль' });
        const list = modulePorts(id).join(' ');
        const result = runDetached(mod.title, mod.log, `PORTS_LIST="${list}"\n${mod.script}`);
        auditLog(req, `Запущено удаление модуля ${mod.title}`);
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: 'Ошибка запуска удаления: ' + (e.message || 'неизвестно') });
    }
});

// ---------------------------------------------------------------------------
// Полное удаление AmneziaWG
// ---------------------------------------------------------------------------
app.post('/api/uninstall/awg', checkAuth, requireAdmin, (req, res) => {
    try {
        const r = awgUninstall();
        auditLog(req, 'Запущено полное удаление AmneziaWG');
        res.json({ success: true, logFile: r.logFile });
    } catch (e) {
        res.status(500).json({ error: 'Ошибка запуска удаления' });
    }
});

// ---------------------------------------------------------------------------
// Диагностика
// ---------------------------------------------------------------------------
app.post('/api/diag/ping', checkAuth, (req, res) => {
    const host = String((req.body && req.body.host) || '').trim();
    if (!host || !isIpOrHost(host)) return res.status(400).json({ error: 'Укажите корректный IP или домен' });
    if (DEMO_MODE) {
        return res.json({ ok: true, host, output: `PING ${host} (${host}) 56(84) bytes of data.\n64 bytes from ${host}: icmp_seq=1 ttl=57 time=8.4 ms\n64 bytes from ${host}: icmp_seq=2 ttl=57 time=8.1 ms\n64 bytes from ${host}: icmp_seq=3 ttl=57 time=8.7 ms\n64 bytes from ${host}: icmp_seq=4 ttl=57 time=8.2 ms\n\n--- ${host} ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss, time 3004ms\nrtt min/avg/max/mdev = 8.1/8.35/8.7/0.2 ms\n` });
    }
    execFile('ping', ['-c', '4', '-W', '3', host], { timeout: 25000 }, (error, stdout, stderr) => {
        res.json({ ok: !error, host, output: String(stdout || '') + String(stderr || '') });
    });
});

app.post('/api/diag/traceroute', checkAuth, (req, res) => {
    const host = String((req.body && req.body.host) || '').trim();
    if (!host || !isIpOrHost(host)) return res.status(400).json({ error: 'Укажите корректный IP или домен' });
    if (DEMO_MODE) {
        return res.json({ ok: true, host, output: `traceroute to ${host} (${host}), 12 hops max, 60 byte packets\n 1  gateway (10.0.0.1)  0.452 ms  0.417 ms  0.401 ms\n 2  172.16.0.1 (172.16.0.1)  1.203 ms  1.187 ms  1.174 ms\n 3  ${host} (${host})  8.221 ms  8.190 ms  8.172 ms\n` });
    }
    execFile('traceroute', ['-m', '12', '-w', '2', host], { timeout: 40000 }, (error, stdout, stderr) => {
        res.json({ ok: !error, host, output: String(stdout || '') + String(stderr || '') });
    });
});

// Диагностика шейпинга и сетевых счётчиков: помогает понять, почему
// скорость через туннель отличается от канала.
// ---------------------------------------------------------------------------
// Мониторинг канала: периодический замер iperf3 через туннель.
// Нужен, чтобы увидеть шейпер во времени: разовый Speedtest попадает в burst
// и показывает не тот потолок, который держится через минуту.
// ---------------------------------------------------------------------------
const CHANNEL_MONITOR_FILE = path.join(DATA_DIR, '.channel_monitor.json');
let channelMonitorTimer = null;

function channelMonitorState() {
    try {
        const j = JSON.parse(readTextSafe(CHANNEL_MONITOR_FILE) || '{}');
        return {
            running: !!j.running,
            intervalMin: Math.max(1, Math.min(1440, Number(j.intervalMin) || 15)),
            seconds: Math.max(5, Math.min(20, Number(j.seconds) || 15)),
            exitId: String(j.exitId || 'primary'),
            iface: String(j.iface || 'awg1'),
            startedAt: Number(j.startedAt) || 0,
            until: Number(j.until) || 0,
            points: Array.isArray(j.points) ? j.points.slice(-5000) : []
        };
    } catch (e) {
        return { running: false, intervalMin: 15, seconds: 15, exitId: 'primary', iface: 'awg1', startedAt: 0, until: 0, points: [] };
    }
}

function channelMonitorWrite(state) {
    try { writeJson(CHANNEL_MONITOR_FILE, state, 0o600); } catch (e) { /* ignore */ }
}

function channelMonitorStop() {
    if (channelMonitorTimer) {
        clearInterval(channelMonitorTimer);
        channelMonitorTimer = null;
    }
}

async function channelMonitorTick() {
    const state = channelMonitorState();
    if (state.until && Date.now() > state.until) {
        channelMonitorStop();
        state.running = false;
        channelMonitorWrite(state);
        return state;
    }
    const net = ifaceCounters().find(n => n.iface === state.iface) || null;
    let up = 0;
    let down = 0;
    let ok = false;
    let error = '';
    try {
        const r = await iperfRunTest({ exitId: state.exitId, transport: 'tunnel', seconds: state.seconds });
        up = Number(r.upMbps) || 0;
        down = Number(r.downMbps) || 0;
        ok = true;
    } catch (e) {
        error = String((e && e.message) || e).slice(0, 200);
    }
    const snap = metricsSnapshot();
    state.points.push({
        t: Date.now(),
        up,
        down,
        ok,
        error,
        cpu: snap.cpu.percent,
        ifaceRx: net ? net.rx : 0,
        ifaceTx: net ? net.tx : 0
    });
    if (state.points.length > 5000) state.points = state.points.slice(-5000);
    channelMonitorWrite(state);
    return state;
}

function channelMonitorStart(intervalMin, opts) {
    channelMonitorStop();
    const o = opts || {};
    const state = channelMonitorState();
    state.running = true;
    state.intervalMin = Math.max(1, Math.min(1440, Number(intervalMin) || 15));
    state.seconds = Math.max(5, Math.min(20, Number(o.seconds) || state.seconds || 15));
    state.exitId = String(o.exitId || state.exitId || 'primary');
    state.iface = String(o.iface || state.iface || 'awg1');
    const hours = Number(o.hours) || 0;
    state.startedAt = Date.now();
    state.until = hours > 0 ? Date.now() + hours * 3600000 : 0;
    channelMonitorWrite(state);
    channelMonitorTimer = setInterval(() => {
        channelMonitorTick().catch(() => { /* следующий тик попробует снова */ });
    }, state.intervalMin * 60000);
    if (channelMonitorTimer.unref) channelMonitorTimer.unref();
    channelMonitorTick().catch(() => { /* первый замер не критичен */ });
    return state;
}

// После перезапуска панели мониторинг продолжается сам.
function channelMonitorEnsure() {
    const state = channelMonitorState();
    if (state.running && !channelMonitorTimer) channelMonitorStart(state.intervalMin, state);
}
const channelMonitorBoot = setTimeout(() => { try { channelMonitorEnsure(); } catch (e) { /* ignore */ } }, 5000);
if (channelMonitorBoot.unref) channelMonitorBoot.unref();

app.get('/api/diag/monitor', checkAuth, (req, res) => {
    res.json({ success: true, ...channelMonitorState() });
});

app.post('/api/diag/monitor/start', checkAuth, requireAdmin, (req, res) => {
    const body = req.body || {};
    const state = channelMonitorStart(body.intervalMin, body);
    auditLog(req, `Мониторинг канала: старт, интервал ${state.intervalMin} мин` +
        (state.until ? `, до ${new Date(state.until).toISOString()}` : ''));
    res.json({ success: true, ...state });
});

app.post('/api/diag/monitor/stop', checkAuth, requireAdmin, (req, res) => {
    channelMonitorStop();
    const state = channelMonitorState();
    state.running = false;
    channelMonitorWrite(state);
    auditLog(req, 'Мониторинг канала: остановлен');
    res.json({ success: true, ...state });
});

app.get('/api/diag/monitor/csv', checkAuth, requireAdmin, (req, res) => {
    const state = channelMonitorState();
    const rows = ['time,tcp_up_mbps,tcp_down_mbps,cpu_percent,ok,error'];
    for (const p of state.points) {
        rows.push([
            new Date(p.t).toISOString(),
            p.up,
            p.down,
            p.cpu,
            p.ok ? 1 : 0,
            String(p.error || '').replace(/[",\r\n]/g, ' ')
        ].join(','));
    }
    res.setHeader('Content-Disposition', 'attachment; filename="channel-monitor.csv"');
    res.type('text/csv').send(rows.join('\n') + '\n');
});

// TCP BBR: к UDP-каскаду не применяется, но ускоряет TCP на длинных RTT
// и безвреден для сервера. Ставим вместе с fq, иначе растёт задержка.
app.get('/api/system/bbr', checkAuth, (req, res) => {
    const read = k => String(shTry('sysctl', ['-n', k]) || '').trim();
    const current = read('net.ipv4.tcp_congestion_control');
    res.json({
        success: true,
        enabled: current === 'bbr',
        current,
        qdisc: read('net.core.default_qdisc'),
        available: read('net.ipv4.tcp_available_congestion_control')
    });
});

app.post('/api/system/bbr', checkAuth, requireAdmin, (req, res) => {
    const enabled = !!(req.body && req.body.enabled);
    try {
        if (enabled) {
            writeRootFile('/etc/sysctl.d/99-bbr.conf',
                'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n', '0644');
            sh('sudo', ['sysctl', '-w', 'net.core.default_qdisc=fq']);
            sh('sudo', ['sysctl', '-w', 'net.ipv4.tcp_congestion_control=bbr']);
        } else {
            try { sh('sudo', ['rm', '-f', '/etc/sysctl.d/99-bbr.conf']); } catch (e) { /* ignore */ }
            sh('sudo', ['sysctl', '-w', 'net.ipv4.tcp_congestion_control=cubic']);
        }
        auditLog(req, 'TCP BBR: ' + (enabled ? 'включён' : 'выключен'));
        const current = String(shTry('sysctl', ['-n', 'net.ipv4.tcp_congestion_control']) || '').trim();
        res.json({ success: true, enabled: current === 'bbr', current });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось изменить BBR: ' + (e.message || e) });
    }
});

app.get('/api/diag/tc', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ demo: true });
    const run = (cmd, args) => {
        try { return String(sh('sudo', [cmd, ...args], { timeout: 15000 })); }
        catch (e) { return String(e.stdout || e.message || ''); }
    };
    res.json({
        qdisc: run('tc', ['-s', 'qdisc', 'show']),
        classesAwg0: run('tc', ['-s', 'class', 'show', 'dev', 'awg0']),
        classesEns3: run('tc', ['-s', 'class', 'show', 'dev', 'ens3']),
        filtersAwg0: run('tc', ['-s', 'filter', 'show', 'dev', 'awg0']),
        awg0: run('ip', ['-s', 'link', 'show', 'awg0']),
        awg1: run('ip', ['-s', 'link', 'show', 'awg1']),
        ens3: run('ip', ['-s', 'link', 'show', 'ens3']),
        ss: run('ss', ['-s']),
        routes: run('ip', ['route', 'show', 'table', 'all'])
    });
});

// Скорость внешнего канала сервера (не через VPN): помогает понять,
// ограничен ли сам сервер или проблема на пути EU→RU/телефон.
app.get('/api/diag/wan-speed', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ demo: true });
    const urls = [
        'https://speed.cloudflare.com/__down?bytes=25000000',
        'https://proof.ovh.net/files/10Mb.dat'
    ];
    const results = [];
    for (const url of urls) {
        const out = shTry('curl', [
            '-4', '-sS', '-o', '/dev/null',
            '-w', '%{speed_download} %{time_total} %{size_download}',
            '--max-time', '25', url
        ], { timeout: 35000 });
        const parts = String(out).trim().split(/\s+/);
        const bps = Number(parts[0]) || 0;
        results.push({
            url,
            bytes: Number(parts[2]) || 0,
            seconds: Number(parts[1]) || 0,
            bytesPerSec: bps,
            mbps: (bps * 8 / 1e6).toFixed(2),
            raw: String(out).slice(0, 300)
        });
    }
    const upOut = String(shTry('bash', ['-c',
        'head -c 10485760 /dev/zero | curl -4 -sS --max-time 30 -X POST ' +
        '--data-binary @- -H "Content-Type: application/octet-stream" ' +
        '-o /dev/null -w "%{speed_upload} %{time_total} %{size_upload}" ' +
        'https://speed.cloudflare.com/__up'
    ], { timeout: 45000 }) || '');
    const upParts = upOut.trim().split(/\s+/);
    const upBps = Number(upParts[0]) || 0;
    const upload = {
        bytes: Number(upParts[2]) || 0,
        seconds: Number(upParts[1]) || 0,
        bytesPerSec: upBps,
        mbps: (upBps * 8 / 1e6).toFixed(2),
        raw: upOut.slice(0, 300)
    };
    const telegram = String(shTry('curl', [
        '-4', '-sS', '-o', '/dev/null', '-w', '%{http_code} %{time_total}',
        '--max-time', '12', 'https://core.telegram.org/'
    ], { timeout: 18000 }) || '');
    res.json({ results, upload, telegram });
});

app.get('/api/diag/log', checkAuth, (req, res) => {
    const logFile = String(req.query.file || '');
    if (DEMO_MODE) {
        return res.type('text/plain').send([
            '2026-10-20 12:00:01  interface: awg0, peers: 4',
            '2026-10-20 12:00:04  handshake: client-01 10.8.1.2',
            '2026-10-20 12:00:07  handshake: client-02 10.8.1.3',
            '2026-10-20 12:00:11  cascade: awg1 up, endpoint 203.0.113.10:51820',
            '2026-10-20 12:00:15  adguard: protection enabled',
            '2026-10-20 12:00:20  demo: journal is simulated'
        ].join('\n'));
    }
    if (!LOG_WHITELIST.includes(logFile)) return res.status(400).json({ error: 'Неверный путь' });
    try {
        if (!fs.existsSync(logFile)) return res.send('Файл не найден');
        const lines = readLogTail(logFile).split(/\r?\n/);
        res.type('text/plain').send(lines.slice(-300).join('\n'));
    } catch (e) { res.send('Ошибка чтения лога'); }
});

// ---------------------------------------------------------------------------
// Вспомогательные функции: INI, vpn:// и скрипт переименования
// ---------------------------------------------------------------------------
function parseIni(text) {
    const out = {};
    let sec = null;
    for (const raw of String(text || '').split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#') || line.startsWith(';')) continue;
        const m = line.match(/^\[([A-Za-z0-9_-]{1,32})\]$/);
        if (m) { sec = m[1]; if (!out[sec]) out[sec] = {}; continue; }
        const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.*)$/);
        if (kv && sec) out[sec][kv[1]] = kv[2].trim();
    }
    return out;
}

function vpnEncode(obj) {
    const json = Buffer.from(JSON.stringify(obj, null, 4), 'utf8');
    const defl = zlib.deflateSync(json);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(json.length, 0);
    return 'vpn://' + Buffer.concat([len, defl]).toString('base64url').replace(/=+$/, '');
}

function vpnDecode(str) {
    let b;
    try {
        b = Buffer.from(String(str).trim().replace(/^vpn:\/\//i, '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    } catch (e) { throw new Error('Некорректный vpn://'); }
    const txt = b.toString('utf8');
    if (txt.trimStart().startsWith('{')) return JSON.parse(txt);
    try { return JSON.parse(zlib.inflateSync(b.subarray(4)).toString('utf8')); }
    catch (e) { return JSON.parse(b.toString('utf8')); }
}

function serverDisplayName() {
    try {
        const name = fs.readFileSync(AWG_SERVER_NAME_FILE, 'utf8').trim();
        if (name) return name;
    } catch (e) { /* ещё не задано */ }
    return 'Servpanel';
}

function serverFileBase() {
    return String(serverDisplayName())
        .replace(/[\\/:*?"<>|\r\n]+/g, ' ')
        .replace(/\s+/g, '_')
        .replace(/^_+|_+$/g, '')
        .slice(0, 60) || 'Servpanel';
}

function rewriteConfEndpoint(confText, host) {
    const h = String(host || '').trim();
    if (!h || !HOST_RE.test(h)) return String(confText || '');
    return String(confText || '').replace(/^Endpoint\s*=\s*([^:\r\n]+)(:\d+)?\s*$/m, (m, oldHost, port) => `Endpoint = ${h}${port || ''}`);
}

function buildVpnUriFromConf(name, confText, options = {}) {
    const hostOverride = String(options.host || '').trim();
    let text = String(confText || '');
    const ini = parseIni(text);
    const iface = ini.Interface || {};
    const peer = ini.Peer || {};
    const endpoint = String(peer.Endpoint || '');
    const m = endpoint.match(/^([^:]+):(\d+)$/);
    const host = m ? m[1] : endpoint;
    const port = m ? parseInt(m[2], 10) : 51820;
    if (hostOverride && HOST_RE.test(hostOverride)) {
        text = text.replace(/^Endpoint\s*=\s*.*$/m, `Endpoint = ${hostOverride}:${port}`);
    }
    const obf = {};
    for (const k of OBF_ALL_KEYS) if (iface[k] !== undefined) obf[k] = iface[k];
    const version = detectObfVersion(obf);
    const last = {
        allowed_ips: String(peer.AllowedIPs || '0.0.0.0/0').split(',').map(s => s.trim()),
        client_ip: String(iface.Address || '').split('/')[0],
        client_priv_key: iface.PrivateKey || '',
        client_pub_key: '',
        config: text,
        hostName: hostOverride || host,
        mtu: iface.MTU || '1420',
        persistent_keep_alive: peer.PersistentKeepalive || '25',
        port,
        psk_key: peer.PresharedKey || '',
        server_pub_key: peer.PublicKey || '',
        ...obf
    };
    const awg = {
        ...obf,
        last_config: JSON.stringify(last),
        port: String(port),
        transport_proto: 'udp',
        isThirdPartyConfig: true,
        protocol_version: version === '3.1' || version === '3.0' ? '3' : version === '2.0' ? '2' : '1'
    };
    return vpnEncode({
        containers: [{ container: 'amnezia-awg', awg }],
        defaultContainer: 'amnezia-awg',
        description: options.serverName || serverDisplayName(),
        hostName: hostOverride || host
    });
}

const RENAME_BASH = `#!/bin/bash
set -euo pipefail
OLD="$1"; NEW="$2"
AWG_DIR="/root/awg"
CONF="/etc/amnezia/amneziawg/awg0.conf"
[ -f "$CONF" ] || CONF="/etc/amnezia/amneziawg/amn0.conf"
if [ ! -f "$CONF" ]; then
  echo '{"ok":false,"error":"not_found"}'; exit 3
fi
if grep -qxF "#_Name = $NEW" "$CONF" 2>/dev/null || [ -e "$AWG_DIR/$NEW.conf" ]; then
  echo '{"ok":false,"error":"name_exists"}'; exit 3
fi
if ! grep -qxF "#_Name = $OLD" "$CONF" 2>/dev/null && [ ! -e "$AWG_DIR/$OLD.conf" ]; then
  echo '{"ok":false,"error":"not_found"}'; exit 3
fi
cp -a "$CONF" "$CONF.bak.$(date +%s)"
exec 9>"$AWG_DIR/.awg_config.lock"
flock -x -w 30 9
sed -i "s/^#_Name = \${OLD}$/#_Name = \${NEW}/" "$CONF"
cd "$AWG_DIR"
for f in "$OLD.conf" "$OLD.png" "$OLD.vpnuri" "$OLD.vpnuri.png" "$OLD.ovpn"; do
  if [ -e "$f" ]; then mv -- "$f" "\${f/#$OLD/$NEW}"; fi
done
for ext in private public; do
  if [ -e "keys/$OLD.$ext" ]; then mv -- "keys/$OLD.$ext" "keys/$NEW.$ext"; fi
done
if [ -e "expiry/$OLD" ]; then mv -- "expiry/$OLD" "expiry/$NEW"; fi
exec 9>&-
bash "$AWG_DIR/manage_amneziawg.sh" regen "$NEW" --json >/dev/null 2>&1 || true
echo '{"ok":true,"name":"'"$NEW"'"}'
`;

// ---------------------------------------------------------------------------
// API мобильного приложения: статус, APK и метрики
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// SSH-доступ для приложения: панель сама выдаёт ключ, без входа на сервер
// ---------------------------------------------------------------------------
app.get('/api/ssh-access/status', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) {
        return res.json({
            user: sshAccess.USER,
            userExists: false,
            keys: [],
            keyCount: 0,
            panelHost: PANEL_HOST,
            panelPort: PANEL_PORT,
            publicPort: PANEL_PUBLIC_PORT,
            loopbackOnly: PANEL_HOST === '127.0.0.1',
            forwarding: 'yes',
            sshPort: 22,
            hostKeys: [],
            ufwOpen: null,
            demo: true
        });
    }
    try {
        res.json(sshAccess.status({
            panelHost: PANEL_HOST,
            panelPort: PANEL_PORT,
            publicPort: PANEL_PUBLIC_PORT
        }));
    } catch (e) {
        res.status(500).json({ error: e.message || 'Не удалось прочитать SSH-настройки' });
    }
});

app.post('/api/ssh-access/enable', checkAuth, requireAdmin, (req, res) => {
    const publicKey = String((req.body && req.body.publicKey) || '');
    const permitPort = Number((req.body && req.body.port) || PANEL_PORT) || PANEL_PORT;

    if (NO_SYSTEM()) {
        // Демо/тесты: ключ не ставим, но отвечаем так, будто всё получилось.
        try {
            const key = sshAccess.parsePublicKey(publicKey);
            auditLog(req, `SSH-доступ приложения (демо): ключ ${key.fingerprint}`);
            return res.json({
                success: true,
                user: sshAccess.USER,
                port: permitPort,
                fingerprint: key.fingerprint,
                keys: [{ type: key.type, fingerprint: key.fingerprint, permitopen: `127.0.0.1:${permitPort}` }],
                hostKeys: [],
                demo: true
            });
        } catch (e) {
            return res.status(400).json({ error: e.message });
        }
    }

    try {
        const result = sshAccess.enable({ publicKey, permitPort });
        auditLog(req, `SSH-доступ приложения: добавлен ключ ${result.fingerprint}`);
        res.json(result);
    } catch (e) {
        res.status(400).json({ error: e.message || 'Не удалось установить ключ' });
    }
});

app.post('/api/ssh-access/restrict', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) {
        auditLog(req, 'SSH-доступ приложения (демо): панель закрыта на loopback');
        return res.json({ success: true, alreadyLoopback: false, restarted: false, restartInMs: 0, demo: true });
    }
    try {
        const result = sshAccess.restrict({
            panelHost: PANEL_HOST,
            publicPort: PANEL_PUBLIC_PORT
        });
        auditLog(req, `Панель переведена на 127.0.0.1:${PANEL_PORT}, внешний порт ${PANEL_PUBLIC_PORT} закрыт`);
        // Ответ должен уйти до перезапуска процесса.
        res.json(result);
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

// Вернуть внешний доступ (вызывается через туннель, если он ещё работает).
app.post('/api/ssh-access/restore', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true });
    try {
        const result = sshAccess.restore({ publicPort: PANEL_PUBLIC_PORT });
        auditLog(req, 'Внешний доступ к панели восстановлен');
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Полностью убрать ключи и пользователя и вернуть внешний доступ.
app.post('/api/ssh-access/disable', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true });
    try {
        const result = sshAccess.disable({ publicPort: PANEL_PUBLIC_PORT });
        auditLog(req, 'SSH-доступ приложения отключён');
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/app/status', checkAuth, async (req, res) => {
    try {
        const refresh = req.query && (req.query.refresh === '1' || req.query.refresh === 'true');
        await fetchLatestAppVersion(refresh);
        res.json(appStatusPayload(req, appVersionCache.value || ''));
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать настройки приложения' });
    }
});

// ---------------------------------------------------------------------------
// RustDesk: установка своего ID/relay-сервера, клиенты и обновления.
// ---------------------------------------------------------------------------
const RUSTDESK_PORTS = [
    { port: 21115, proto: 'tcp', label: 'NAT test' },
    { port: 21116, proto: 'tcp', label: 'ID-сервер' },
    { port: 21116, proto: 'udp', label: 'ID-сервер' },
    { port: 21117, proto: 'tcp', label: 'Relay' },
    { port: 21118, proto: 'tcp', label: 'Веб-клиент' },
    { port: 21119, proto: 'tcp', label: 'Веб-клиент' }
];
const RUSTDESK_CLIENT_PLATFORMS = [
    { id: 'windows-x64-exe', group: 'Windows', label: 'Windows x64 (.exe)', re: /^rustdesk-[\d.]+-x86_64\.exe$/ },
    { id: 'windows-x64-msi', group: 'Windows', label: 'Windows x64 (.msi)', re: /^rustdesk-[\d.]+-x86_64\.msi$/ },
    { id: 'windows-arm64-exe', group: 'Windows', label: 'Windows ARM64 (.exe)', re: /^rustdesk-[\d.]+-aarch64\.exe$/ },
    { id: 'android-arm64', group: 'Android', label: 'Android ARM64 (.apk)', re: /^rustdesk-[\d.]+-aarch64-signed\.apk$/ },
    { id: 'android-universal', group: 'Android', label: 'Android Universal (.apk)', re: /^rustdesk-[\d.]+-universal-signed\.apk$/ },
    { id: 'android-armv7', group: 'Android', label: 'Android ARMv7 (.apk)', re: /^rustdesk-[\d.]+-armv7-signed\.apk$/ },
    { id: 'linux-x64-deb', group: 'Linux', label: 'Linux x64 (.deb)', re: /^rustdesk-[\d.]+-x86_64\.deb$/ },
    { id: 'linux-arm64-deb', group: 'Linux', label: 'Linux ARM64 (.deb)', re: /^rustdesk-[\d.]+-aarch64\.deb$/ },
    { id: 'linux-x64-rpm', group: 'Linux', label: 'Linux x64 (.rpm)', re: /^rustdesk-[\d.]+(?:-\d+)?\.x86_64\.rpm$/ },
    { id: 'linux-arm64-rpm', group: 'Linux', label: 'Linux ARM64 (.rpm)', re: /^rustdesk-[\d.]+(?:-\d+)?\.aarch64\.rpm$/ },
    { id: 'linux-x64-appimage', group: 'Linux', label: 'Linux x64 (AppImage)', re: /^rustdesk-[\d.]+-x86_64\.AppImage$/ },
    { id: 'linux-arm64-appimage', group: 'Linux', label: 'Linux ARM64 (AppImage)', re: /^rustdesk-[\d.]+-aarch64\.AppImage$/ }
];
const rustdeskReleaseCache = new Map();
let rustdeskIpCache = { ip: '', at: 0 };
let rustdeskJob = null;

function defaultRustdeskSettings() {
    return { hostType: 'ip', domain: '', openPorts: true, webClient: false };
}

function readRustdeskSettings() {
    const raw = readJson(RUSTDESK_SETTINGS_FILE, null);
    const def = defaultRustdeskSettings();
    if (!raw || typeof raw !== 'object') return def;
    const domain = normalizeDomain(raw.domain || '');
    return {
        hostType: raw.hostType === 'domain' && domain ? 'domain' : 'ip',
        domain,
        openPorts: raw.openPorts !== false,
        webClient: !!raw.webClient
    };
}

function rustdeskPublicIp() {
    if (NO_SYSTEM()) return '203.0.113.10';
    if (rustdeskIpCache.ip && Date.now() - rustdeskIpCache.at < 3600 * 1000) return rustdeskIpCache.ip;
    let ip = '';
    try { ip = String(shTry('curl', ['-4s', '--max-time', '5', 'https://api.ipify.org'], { timeout: 8000 })).trim(); } catch (e) { /* ignore */ }
    if (!IPV4_RE.test(ip)) {
        try { ip = String(shTry('curl', ['-4s', '--max-time', '5', 'https://ifconfig.me'], { timeout: 8000 })).trim(); } catch (e) { /* ignore */ }
    }
    if (!IPV4_RE.test(ip)) {
        try {
            for (const list of Object.values(os.networkInterfaces())) {
                for (const ni of list || []) {
                    if (ni && ni.family === 'IPv4' && !ni.internal && IPV4_RE.test(ni.address)) { ip = ni.address; break; }
                }
                if (ip) break;
            }
        } catch (e) { /* ignore */ }
    }
    if (IPV4_RE.test(ip)) rustdeskIpCache = { ip, at: Date.now() };
    return ip;
}

function rustdeskHost() {
    const s = readRustdeskSettings();
    if (s.hostType === 'domain' && s.domain) return s.domain;
    return rustdeskPublicIp();
}

function rustdeskInstalledVersion() {
    if (NO_SYSTEM()) return '';
    try {
        return String(sh('dpkg-query', ['-W', '-f=${Version}', 'rustdesk-server-hbbs'], { timeout: 10000 })).trim();
    } catch (e) { return ''; }
}

function rustdeskPublicKey() {
    if (NO_SYSTEM()) return 'DEMO_RUSTDESK_PUBLIC_KEY';
    try {
        return String(readTextMaybeRoot(path.join(RUSTDESK_DATA_DIR, 'id_ed25519.pub')) || '').trim();
    } catch (e) { return ''; }
}

function rustdeskService(unit) {
    if (NO_SYSTEM()) return { state: 'inactive', enabled: false };
    return { state: isActive(unit), enabled: isEnabled(unit) };
}

function rustdeskPortsStatus() {
    if (NO_SYSTEM()) return RUSTDESK_PORTS.map(p => ({ ...p, open: false }));
    let out = '';
    try { out = String(rootShTry('ufw', ['status'])); } catch (e) { out = ''; }
    return RUSTDESK_PORTS.map(p => ({
        ...p,
        open: new RegExp(`\\b${p.port}/${p.proto}\\b`).test(out) || new RegExp(`\\b${p.port}\\b`).test(out)
    }));
}

function rustdeskVersionParts(v) {
    return String(v || '').replace(/^v/, '').split('.').map(n => parseInt(n, 10) || 0);
}

function rustdeskCompareVersions(a, b) {
    const x = rustdeskVersionParts(a), y = rustdeskVersionParts(b);
    for (let i = 0; i < Math.max(x.length, y.length, 3); i++) {
        if ((x[i] || 0) > (y[i] || 0)) return 1;
        if ((x[i] || 0) < (y[i] || 0)) return -1;
    }
    return 0;
}

async function rustdeskLatestRelease(repo, force) {
    const hit = rustdeskReleaseCache.get(repo);
    if (!force && hit && Date.now() - hit.at < 30 * 60 * 1000) return hit.data;
    const res = await fetchWithTimeout(`https://api.github.com/repos/${repo}/releases/latest`, {
        headers: { 'User-Agent': 'servpanel-rustdesk', Accept: 'application/vnd.github+json' }
    }, 15000);
    if (!res.ok) throw new Error('GitHub API: HTTP ' + res.status);
    const data = await res.json();
    rustdeskReleaseCache.set(repo, { at: Date.now(), data });
    return data;
}

function rustdeskClientCatalog(release) {
    const version = String((release && release.tag_name) || '').replace(/^v/, '');
    return RUSTDESK_CLIENT_PLATFORMS.map(def => {
        const asset = ((release && release.assets) || []).find(a => def.re.test(a.name));
        if (!asset) return null;
        return {
            id: def.id, group: def.group, label: def.label,
            name: asset.name, size: asset.size, version,
            url: `/api/rustdesk/client/${encodeURIComponent(def.id)}`
        };
    }).filter(Boolean);
}

function rustdeskDemoClients() {
    return RUSTDESK_CLIENT_PLATFORMS.map(def => ({
        id: def.id, group: def.group, label: def.label,
        name: `rustdesk-1.5.0-${def.id}`, size: 25000000, version: '1.5.0',
        url: `/api/rustdesk/client/${encodeURIComponent(def.id)}`
    }));
}

function rustdeskCacheSummary(version) {
    const dir = version ? path.join(RUSTDESK_CACHE_DIR, version) : '';
    const files = {};
    let bytes = 0;
    if (dir && fs.existsSync(dir)) {
        try {
            for (const name of fs.readdirSync(dir)) {
                if (name.endsWith('.part')) continue;
                try {
                    const st = fs.statSync(path.join(dir, name));
                    if (st.isFile()) { files[name] = st.size; bytes += st.size; }
                } catch (e) { /* ignore */ }
            }
        } catch (e) { /* ignore */ }
    }
    return { version: version || '', dir, files, bytes };
}

function rustdeskCacheTree() {
    const out = [];
    if (!fs.existsSync(RUSTDESK_CACHE_DIR)) return out;
    try {
        for (const entry of fs.readdirSync(RUSTDESK_CACHE_DIR, { withFileTypes: true })) {
            if (!entry.isDirectory()) { out.push({ name: entry.name, type: 'file' }); continue; }
            const dir = path.join(RUSTDESK_CACHE_DIR, entry.name);
            const files = [];
            try {
                for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
                    if (!f.isFile()) continue;
                    try { files.push({ name: f.name, size: fs.statSync(path.join(dir, f.name)).size }); } catch (e) { /* ignore */ }
                }
            } catch (e) { /* ignore */ }
            out.push({ name: entry.name, type: 'dir', files });
        }
    } catch (e) { /* ignore */ }
    return out;
}

function rustdeskCleanupCache(version) {
    if (!version || !fs.existsSync(RUSTDESK_CACHE_DIR)) return;
    try {
        for (const name of fs.readdirSync(RUSTDESK_CACHE_DIR)) {
            if (name === version) continue;
            try { fs.rmSync(path.join(RUSTDESK_CACHE_DIR, name), { recursive: true, force: true }); } catch (e) { /* ignore */ }
        }
    } catch (e) { /* ignore */ }
}

async function rustdeskHostCheck(host) {
    if (!host) return { ok: false, detail: 'адрес не задан' };
    if (IPV4_RE.test(host)) return { ok: true, detail: 'IP ' + host };
    if (!normalizeDomain(host)) return { ok: false, detail: 'некорректный домен' };
    try {
        const addrs = await dns.promises.lookup(host, { all: true, family: 4 });
        const ip = rustdeskPublicIp();
        const list = addrs.map(a => a.address).join(', ');
        const match = !ip || addrs.some(a => a.address === ip);
        return { ok: match, detail: match ? `${host} → ${list}` : `${host} → ${list}, а IP сервера ${ip}` };
    } catch (e) {
        return { ok: false, detail: 'DNS не резолвится: ' + e.message };
    }
}

async function rustdeskChecklist(settings, installed, latest, clients, key, ports, host) {
    const items = [];
    items.push({ id: 'installed', title: 'Сервер установлен', ok: !!installed, detail: installed || 'не установлен' });
    const hbbs = rustdeskService('rustdesk-hbbs');
    const hbbr = rustdeskService('rustdesk-hbbr');
    items.push({ id: 'hbbs', title: 'Служба hbbs', ok: hbbs.state === 'active', detail: `hbbs: ${hbbs.state}` });
    items.push({ id: 'hbbr', title: 'Служба hbbr', ok: hbbr.state === 'active', detail: `hbbr: ${hbbr.state}` });
    const core = ports.filter(p => p.port <= 21117);
    const missing = core.filter(p => !p.open);
    items.push({
        id: 'ports', title: 'Порты открыты', ok: missing.length === 0,
        detail: missing.length ? 'не открыты: ' + missing.map(p => `${p.port}/${p.proto}`).join(', ') : '21115/tcp, 21116/tcp+udp, 21117/tcp'
    });
    items.push({ id: 'key', title: 'Ключ сервера', ok: !!key, detail: key ? 'получен' : 'не сгенерирован' });
    const hostCheck = await rustdeskHostCheck(host);
    items.push({ id: 'host', title: 'Адрес сервера', ok: hostCheck.ok, detail: hostCheck.detail });
    const versionOk = !!(installed && latest && rustdeskCompareVersions(installed, latest) >= 0);
    items.push({ id: 'version', title: 'Версия актуальна', ok: versionOk, detail: installed ? `${installed} / ${latest || '—'}` : 'сервер не установлен' });
    items.push({ id: 'clients', title: 'Клиенты доступны', ok: clients.length > 0, detail: clients.length ? `${clients.length} вариантов` : 'не найдены на GitHub' });
    return items;
}

async function rustdeskStatusPayload(force) {
    const settings = readRustdeskSettings();
    const installed = rustdeskInstalledVersion();
    const host = rustdeskHost();
    const domain = domainInfo();
    let latest = '';
    let clientVersion = '';
    let clients = [];
    let error = '';
    if (NO_SYSTEM()) {
        latest = '1.1.16';
        clientVersion = '1.5.0';
        clients = rustdeskDemoClients();
    } else {
        try {
            const rel = await rustdeskLatestRelease(RUSTDESK_SERVER_REPO, force);
            latest = String(rel.tag_name || '').replace(/^v/, '');
        } catch (e) { error = 'Сервер: ' + e.message; }
        try {
            const rel = await rustdeskLatestRelease(RUSTDESK_CLIENT_REPO, force);
            clientVersion = String(rel.tag_name || '').replace(/^v/, '');
            clients = rustdeskClientCatalog(rel);
            if (clientVersion) rustdeskCleanupCache(clientVersion);
        } catch (e) { error = (error ? error + '; ' : '') + 'Клиенты: ' + e.message; }
    }
    const services = {
        hbbs: rustdeskService('rustdesk-hbbs'),
        hbbr: rustdeskService('rustdesk-hbbr')
    };
    const ports = rustdeskPortsStatus();
    const publicKey = rustdeskPublicKey();
    const checklist = await rustdeskChecklist(settings, installed, latest, clients, publicKey, ports, host);
    return {
        installed: !!installed,
        version: installed,
        latestVersion: latest,
        updateAvailable: !!(installed && latest && rustdeskCompareVersions(latest, installed) > 0),
        host,
        relay: host ? `${host}:21117` : '',
        hostType: settings.hostType,
        domain: settings.domain,
        suggestedDomain: domain.domain || '',
        suggestedSource: domain.source || '',
        settings,
        publicKey,
        services,
        ports,
        checklist,
        clients,
        clientVersion,
        cache: rustdeskCacheSummary(clientVersion),
        cacheTree: rustdeskCacheTree(),
        cacheDir: RUSTDESK_CACHE_DIR,
        source: 'https://github.com/rustdesk/rustdesk',
        error
    };
}

function rustdeskLog(job, message) {
    if (!job) return;
    job.log.push(`[${new Date().toISOString()}] ${message}`);
}

function rustdeskJobPublic(job) {
    if (!job) return null;
    return {
        action: job.action, running: job.running, ok: job.ok, error: job.error,
        fromVersion: job.fromVersion, toVersion: job.toVersion,
        startedAt: job.startedAt, finishedAt: job.finishedAt,
        log: job.log.slice(-160)
    };
}

function rustdeskArch() {
    if (process.arch === 'x64') return 'amd64';
    if (process.arch === 'arm64') return 'arm64';
    if (process.arch === 'arm') return 'armhf';
    if (process.arch === 'ia32') return 'i386';
    throw new Error('Архитектура ' + process.arch + ' не поддерживается RustDesk');
}

function rustdeskApplyRelay(host) {
    const override = `[Service]\nExecStart=\nExecStart=/usr/bin/hbbs -r ${host}:21117\n`;
    writeRootFile('/etc/systemd/system/rustdesk-hbbs.service.d/override.conf', override, '0644');
}

async function rustdeskOpenPorts(job) {
    const settings = readRustdeskSettings();
    for (const p of RUSTDESK_PORTS) {
        if (p.port >= 21118 && !settings.webClient) continue;
        const r = await rootRun('ufw', ['allow', `${p.port}/${p.proto}`], { timeout: 15000 });
        rustdeskLog(job, `UFW ${p.port}/${p.proto}: ${r.ok ? 'открыт' : 'пропущен'}`);
    }
}

async function rustdeskWaitServices(job) {
    for (let i = 0; i < 20; i++) {
        if (isActive('rustdesk-hbbs') === 'active' && isActive('rustdesk-hbbr') === 'active') return;
        await new Promise(r => setTimeout(r, 1000));
    }
    const status = await rootRun('systemctl', ['status', 'rustdesk-hbbs', 'rustdesk-hbbr', '--no-pager', '-l'], { timeout: 15000 });
    throw new Error('Службы не запустились: ' + String(status.stdout || status.stderr || '').slice(-800));
}

async function rustdeskDownload(url, dest, job) {
    rustdeskLog(job, `Скачиваю ${path.basename(dest)}…`);
    const res = await fetchWithTimeout(url, {
        headers: { 'User-Agent': 'servpanel-rustdesk', Accept: 'application/octet-stream' },
        redirect: 'follow'
    }, 300000);
    if (!res.ok || !res.body) throw new Error('GitHub: HTTP ' + res.status);
    await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(dest));
}

function rustdeskBackupBinaries() {
    const dir = path.join(RUSTDESK_DATA_DIR, '.panel-backup');
    rootShTry('mkdir', ['-p', dir]);
    for (const bin of ['hbbs', 'hbbr']) {
        const src = '/usr/bin/' + bin;
        if (fs.existsSync(src)) rootShTry('cp', ['-a', src, path.join(dir, bin)]);
    }
    return dir;
}

function rustdeskRestoreBinaries(dir, job) {
    if (!dir) return;
    for (const bin of ['hbbs', 'hbbr']) {
        const src = path.join(dir, bin);
        if (fs.existsSync(src)) rootShTry('cp', ['-a', src, '/usr/bin/' + bin]);
    }
    rootShTry('systemctl', ['daemon-reload']);
    rootShTry('systemctl', ['restart', 'rustdesk-hbbs', 'rustdesk-hbbr']);
    rustdeskLog(job, 'Восстановлены предыдущие бинарники RustDesk.');
}

async function runRustdeskInstall(job) {
    const action = job.action;
    rustdeskLog(job, 'Проверяю последнюю версию на GitHub…');
    const release = await rustdeskLatestRelease(RUSTDESK_SERVER_REPO, true);
    const version = String(release.tag_name || '').replace(/^v/, '');
    job.toVersion = version;
    const current = rustdeskInstalledVersion();
    if (action === 'update' && current && rustdeskCompareVersions(version, current) <= 0) {
        rustdeskLog(job, `Уже установлена последняя версия ${current}.`);
        return;
    }
    const arch = rustdeskArch();
    const hbbsName = `rustdesk-server-hbbs_${version}_${arch}.deb`;
    const hbbrName = `rustdesk-server-hbbr_${version}_${arch}.deb`;
    const assets = release.assets || [];
    const hbbs = assets.find(a => a.name === hbbsName);
    const hbbr = assets.find(a => a.name === hbbrName);
    if (!hbbs || !hbbr) throw new Error(`В релизе ${version} нет .deb для ${arch}`);
    const host = rustdeskHost();
    if (!host) throw new Error('Не удалось определить IP сервера. Укажите домен в настройках.');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rustdesk-'));
    let backup = '';
    try {
        const hbbsPath = path.join(tmp, hbbsName);
        const hbbrPath = path.join(tmp, hbbrName);
        await rustdeskDownload(hbbs.browser_download_url, hbbsPath, job);
        await rustdeskDownload(hbbr.browser_download_url, hbbrPath, job);
        backup = rustdeskBackupBinaries();
        rustdeskLog(job, 'Устанавливаю пакеты hbbs/hbbr…');
        let r = await rootRun('dpkg', ['-i', hbbsPath, hbbrPath], { timeout: 300000 });
        if (!r.ok) {
            rustdeskLog(job, 'dpkg: ' + String(r.stderr || r.stdout || '').slice(-600));
            const fix = await rootRun('apt-get', ['-f', 'install', '-y'], {
                timeout: 300000, env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' }
            });
            if (!fix.ok) throw new Error('Не удалось установить зависимости: ' + String(fix.stderr || fix.stdout || '').slice(-600));
            r = await rootRun('dpkg', ['-i', hbbsPath, hbbrPath], { timeout: 300000 });
            if (!r.ok) throw new Error('dpkg: ' + String(r.stderr || r.stdout || '').slice(-600));
        }
        rustdeskLog(job, `Настраиваю relay ${host}:21117…`);
        rustdeskApplyRelay(host);
        await rootRun('systemctl', ['daemon-reload'], { timeout: 30000 });
        await rootRun('systemctl', ['enable', '--now', 'rustdesk-hbbs', 'rustdesk-hbbr'], { timeout: 60000 });
        await rootRun('systemctl', ['restart', 'rustdesk-hbbs', 'rustdesk-hbbr'], { timeout: 60000 });
        if (readRustdeskSettings().openPorts) await rustdeskOpenPorts(job);
        rustdeskLog(job, 'Проверяю службы…');
        await rustdeskWaitServices(job);
        rustdeskLog(job, 'Готово. Версия: ' + (rustdeskInstalledVersion() || version));
    } catch (e) {
        rustdeskLog(job, 'Ошибка: ' + (e.message || e));
        try { rustdeskRestoreBinaries(backup, job); } catch (err) { /* ignore */ }
        throw e;
    } finally {
        try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    }
}

async function runRustdeskUninstall(job) {
    rustdeskLog(job, 'Останавливаю службы…');
    await rootRun('systemctl', ['disable', '--now', 'rustdesk-hbbs', 'rustdesk-hbbr'], { timeout: 60000 });
    const installed = rustdeskInstalledVersion();
    if (installed) {
        rustdeskLog(job, 'Удаляю пакеты hbbs/hbbr…');
        let r = await rootRun('dpkg', ['--purge', 'rustdesk-server-hbbs', 'rustdesk-server-hbbr'], {
            timeout: 300000, env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' }
        });
        if (!r.ok) {
            rustdeskLog(job, 'dpkg: ' + String(r.stderr || r.stdout || '').slice(-600));
            r = await rootRun('apt-get', ['purge', '-y', 'rustdesk-server-hbbs', 'rustdesk-server-hbbr'], {
                timeout: 300000, env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' }
            });
            if (!r.ok) throw new Error('Не удалось удалить пакеты: ' + String(r.stderr || r.stdout || '').slice(-600));
        }
    }
    rustdeskLog(job, 'Удаляю данные, ключи и кэш…');
    await rootRun('rm', ['-rf',
        '/etc/systemd/system/rustdesk-hbbs.service.d',
        '/etc/systemd/system/rustdesk-hbbr.service.d',
        RUSTDESK_DATA_DIR,
        '/var/log/rustdesk-server',
        RUSTDESK_CACHE_DIR
    ], { timeout: 60000 });
    try { fs.unlinkSync(RUSTDESK_SETTINGS_FILE); } catch (e) { /* файла может не быть */ }
    await rootRun('systemctl', ['daemon-reload'], { timeout: 30000 });
    await rootRun('systemctl', ['reset-failed'], { timeout: 30000 });
    rustdeskLog(job, 'Закрываю порты…');
    for (const p of RUSTDESK_PORTS) {
        await rootRun('ufw', ['delete', 'allow', `${p.port}/${p.proto}`], { timeout: 15000 });
    }
    rustdeskLog(job, 'RustDesk полностью удалён.');
}

async function runRustdeskAction(job) {
    if (job.action === 'uninstall') return runRustdeskUninstall(job);
    return runRustdeskInstall(job);
}

function startRustdeskJob(action, req) {
    const job = {
        action, running: true, ok: false, error: '', log: [],
        startedAt: Date.now(), finishedAt: null,
        fromVersion: rustdeskInstalledVersion(), toVersion: ''
    };
    rustdeskJob = job;
    const auditReq = { headers: req.headers, socket: req.socket, session: req.session };
    (async () => {
        try {
            await runRustdeskAction(job);
            job.ok = true;
        } catch (e) {
            job.error = e.message || 'Ошибка операции RustDesk';
        } finally {
            job.running = false;
            job.finishedAt = Date.now();
            auditLog(auditReq, `RustDesk ${action}: ${job.ok ? 'успешно' : 'ошибка'} ${job.error}`.trim());
        }
    })();
    return job;
}

app.get('/api/rustdesk/status', checkAuth, async (req, res) => {
    try {
        res.json(await rustdeskStatusPayload(req.query.refresh === '1'));
    } catch (e) {
        res.status(500).json({ error: 'Не удалось прочитать состояние RustDesk: ' + e.message });
    }
});

app.get('/api/rustdesk/job', checkAuth, (req, res) => {
    res.json({ success: true, job: rustdeskJobPublic(rustdeskJob) });
});

app.post('/api/rustdesk/install', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true, job: null });
    if (rustdeskJob && rustdeskJob.running) {
        return res.status(202).json({ success: true, started: false, job: rustdeskJobPublic(rustdeskJob) });
    }
    const job = startRustdeskJob('install', req);
    res.status(202).json({ success: true, started: true, job: rustdeskJobPublic(job) });
});

app.post('/api/rustdesk/update', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true, job: null });
    if (rustdeskJob && rustdeskJob.running) {
        return res.status(202).json({ success: true, started: false, job: rustdeskJobPublic(rustdeskJob) });
    }
    const job = startRustdeskJob('update', req);
    res.status(202).json({ success: true, started: true, job: rustdeskJobPublic(job) });
});

app.post('/api/rustdesk/uninstall', checkAuth, requireAdmin, (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true, job: null });
    if (rustdeskJob && rustdeskJob.running) {
        return res.status(202).json({ success: true, started: false, job: rustdeskJobPublic(rustdeskJob) });
    }
    const job = startRustdeskJob('uninstall', req);
    res.status(202).json({ success: true, started: true, job: rustdeskJobPublic(job) });
});

app.post('/api/rustdesk/settings', checkAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const hostType = body.hostType === 'domain' ? 'domain' : 'ip';
    // Если домен не передали, подтягиваем его из настроек AWG/SSL — так же,
    // как это делает создание клиентов AmneziaWG.
    const domain = normalizeDomain(body.domain || '') || normalizeDomain(domainInfo().domain);
    if (hostType === 'domain' && !domain) {
        return res.status(400).json({ error: 'Укажите корректный домен для RustDesk' });
    }
    const settings = {
        hostType, domain,
        openPorts: body.openPorts !== false,
        webClient: !!body.webClient
    };
    writeJson(RUSTDESK_SETTINGS_FILE, settings, 0o600);
    if (!NO_SYSTEM() && rustdeskInstalledVersion()) {
        try {
            rustdeskApplyRelay(rustdeskHost());
            await rootRun('systemctl', ['daemon-reload'], { timeout: 30000 });
            await rootRun('systemctl', ['restart', 'rustdesk-hbbs'], { timeout: 60000 });
            if (settings.openPorts) await rustdeskOpenPorts(null);
            await rustdeskWaitServices(null);
        } catch (e) {
            return res.status(500).json({ error: 'Настройки сохранены, но hbbs не перезапустился: ' + e.message });
        }
    }
    auditLog(req, `RustDesk: адрес ${rustdeskHost()}, порты ${settings.openPorts ? 'авто' : 'вручную'}`);
    res.json({ success: true, settings, host: rustdeskHost(), relay: `${rustdeskHost()}:21117`, publicKey: rustdeskPublicKey() });
});

app.post('/api/rustdesk/ports', checkAuth, requireAdmin, async (req, res) => {
    if (NO_SYSTEM()) return res.json({ success: true, demo: true });
    try {
        await rustdeskOpenPorts(null);
        res.json({ success: true, ports: rustdeskPortsStatus() });
    } catch (e) {
        res.status(500).json({ error: 'Не удалось открыть порты: ' + e.message });
    }
});

app.get('/api/rustdesk/client/:platform', checkAuth, async (req, res) => {
    const id = String(req.params.platform || '');
    const def = RUSTDESK_CLIENT_PLATFORMS.find(p => p.id === id);
    if (!def) return res.status(400).json({ error: 'Неизвестный клиент RustDesk' });
    if (NO_SYSTEM()) return res.status(404).json({ error: 'В демо-режиме скачивание отключено' });
    let release;
    try {
        release = await rustdeskLatestRelease(RUSTDESK_CLIENT_REPO);
    } catch (e) {
        return res.status(502).json({ error: 'GitHub недоступен: ' + e.message });
    }
    const version = String(release.tag_name || '').replace(/^v/, '');
    const asset = (release.assets || []).find(a => def.re.test(a.name));
    if (!asset) return res.status(404).json({ error: 'В последнем релизе нет ' + def.label });
    const dir = path.join(RUSTDESK_CACHE_DIR, version);
    const file = path.join(dir, asset.name);
    const cached = fs.existsSync(file) && fs.statSync(file).size === asset.size;
    if (!cached) {
        fs.mkdirSync(dir, { recursive: true });
        const tmp = file + '.part';
        let upstream;
        try {
            upstream = await fetchWithTimeout(asset.browser_download_url, {
                headers: { 'User-Agent': 'servpanel-rustdesk', Accept: 'application/octet-stream' },
                redirect: 'follow'
            }, 300000);
        } catch (e) {
            auditLog(req, `RustDesk: не удалось скачать ${asset.name}: ${e.message}`);
            return res.status(502).json({ error: 'Не удалось скачать с GitHub: ' + e.message });
        }
        if (!upstream.ok || !upstream.body) {
            auditLog(req, `RustDesk: GitHub HTTP ${upstream.status} для ${asset.name}`);
            return res.status(502).json({ error: 'GitHub: HTTP ' + upstream.status });
        }
        try {
            await pipeline(Readable.fromWeb(upstream.body), fs.createWriteStream(tmp));
            const size = fs.statSync(tmp).size;
            if (size !== asset.size) throw new Error(`размер ${size} вместо ${asset.size}`);
            fs.renameSync(tmp, file);
            rustdeskCleanupCache(version);
            auditLog(req, `RustDesk: ${asset.name} сохранён в кэш (${size} байт)`);
        } catch (e) {
            try { fs.unlinkSync(tmp); } catch (err) { /* ignore */ }
            auditLog(req, `RustDesk: ошибка кэша ${asset.name}: ${e.message}`);
            return res.status(502).json({ error: 'Не удалось сохранить установщик RustDesk: ' + e.message });
        }
    }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${asset.name}"`);
    res.setHeader('Content-Length', asset.size);
    fs.createReadStream(file).pipe(res);
});

app.get('/api/rustdesk/instructions', checkAuth, (req, res) => {
    const settings = readRustdeskSettings();
    const host = rustdeskHost();
    const relay = host ? `${host}:21117` : '';
    const key = rustdeskPublicKey();
    const ports = rustdeskPortsStatus().filter(p => p.port <= 21117 || settings.webClient);
    if (String(req.query.format || '') === 'txt') {
        return res.type('text/plain').send([
            'RustDesk — подключение к своему серверу',
            '',
            'ID-сервер: ' + (host || 'не настроен'),
            'Relay: ' + (relay || 'не настроен'),
            'Ключ: ' + (key || 'не сгенерирован'),
            '',
            'Порты: ' + ports.map(p => `${p.port}/${p.proto}`).join(', '),
            '',
            'Windows: скачайте .exe/.msi, установите, откройте Настройки → Сеть → ID/Relay Server.',
            'Android: скачайте .apk, установите, откройте Настройки → ID/Relay Server.',
            'Linux: установите .deb/.rpm или запустите AppImage, затем Настройки → Сеть → ID/Relay Server.',
            '',
            'Везде укажите ID-сервер, Relay и ключ выше.',
            'Клиенты: https://github.com/rustdesk/rustdesk/releases/latest',
            'Сервер: https://github.com/rustdesk/rustdesk-server/releases/latest'
        ].join('\n'));
    }
    const safeHost = escapeHtml(host || 'не настроен');
    const safeRelay = escapeHtml(relay || 'не настроен');
    const safeKey = escapeHtml(key || 'не сгенерирован');
    const portList = ports.map(p => `${p.port}/${p.proto}`).join(', ');
    res.type('html').send(`<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>RustDesk — подключение</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:20px}
.card{max-width:720px;margin:0 auto;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:22px}
h1{font-size:22px;margin:0 0 8px;color:#fff}h2{font-size:15px;color:#fff;margin:20px 0 6px}
p,li{font-size:13px;line-height:1.6;color:#b9c6d8}.muted{color:#8b949e;font-size:12px}
code,textarea{font-family:monospace;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:8px}
textarea{width:100%;box-sizing:border-box;resize:vertical}
button{background:#2f81f7;color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:600;cursor:pointer;margin:6px 6px 0 0}
.warn{background:rgba(255,127,80,.08);border:1px solid #ff7b72;border-radius:8px;padding:10px;font-size:12px;color:#ffb3ad;margin-top:16px}
</style></head><body><div class="card">
<h1>RustDesk — подключение</h1>
<p class="muted">Свой ID/relay-сервер. Данные ниже вводятся в клиенте RustDesk.</p>
<h2>ID-сервер</h2><textarea id="host" readonly rows="1">${safeHost}</textarea>
<h2>Relay</h2><textarea id="relay" readonly rows="1">${safeRelay}</textarea>
<h2>Ключ</h2><textarea id="key" readonly rows="3">${safeKey}</textarea>
<p class="muted">Порты: ${escapeHtml(portList)}</p>
<div class="controls">
<button onclick="navigator.clipboard.writeText(document.getElementById('host').value)">Скопировать ID-сервер</button>
<button onclick="navigator.clipboard.writeText(document.getElementById('relay').value)">Скопировать Relay</button>
<button onclick="navigator.clipboard.writeText(document.getElementById('key').value)">Скопировать ключ</button>
</div>
<h2>Windows</h2>
<ol><li>Скачайте установщик на вкладке RustDesk в панели.</li><li>Установите и откройте RustDesk.</li><li>Настройки → Сеть → ID/Relay Server.</li><li>Укажите ID-сервер, Relay и ключ выше.</li></ol>
<h2>Android</h2>
<ol><li>Скачайте .apk на вкладке RustDesk.</li><li>Установите (разрешите установку из этого источника).</li><li>Настройки → ID/Relay Server.</li><li>Укажите ID-сервер, Relay и ключ выше.</li></ol>
<h2>Linux</h2>
<ol><li>Скачайте .deb/.rpm или AppImage.</li><li>Установите и запустите RustDesk.</li><li>Настройки → Сеть → ID/Relay Server.</li><li>Укажите ID-сервер, Relay и ключ выше.</li></ol>
<div class="warn">Не публикуйте ключ и не открывайте лишние порты. Сервер обновляйте с GitHub через панель.</div>
<p class="muted">Источник клиентов: github.com/rustdesk/rustdesk (AGPL-3.0). Сервер: github.com/rustdesk/rustdesk-server.</p>
</div></body></html>`);
});

// Компактные метрики доступны и на основном API — приложению не обязателен
// отдельный порт. Отдельный listener нужен для мониторинга/Prometheus.
app.get('/api/metrics', checkAuth, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try { res.json(metricsSnapshot()); }
    catch (e) { res.status(500).json({ error: 'Ошибка чтения метрик' }); }
});

app.get('/api/app/apk', checkAuth, (req, res) => {
    const settings = readAppSettings();
    if (settings.apk.url && isHttpUrl(settings.apk.url)) return res.redirect(302, settings.apk.url);
    const local = resolveApkFile();
    if (local) {
        res.setHeader('Content-Type', 'application/vnd.android.package-archive');
        res.setHeader('Content-Disposition', 'attachment; filename="servpanel.apk"');
        res.setHeader('Content-Length', local.stat.size);
        res.setHeader('Cache-Control', 'no-store');
        const stream = fs.createReadStream(local.path);
        stream.on('error', () => {
            if (!res.headersSent) res.status(500).json({ error: 'Не удалось отдать APK' });
            else res.end();
        });
        return stream.pipe(res);
    }
    res.status(404).json({ error: 'APK недоступен: укажите PANEL_APK_URL или добавьте файл в app/servpanel.apk.' });
});

// Загрузка APK из панели убрана: панель только отдаёт последнюю сборку.
app.post('/api/app/apk', checkAuth, (req, res) => {
    res.status(405).json({ error: 'Загрузка APK из панели отключена. Скачайте последнюю сборку из GitHub.' });
});

app.delete('/api/app/apk', checkAuth, (req, res) => {
    res.status(405).json({ error: 'Загрузка APK из панели отключена. Скачайте последнюю сборку из GitHub.' });
});

app.post('/api/app/metrics', checkAuth, requireAdmin, async (req, res) => {
    const current = readAppSettings();
    let next;
    try {
        next = normalizeMetricsSettings(req.body || {}, { strict: true, base: current.metrics });
    } catch (e) {
        return res.status(400).json({ error: e.message });
    }
    const busy = [PANEL_PORT, PANEL_TLS_PORT, PANEL_API_PORT].filter(Boolean);
    if (next.enabled && busy.includes(next.port)) {
        return res.status(409).json({
            error: `Порт ${next.port} уже занят панелью. Выберите другой порт для метрик.`
        });
    }
    let generatedToken = false;
    if (next.enabled && !next.token && !isLoopbackHost(next.host)) {
        next.token = newMetricsToken();
        generatedToken = true;
    }
    current.metrics = next;
    writeAppSettings(current);
    startMetricsServer(next);
    await waitForMetrics();
    auditLog(req, `Метрики: ${next.enabled ? 'включены' : 'выключены'} на ${next.host}:${next.port}` +
        (next.publicPort !== next.port ? ` (внешний ${next.publicPort})` : ''));
    const status = appStatusPayload(req);
    res.json({
        success: true,
        generatedToken,
        token: next.token,
        status
    });
});

app.post('/api/app/metrics/token', checkAuth, requireAdmin, async (req, res) => {
    const settings = readAppSettings();
    settings.metrics.token = newMetricsToken();
    writeAppSettings(settings);
    startMetricsServer(settings.metrics);
    await waitForMetrics();
    auditLog(req, 'Сгенерирован новый токен метрик');
    res.json({ success: true, token: settings.metrics.token, status: appStatusPayload(req) });
});

// ---------------------------------------------------------------------------
// Запуск
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Миграция внутреннего порта панели (3000 -> 2999).
// nginx остаётся входной точкой: меняется только proxy_pass на loopback,
// затем пишется .panel_port и панель перезапускается уже на новом порту.
// При неудачном nginx -t или перезапуске всё возвращается назад.
// ---------------------------------------------------------------------------
const INTERNAL_PORT_TARGET = 2999;

function readInternalPortNow() {
    try {
        const p = parseInt(fs.readFileSync(path.join(APP_DIR, '.panel_port'), 'utf8').trim(), 10);
        if (Number.isInteger(p) && p > 0 && p < 65536) return p;
    } catch (e) { /* файла нет */ }
    return parseInt(process.env.PANEL_PORT, 10) || 2999;
}

function internalPortPlan() {
    if (NO_SYSTEM()) return null;
    const current = readInternalPortNow();
    if (current === INTERNAL_PORT_TARGET) return null;
    const cfg = path.join(NGX_AVAILABLE, PANEL_SITE_NAME);
    if (!fs.existsSync(cfg)) return null;
    let text = '';
    try { text = fs.readFileSync(cfg, 'utf8'); } catch (e) { return null; }
    const needle = 'proxy_pass http://127.0.0.1:' + current;
    if (!text.includes(needle)) return null;
    // Если целевой порт уже занят чужим процессом — не рискуем.
    try {
        const busy = String(shTry('ss', ['-H', '-ltn', 'sport = :' + INTERNAL_PORT_TARGET], { timeout: 5000 }) || '').trim();
        if (busy) return null;
    } catch (e) { return null; }
    return { current, target: INTERNAL_PORT_TARGET, cfg, needle };
}

function applyInternalPortPlan(plan) {
    const backup = plan.cfg + '.port-migration-bak';
    try {
        fs.copyFileSync(plan.cfg, backup);
        const text = fs.readFileSync(plan.cfg, 'utf8').split(plan.needle)
            .join('proxy_pass http://127.0.0.1:' + plan.target);
        fs.writeFileSync(plan.cfg, text);
        const test = spawnSync(findCommand('nginx') || 'nginx', ['-t'], { encoding: 'utf8', timeout: 20000 });
        if (test.status !== 0) {
            try { fs.copyFileSync(backup, plan.cfg); } catch (e) { /* ignore */ }
            console.warn('Миграция внутреннего порта: nginx -t не прошёл, откат');
            return false;
        }
        fs.writeFileSync(path.join(APP_DIR, '.panel_port'), plan.target + '\n', { mode: 0o600 });
        const reload = spawnSync('systemctl', ['reload', 'nginx'], { encoding: 'utf8', timeout: 20000 });
        if (reload.status !== 0) console.warn('Миграция внутреннего порта: nginx reload не удался');
        console.log('Внутренний порт панели: ' + plan.current + ' -> ' + plan.target);
        try {
            fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Внутренний порт: ${plan.current} -> ${plan.target}\n`);
        } catch (e) { /* ignore */ }
        return true;
    } catch (e) {
        console.warn('Миграция внутреннего порта не выполнена: ' + (e && e.message || e));
        return false;
    }
}

function revertInternalPortPlan(plan) {
    try { fs.copyFileSync(plan.cfg + '.port-migration-bak', plan.cfg); } catch (e) { /* ignore */ }
    try { fs.writeFileSync(path.join(APP_DIR, '.panel_port'), plan.current + '\n', { mode: 0o600 }); } catch (e) { /* ignore */ }
    try { spawnSync('systemctl', ['reload', 'nginx'], { encoding: 'utf8', timeout: 20000 }); } catch (e) { /* ignore */ }
}

// Порт меняем при обычном старте, но не во время обновления: старые воркеры
// (до 3.3.129) ждут панель на прежнем порту 3000 и не знают про 2999.
// После завершения обновления переезд выполняется и панель перезапускается.
function updateInProgress() {
    if (fs.existsSync(path.join(DATA_DIR, '.update.lock'))) return true;
    const statusFile = path.join(DATA_DIR, '.update_status.json');
    try {
        const st = JSON.parse(fs.readFileSync(statusFile, 'utf8'));
        if (st && st.running) {
            const age = Date.now() - fs.statSync(statusFile).mtimeMs;
            // Воркер мог умереть, не сняв running: через 2 минуты не ждём.
            if (age < 2 * 60 * 1000) return true;
        }
    } catch (e) { /* статуса нет */ }
    return false;
}

(function scheduleInternalPortMigration() {
    const plan = internalPortPlan();
    if (!plan) return;
    // Первые 60 секунд не переезжаем: старые воркеры обновления (3.2.x)
    // ждут панель на прежнем порту 3000 всего 30 секунд и иначе откатят
    // успешное обновление. После этого переезд на 2999 выполняется штатно.
    let tries = 0;
    const timer = setInterval(() => {
        tries++;
        if (tries <= 12) return;
        if (updateInProgress()) {
            if (tries > 132) clearInterval(timer);
            return;
        }
        clearInterval(timer);
        const fresh = internalPortPlan();
        if (!fresh || !applyInternalPortPlan(fresh)) return;
        try {
            const pm2bin = process.env.PM2_BIN || (fs.existsSync('/usr/local/bin/pm2') ? '/usr/local/bin/pm2' : 'pm2');
            const r = spawnSync(pm2bin, ['restart', PM2_NAME], { encoding: 'utf8', timeout: 60000 });
            if (r.status !== 0) revertInternalPortPlan(fresh);
        } catch (e) {
            revertInternalPortPlan(fresh);
        }
    }, 5000);
})();

function readPortFile() {
    try {
        const p = parseInt(fs.readFileSync(path.join(APP_DIR, '.panel_port'), 'utf8').trim(), 10);
        return Number.isInteger(p) && p > 0 && p < 65536 ? p : null;
    } catch (e) { return null; }
}
function readPublicPortFile() {
    try {
        const p = parseInt(fs.readFileSync(path.join(APP_DIR, '.panel_public_port'), 'utf8').trim(), 10);
        return Number.isInteger(p) && p > 0 && p < 65536 ? p : null;
    } catch (e) { return null; }
}
// Внутренний порт, который слушает Node. Файл важнее переменной окружения:
// так обновление панели не сбрасывает кастомный порт.
const UPDATE_RUNNING = updateInProgress();
const ENV_PANEL_PORT = parseInt(process.env.PANEL_PORT, 10) || 0;
const ENV_PUBLIC_PORT = parseInt(process.env.PANEL_PUBLIC_PORT, 10) || 0;
const PANEL_PORT = readPortFile() || ENV_PANEL_PORT || 2999;

function panelNginxConf() {
    return path.join(NGX_AVAILABLE, PANEL_SITE_NAME);
}
function readNginxProxyPorts() {
    try {
        const text = fs.readFileSync(panelNginxConf(), 'utf8');
        return [...text.matchAll(/proxy_pass\s+http:\/\/127\.0\.0\.1:(\d+)/g)]
            .map(m => Number(m[1]))
            .filter(p => p > 0 && p < 65536);
    } catch (e) { return []; }
}
function alignNginxProxy(target) {
    const cfg = panelNginxConf();
    if (!fs.existsSync(cfg)) return true; // Nginx не используется
    let text;
    try { text = fs.readFileSync(cfg, 'utf8'); } catch (e) { return false; }
    let changed = false;
    for (const p of [2999, 3000]) {
        if (p === target) continue;
        const needle = 'proxy_pass http://127.0.0.1:' + p;
        if (text.includes(needle)) {
            text = text.split(needle).join('proxy_pass http://127.0.0.1:' + target);
            changed = true;
        }
    }
    if (!changed) return text.includes('proxy_pass http://127.0.0.1:' + target);
    const backup = cfg + '.port-align-bak';
    try {
        fs.copyFileSync(cfg, backup);
        fs.writeFileSync(cfg, text);
    } catch (e) { return false; }
    const test = spawnSync(findCommand('nginx') || 'nginx', ['-t'], { encoding: 'utf8', timeout: 20000 });
    if (test.status !== 0) {
        try { fs.copyFileSync(backup, cfg); } catch (e) { /* ignore */ }
        return false;
    }
    spawnSync('systemctl', ['reload', 'nginx'], { encoding: 'utf8', timeout: 20000 });
    try {
        fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Nginx: proxy_pass -> 127.0.0.1:${target}\n`);
    } catch (e) { /* ignore */ }
    return true;
}
// Прямой HTTPS без Nginx: PANEL_TLS_PORT + PANEL_TLS_CERT/PANEL_TLS_KEY.
// При включённом TLS обычный HTTP по умолчанию не поднимается (PANEL_HTTP=1 вернёт его).
const PANEL_TLS_PORT = parseInt(process.env.PANEL_TLS_PORT, 10) || 0;
const PANEL_TLS_HOST = process.env.PANEL_TLS_HOST || process.env.PANEL_HOST || '0.0.0.0';
const PANEL_TLS_CERT = process.env.PANEL_TLS_CERT || '';
const PANEL_TLS_KEY = process.env.PANEL_TLS_KEY || '';
const HTTP_ENABLED = process.env.PANEL_HTTP !== undefined
    ? process.env.PANEL_HTTP !== '0'
    : !PANEL_TLS_PORT;
// Порт, по которому панель доступна снаружи (для правил UFW установщика).
const PANEL_PUBLIC_PORT = readPublicPortFile() || parseInt(process.env.PANEL_PUBLIC_PORT, 10) || PANEL_TLS_PORT || PANEL_PORT;
const PANEL_HOST = process.env.PANEL_HOST || '0.0.0.0';
// Необязательный второй порт, который отвечает только на /api/*.
// Удобно, когда веб-интерфейс выключен (PANEL_WEB=0) или спрятан за VPN.
const PANEL_API_PORT = parseInt(process.env.PANEL_API_PORT, 10) || 0;
const PANEL_API_HOST = process.env.PANEL_API_HOST || '0.0.0.0';

app.use((err, req, res, next) => {
    if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Файл слишком большой' });
    console.error('Ошибка запроса:', err && err.message);
    if (res.headersSent) return next(err);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

if (require.main === module) {
    console.log(`Режим: DEMO=${(process.env.SERVEPANEL_DEMO || process.env.SERVPANEL_DEMO || '-')} TEST=${process.env.SERVPANEL_TEST || '-'} DEMO_MODE=${DEMO_MODE}`);
    try {
        fs.appendFileSync(UPDATE_LOG,
            `[${new Date().toISOString()}] Старт ${PANEL_VERSION}: порт=${PANEL_PORT}, хост=${PANEL_HOST}, ` +
            `env=${ENV_PANEL_PORT || '-'}, nginx=${readNginxProxyPorts().join(',') || '-'}, ` +
            `обновление=${updateInProgress() ? 'да' : 'нет'}, тест=${TEST_MODE ? 'да' : 'нет'}\n`);
    } catch (e) { /* журнал может быть недоступен */ }
    if (!WEB_ENABLED) console.warn('PANEL_WEB=0: веб-интерфейс выключен, доступен только /api/*.');
    if (DEMO_MODE) console.warn('DEMO MODE: используется локальный конфиг-макет, systemd и AmneziaWG не затрагиваются.');
    if (ADMIN_PASSWORD === 'admin123') {
        console.warn('ВНИМАНИЕ: используется пароль по умолчанию admin123. Смените его в интерфейсе!');
    }

    // Переезд репозитория на новый аккаунт: чиним уже установленную панель,
    // не дожидаясь редиректа GitHub.
    migrateLegacySettings();
    try {
        if (updater.normalizeRemote(APP_DIR)) {
            console.log('Git: origin переключён на https://github.com/AmShaegar-dev/servpanel.git');
        }
    } catch (e) {
        console.warn('Git: не удалось проверить origin —', e.message);
    }

    // TLS-сертификат: сначала PANEL_TLS_CERT/PANEL_TLS_KEY, затем сертификат
    // панели из вкладки «Домены и SSL» (/etc/letsencrypt/live/<домен>/).
    let tlsCreds = null;
    try { tlsCreds = loadTlsCredentials(); } catch (e) {
        console.error('Не удалось прочитать TLS-сертификат:', e.message);
    }
    const tlsServers = [];

    const listenLogged = (srv, port, host, label, scheme) => {
        srv.on('error', err => {
            console.error(`${label}: не удалось открыть ${host}:${port} — ${err.message}`);
            try {
                fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] ${label}: ошибка ${host}:${port} — ${err.message}\n`);
            } catch (e) { /* ignore */ }
        });
        srv.listen(port, host, () => {
            const addr = srv.address();
            const actual = addr && typeof addr === 'object' ? addr.port : port;
            console.log(`${label}: ${scheme}://${host}:${actual}`);
            try {
                fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] ${label} слушает ${scheme}://${host}:${actual}\n`);
            } catch (e) { /* ignore */ }
            if (label === 'Servpanel') setLocalApi({ host, port: actual });
        });
        return srv;
    };

    if (HTTP_ENABLED) {
        const http = require('http');
        listenLogged(http.createServer(app), PANEL_PORT, PANEL_HOST, 'Servpanel (FileManager 4.0)', 'http');
    } else {
        console.log('PANEL_HTTP=0 (или включён TLS): обычный HTTP-listener не запускается.');
    }

    // После переноса каскада 2 awg0 мог получить ключ другой стороны, а
    // server_public.key остаться от прежней установки — тогда все новые клиенты
    // молча не поднимают handshake. Сверяем в фоне после старта панели.
    if (!TEST_MODE && !DEMO_MODE) {
        setTimeout(() => {
            try { ensureServerPublicKey({ force: true }); } catch (e) { /* ignore */ }
        }, 8000);
    }

    // Старый воркер 3.2.x ждёт панель на 3000, даже если .panel_port уже 2999.
    // На время обновления поднимаем дополнительный listener на 127.0.0.1:3000.
    const legacyServers = [];
    if (!TEST_MODE && UPDATE_RUNNING) {
        const extraPorts = new Set([3000, ENV_PANEL_PORT]);
        for (const p of extraPorts) {
            if (!(p > 0 && p < 65536) || p === PANEL_PORT || p === PANEL_PUBLIC_PORT) continue;
            const srv = require('http').createServer(app);
            srv.on('error', err => {
                console.error(`Доп. порт ${p}: ${err.message}`);
                try { fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Доп. порт ${p}: ${err.message}\n`); } catch (e) { /* ignore */ }
            });
            srv.listen(p, '127.0.0.1', () => {
                console.log(`Servpanel (доп. порт воркера): http://127.0.0.1:${p}`);
                try { fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Доп. порт воркера слушает 127.0.0.1:${p}\n`); } catch (e) { /* ignore */ }
            });
            legacyServers.push(srv);
        }
    }
    if (legacyServers.length && PANEL_PORT === 2999) {
        const cleanup = setInterval(() => {
            if (updateInProgress()) return;
            clearInterval(cleanup);
            const ok = alignNginxProxy(2999);
            if (!ok) {
                const ports = readNginxProxyPorts();
                if (ports.includes(3000)) {
                    try { fs.writeFileSync(path.join(APP_DIR, '.panel_port'), '3000\n', { mode: 0o600 }); } catch (e) { /* ignore */ }
                }
                try { fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Nginx не переключился на 2999; оставляю 3000\n`); } catch (e) { /* ignore */ }
                return;
            }
            setTimeout(() => {
                for (const srv of legacyServers) { try { srv.close(); } catch (e) { /* ignore */ } }
                try { fs.appendFileSync(UPDATE_LOG, `[${new Date().toISOString()}] Доп. порт воркера закрыт\n`); } catch (e) { /* ignore */ }
            }, 5000).unref();
        }, 5000);
        if (cleanup.unref) cleanup.unref();
    }

    // Прямой HTTPS без Nginx и без внешнего прокси.
    if (PANEL_TLS_PORT) {
        if (!tlsCreds) {
            console.error('PANEL_TLS_PORT задан, но сертификат не найден. Укажите PANEL_TLS_CERT/PANEL_TLS_KEY ' +
                'или привяжите домен во вкладке «Домены и SSL».');
            process.exit(1);
        }
        const https = require('https');
        try {
            const tlsServer = https.createServer({ key: tlsCreds.key, cert: tlsCreds.cert }, app);
            listenLogged(tlsServer, PANEL_TLS_PORT, PANEL_TLS_HOST, 'Servpanel HTTPS', 'https');
            tlsServers.push(tlsServer);
        } catch (e) {
            console.error('Не удалось создать HTTPS-listener:', e.message);
            process.exit(1);
        }
    }

    // Второй listener: только API, без HTML и статики.
    // Если сертификат есть — он тоже HTTPS (приложение не должно ходить по HTTP).
    if (PANEL_API_PORT && PANEL_API_PORT !== PANEL_TLS_PORT) {
        const apiApp = express();
        apiApp.disable('x-powered-by');
        apiApp.set('trust proxy', 1);
        apiApp.use((req, res, next) => {
            if (isApiRequest(req)) return next();
            res.status(404).type('text/plain').send('Not found: API only');
        });
        apiApp.use(app);
        let apiServer;
        if (tlsCreds) {
            const https = require('https');
            apiServer = https.createServer({ key: tlsCreds.key, cert: tlsCreds.cert }, apiApp);
            listenLogged(apiServer, PANEL_API_PORT, PANEL_API_HOST, 'Servpanel API (только /api/*)', 'https');
            tlsServers.push(apiServer);
        } else {
            const http = require('http');
            apiServer = http.createServer(apiApp);
            listenLogged(apiServer, PANEL_API_PORT, PANEL_API_HOST, 'Servpanel API (только /api/*)', 'http');
            console.warn('API-порт работает без TLS: укажите PANEL_TLS_CERT/PANEL_TLS_KEY или привяжите домен.');
        }
    } else if (PANEL_API_PORT && PANEL_API_PORT === PANEL_TLS_PORT) {
        console.log(`API-порт ${PANEL_API_PORT} совпадает с HTTPS-портом — отдельный listener не нужен.`);
    }

    // Если панель перезагрузилась посреди сборки каскада (например, после
    // перезагрузки RU при установке AWG), продолжаем её автоматически.
    setTimeout(() => {
        try { resumeCascadeJob(); } catch (e) { console.warn('Каскад: не удалось продолжить сборку —', e.message); }
        try { resumeC2Clean(); } catch (e) { console.warn('Каскад 2: не удалось продолжить установку —', e.message); }
    }, 8000);

    // Автозапуск каскада 2: после перезагрузки правила DNAT/ipset/ip rule
    // не сохраняются сами, поэтому systemd-юнит создаётся и включается здесь.
    setTimeout(() => {
        try {
            const r = ensureCascade2Persistence();
            if (r && r.cascade) {
                console.log('Каскад 2: автозапуск ' + (r.unit || '—') +
                    ' (' + (r.unitEnabled ? 'enabled' : 'not-enabled') + ')');
            }
        } catch (e) {
            console.warn('Каскад 2: не удалось включить автозапуск —', e.message);
        }
    }, 12000);

    // Перечитать сертификат без простоя: kill -HUP <pid> или pm2 reload.
    // Обновляем и HTTPS-панель, и API-порт, и HTTPS-метрики.
    process.on('SIGHUP', () => {
        try {
            const fresh = loadTlsCredentials();
            if (!fresh) throw new Error('сертификат не найден');
            for (const srv of tlsServers) srv.setSecureContext({ key: fresh.key, cert: fresh.cert });
            if (metricsServer && metricsRuntime.tls) {
                metricsServer.setSecureContext({ key: fresh.key, cert: fresh.cert });
            }
            console.log('TLS-сертификат перечитан (панель, API и метрики)');
        } catch (e) {
            console.error('Не удалось перечитать TLS-сертификат:', e.message);
        }
    });

    // Отдельный порт метрик. Запускается только если включён в настройках.
    const startupSettings = readAppSettings();
    if (startupSettings.metrics.enabled) {
        startMetricsServer(startupSettings.metrics);
    } else {
        console.log('Метрики: отдельный порт выключен (включается во вкладке «Приложение»).');
    }

    // Telegram-бот управления прокси. Работает внутри панели, поэтому
    // отдельная служба не нужна; при выключенном конфиге просто не стартует.
    proxyBot.start().catch((e) => {
        console.warn('Прокси-бот: не удалось запустить —', e.message);
    });
}

module.exports = app;
// Экспорт внутренних функций для тестов (не влияет на работу панели)
module.exports._internals = {
    vpnEncode, vpnDecode, buildVpnUriFromConf, parseIni, validateObf, applyObfToConf,
    readObfFromConf, extractObfFromAny, parseObfInput, auditObf, detectObfVersion,
    splitObfBatch, OBF_ALL_KEYS, OBF_SHARED_KEYS, generateObfProfile,
    totpAt, verifyTotp, base32Encode, base32Decode,
    newTotpSecret, otpauthUri, hashCode, makeUser, verifyUserPassword, safeEqual,
    FileSessionStore, cascadeHealth, backupConfig, normalizeAgUrl, parseIpList, validGeoUrl,
    normalizeDomain, normalizeEmail, buildSiteConfig, parseCertificate, parseServerNames,
    certPathsFor, listCertificates, existingListenPorts, existingSslPort,
    isApiRequest, isBindHost, isHttpUrl, normalizeMetricsSettings, readAppSettings,
    installEnv, proxyUserPatch, proxyUsername,
    writeAppSettings, metricsSnapshot, prometheusMetrics, startMetricsServer, stopMetricsServer,
    metricsRuntimeInfo, apkInfo, resolveApkFile, APP_SETTINGS_FILE, APP_APK_DIR,
    readPanelSettings, writePanelSettings, historyFormatLabel, isValidTimeZone, PANEL_SETTINGS_FILE,
    readClientIsolation, writeClientIsolation, clientIsolationMode, clientIsolationPeers, CLIENT_ISOLATION_FILE,
    attachClientSpeeds,
    normalizeCascadeConf, firstIpv4, firstTunnelIp, buildRoutingScript, cascadeRole, localTunnelIps, isPublicAddress,
    cascadeEndpointPlan, cascadeRoleFrom, cascadeHealth,
    cascadeBalanceScript, cascadeBalanceAssignments, mtuRecommend, mssRulesOf, clientMtuAdvice
};




