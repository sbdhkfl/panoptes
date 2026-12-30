import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';

/**
 * Optional browser-assisted account checks.
 *
 * A few large platforms (notably Facebook) hide email-account lookup behind a
 * browser proof-of-work challenge and only answer for a real browser session.
 * When Chrome/Edge/Chromium is installed we drive a throw-away headless profile
 * through the DevTools protocol to run the platform's own public "Find your
 * account" recovery form. No mail is sent and no login is attempted.
 *
 * Zero dependencies: a tiny RFC-6455 WebSocket client lets this work on Node 18+.
 */

const CDP_CHROME_ARGS = [
  '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
  '--disable-background-networking', '--disable-sync', '--mute-audio', '--hide-scrollbars', '--window-size=1280,900',
];

export function findBrowser() {
  const fromEnv = process.env.PANOPTES_CHROME || process.env.CHROME_PATH;
  const candidates = [];
  if (fromEnv) candidates.push(fromEnv);
  if (process.platform === 'win32') {
    const pf = process.env['ProgramFiles'] || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const local = process.env['LOCALAPPDATA'] || '';
    candidates.push(
      `${pf}\\Google\\Chrome\\Application\\chrome.exe`,
      `${pf86}\\Google\\Chrome\\Application\\chrome.exe`,
      local ? `${local}\\Google\\Chrome\\Application\\chrome.exe` : null,
      `${pf86}\\Microsoft\\Edge\\Application\\msedge.exe`,
      `${pf}\\Microsoft\\Edge\\Application\\msedge.exe`,
      `${pf}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe`,
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    );
  } else {
    candidates.push(
      '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
      '/snap/bin/chromium', '/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable',
    );
  }
  return candidates.find((p) => p && existsSync(p)) || null;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------- tiny RFC-6455 WebSocket client ------------------------- */

class MiniWS {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.frags = [];
    this.listeners = new Map();
    this.closed = false;
    socket.on('data', (d) => this._onData(d));
    socket.on('close', () => { this.closed = true; this._emit('close', {}); });
    socket.on('error', () => {});
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  _emit(method, params) {
    for (const fn of this.listeners.get(method) || []) { try { fn(params); } catch { /* listener errors are non-fatal */ } }
  }

  _onData(d) {
    this.buf = Buffer.concat([this.buf, d]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (this.buf.length < 10) return; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
      let mask = null;
      if (masked) { if (this.buf.length < off + 4) return; mask = this.buf.subarray(off, off + 4); off += 4; }
      if (this.buf.length < off + len) return;
      let payload = this.buf.subarray(off, off + len);
      this.buf = this.buf.subarray(off + len);
      if (masked) {
        const un = Buffer.alloc(len);
        for (let i = 0; i < len; i++) un[i] = payload[i] ^ mask[i % 4];
        payload = un;
      }
      if (op === 0x9) { this._sendFrame(0xA, payload); continue; }
      if (op === 0xA) continue;
      if (op === 0x8) { this.close(); return; }
      if (op === 0x1 || op === 0x2 || op === 0x0) {
        this.frags.push(payload);
        if (fin) {
          const text = Buffer.concat(this.frags).toString('utf8');
          this.frags = [];
          let msg = null;
          try { msg = JSON.parse(text); } catch { continue; }
          this._emit(msg.method || 'message', msg);
        }
      }
    }
  }

  _sendFrame(op, data) {
    if (this.closed) return;
    const len = data.length;
    const mask = crypto.randomBytes(4);
    let header;
    if (len < 126) { header = Buffer.alloc(2); header[1] = 0x80 | len; }
    else if (len < 65536) { header = Buffer.alloc(4); header[1] = 0x80 | 126; header.writeUInt16BE(len, 2); }
    else { header = Buffer.alloc(10); header[1] = 0x80 | 127; header.writeBigUInt64BE(BigInt(len), 2); }
    header[0] = 0x80 | op;
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i++) masked[i] = data[i] ^ mask[i % 4];
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  sendText(text) { this._sendFrame(0x1, Buffer.from(text, 'utf8')); }

  close() {
    if (this.closed) return;
    try { this._sendFrame(0x8, Buffer.alloc(0)); this.socket.end(); } catch { /* ignore */ }
    this.closed = true;
  }
}

function openWs(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const key = crypto.randomBytes(16).toString('base64');
    const req = http.request({
      host: u.hostname, port: Number(u.port), path: u.pathname + u.search,
      headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13' },
    });
    req.on('upgrade', (res, socket) => {
      const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
      if (res.headers['sec-websocket-accept'] !== accept) { socket.destroy(); reject(new Error('WebSocket handshake failed')); return; }
      resolve(new MiniWS(socket));
    });
    req.on('response', (res) => { reject(new Error(`WebSocket upgrade refused (HTTP ${res.statusCode})`)); req.destroy(); });
    req.on('error', reject);
    req.end();
  });
}

/* ------------------------------------ CDP ------------------------------------ */

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.seq = 0;
    this.pending = new Map();
    this.listeners = new Map();
    ws.on('message', (msg) => {
      if (msg.id && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else p.resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.listeners.get(msg.method) || []) { try { fn(msg.params); } catch { /* ignore */ } }
      }
    });
    ws.on('close', () => {
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error('browser connection closed')); }
      this.pending.clear();
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const id = ++this.seq;
      const timer = setTimeout(() => {
        if (this.pending.has(id)) { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try { this.ws.sendText(JSON.stringify({ id, method, params })); } catch (e) { this.pending.delete(id); clearTimeout(timer); reject(e); }
    });
  }
}

async function launchBrowser() {
  const exe = findBrowser();
  if (!exe) return null;
  const port = await freePort();
  const dir = mkdtempSync(join(tmpdir(), 'panoptes-assist-'));
  const args = [...CDP_CHROME_ARGS, `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, 'about:blank'];
  if (process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() === 0) args.unshift('--no-sandbox');
  const proc = spawn(exe, args, { stdio: 'ignore', windowsHide: true });
  let exited = false;
  proc.once('exit', () => { exited = true; });
  proc.once('error', () => { exited = true; });
  const cleanup = () => {
    try { proc.kill(); } catch { /* ignore */ }
    try { rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 }); } catch { /* ignore */ }
  };
  const deadline = Date.now() + 12000;
  let ready = false;
  while (Date.now() < deadline && !exited) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(1500) });
      if (r.ok) { ready = true; break; }
    } catch { /* not up yet */ }
    await sleep(250);
  }
  if (!ready) { cleanup(); return null; }
  return { proc, port, cleanup };
}

async function newPageTarget(port) {
  let r = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' });
  if (!r.ok) r = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`);
  if (!r.ok) throw new Error(`could not open a browser tab (HTTP ${r.status})`);
  const info = await r.json();
  if (!info.webSocketDebuggerUrl) throw new Error('browser tab has no DevTools WebSocket URL');
  const ws = await openWs(info.webSocketDebuggerUrl);
  return { id: info.id, ws, cdp: new CDP(ws) };
}

async function evalValue(cdp, expression) {
  const res = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (res?.exceptionDetails) throw new Error(res.exceptionDetails.text || 'page evaluation failed');
  return res?.result?.value;
}

/* ------------------------------ Facebook recovery ------------------------------ */

/**
 * Passive Facebook account lookup by running the logged-out "Find your account"
 * recovery form in a headless browser. Facebook answers with either account
 * chooser ("Get code via email") or "No account found.".
 */
export async function facebookBrowserCheck(email, opts = {}) {
  if (process.env.PANOPTES_NO_BROWSER === '1' || process.env.PANOPTES_NO_BROWSER === 'true') {
    return { status: 'unknown', detail: 'Facebook needs a browser session for its recovery lookup, and browser assist is disabled (PANOPTES_NO_BROWSER)' };
  }
  if (!findBrowser()) {
    return { status: 'unknown', detail: 'Facebook hides account lookup behind a browser proof-of-work challenge — no Chrome/Edge/Chromium found for the browser-assisted check (set PANOPTES_CHROME to a browser path)' };
  }
  let browser = null;
  let page = null;
  try {
    browser = await launchBrowser();
    if (!browser) return { status: 'unknown', detail: 'Chrome/Edge could not be started for the browser-assisted Facebook check' };
    page = await newPageTarget(browser.port);
    const cdp = page.cdp;
    const gqlAccounts = [];
    let gqlAnswered = false;
    let loaded = false;
    cdp.on('Page.loadEventFired', () => { loaded = true; });
    cdp.on('Network.responseReceived', (p) => {
      const url = p?.response?.url || '';
      if (!url.includes('/api/graphql/')) return;
      cdp.send('Network.getResponseBody', { requestId: p.requestId }).then((body) => {
        try {
          const text = body.base64Encoded ? Buffer.from(body.body, 'base64').toString('utf8') : body.body;
          const j = JSON.parse(text);
          const search = j?.data?.caa_ar_fb_account_search;
          if (search && Array.isArray(search.accounts)) {
            gqlAnswered = true;
            for (const a of search.accounts) if (a && !gqlAccounts.includes(a)) gqlAccounts.push(a);
          }
        } catch { /* not the account-search response */ }
      }).catch(() => {});
    });
    await cdp.send('Page.enable');
    await cdp.send('Network.enable');
    await cdp.send('Runtime.enable');
    // Present a normal desktop-Chrome fingerprint: Facebook serves a stripped page to the literal HeadlessChrome UA.
    try {
      await cdp.send('Emulation.setUserAgentOverride', { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', acceptLanguage: 'en-US,en;q=0.9', platform: 'Win32' });
      await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1366, height: 900, deviceScaleFactor: 1, mobile: false });
    } catch { /* optional */ }
    await cdp.send('Page.navigate', { url: 'https://www.facebook.com/login/identify/?ctx=recover&ars=facebook_login&from_login_screen=0' });
    const hardDeadline = Date.now() + Math.max(15000, opts.timeout || 0, 18000);
    // Wait for the email input to become usable.
    let hasInput = false;
    const navStart = Date.now();
    while (Date.now() < hardDeadline) {
      if (loaded || Date.now() - navStart > 2500) {
        try {
          hasInput = await evalValue(cdp, `(() => { const i = [...document.querySelectorAll('input')].find(x => ['text','email','tel'].includes(x.type) || /email|mobile/i.test(x.name || '') || /email|mobile/i.test(x.placeholder || '')); return !!i; })()`);
        } catch { hasInput = false; }
        if (hasInput) break;
      }
      await sleep(400);
    }
    if (!hasInput) return { status: 'unknown', detail: 'Facebook recovery page did not present an email field (layout changed or network blocked)' };
    const fillExpr = `(() => {
      const i = [...document.querySelectorAll('input')].find(x => ['text','email','tel'].includes(x.type) || /email|mobile/i.test(x.name || '') || /email|mobile/i.test(x.placeholder || ''));
      if (!i) return false;
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      i.focus(); setter.call(i, ${JSON.stringify(String(email).trim().toLowerCase())});
      i.dispatchEvent(new Event('input', { bubbles: true })); i.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`;
    if (!(await evalValue(cdp, fillExpr))) return { status: 'unknown', detail: 'Facebook recovery form could not be filled' };
    await sleep(500);
    await evalValue(cdp, `(() => { const b = [...document.querySelectorAll('button,[role=button]')].find(x => /^continue$/i.test((x.innerText || '').trim()) || /continue/i.test(x.innerText || '')); if (b) { b.click(); return true; } const f = document.querySelector('form'); if (f) { f.submit(); return true; } return false; })()`);
    // Wait for the verdict.
    let verdict = null;
    while (Date.now() < hardDeadline) {
      await sleep(500);
      let state = null;
      try {
        state = await evalValue(cdp, `({ url: location.href, text: document.body ? document.body.innerText.replace(/\\s+/g, ' ').slice(0, 1500) : '' })`);
      } catch { continue; }
      const url = state?.url || '';
      const text = state?.text || '';
      if (url.includes('/recover/initiate/') || /Get code via email|Choose a way to log in/i.test(text)) {
        verdict = { status: 'registered', source: 'page' };
        break;
      }
      if (/No account found/i.test(text)) {
        verdict = { status: 'not-registered', source: 'page' };
        break;
      }
      if (gqlAnswered) {
        verdict = gqlAccounts.length ? { status: 'registered', source: 'graphql' } : { status: 'not-registered', source: 'graphql' };
        break;
      }
    }
    if (!verdict && gqlAnswered) verdict = gqlAccounts.length ? { status: 'registered', source: 'graphql' } : { status: 'not-registered', source: 'graphql' };
    if (!verdict) return { status: 'unknown', detail: 'Facebook recovery flow gave no verdict within the time limit (challenge or network stall)' };
    if (verdict.status === 'registered') {
      const name = gqlAccounts.find((a) => a && (a.name || a.text))?.name || null;
      return { status: 'registered', confidence: 0.88, detail: `Facebook recovery lookup found an account for this email${name ? ` (${name})` : ''}` };
    }
    return { status: 'not-registered', confidence: 0.85, detail: 'Facebook recovery lookup reports “No account found” for this email' };
  } catch (e) {
    return { status: 'unknown', detail: `Facebook browser-assisted check failed: ${e?.message || String(e)}` };
  } finally {
    try { page?.ws?.close(); } catch { /* ignore */ }
    try { browser?.cleanup(); } catch { /* ignore */ }
  }
}
