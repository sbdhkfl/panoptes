/**
 * Shared toolkit for email account-existence checkers.
 *
 * Each checker is a passive request to a service's public sign-up / login / recovery
 * validator. Nothing sends mail, guesses passwords or creates accounts. Results use
 * four explicit statuses: registered · not-registered · unknown · error.
 */

export const UA = {
  chrome: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  safari: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15',
  iphone: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
  firefox: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0',
  android: 'Dalvik/2.1.0 (Linux; U; Android 13; Pixel 6 Build/TP1A.220624.021)',
  androidChrome: 'Mozilla/5.0 (Linux; Android 13; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  okhttp: 'okhttp/4.12.0',
  okhttp11: 'okhttp/4.11.0',
  okhttp10: 'okhttp/4.10.0',
};

export const registered = (detail, extra = {}) => ({ status: 'registered', detail, ...extra });
export const notRegistered = (detail, extra = {}) => ({ status: 'not-registered', detail, ...extra });
export const unknown = (detail, extra = {}) => ({ status: 'unknown', detail, ...extra });

/** Map network failures and bot walls to error/unknown; returns null when the response is usable. */
export function blocked(r, label) {
  if (!r || r.status === 0) return unknown(`${label} could not be reached (${r?.error || 'network error'})`);
  if (r.status === 401 || r.status === 403 || r.status === 412 || r.status === 429 || r.status === 451 || r.status === 503) {
    return unknown(`${label} refused the check from this connection (HTTP ${r.status}) — retry from a residential IP`);
  }
  if (r.status >= 500) return unknown(`${label} returned HTTP ${r.status}`);
  return null;
}

export const rand = (n = 12) => {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < n; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
};

export const uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  return (c === 'x' ? r : (r & 3) | 8).toString(16);
});

/** Tiny cookie-aware HTTP session used by every checker. */
export class Session {
  constructor({ timeout = 12000, ua = UA.chrome, fetchImpl = null } = {}) {
    this.timeout = timeout;
    this.ua = ua;
    this.fetchImpl = fetchImpl || null;
    this.cookies = new Map();
  }

  cookie(name) { return this.cookies.get(name) || ''; }
  setCookie(name, value) { this.cookies.set(name, value); }
  cookieHeader() { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '); }

  _storeCookies(res) {
    let list = [];
    try { if (typeof res.headers.getSetCookie === 'function') list = res.headers.getSetCookie(); } catch { /* ignore */ }
    if (!list.length) {
      const raw = res.headers.get('set-cookie');
      if (raw) list = raw.split(/,(?=[^;,=\s]+=)/);
    }
    for (const sc of list) {
      const first = String(sc).split(';')[0];
      const i = first.indexOf('=');
      if (i > 0) this.cookies.set(first.slice(0, i).trim(), first.slice(i + 1).trim());
    }
  }

  async request(url, opts = {}) {
    const { method = 'GET', headers = {}, form, json, body, ua, timeout, redirect = 'follow', accept } = opts;
    const h = { 'user-agent': ua || this.ua, 'accept-language': 'en-US,en;q=0.9' };
    if (accept) h.accept = accept;
    let payload = body;
    if (form !== undefined) {
      h['content-type'] = 'application/x-www-form-urlencoded';
      payload = typeof form === 'string' ? form : new URLSearchParams(form).toString();
    }
    if (json !== undefined) {
      h['content-type'] = 'application/json';
      payload = JSON.stringify(json);
    }
    if (this.cookies.size) h.cookie = this.cookieHeader();
    Object.assign(h, headers);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout || this.timeout);
    try {
      const fn = this.fetchImpl || fetch;
      const res = await fn(url, { method, headers: h, body: payload, redirect, signal: ctrl.signal });
      this._storeCookies(res);
      const text = await res.text();
      const rh = {};
      res.headers.forEach((v, k) => { rh[k.toLowerCase()] = v; });
      let parsed = null;
      const ct = rh['content-type'] || '';
      if (text && (ct.includes('json') || /^[\s]*[{[]/.test(text))) {
        try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      }
      return { ok: res.status >= 200 && res.status < 300, status: res.status, headers: rh, body: text, json: parsed, url };
    } catch (e) {
      return { ok: false, status: 0, headers: {}, body: '', json: null, url, error: e?.name === 'AbortError' ? `timeout after ${timeout || this.timeout} ms` : (e?.cause?.code || e?.message || String(e)) };
    } finally {
      clearTimeout(timer);
    }
  }

  get(url, opts = {}) { return this.request(url, { ...opts, method: 'GET' }); }
  postForm(url, form, opts = {}) { return this.request(url, { ...opts, method: opts.method || 'POST', form }); }
  postJson(url, json, opts = {}) { return this.request(url, { ...opts, method: opts.method || 'POST', json }); }
  putJson(url, json, opts = {}) { return this.request(url, { ...opts, method: 'PUT', json }); }
}

/** Run a checker, converting thrown errors into `error` results. */
export async function runSite(def, email, opts = {}) {
  const s = new Session({ timeout: opts.timeout || 12000, fetchImpl: opts.fetchImpl || null });
  try {
    const out = await def.check(String(email).trim().toLowerCase(), s, opts);
    if (!out || !out.status) return { status: 'unknown', detail: 'checker returned no verdict' };
    return out;
  } catch (e) {
    const msg = e?.message || String(e);
    if (/timeout|UND_ERR|ECONN|ENOTFOUND|EAI_AGAIN|socket|fetch failed|aborted|terminated/i.test(msg)) {
      return { status: 'unknown', detail: `${def.service} connection failed (${msg})` };
    }
    return { status: 'error', detail: `${def.service}: ${msg}` };
  }
}
