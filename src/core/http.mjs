import { sha256 } from './util.mjs';

/**
 * Polite HTTP layer: timeouts, one retry on transient failures, per-host spacing,
 * optional in-memory + on-disk response cache and evidence hashing of every body.
 */

export const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
export const TOOL_UA = `panoptes-osint/1.0 (+https://github.com/sbdhkfl/panoptes)`;

export const httpState = {
  timeout: 15000,
  retries: 1,
  fresh: false,
  offline: false,
  cacheTtl: 10 * 60 * 1000,
  maxBody: 3 * 1024 * 1024,
  requestTimeoutMs: 15000,
  stats: { requests: 0, cacheHits: 0, errors: 0, bytes: 0 },
};

export function configureHttp(opts = {}) {
  for (const k of ['timeout', 'retries', 'fresh', 'offline', 'cacheTtl', 'maxBody']) {
    if (opts[k] !== undefined) httpState[k] = opts[k];
  }
  if (opts.timeout !== undefined) httpState.requestTimeoutMs = opts.timeout;
}

const mem = new Map();
const lastHit = new Map();

function cacheKey(url, headers) {
  const h = Object.keys(headers || {}).sort().map((k) => `${k}:${headers[k]}`).join('|');
  return `${url}::${h}`;
}

export function clearHttpCache() { mem.clear(); }

function parseRetryAfter(v) {
  if (!v) return null;
  const n = Number(v);
  if (Number.isFinite(n)) return Math.min(4000, n * 1000);
  const t = Date.parse(v);
  return Number.isFinite(t) ? Math.min(4000, Math.max(0, t - Date.now())) : null;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function httpGet(url, opts = {}) {
  const {
    headers = {}, accept = '*/*', timeout = httpState.timeout, retries = httpState.retries,
    redirect = 'follow', cacheTtl = httpState.cacheTtl, noCache = false, maxBody = httpState.maxBody,
    userAgent = null, method = 'GET', body = null, contentType = null,
  } = opts;
  let finalUrl = url;
  try { finalUrl = new URL(url).href; } catch { return { ok: false, status: 0, url, error: 'invalid URL', headers: {}, body: '' }; }
  const reqHeaders = { 'user-agent': userAgent || BROWSER_UA, accept, ...headers };
  if (contentType) reqHeaders['content-type'] = contentType;
  const key = cacheKey(finalUrl + (method !== 'GET' ? `#${method}` : ''), reqHeaders);
  const now = Date.now();
  const cached = mem.get(key);
  if (!noCache && !httpState.fresh && method === 'GET' && cached && cached.expires > now) {
    httpState.stats.cacheHits++;
    return { ...cached.value, fromCache: true };
  }
  if (httpState.offline) {
    return { ok: false, status: 0, url: finalUrl, headers: {}, body: '', error: 'offline mode (cached response unavailable)', bytes: 0, ms: 0 };
  }
  // per-host politeness: ≥120 ms between requests to the same host
  let host = '';
  try { host = new URL(finalUrl).host; } catch { /* ignore */ }
  if (host) {
    const prev = lastHit.get(host) || 0;
    const wait = 120 - (now - prev);
    if (wait > 0) await sleep(wait);
    lastHit.set(host, Date.now());
  }

  let lastErr = null;
  const attempts = Math.max(0, retries) + 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const started = Date.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout);
    httpState.stats.requests++;
    try {
      const res = await fetch(finalUrl, { method, headers: reqHeaders, redirect, signal: ctrl.signal, body });
      const ms = Date.now() - started;
      const buf = Buffer.from(await res.arrayBuffer());
      clearTimeout(timer);
      const clipped = buf.length > maxBody ? buf.subarray(0, maxBody) : buf;
      const text = clipped.toString('utf8');
      const h = {};
      res.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
      const value = {
        ok: res.status >= 200 && res.status < 300,
        status: res.status, statusText: res.statusText, headers: h, url: res.url || finalUrl,
        body: text, bytes: buf.length, truncated: buf.length > maxBody, ms,
        sha256: sha256(buf), fromCache: false,
      };
      httpState.stats.bytes += buf.length;
      const out = method === 'GET' ? value : { ...value, body: text };
      if (method === 'GET' && (cacheTtl > 0 || httpState.fresh === false) && res.status < 500 && cacheTtl > 0 && !httpState.fresh) {
        mem.set(key, { value, expires: Date.now() + cacheTtl });
        if (mem.size > 600) { const first = mem.keys().next().value; mem.delete(first); }
      }
      if ([429, 502, 503, 504].includes(res.status) && attempt < attempts - 1) {
        await sleep(parseRetryAfter(h['retry-after']) ?? 600);
        continue;
      }
      return out;
    } catch (e) {
      clearTimeout(timer);
      lastErr = e;
      httpState.stats.errors++;
      const isAbort = e?.name === 'AbortError' || e?.name === 'TimeoutError';
      if (attempt < attempts - 1) { await sleep(350); continue; }
      return { ok: false, status: 0, url: finalUrl, headers: {}, body: '', bytes: 0, ms: Date.now() - started, error: isAbort ? `timeout after ${timeout} ms` : (e?.cause?.code || e?.message || String(e)) };
    }
  }
  return { ok: false, status: 0, url: finalUrl, headers: {}, body: '', bytes: 0, ms: 0, error: lastErr?.message || 'request failed' };
}

/** Binary GET (returns Buffer, no UTF-8 corruption) — used for favicons and file downloads. */
export async function httpGetBuffer(url, opts = {}) {
  const { timeout = httpState.timeout, accept = '*/*', maxBody = 1024 * 1024, headers = {}, userAgent = BROWSER_UA, redirect = 'follow' } = opts;
  if (httpState.offline) return { ok: false, status: 0, url, headers: {}, buffer: Buffer.alloc(0), error: 'offline mode' };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.min(timeout, 15000));
  httpState.stats.requests++;
  try {
    const res = await fetch(url, { headers: { 'user-agent': userAgent, accept, ...headers }, redirect, signal: ctrl.signal });
    const buf = Buffer.from(await res.arrayBuffer());
    clearTimeout(timer);
    const h = {};
    res.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
    const clipped = buf.length > maxBody ? buf.subarray(0, maxBody) : buf;
    httpState.stats.bytes += buf.length;
    return { ok: res.status >= 200 && res.status < 300, status: res.status, url: res.url || url, headers: h, buffer: clipped, bytes: buf.length, sha256: sha256(buf) };
  } catch (e) {
    clearTimeout(timer);
    httpState.stats.errors++;
    return { ok: false, status: 0, url, headers: {}, buffer: Buffer.alloc(0), error: e?.name === 'AbortError' ? `timeout after ${timeout} ms` : (e?.cause?.code || e?.message || String(e)) };
  }
}

export async function httpJson(url, opts = {}) {
  const r = await httpGet(url, { accept: 'application/json', ...opts });
  let json = null, parseError = null;
  if (r.body) { try { json = JSON.parse(r.body); } catch (e) { parseError = e.message; } }
  return { ...r, json, parseError };
}

export async function httpPostJson(url, payload, opts = {}) {
  return httpJson(url, { method: 'POST', body: JSON.stringify(payload), contentType: 'application/json', accept: 'application/json', cacheTtl: 0, ...opts });
}

/** Tiny HTTP server helper used by the UI server and tests. */
export async function readBody(req, limit = 512 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error('request body too large');
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}
