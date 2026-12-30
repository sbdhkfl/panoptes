import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const VERSION = '1.0.0';

/* ----------------------------- hashing ----------------------------- */

export const sha256 = (data) => createHash('sha256').update(data).digest('hex');
export const md5 = (data) => createHash('md5').update(data).digest('hex');
export const sha1 = (data) => createHash('sha1').update(data).digest('hex');

/* ----------------------------- terminal colour ----------------------------- */

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const wrap = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));
export const C = {
  bold: wrap('1'), dim: wrap('2'), red: wrap('31'), green: wrap('32'), yellow: wrap('33'),
  blue: wrap('34'), magenta: wrap('35'), cyan: wrap('36'), white: wrap('37'), gray: wrap('90'),
  cyanBold: wrap('1;36'), greenBold: wrap('1;32'), yellowBold: wrap('1;33'), redBold: wrap('1;31'), magentaBold: wrap('1;35'),
};

/* ----------------------------- args ----------------------------- */

/**
 * Tiny argv parser: positional args + --flag[=value] / --flag value / --no-flag.
 * Boolean flags listed in `booleans`.
 */
export function parseArgs(argv, booleans = []) {
  const out = { _: [], flags: {} };
  const bool = new Set(booleans);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { out._.push(...argv.slice(i + 1)); break; }
    if (a.startsWith('--')) {
      let key = a.slice(2), val;
      const eq = key.indexOf('=');
      if (eq >= 0) { val = key.slice(eq + 1); key = key.slice(0, eq); }
      if (key.startsWith('no-') && val === undefined && bool.has(key.slice(3))) { out.flags[key.slice(3)] = false; continue; }
      if (val !== undefined) out.flags[key] = val;
      else if (bool.has(key)) out.flags[key] = true;
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) { out.flags[key] = argv[++i]; }
      else out.flags[key] = true;
      continue;
    }
    if (a.startsWith('-') && a.length === 2 && a !== '-') {
      const key = a.slice(1);
      if (bool.has(key)) out.flags[key] = true;
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('-')) out.flags[key] = argv[++i];
      else out.flags[key] = true;
      continue;
    }
    out._.push(a);
  }
  return out;
}

export function flagStr(flags, ...names) {
  for (const n of names) {
    if (flags[n] !== undefined && flags[n] !== true && flags[n] !== false) return String(flags[n]);
  }
  return undefined;
}

/* ----------------------------- misc ----------------------------- */

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

export function slug(s) {
  return String(s || 'case').toLowerCase().replace(/^https?:\/\//, '').replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'case';
}

export function truncate(s, n = 120) {
  s = String(s ?? '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

/** Strip HTML tags + decode the handful of entities that matter for metadata display. */
export function stripHtml(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d))
    .replace(/\s+/g, ' ').trim();
}

export function unique(arr) { return [...new Set(arr)]; }

/** Run fn over items with at most `limit` in flight; preserves order of results. */
export async function pLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      try { out[i] = await fn(items[i], i); } catch (e) { out[i] = { error: e?.message || String(e) }; }
    }
  });
  await Promise.all(workers);
  return out;
}

/* ----------------------------- dates ----------------------------- */

export function isoNow() { return new Date().toISOString(); }

export function fmtDate(d) {
  if (!d) return '—';
  const dt = d instanceof Date ? d : new Date(d);
  if (Number.isNaN(dt.getTime())) return String(d);
  return dt.toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

export function fmtAge(iso) {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return '';
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function fmtBytes(n) {
  if (n == null) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function fmtDuration(sec) {
  if (!Number.isFinite(sec)) return '—';
  if (sec < 1) return `${(sec * 1000).toFixed(0)} ms`;
  if (sec < 120) return `${sec.toFixed(1)} s`;
  return `${(sec / 60).toFixed(1)} min`;
}

/* ----------------------------- tables ----------------------------- */

export function visibleWidth(s) {
  // crude ANSI-aware width (CJK/emoji count as 2 where likely)
  const plain = String(s).replace(/\x1b\[[0-9;]*m/g, '');
  let w = 0;
  for (const ch of plain) w += /[\u1100-\u115F\u2E80-\uA4CF\uAC00-\uD7A3\uF900-\uFAFF\uFE30-\uFE6F\uFF00-\uFF60\uFFE0-\uFFE6]|[\u{1F300}-\u{1FAFF}]/u.test(ch) ? 2 : 1;
  return w;
}

export function padEnd(s, n) {
  s = String(s);
  return s + ' '.repeat(Math.max(0, n - visibleWidth(s)));
}

export function table(rows, headers = null, indent = '  ') {
  const all = headers ? [headers, ...rows] : rows;
  if (!all.length) return '';
  const cols = Math.max(...all.map((r) => r.length));
  const widths = Array.from({ length: cols }, (_, i) => Math.max(0, ...all.map((r) => visibleWidth(String(r[i] ?? '')))));
  return all.map((r, ri) => indent + r.map((c, i) => (i === r.length - 1 ? String(c ?? '') : padEnd(String(c ?? ''), widths[i]))).join('  ')).filter((line, i, a) => !(headers && i === 1 && /^[\s─-]*$/.test(line))).join('\n');
}

/* ----------------------------- env / paths ----------------------------- */

export function homeDir() {
  return process.env.PANOPTES_HOME ? path.resolve(process.env.PANOPTES_HOME) : process.cwd();
}
export function casesDir() {
  const d = path.join(homeDir(), 'cases');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

/* ----------------------------- identifier helpers ----------------------------- */

export function isEmail(s) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(s || '')); }
export function isIPv4(s) { return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(String(s || '')); }
export function isIPv6(s) { return /^[0-9a-f:]+$/i.test(String(s || '')) && String(s || '').includes(':') && !/^[0-9a-f:]*:{3,}/.test(String(s || '')); }
export function isDomain(s) { return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(String(s || '')); }
export function isUrl(s) { return /^https?:\/\//i.test(String(s || '')); }

/** Detect selector type for `panoptes auto`. */
export function detectType(s) {
  s = String(s || '').trim();
  if (isUrl(s)) return 'web';
  if (isEmail(s)) return 'email';
  if (isIPv4(s) || isIPv6(s)) return 'ip';
  if (/^-?\d+(\.\d+)?\s*[, ]\s*-?\d+(\.\d+)?$/.test(s)) return 'geo';
  if (s.includes('@') && s.startsWith('@')) return 'user';
  if (isDomain(s)) return 'domain';
  if (/^[a-z0-9._-]{1,40}$/i.test(s)) return 'user';
  return null;
}

export function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

export function originOf(url) {
  try { return new URL(url).origin; } catch { return ''; }
}

export function pathOf(p) { return path.resolve(String(p || '')); }

export function readJsonIfExists(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}
