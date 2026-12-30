import { httpGet, httpJson, httpPostJson } from './http.mjs';
import { checkAccountSites, ACCOUNT_CATEGORIES, ACCOUNT_SITE_COUNT } from './account-sites.mjs';

/**
 * Email → account exposure checks.
 *
 * No external tool can see someone's actual login sessions. What CAN be established
 * passively (without sending mail, guessing passwords or touching login forms) is:
 *   1. whether an email is REGISTERED on services that expose an unambiguous
 *      account-existence endpoint — a 105-site catalog across social media
 *      (Instagram, Facebook, Snapchat, TikTok, …), adult sites, developer/tech,
 *      shopping, travel and more (see account-sites.mjs), plus Spotify signup
 *      validator, Firefox Accounts, GitHub commit authorship and Gravatar;
 *   2. which BREACH indexes contain the address (XposedOrNot, LeakCheck public,
 *      and the official Have I Been Pwned API when HIBP_API_KEY is set).
 *
 * Every checker is best-effort: services change or rate-limit their endpoints, so
 * results carry an explicit status (registered / not-registered / unknown / error).
 */

export const ACCOUNT_ENDPOINTS = {
  spotify: (email) => `https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email=${encodeURIComponent(email)}`,
  firefox: 'https://api.accounts.firefox.com/v1/account/status',
  githubCommits: (email) => `https://api.github.com/search/commits?q=${encodeURIComponent(`author-email:"${email}"`)}&per_page=5`,
  xposedornot: (email) => `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`,
  leakcheck: (email) => `https://leakcheck.io/api/public?check=${encodeURIComponent(email)}`,
  hibp: (email) => `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
  hudsonrock: (email) => `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=${encodeURIComponent(email)}`,
};

/** Service metadata used for node / finding labels (core services with bespoke logic). */
export const ACCOUNT_SERVICES = [
  { key: 'spotify', service: 'Spotify', domain: 'spotify.com', url: 'https://www.spotify.com/', kind: 'account', confidence: 0.85, category: 'music', categoryLabel: ACCOUNT_CATEGORIES.music },
  { key: 'firefox', service: 'Mozilla Firefox Accounts', domain: 'accounts.firefox.com', url: 'https://accounts.firefox.com/', kind: 'account', confidence: 0.85, category: 'software', categoryLabel: ACCOUNT_CATEGORIES.software },
  { key: 'github', service: 'GitHub (commit authorship)', domain: 'github.com', url: 'https://github.com/', kind: 'account', confidence: 0.9, category: 'dev', categoryLabel: ACCOUNT_CATEGORIES.dev },
  { key: 'gravatar', service: 'Gravatar / WordPress.com', domain: 'gravatar.com', url: 'https://gravatar.com/', kind: 'account', confidence: 0.95, category: 'other', categoryLabel: ACCOUNT_CATEGORIES.other },
];

/** Known breach names → domain (lets the graph link a breach back to the service). */
const BREACH_DOMAINS = {
  linkedin: 'linkedin.com', linkedinscrape: 'linkedin.com', linkedinscrape2021: 'linkedin.com', instagram: 'instagram.com', gravatar: 'gravatar.com',
  chess: 'chess.com', chess2026: 'chess.com', evite: 'evite.com', peopledatalabs: 'peopledatalabs.com', exploitin: 'exploit.in',
  antpubliccombo: 'exploit.in', adobe: 'adobe.com', dropbox: 'dropbox.com', myspace: 'myspace.com', tumblr: 'tumblr.com',
  twitter: 'x.com', canva: 'canva.com', collection: 'collection1.com', collection1: 'collection1.com', verifications: 'verifications.io',
  zenbusiness: 'zenbusiness.com', iimjobs: 'iimjobs.com', mspy: 'mspy.com', blackmarketreloaded: 'blackmarketreload.com',
  antidpubliccombo: 'exploit.in', antpubliccomb: 'exploit.in', dataenrichment: 'dataenrichment.com', pdl: 'peopledatalabs.com',
  apolloo: 'apollo.io', apollo: 'apollo.io', mosaic: 'mosaic.com', '14billionrecords': null, billionrecords: null,
  telegram: 'telegram.org', facebook: 'facebook.com', yahoo: 'yahoo.com', myspacecom: 'myspace.com', deviantart: 'deviantart.com',
  '000webhost': '000webhost.com', lastfm: 'last.fm', neteller: 'neteller.com', zynga: 'zynga.com', stratfor: 'stratfor.com',
  justdate: 'justdate.com', myfitnesspal: 'myfitnesspal.com', ebay: 'ebay.com', ticketfly: 'ticketfly.com', quora: 'quora.com',
  wn: 'wn.com', filmot: 'filmot.com', chegg: 'chegg.com', nitroteam: 'nitro.tv', '1.4billionrecords': null,
};

export function breachDomain(name) {
  if (!name) return null;
  const raw = String(name).trim();
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw)) return raw.toLowerCase().replace(/^www\./, '');
  const key = raw.toLowerCase().replace(/\.(com|net|org|io)$/i, '').replace(/[^a-z0-9]/g, '');
  if (key in BREACH_DOMAINS) return BREACH_DOMAINS[key];
  for (const [k, v] of Object.entries(BREACH_DOMAINS)) {
    if (v && (key === k || key.startsWith(k) || key.endsWith(k))) return v;
  }
  return null;
}

/** Normalise a breach name to a merge key so "Chess.com", "Chess-2026" and "Chess" collapse. */
export function breachKey(name) {
  let s = String(name || '').toLowerCase().trim();
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(s)) s = s.replace(/\.[a-z]{2,}$/, '');
  s = s.replace(/[^a-z0-9]/g, '').replace(/(19|20)\d{2}$/, '');
  const stripped = s.replace(/(scrape|breach|leak|combo|records|collection|verified|verifications)$/g, '');
  return stripped || s;
}

/* ------------------------------- parsers (pure) ------------------------------- */

export function parseSpotify(res) {
  if (!res || !res.ok || !res.json) return { status: 'error', detail: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  const msg = res.json.errors?.email || '';
  if (res.json.status === 20 || /already registered|already exists/i.test(msg)) return { status: 'registered', detail: msg || 'Spotify signup validator reports the email as taken' };
  if (res.json.status === 1) return { status: 'not-registered', detail: 'Spotify signup validator reports the email as available' };
  return { status: 'unknown', detail: `unexpected status ${res.json.status}` };
}

export function parseFirefox(res) {
  if (!res || !res.ok || !res.json) return { status: 'error', detail: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  if (res.json.exists === true) return { status: 'registered', detail: 'Firefox Accounts reports an account for this email' };
  if (res.json.exists === false) return { status: 'not-registered', detail: 'Firefox Accounts reports no account' };
  return { status: 'unknown', detail: 'unexpected response' };
}

export function parseGithubCommits(res, email) {
  if (res && (res.status === 403 || res.status === 429)) {
    const remaining = res.headers?.['x-ratelimit-remaining'];
    return { status: 'unknown', detail: remaining === '0' ? 'GitHub API rate limit reached (60 req/h unauthenticated)' : 'GitHub API refused the search (rate limit or auth)' };
  }
  if (!res || !res.ok || !res.json) return { status: 'error', detail: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  const want = String(email).toLowerCase();
  const items = Array.isArray(res.json.items) ? res.json.items : [];
  const matches = items.filter((it) => String(it?.commit?.author?.email || '').toLowerCase() === want);
  const total = res.json.total_count ?? 0;
  if (matches.length) {
    const profiles = [];
    const repos = [];
    for (const m of matches) {
      const login = m.author?.login || null;
      const repo = m.repository?.full_name || (m.url ? String(m.url).split('/repos/')[1]?.split('/commits/')[0] : null);
      if (login && !profiles.includes(login)) profiles.push(login);
      if (repo && !repos.includes(repo)) repos.push(repo);
    }
    const countPart = total > 0 && total <= 10000 ? `${total} commit${total === 1 ? '' : 's'} authored with this email` : 'Public commits authored with this email';
    return {
      status: 'registered', confidence: 0.9,
      detail: `${countPart}${profiles.length ? ` · GitHub user @${profiles[0]}` : ''}${repos.length ? ` · e.g. ${repos[0]}` : ''}`,
      profiles, repos,
    };
  }
  if (total === 0) return { status: 'not-registered', confidence: 0.6, detail: 'No public GitHub commits authored with this email' };
  return { status: 'unknown', detail: `GitHub reports ${total} result(s) but none of the top hits carry this author email` };
}

export function parseXposed(res) {
  if (!res || !res.ok) return { ok: false, error: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  if (!res.json) return { ok: false, error: 'non-JSON response' };
  if (res.json.Error) return { ok: true, breaches: [] };
  const arr = Array.isArray(res.json.breaches) ? res.json.breaches.flat(Infinity) : [];
  return { ok: true, breaches: (Array.isArray(arr) ? arr : []).map(String).filter(Boolean) };
}

export function parseLeakCheck(res) {
  if (!res || !res.ok) return { ok: false, error: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  if (!res.json) return { ok: false, error: 'non-JSON response' };
  if (res.json.success === false) return { ok: true, breaches: [], fields: [] };
  const sources = Array.isArray(res.json.sources) ? res.json.sources : [];
  return { ok: true, fields: res.json.fields || [], sources: sources.map((s) => ({ name: String(s.name || ''), date: s.date || null })).filter((s) => s.name) };
}

export function parseHibp(res) {
  if (res && res.status === 404) return { ok: true, breaches: [] };
  if (res && res.status === 401) return { ok: false, error: 'HIBP rejected the API key (401)' };
  if (!res || !res.ok || !Array.isArray(res.json)) return { ok: false, error: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response') };
  return {
    ok: true,
    breaches: res.json.map((b) => ({ name: b.Name || b.Title || 'breach', title: b.Title || b.Name || null, domain: b.Domain || null, date: b.BreachDate || null, pwnCount: b.PwnCount ?? null, dataClasses: b.DataClasses || [] })),
  };
}

export function parseHudsonRock(res) {
  if (!res || !res.ok || !res.json) return { ok: false, error: res?.error || (res?.status ? `HTTP ${res.status}` : 'no response'), stealers: [] };
  const stealers = Array.isArray(res.json.stealers) ? res.json.stealers : [];
  return {
    ok: true, message: res.json.message || '', stealers,
    totalUserServices: Number(res.json.total_user_services) || 0,
    totalCorporateServices: Number(res.json.total_corporate_services) || 0,
  };
}

/** Merge breach sources from all indexes into one de-duplicated list. */
export function mergeBreaches({ xposedornot, leakcheck, hibp } = {}) {
  const map = new Map();
  const add = (name, extra = {}) => {
    const clean = String(name || '').trim();
    if (!clean || /^\d+$/.test(clean)) return;
    const key = breachKey(clean);
    if (!key) return;
    const prev = map.get(key) || { key, name: clean, domain: breachDomain(extra.domain || clean), date: extra.date || null, fields: [], records: null, from: [] };
    if (!prev.domain && extra.domain) prev.domain = breachDomain(extra.domain);
    if (!prev.date && extra.date) prev.date = extra.date;
    if (extra.records != null && prev.records == null) prev.records = extra.records;
    for (const f of extra.fields || []) if (f && !prev.fields.includes(f)) prev.fields.push(f);
    if (extra.from && !prev.from.includes(extra.from)) prev.from.push(extra.from);
    map.set(key, prev);
  };
  // Prefer the cleanest source (HIBP with dates/domains, then LeakCheck with dates, then XposedOrNot).
  for (const b of hibp?.breaches || []) add(b.name, { domain: b.domain, date: b.date, records: b.pwnCount, fields: b.dataClasses, from: 'hibp' });
  for (const s of leakcheck?.sources || []) add(s.name, { date: s.date, fields: leakcheck.fields || [], from: 'leakcheck' });
  for (const name of xposedornot?.breaches || []) add(name, { from: 'xposedornot' });
  return Array.from(map.values()).sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
}

/* ------------------------------- checkers ------------------------------- */

async function safe(label, fn) {
  try { return await fn(); }
  catch (e) { return { status: 'error', detail: `${label}: ${e?.message || String(e)}` }; }
}

export async function checkAccounts(email, opts = {}) {
  const addr = String(email || '').trim().toLowerCase();
  const ep = { ...ACCOUNT_ENDPOINTS, ...(opts.endpoints || {}) };
  const hibpKey = opts.hibpKey || process.env.HIBP_API_KEY || process.env.PANOPTES_HIBP_KEY || '';
  const skip = new Set(opts.skip || []);
  const fast = { timeout: 12000, retries: 1, cacheTtl: 10 * 60 * 1000 };
  const quiet = (name) => safe(name, async () => {
    const res = await httpJson(ep[name](addr), { ...fast, retries: 0 });
    const out = { key: name, res };
    if (name === 'spotify') Object.assign(out, parseSpotify(res));
    else if (name === 'xposedornot') Object.assign(out, parseXposed(res));
    else if (name === 'leakcheck') Object.assign(out, parseLeakCheck(res));
    return out;
  });

  const jobs = {
    spotify: skip.has('spotify') ? Promise.resolve({ key: 'spotify', status: 'skipped', detail: 'skipped' }) : quiet('spotify'),
    firefox: skip.has('firefox') ? Promise.resolve({ key: 'firefox', status: 'skipped', detail: 'skipped' }) : safe('firefox', async () => {
      const res = await httpPostJson(ep.firefox, { email: addr }, { ...fast, retries: 0, userAgent: 'panoptes-osint/1.0 (+https://github.com/sbdhkfl/panoptes)', headers: { origin: 'https://accounts.firefox.com' } });
      return { key: 'firefox', ...parseFirefox(res) };
    }),
    github: skip.has('github') ? Promise.resolve({ key: 'github', status: 'skipped', detail: 'skipped' }) : safe('github', async () => {
      const headers = { accept: 'application/vnd.github+json' };
      if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      const res = await httpJson(ep.githubCommits(addr), { ...fast, retries: 0, headers });
      return { key: 'github', ...parseGithubCommits(res, addr) };
    }),
    xposedornot: skip.has('breaches') ? Promise.resolve({ key: 'xposedornot', ok: false, breaches: [], error: 'skipped' }) : quiet('xposedornot'),
    leakcheck: skip.has('breaches') ? Promise.resolve({ key: 'leakcheck', ok: false, breaches: [], sources: [], error: 'skipped' }) : quiet('leakcheck'),
    hibp: (!hibpKey || skip.has('hibp') || skip.has('breaches')) ? Promise.resolve({ key: 'hibp', configured: false, ok: true, breaches: [] }) : safe('hibp', async () => {
      const res = await httpGet(ep.hibp(addr), { accept: 'application/json', timeout: 12000, retries: 0, cacheTtl: 10 * 60 * 1000, headers: { 'hibp-api-key': hibpKey, 'user-agent': 'panoptes-osint/1.0' } });
      let json = null; if (res.body) { try { json = JSON.parse(res.body); } catch { /* ignore */ } }
      return { key: 'hibp', configured: true, ...parseHibp({ ...res, json }) };
    }),
    hudsonrock: skip.has('breaches') ? Promise.resolve({ key: 'hudsonrock', ok: false, error: 'skipped', stealers: [] }) : safe('hudsonrock', async () => {
      const res = await httpJson(ep.hudsonrock(addr), { ...fast, retries: 0 });
      return { key: 'hudsonrock', ...parseHudsonRock(res) };
    }),
  };
  // Multi-site account existence catalog (social, adult, developer, shopping, …), ~100 public validators.
  const sitesEnabled = opts.sites !== false;
  const siteJob = sitesEnabled
    ? checkAccountSites(addr, {
      skip: [...(opts.skip || []), ...(opts.skipSites || [])],
      only: opts.onlySites, siteDefs: opts.siteDefs, fetchImpl: opts.fetchImpl,
      timeout: opts.siteTimeout, concurrency: opts.siteConcurrency,
    }).catch(() => [])
    : Promise.resolve([]);
  const [done, siteAccounts] = await Promise.all([Promise.all(Object.values(jobs)), siteJob]);
  const byKey = Object.fromEntries(done.map((r) => [r.key, r]));

  const accounts = [...(siteAccounts || [])];
  for (const svc of ACCOUNT_SERVICES) {
    if (svc.key === 'gravatar') {
      const g = opts.gravatar;
      if (g) accounts.push({
        ...svc, status: g.exists ? 'registered' : 'not-registered',
        detail: g.exists ? (g.profile?.displayName ? `Gravatar profile: ${g.profile.displayName}` : 'Gravatar avatar is registered for this email hash') : 'No Gravatar registered for this email hash',
        evidenceUrl: g.exists ? g.avatarUrl : `https://www.gravatar.com/avatar/${g.hash}?d=404`,
        linkedAccounts: g.profile?.accounts || [],
      });
      continue;
    }
    const r = byKey[svc.key];
    if (!r) continue;
    accounts.push({ ...svc, status: r.status || 'unknown', detail: r.detail || '', confidence: r.confidence ?? svc.confidence, profiles: r.profiles || [], repos: r.repos || [] });
  }

  const breaches = mergeBreaches(byKey);
  const hr = byKey.hudsonrock || { ok: false, error: 'not run', stealers: [] };
  const infostealer = {
    ok: !!hr.ok, error: hr.error || null, message: hr.message || '',
    records: (hr.stealers || []).length,
    totalUserServices: hr.totalUserServices || 0, totalCorporateServices: hr.totalCorporateServices || 0,
    latest: (hr.stealers || []).map((s) => ({ date: s.date_compromised ? String(s.date_compromised).slice(0, 10) : null, computer: s.computer_name && s.computer_name !== 'Not Found' ? s.computer_name : null, os: s.operating_system && s.operating_system !== 'Not Found' ? s.operating_system : null, malware: s.malware_path && s.malware_path !== 'Not Found' ? s.malware_path : null, antivirus: (s.antiviruses || []).filter((a) => a && a !== 'None'), ip: s.ip && s.ip !== 'Not Found' ? s.ip : null, userServices: s.total_user_services ?? null, corporateServices: s.total_corporate_services ?? null })).slice(0, 8),
  };
  const indexStatus = {
    xposedornot: { ok: !!byKey.xposedornot?.ok, counted: (byKey.xposedornot?.breaches || []).length, error: byKey.xposedornot?.error || null },
    leakcheck: { ok: !!byKey.leakcheck?.ok, counted: (byKey.leakcheck?.sources || []).length, error: byKey.leakcheck?.error || null },
    hibp: { configured: !!byKey.hibp?.configured, ok: !!byKey.hibp?.ok, counted: (byKey.hibp?.breaches || []).length, error: byKey.hibp?.error || null },
  };

  const found = accounts.filter((a) => a.status === 'registered' && a.key !== 'gravatar');
  const shortName = (a) => String(a.service || a.key).split(' (')[0];
  const breachPart = breaches.length ? `${breaches.length} breach source${breaches.length === 1 ? '' : 's'}` : 'no breach hits';
  const acctPart = found.length
    ? `${found.length} account${found.length === 1 ? '' : 's'}: ${found.slice(0, 8).map(shortName).join(', ')}${found.length > 8 ? ` … (+${found.length - 8})` : ''}`
    : `no accounts across ${accounts.filter((a) => a.key !== 'gravatar' && a.status !== 'skipped').length} checks`;
  const grav = accounts.find((a) => a.key === 'gravatar');
  const stealerPart = infostealer.records ? ` · infostealer logs: ${infostealer.records}` : '';
  const categoryCounts = {};
  for (const a of accounts) {
    if (a.key === 'gravatar' || a.status === 'skipped') continue;
    categoryCounts[a.category || 'other'] = (categoryCounts[a.category || 'other'] || 0) + 1;
  }
  return {
    email: addr, checkedAt: new Date().toISOString(), accounts, breaches,
    breachIndexes: indexStatus, infostealer,
    categories: ACCOUNT_CATEGORIES, catalogSize: ACCOUNT_SITE_COUNT + ACCOUNT_SERVICES.length,
    stats: {
      servicesChecked: accounts.filter((a) => a.status !== 'skipped').length,
      registered: accounts.filter((a) => a.status === 'registered').length,
      notRegistered: accounts.filter((a) => a.status === 'not-registered').length,
      unknown: accounts.filter((a) => a.status === 'unknown' || a.status === 'error').length,
      errors: accounts.filter((a) => a.status === 'error').length,
      categoryCounts,
      breachSources: breaches.length,
      stealerRecords: infostealer.records,
    },
    summary: `${acctPart}${grav ? ` · Gravatar ${grav.status === 'registered' ? '✓' : '—'}` : ''} · ${breachPart}${stealerPart}`,
  };
}

/** One-line account-exposure brief for module summaries. */
export function accountsBrief(res) {
  if (!res) return '';
  const bits = [];
  const name = (a) => String(a.service || a.key).split(' (')[0];
  const found = res.accounts.filter((a) => a.status === 'registered' && a.key !== 'gravatar');
  if (found.length) bits.push(`on ${found.slice(0, 8).map(name).join(', ')}${found.length > 8 ? ` (+${found.length - 8})` : ''}`);
  const checks = res.accounts.filter((a) => a.key !== 'gravatar' && a.status === 'not-registered').map(name);
  if (checks.length) bits.push(`not on ${checks.slice(0, 6).join(', ')}${checks.length > 6 ? ` (+${checks.length - 6})` : ''}`);
  const unknown = res.accounts.filter((a) => a.key !== 'gravatar' && (a.status === 'unknown' || a.status === 'error'));
  if (unknown.length) bits.push(`${unknown.length} inconclusive`);
  if (res.breaches?.length) bits.push(`${res.breaches.length} breach site${res.breaches.length === 1 ? '' : 's'}`);
  if (res.infostealer?.records) bits.push(`infostealer logs ${res.infostealer.records}`);
  return bits.join(' · ');
}
