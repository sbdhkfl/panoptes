import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { httpGet } from './http.mjs';
import { sha256, stripHtml, sleep } from './util.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITES_FILE = path.resolve(__dirname, '../../sites.json');

let _sites = null;
export function loadSites(file = SITES_FILE) {
  if (file !== SITES_FILE) return JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!_sites) _sites = JSON.parse(fs.readFileSync(SITES_FILE, 'utf8'));
  return _sites;
}
export function reloadSites() { _sites = null; return loadSites(); }

function getPath(obj, p) {
  if (!p) return obj;
  return p.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

/**
 * Classify one HTTP response against a site rule.
 * Returns 'found' | 'not_found' | 'unknown'
 */
export function classifyResponse(site, res, handle = '') {
  if (!res || res.error || !res.status) return 'unknown';
  const status = res.status;
  const body = res.body || '';
  if (site.unknown && site.unknown.test ? site.unknown.test(body) : (typeof site.unknown === 'string' && body.includes(site.unknown))) return 'unknown';
  if (Array.isArray(site.unknownStatus) && site.unknownStatus.includes(status)) return 'unknown';
  // login walls / redirects away from the profile count as "no such profile"
  if (site.notUrl && res.url && res.url.includes(site.notUrl)) return 'not_found';
  // npm search is fuzzy: require that a returned package actually lists the handle as a maintainer
  if (site.matchMaintainer && handle) {
    try {
      const j = JSON.parse(body);
      const objs = Array.isArray(j.objects) ? j.objects : [];
      const hit = objs.some((o) => (o.package?.maintainers || []).some((m) => String(m.username || '').toLowerCase() === handle.toLowerCase()));
      return hit ? 'found' : 'not_found';
    } catch { return 'unknown'; }
  }
  if (site.kind === 'status') {
    if ((site.okStatus || [200]).includes(status)) return 'found';
    if ((site.missingStatus || [404]).includes(status)) return 'not_found';
    return 'unknown';
  }
  if (site.kind === 'body') {
    if ((site.missingStatus || []).includes(status)) return 'not_found';
    if (site.absent && new RegExp(site.absent, 'i').test(body)) return 'not_found';
    if (site.contains) return new RegExp(site.contains, 'i').test(body) ? 'found' : ((site.okStatus || [200]).includes(status) ? 'not_found' : 'unknown');
    if (site.okStatus && !site.okStatus.includes(status)) return 'unknown';
    return site.absent ? 'found' : 'unknown';
  }
  if (site.kind === 'json') {
    if ((site.missingStatus || []).includes(status)) return 'not_found';
    if (!(site.okStatus || [200]).includes(status)) return 'unknown';
    let j;
    try { j = JSON.parse(body); } catch { return 'unknown'; }
    const v = getPath(j, site.jsonPath || '');
    if (site.jsonNonEmpty) return Array.isArray(v) ? (v.length > 0 ? 'found' : 'not_found') : (v && typeof v === 'object' ? (Object.keys(v).length > 0 ? 'found' : 'not_found') : (v ? 'found' : 'not_found'));
    if (site.jsonTruthy) return v ? 'found' : 'not_found';
    return v != null ? 'found' : 'not_found';
  }
  return 'unknown';
}

/** Extract a little profile context from a found page (title / display hints). */
export function profileHints(site, res) {
  const out = {};
  if (!res?.body) return out;
  try {
    if (site.kind === 'json' || /application\/json/.test(res.headers?.['content-type'] || '')) {
      const j = JSON.parse(res.body);
      if (site.enrich === 'github') { /* handled by API enrichment */ }
      if (site.name === 'Hacker News' && j && typeof j === 'object') { out.created = j.created ? new Date(j.created * 1000).toISOString() : undefined; out.karma = j.karma; out.about = j.about ? stripHtml(j.about).slice(0, 200) : undefined; }
      if (site.name === 'Lichess' && j) { out.title = j.username; out.created = j.createdAt ? new Date(j.createdAt).toISOString() : undefined; out.seen = j.seenAt; if (j.profile) { out.bio = j.profile.bio; out.country = j.profile.country; out.fullName = j.profile.realName; } }
      if (site.name === 'Docker Hub' && j) { out.fullName = j.full_name || j.fullName; out.github = j.github; out.company = j.company; out.location = j.location; out.joined = j.date_joined; }
      if (site.name === 'Mastodon' && j) { out.displayName = j.display_name; out.bio = stripHtml(j.note || ''); out.created = j.created_at; out.acct = j.acct; out.url = j.url; }
      if (site.name === 'Bluesky' && j) { out.did = j.did; }
      if (site.name === 'Duolingo' && j?.users?.[0]) { const u = j.users[0]; out.created = u.creationDate ? new Date(u.creationDate * 1000).toISOString() : undefined; out.displayName = u.name; out.courseCount = (u.courses || []).length; }
      if (site.name === 'Codeforces' && j?.result?.[0]) { const u = j.result[0]; out.rating = u.rating; out.rank = u.rank; out.country = u.country; out.org = u.organization; out.fullName = [u.firstName, u.lastName].filter(Boolean).join(' '); out.created = u.registrationTimeSeconds ? new Date(u.registrationTimeSeconds * 1000).toISOString() : undefined; }
      return out;
    }
    const title = (/<title[^>]*>([\s\S]*?)<\/title>/i.exec(res.body) || [])[1];
    if (title) out.title = stripHtml(title).slice(0, 120);
    const desc = (/<meta[^>]+(?:name|property)=["'](?:og:description|description)["'][^>]*content=["']([^"']{1,300})["']/i.exec(res.body) || /<meta[^>]+content=["']([^"']{1,300})["'][^>]+(?:name|property)=["'](?:og:description|description)["']/i.exec(res.body) || [])[1];
    if (desc) out.description = stripHtml(desc).slice(0, 240);
    if (site.enrich === 'github') {
      const name = /itemprop="name"[^>]*>\s*([^<]+)/.exec(res.body)?.[1];
      const login = /itemprop="additionalName"[^>]*>\s*([^<]+)/.exec(res.body)?.[1];
      const bio = /data-bio-text="([^"]*)"/.exec(res.body)?.[1];
      if (name) out.fullName = name.trim(); if (login) out.login = login.trim(); if (bio) out.bio = stripHtml(bio);
    }
    if (site.name === 'YouTube') {
      const chId = /"channelId":"(UC[\w-]{20,})"/.exec(res.body)?.[1]; if (chId) out.channelId = chId;
      const subs = /"subscriberCountText":\{"simpleText":"([^"]+)"/.exec(res.body)?.[1]; if (subs) out.subscribers = subs;
    }
    if (site.name === 'Telegram') {
      const t = /class="tgme_page_title"[^>]*>([\s\S]*?)<\/div>/.exec(res.body)?.[1]; if (t) out.displayName = stripHtml(t);
      const d = /class="tgme_page_extra"[^>]*>([\s\S]*?)<\/div>/.exec(res.body)?.[1]; if (d) out.members = stripHtml(d);
      const desc = /class="tgme_page_description"[^>]*>([\s\S]*?)<\/div>/.exec(res.body)?.[1]; if (desc) out.description = stripHtml(desc).slice(0, 240);
    }
    if (site.name === 'Steam') {
      const name = /<title>Steam Community :: :: ([^<]+)<\/title>/.exec(res.body)?.[1]; if (name) out.displayName = name.trim();
    }
  } catch { /* ignore */ }
  return out;
}

export async function checkSite(site, handle, { timeout = 12000 } = {}) {
  const u = encodeURIComponent(handle);
  const url = site.url.replace(/\{u\}/g, u);
  const started = Date.now();
  const res = await httpGet(url, {
    accept: site.accept || 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
    timeout, retries: site.kind === 'status' || site.kind === 'body' ? 0 : 1, redirect: 'follow', cacheTtl: 5 * 60 * 1000,
  });
  let status = classifyResponse(site, res, handle);
  // GitHub: an explicit 404 on github.com is reliable; a 200 could be a soft error page — verify the profile markers exist.
  if (site.enrich === 'github' && status === 'found') {
    const hints = profileHints(site, res);
    if (hints.login && hints.login.toLowerCase() !== handle.toLowerCase() && !res.body.includes(`itemprop="additionalName"`)) status = 'unknown';
  }
  const hints = status === 'found' ? profileHints(site, res) : {};
  return {
    site: site.name, cat: site.cat, url, finalUrl: res.url || url, home: site.home, status, httpStatus: res.status || 0, ms: res.ms || (Date.now() - started),
    hints, sha256: status === 'found' ? res.sha256 : undefined, bytes: res.bytes, error: res.error || undefined,
  };
}

export async function scanSites(handle, sites, { concurrency = 12, timeout = 12000, delay = 0 } = {}) {
  const results = new Array(sites.length);
  let idx = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, sites.length)) }, async () => {
    while (true) {
      const i = idx++;
      if (i >= sites.length) return;
      results[i] = await checkSite(sites[i], handle, { timeout });
      if (delay) await sleep(delay);
    }
  });
  await Promise.all(workers);
  return results;
}

/** Enrich a GitHub handle through the public API (profile, org, repos, social accounts). */
export async function enrichGitHub(handle, { timeout = 12000 } = {}) {
  const headers = { accept: 'application/vnd.github+json', 'user-agent': 'panoptes-osint/1.0' };
  const user = await httpGet(`https://api.github.com/users/${encodeURIComponent(handle)}`, { headers, timeout, retries: 1, cacheTtl: 10 * 60 * 1000 });
  let profile = null, socials = [], orgs = [], repos = [];
  if (user.ok && user.body) {
    try {
      const j = JSON.parse(user.body);
      profile = {
        login: j.login, id: j.id, name: j.name || null, company: j.company || null, blog: j.blog || null, location: j.location || null,
        email: j.email || null, bio: j.bio || null, twitter: j.twitter_username || null, hireable: j.hireable,
        publicRepos: j.public_repos, publicGists: j.public_gists, followers: j.followers, following: j.following,
        createdAt: j.created_at, updatedAt: j.updated_at, avatar: j.avatar_url, htmlUrl: j.html_url, type: j.type,
      };
      if (j.blog) {
        const b = /^https?:\/\//i.test(j.blog) ? j.blog : `https://${j.blog}`;
        profile.blogUrl = b;
      }
    } catch { /* ignore */ }
    const [soc, org, rp] = await Promise.all([
      httpGet(`https://api.github.com/users/${encodeURIComponent(handle)}/social_accounts`, { headers, timeout, retries: 0, cacheTtl: 10 * 60 * 1000 }),
      httpGet(`https://api.github.com/users/${encodeURIComponent(handle)}/orgs`, { headers, timeout, retries: 0, cacheTtl: 10 * 60 * 1000 }),
      httpGet(`https://api.github.com/users/${encodeURIComponent(handle)}/repos?per_page=100&sort=pushed`, { headers, timeout, retries: 0, cacheTtl: 10 * 60 * 1000 }),
    ]);
    try { socials = JSON.parse(soc.body || '[]').map((s) => ({ provider: s.provider, url: s.url })); } catch { /* ignore */ }
    try { orgs = JSON.parse(org.body || '[]').map((o) => ({ login: o.login, avatar: o.avatar_url })); } catch { /* ignore */ }
    try {
      repos = JSON.parse(rp.body || '[]').map((r) => ({ name: r.name, description: r.description, language: r.language, stars: r.stargazers_count, forks: r.forks_count, url: r.html_url, pushedAt: r.pushed_at, createdAt: r.created_at, topics: r.topics || [], homepage: r.homepage || null })).sort((a, b) => b.stars - a.stars);
    } catch { /* ignore */ }
    // aggregate languages
  }
  return { ok: !!profile, profile, socials, orgs, repos, sha256: user.sha256 };
}
