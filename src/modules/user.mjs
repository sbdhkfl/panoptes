import { loadSites, scanSites, enrichGitHub } from '../core/sites.mjs';
import { hostOf } from '../core/util.mjs';

/**
 * Username reconnaissance: checks one handle across every site rule in sites.json
 * (26 platforms), then enriches a GitHub hit with the public API (profile, orgs,
 * linked social accounts, repositories).
 */
export async function runUser(handle, opts = {}) {
  const started = Date.now();
  handle = String(handle || '').trim().replace(/^@+/, '');
  if (!/^[A-Za-z0-9_.-]{1,40}$/.test(handle)) throw new Error('invalid handle (allowed: letters, digits, _ . - ; max 40)');
  let sites = loadSites();
  if (opts.sites && opts.sites.length) {
    const want = new Set(opts.sites.map((s) => s.toLowerCase()));
    sites = sites.filter((s) => want.has(s.name.toLowerCase()));
    if (!sites.length) throw new Error(`no matching sites (available: ${loadSites().map((s) => s.name).join(', ')})`);
  }
  if (opts.limit) sites = sites.slice(0, Number(opts.limit));
  const concurrency = Math.min(20, Math.max(1, Number(opts.concurrency) || 12));
  const results = await scanSites(handle, sites, { concurrency, timeout: opts.timeout || 12000 });
  const found = results.filter((r) => r.status === 'found');
  const unknown = results.filter((r) => r.status === 'unknown');
  const gh = opts.github === false ? null : await enrichGitHub(handle, { timeout: opts.timeout || 12000 });

  const nodes = [], links = [], evidence = [], findings = [], pivots = [], data = { handle, checked: results.length, found: [], unknown: [] };
  for (const r of results) {
    data[r.status === 'found' ? 'found' : r.status === 'unknown' ? 'unknown' : 'absent'] = (data[r.status === 'found' ? 'found' : r.status === 'unknown' ? 'unknown' : 'absent'] || []);
    data[r.status === 'found' ? 'found' : r.status === 'unknown' ? 'unknown' : 'absent'].push(r.site);
    if (r.status === 'found') {
      const props = { site: r.site, category: r.cat, url: r.url, home: r.home, httpStatus: r.httpStatus, hints: r.hints, source: 'username-enumeration' };
      nodes.push({ type: 'account', value: `${r.site}:${handle}`, label: `${r.site} · ${handle}`, props, confidence: 0.9 });
      links.push({ from: '@query', to: { type: 'account', value: `${r.site}:${handle}` }, label: 'registered on', confidence: 0.9 });
      evidence.push({ tool: 'user', url: r.url, sha256: r.sha256, bytes: r.bytes, note: `${r.site} profile page for "${handle}" (HTTP ${r.httpStatus})` });
      // hints can expose extra identities (display name, bio, website)
      if (r.hints?.fullName) nodes.push({ type: 'person', value: r.hints.fullName, label: r.hints.fullName, props: { seenOn: [r.site] }, confidence: 0.65 });
      if (r.hints?.bio) findings.push({ level: 'info', title: `Bio on ${r.site}`, detail: String(r.hints.bio).slice(0, 260) });
    }
  }
  if (unknown.length) findings.push({ level: 'info', title: `${unknown.length} site(s) could not be classified`, detail: `Blocked, rate-limited or changed markup: ${unknown.map((u) => `${u.site}${u.error ? ' (' + u.error + ')' : ''}`).join(', ')}` });

  // GitHub API enrichment
  if (gh?.ok && gh.profile) {
    const p = gh.profile;
    const ghProps = { ...p, topRepos: (gh.repos || []).slice(0, 12).map((r) => ({ name: r.name, stars: r.stars, language: r.language, description: r.description ? r.description.slice(0, 140) : null, url: r.url })) };
    const existingGh = nodes.find((n) => n.type === 'account' && n.value === `GitHub:${handle}`);
    if (existingGh) { Object.assign(existingGh.props, ghProps, { url: p.htmlUrl, apiEnriched: true }); }
    else nodes.push({ type: 'account', value: `GitHub:${handle}`, label: `GitHub · ${handle}`, props: { ...ghProps, site: 'GitHub', category: 'code', url: p.htmlUrl }, confidence: 1 });
    if (!existingGh) links.push({ from: '@query', to: { type: 'account', value: `GitHub:${handle}` }, label: 'GitHub profile (API)', confidence: 1 });
    evidence.push({ tool: 'user', url: `https://api.github.com/users/${encodeURIComponent(handle)}`, sha256: gh.sha256, note: 'GitHub public API profile' });
    if (p.name) {
      nodes.push({ type: 'person', value: p.name, label: p.name, props: { github: p.login, company: p.company, location: p.location, bio: p.bio, twitter: p.twitter, avatar: p.avatar }, confidence: 0.85 });
      links.push({ from: { type: 'account', value: `GitHub:${handle}` }, to: { type: 'person', value: p.name }, label: 'display name', confidence: 0.85 });
    }
    if (p.email) {
      nodes.push({ type: 'email', value: p.email, props: { source: 'github-profile' }, confidence: 0.9 });
      links.push({ from: { type: 'account', value: `GitHub:${handle}` }, to: { type: 'email', value: p.email }, label: 'public email', confidence: 0.9 });
      pivots.push({ label: `Run email recon on ${p.email}`, cmd: `panoptes email ${p.email}`, why: 'Public GitHub email' });
    }
    if (p.blog) {
      const host = hostOf(p.blogUrl || p.blog);
      if (host) {
        nodes.push({ type: 'domain', value: host, props: { from: 'github-profile', url: p.blogUrl || p.blog }, confidence: 0.7 });
        links.push({ from: { type: 'person', value: p.name || handle }, to: { type: 'domain', value: host }, label: 'personal website', confidence: 0.7 });
        pivots.push({ label: `Domain recon on ${host}`, cmd: `panoptes domain ${host}`, why: 'Website listed on the GitHub profile' });
      }
    }
    if (p.twitter) {
      nodes.push({ type: 'handle', value: p.twitter, props: { platform: 'Twitter/X', from: 'github-profile' }, confidence: 0.8 });
      links.push({ from: { type: 'account', value: `GitHub:${handle}` }, to: { type: 'handle', value: p.twitter }, label: 'Twitter/X handle', confidence: 0.8 });
      pivots.push({ label: `Scan handle @${p.twitter}`, cmd: `panoptes user ${p.twitter}`, why: 'Twitter handle linked from GitHub' });
    }
    for (const s of gh.socials || []) {
      if (s.provider === 'twitter') continue;
      const u = s.url;
      const h = hostOf(u);
      if (!h) continue;
      nodes.push({ type: 'note', value: `social:${s.provider}:${u}`, label: `${s.provider}: ${u}`, props: { provider: s.provider, url: u, from: 'github-social-accounts' }, confidence: 0.85 });
      links.push({ from: { type: 'account', value: `GitHub:${handle}` }, to: { type: 'note', value: `social:${s.provider}:${u}` }, label: `linked ${s.provider}`, confidence: 0.85 });
    }
    for (const o of gh.orgs || []) {
      nodes.push({ type: 'org', value: o.login, props: { githubOrg: o.login, avatar: o.avatar }, confidence: 0.9 });
      links.push({ from: { type: 'account', value: `GitHub:${handle}` }, to: { type: 'org', value: o.login }, label: 'member of', confidence: 0.9 });
    }
    if (p.location) nodes.push({ type: 'location', value: p.location, props: { label: p.location, source: 'github-profile' }, confidence: 0.6 });
    if (p.company) nodes.push({ type: 'org', value: String(p.company).replace(/^@/, ''), props: { from: 'github-profile' }, confidence: 0.6 });
    // findings
    if (p.createdAt) {
      const years = (Date.now() - new Date(p.createdAt).getTime()) / (365.25 * 86400000);
      findings.push({ level: 'info', title: `GitHub account age ${years.toFixed(1)} years`, detail: `Created ${p.createdAt.slice(0, 10)} · ${p.publicRepos} public repos · ${p.followers} followers · ${p.following} following` });
    }
    if ((gh.repos || []).length) {
      const langs = {};
      for (const r of gh.repos) if (r.language) langs[r.language] = (langs[r.language] || 0) + 1;
      const top = Object.entries(langs).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([l, n]) => `${l} (${n})`).join(', ');
      if (top) findings.push({ level: 'info', title: 'Primary languages', detail: top });
      findings.push({ level: 'info', title: 'Most-starred repository', detail: `${gh.repos[0].name} — ${gh.repos[0].stars} ★${gh.repos[0].description ? ' · ' + gh.repos[0].description.slice(0, 120) : ''}` });
    }
    data.github = { profile: p, orgs: gh.orgs || [], socials: gh.socials || [], repos: (gh.repos || []).slice(0, 20) };
    pivots.push({ label: `Enumerate organizations of GitHub user ${handle}`, cmd: `panoptes web https://github.com/${handle}`, why: 'Full page teardown of the GitHub profile' });
  } else if (gh && !gh.ok && found.some((f) => f.site === 'GitHub')) {
    findings.push({ level: 'info', title: 'GitHub API enrichment unavailable', detail: 'The public API did not return a profile (rate limit or transient error); the profile page itself was found.' });
  }

  // Cross-platform reuse finding
  if (found.length >= 6) findings.push({ level: 'medium', title: `Same handle "${handle}" found on ${found.length} platforms`, detail: `Accounts: ${found.map((f) => f.site).join(', ')}. High reuse makes cross-platform correlation reliable.` });
  else if (found.length >= 1) findings.push({ level: 'info', title: `Handle "${handle}" found on ${found.length} of ${results.length} platforms`, detail: `Accounts: ${found.map((f) => f.site).join(', ')}` });

  evidence.push({ tool: 'user', url: `https://sites.json/${encodeURIComponent(handle)}`, body: JSON.stringify(results.map((r) => ({ site: r.site, url: r.url, status: r.status, httpStatus: r.httpStatus }))), note: `username scan manifest — ${results.length} platforms checked for "${handle}"` });
  if (!pivots.length) pivots.push({ label: `Look up "${handle}" on GitHub`, cmd: `panoptes web https://github.com/${handle}`, why: 'Common first pivot for a handle with no hits' });

  const summary = `${found.length}/${results.length} platforms have "${handle}"${gh?.ok && gh.profile ? ` · GitHub: ${gh.profile.name || gh.profile.login}, ${gh.profile.publicRepos} repos, ${gh.profile.followers} followers` : ''}${unknown.length ? ` · ${unknown.length} unknown` : ''}`;
  return {
    module: 'user', selector: handle, queryType: 'handle', title: `Username scan · ${handle}`, summary,
    nodes, links, evidence, findings, pivots, data, ms: Date.now() - started,
  };
}
