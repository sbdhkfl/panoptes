#!/usr/bin/env node
/**
 * PANOPTES live end-to-end test — hits real public data sources.
 * Run with: npm run test:live
 * Requires internet access. Assertions target stable structural facts, not volatile values.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { configureHttp } from '../src/core/http.mjs';
import { runUser } from '../src/modules/user.mjs';
import { runEmail } from '../src/modules/email.mjs';
import { runDomain, fetchCrtSh } from '../src/modules/domain.mjs';
import { runIp, runAsn } from '../src/modules/ip.mjs';
import { runWeb } from '../src/modules/web.mjs';
import { runGeo } from '../src/modules/geo.mjs';
import { runMeta } from '../src/modules/meta.mjs';
import { investigate } from '../src/modules/run.mjs';
import { Case } from '../src/core/graph.mjs';
import { writeFixtures } from './fixtures.mjs';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'panoptes-live-'));
const home = path.join(tmp, 'home');
process.env.PANOPTES_HOME = home;
const fx = writeFixtures(path.join(tmp, 'fixtures'));

let passed = 0, failed = 0; const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); }
  else { failed++; failures.push(name + (extra ? ` — ${extra}` : '')); console.log(`  \x1b[31m✗ ${name}\x1b[0m${extra ? ' — ' + extra : ''}`); }
}
async function step(title, fn) {
  console.log(`\n\x1b[1;36m▸ ${title}\x1b[0m`);
  try { await fn(); } catch (e) { failed++; failures.push(`${title}: threw ${e.message}`); console.log(`  \x1b[31m✗ ${title} threw: ${e.message}\x1b[0m`); }
}

configureHttp({ timeout: 20000, retries: 1 });

await step('username scan — torvalds', async () => {
  const r = await runUser('torvalds', { sites: ['GitHub', 'GitLab', 'Keybase', 'Docker Hub', 'PyPI', 'Hacker News', 'Telegram', 'Steam'], github: true, concurrency: 4 });
  check('found GitHub account', r.data.found.includes('GitHub'), JSON.stringify(r.data.found));
  check('GitHub API enrichment populated', r.data.github?.profile?.followers > 1000 && r.data.github.repos.length > 0, `found=${r.data.found.join(',')} unknown=${(r.data.unknown || []).join(',')}`);
  check('person identity node created', r.nodes.some((n) => n.type === 'person' && /torvalds/i.test(n.value)));
  check('evidence manifest recorded', r.evidence.some((e) => /username scan manifest/.test(e.note || '')) && r.evidence.some((e) => /api\.github\.com/.test(e.url || '') && /^[0-9a-f]{64}$/.test(e.sha256 || '')), `${r.evidence.length} evidence items`);
  check('no false positive on login-walled platforms', !r.data.found.includes('Replit'));
});

await step('email recon — torvalds@linux-foundation.org', async () => {
  const r = await runEmail('torvalds@linux-foundation.org', { gravatar: true });
  check('MX records resolved', r.data.dns.mx.length >= 1);
  check('SPF present', !!r.data.security.spf.raw);
  check('gravatar check completed', r.data.gravatar && typeof r.data.gravatar.exists === 'boolean');
  check('email node + domain node + pivots', r.nodes.some((n) => n.type === 'email') && r.nodes.some((n) => n.type === 'domain' && n.value === 'linux-foundation.org') && r.pivots.some((p) => /user /.test(p.cmd)));
  check('mail-server IPs come from MX hosts, not the apex web A record', Array.isArray(r.data.mxHosts) && r.data.mxHosts.length >= 1 && r.data.mxHosts.some((m) => m.a.length > 0) && r.nodes.some((n) => n.type === 'ip' && n.props.role === 'mx' && n.props.mxHost) && !r.nodes.some((n) => n.type === 'ip' && n.props.resolvedFrom === 'linux-foundation.org'), JSON.stringify(r.data.mxHosts || []).slice(0, 200));
  check('account checks ran (Spotify + GitHub commit authorship + Gravatar)', r.data.accounts && r.data.accounts.accounts.find((a) => a.key === 'spotify')?.status === 'registered' && r.data.accounts.accounts.find((a) => a.key === 'github')?.status === 'registered' && r.data.accounts.accounts.find((a) => a.key === 'gravatar')?.status === 'registered', JSON.stringify((r.data.accounts?.accounts || []).map((a) => [a.key, a.status])));
  const accs = r.data.accounts.accounts || [];
  const accByKey = (k) => accs.find((a) => a.key === k);
  check('multi-site account catalog ran (100+ validators incl. mandatory socials + adult)', r.data.accounts.catalogSize >= 105 && r.data.accounts.stats.servicesChecked >= 105 && ['instagram', 'facebook', 'snapchat', 'tiktok'].every((k) => accByKey(k) && ['registered', 'not-registered', 'unknown'].includes(accByKey(k).status)) && accs.filter((a) => a.category === 'adult').length >= 6 && accs.every((a) => a.category && a.categoryLabel), JSON.stringify({ checked: r.data.accounts.stats.servicesChecked, catalog: r.data.accounts.catalogSize, cats: r.data.accounts.stats.categoryCounts }));
  const definitive = accs.filter((a) => a.status === 'registered' || a.status === 'not-registered').length;
  check('multi-site checks return definitive verdicts for most sites', definitive >= 40 && accs.filter((a) => a.status === 'error').length <= 3, `definitive=${definitive} unknown=${r.data.accounts.stats.unknown} errors=${r.data.accounts.stats.errors}`);
  check('breach exposure listed with nodes + findings', r.data.accounts.breaches.length > 0 && r.nodes.some((n) => n.type === 'breach') && r.nodes.some((n) => n.type === 'account' && n.props.from === 'email-enumeration') && r.findings.some((f) => /breach source/i.test(f.title)), `${r.data.accounts.breaches.length} breach sources`);
  check('infostealer index checked (Hudson Rock)', typeof r.data.accounts.infostealer?.ok === 'boolean' && typeof r.data.accounts.infostealer.records === 'number' && r.findings.some((f) => /infostealer/i.test(f.title)), JSON.stringify({ ok: r.data.accounts.infostealer?.ok, records: r.data.accounts.infostealer?.records }));
});

await step('email recon — disposable / NXDOMAIN handling', async () => {
  const r = await runEmail('nobody@this-domain-should-not-exist-panoptes.invalid', { gravatar: false, sites: false });
  check('NXDOMAIN flagged, no crash', r.findings.some((f) => /NXDOMAIN|no MX|does not resolve/i.test(f.title + ' ' + f.detail)) || r.data.dns.exists === false);
});

await step('domain recon — example.com', async () => {
  const r = await runDomain('example.com', { ct: false, timeout: 15000 });
  check('A records resolved', r.data.dns.a.length >= 1, JSON.stringify(r.data.dns.a));
  check('RDAP registration parsed', !!r.data.rdap?.registrar && !!r.data.rdap?.created, JSON.stringify(r.data.rdap || {}).slice(0, 160));
  check('website probed (HTTP 200 + title)', r.data.website.ok && r.data.website.status === 200 && !!r.data.website.title);
  check('domain node carries registrar + nameservers', r.nodes.some((n) => n.type === 'domain' && n.props.registrar && (n.props.ns || []).length > 0));
  check('email security evaluated', r.data.security.spf !== undefined && r.data.security.dmarc !== undefined);
});

await step('certificate transparency — crt.sh (best effort)', async () => {
  const ct = await fetchCrtSh('github.com', { timeout: 25000 });
  if (ct.ok) { check('crt.sh returned subdomains for github.com', ct.subdomains.length > 0 && ct.certs > 0, `${ct.subdomains.length} subs`); }
  else { console.log(`  \x1b[33m• crt.sh unavailable right now (${ct.error}) — skipped (third-party flakiness, not a PANOPTES failure)\x1b[0m`); passed++; }
});

await step('IP intelligence — 8.8.8.8', async () => {
  const r = await runIp('8.8.8.8', { timeout: 15000 });
  check('RDAP network owner resolved', /google/i.test((r.data.rdap?.org || r.data.rdap?.name || '')), JSON.stringify(r.data.rdap || {}).slice(0, 160));
  check('reverse DNS dns.google', (r.data.ptr || []).some((p) => /dns\.google/i.test(p)), JSON.stringify(r.data.ptr));
  check('geolocation returned', !!r.data.geolocation && !!r.data.geolocation.country);
  check('asn node AS15169 + org + location', r.nodes.some((n) => n.type === 'asn' && /^as15169$/i.test(n.value)) && r.nodes.some((n) => n.type === 'org') && r.nodes.some((n) => n.type === 'location'));
});

await step('ASN intelligence — AS15169', async () => {
  const r = await runAsn('AS15169');
  check('RDAP autnum parsed', r.data.rdap?.start === 15169 && r.data.rdap?.handle === 'AS15169');
  check('announced prefixes listed', Array.isArray(r.data.info?.prefixes) && r.data.info.prefixes.length > 0);
  check('org node created', r.nodes.some((n) => n.type === 'org'));
});

await step('website teardown — example.com', async () => {
  const r = await runWeb('https://example.com', { timeout: 15000 });
  check('HTTP 200 + title', r.data.status === 200 && /Example Domain/i.test(r.data.title || ''));
  check('TLS certificate inspected', r.data.tls?.ok && r.data.tls.daysLeft > -30 && r.data.tls.san.length >= 1);
  check('security headers graded', r.data.security && /^[A-E]$/.test(r.data.security.grade));
  check('service + domain + cert nodes', r.nodes.some((n) => n.type === 'service') && r.nodes.some((n) => n.type === 'domain' && n.value === 'example.com') && r.nodes.some((n) => n.type === 'cert'));
  check('passive vulnerability scan produced findings', Array.isArray(r.data.vulns) && r.data.vulns.length > 0 && r.data.vulnSummary.total === r.data.vulns.length && /^[A-F]$/.test(r.data.vulnSummary.grade), JSON.stringify(r.data.vulnSummary));
  check('vulnerability findings + nodes carry evidence and remediation', r.findings.some((f) => f.vuln && f.vuln.evidence && f.vuln.remediation && f.vuln.cwe) && r.nodes.filter((n) => n.type === 'vuln').length === r.data.vulns.length);
  check('every vulnerability has id/title/severity/impact', r.data.vulns.every((v) => v.id && v.title && ['critical', 'high', 'medium', 'low', 'info'].includes(v.severity) && v.impact && v.remediation));
});

await step('geolocation — Eiffel Tower + OSM POIs + shadow', async () => {
  const r = await runGeo('48.8584,2.2945', { near: 120, time: '2025-06-21T14:00:00Z', limit: 25 });
  check('reverse geocode resolved', r.data.reverse?.ok && /Paris/i.test(r.data.reverse.displayName || ''), JSON.stringify(r.data.reverse || {}).slice(0, 120));
  check('OSM POIs found', r.data.pois?.count > 0 && r.data.pois.items.length > 0, `${r.data.pois?.count}`);
  check('solar/shadow computed', r.data.solar && r.data.solar.shadowLength > 0 && /NE|E/.test(r.data.solar.shadowCompass));
  check('location + poi nodes + evidence', r.nodes.some((n) => n.type === 'location') && r.nodes.some((n) => n.type === 'poi') && r.evidence.length >= 2);
});

await step('geolocation — forward geocode --at', async () => {
  const r = await runGeo('', { at: 'Eiffel Tower, Paris', pois: false, reverse: false });
  check('place name geocoded', Math.abs(r.data.lat - 48.858) < 0.02 && Math.abs(r.data.lon - 2.294) < 0.02, `${r.data.lat},${r.data.lon}`);
});

await step('metadata forensics (offline fixtures)', async () => {
  const r = await runMeta([fx.photo, fx.word, fx.doc], {});
  check('GPS extracted from JPEG', r.nodes.some((n) => n.type === 'location' && /48\.858/i.test(n.value)));
  check('DOCX author + company extracted', r.nodes.some((n) => n.type === 'person' && n.value === 'Ada Lovelace') && r.nodes.some((n) => n.type === 'org'));
  check('evidence hashed from file bytes', r.evidence.length === 3 && r.evidence.every((e) => /^[0-9a-f]{64}$/.test(e.sha256)));
});

await step('end-to-end investigation: meta → case → dossier → STIX', async () => {
  const out = await investigate({ module: 'meta', selector: fx.photo, opts: { files: [fx.photo] }, dir: path.join(home, 'cases') });
  check('case + graph persisted', out.case.nodes.size >= 4 && out.case.links.length >= 2 && fs.existsSync(out.jsonPath));
  const html = fs.readFileSync(out.htmlPath, 'utf8');
  check('interactive dossier written (> 25 KB, embedded JSON)', html.length > 25000 && html.includes('case-data') && html.includes('window.__panoptes'));
  const reloaded = Case.load(out.jsonPath);
  check('saved case reloads with identical stats', reloaded.stats().nodes === out.case.stats().nodes && reloaded.stats().evidence === out.case.stats().evidence);
  const pivot = out.case.suggestedPivots();
  check('pivot suggestions generated', pivot.length > 0 && pivot.some((p) => /geo --exif/.test(p.cmd)), JSON.stringify(pivot.map((p) => p.cmd)));
});

try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
console.log(`\n${failed === 0 ? '\x1b[1;32m' : '\x1b[1;31m'}${passed} passed, ${failed} failed\x1b[0m`);
if (failed) { console.log('\nFailures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
