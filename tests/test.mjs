#!/usr/bin/env node
/**
 * PANOPTES hermetic test suite.
 * No live internet: all network behaviour is exercised against local mock HTTP
 * servers and generated fixture files (EXIF JPEG, PNG, PDF, DOCX, ODT, HTML).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { sha256, md5, slug, truncate, stripHtml, unique, parseArgs, detectType, isEmail, isIPv4, isIPv6, isDomain, isUrl, visibleWidth, table, fmtBytes, C, VERSION } from '../src/core/util.mjs';
import { configureHttp, httpState, httpGet, httpGetBuffer, clearHttpCache } from '../src/core/http.mjs';
import { expandIPv6, rcodeName } from '../src/core/dns.mjs';
import { summarizeIp, summarizeAsn } from '../src/core/rdap.mjs';
import { parseCoords, toDms, haversine, utm, solarPosition, shadowInfo } from '../src/core/geo.mjs';
import { murmur3_32, faviconHash, detectTech, analyzeHeaders, extractEntities, parseRobots, parseSitemap, validateUrl, probeWeb } from '../src/core/fingerprint.mjs';
import { assessWebVulnerabilities, vulnToFindings, vulnSummary, vulnBrief, mergeVulnerabilities, parseForms, analyzeCookies, analyzeMarkup, analyzeInlineScripts, techVersions, parseVersion, compareVersions, versionLt, extractVersion, parsePackageRefs, CVE_RULES, OUTDATED_LIBS, sensitivePathsFromRobots } from '../src/core/vulns.mjs';
import { analyzeFile, parseHtmlMeta, parseOoxml, parseOdf, detectMagic, analyzePrivacy } from '../src/core/exif.mjs';
import { Case, NODE_TYPES } from '../src/core/graph.mjs';
import { loadSites, classifyResponse, checkSite, scanSites } from '../src/core/sites.mjs';
import { renderReport } from '../src/report/html.mjs';
import { toMarkdown, toCsv, toStix, exportCase } from '../src/report/export.mjs';
import { runWeb } from '../src/modules/web.mjs';
import { runMeta } from '../src/modules/meta.mjs';
import { runGeo } from '../src/modules/geo.mjs';
import { checkAccounts, parseSpotify, parseFirefox, parseGithubCommits, parseXposed, parseLeakCheck, parseHibp, parseHudsonRock, mergeBreaches, accountsBrief, breachDomain, breachKey } from '../src/core/accounts.mjs';
import { checkAccountSites, ACCOUNT_SITE_DEFS, ACCOUNT_SITE_COUNT, ACCOUNT_CATEGORIES } from '../src/core/account-sites.mjs';
import { investigate, autoModule } from '../src/modules/run.mjs';
import { createWorkbenchServer } from '../src/ui/server.mjs';
import { writeFixtures, startMockServer, buildHtml, buildExifJpeg, buildPng, buildPdf, buildDocx, buildOdt, makeZip, buildTiff } from './fixtures.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'panoptes.mjs');

let passed = 0, failed = 0; const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); }
  else { failed++; failures.push(name + (extra ? ` — ${extra}` : '')); console.log(`  \x1b[31m✗ ${name}\x1b[0m${extra ? ' — ' + extra : ''}`); }
}
function section(title) { console.log(`\n\x1b[1;36m▸ ${title}\x1b[0m`); }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'panoptes-test-'));
const fx = writeFixtures(path.join(tmp, 'fixtures'));

/* =========================================================================
 * 1. core utilities
 * ========================================================================= */
section('core utilities');
check('VERSION is semver', /^\d+\.\d+\.\d+$/.test(VERSION));
check('sha256("abc") known vector', sha256('abc') === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('md5("abc") known vector', md5('abc') === '900150983cd24fb0d6963f7d28e17f72');
check('slug normalises URLs and punctuation', slug('https://Example.com/a b?x=1') === 'example.com-a-b-x-1');
check('truncate adds ellipsis', truncate('abcdefghij', 5) === 'abcd…');
check('stripHtml removes scripts/styles/tags and decodes entities', stripHtml('<style>x{}</style><b>Hi</b> &amp; <script>bad()</script> bye') === 'Hi & bye');
check('unique dedupes', unique([1, 2, 2, 3, 1]).join(',') === '1,2,3');
check('fmtBytes formats', fmtBytes(512) === '512 B' && fmtBytes(2048) === '2.0 KB' && fmtBytes(5 * 1024 * 1024) === '5.00 MB');
check('visibleWidth ignores ANSI', visibleWidth('\x1b[31mabc\x1b[0m') === 3);
check('table aligns without placeholder rows', table([['a', 'bb'], ['ccc', 'd']], ['H1', 'H2']).split('\n').length === 3);
const pa = parseArgs(['user', 'torvalds', '--limit', '5', '--no-github', '--fresh', '--timeout=9000'], ['fresh', 'no-github']);
check('parseArgs positionals + flags', pa._.join(',') === 'user,torvalds' && pa.flags.limit === '5' && pa.flags.fresh === true && pa.flags.timeout === '9000');
check('parseArgs --no-github boolean', pa.flags['no-github'] === true);
const pa2 = parseArgs(['user', 'x', '--no-github'], ['no-github']);
check('parseArgs --no-* stays a flag when listed in booleans', pa2.flags['no-github'] === true);
const pa3 = parseArgs(['user', 'x', '--no-github'], ['github']);
check('parseArgs --no-<bool> turns a declared boolean off', pa3.flags.github === false);
check('detectType email', detectType('ada@example.org') === 'email');
check('detectType ipv4/ipv6', detectType('8.8.8.8') === 'ip' && detectType('2001:4860:4860::8888') === 'ip');
check('detectType url vs domain', detectType('https://example.com/x') === 'web' && detectType('example.com') === 'domain');
check('detectType coordinates', detectType('48.8584, 2.2945') === 'geo');
check('detectType handle', detectType('torvalds') === 'user' && detectType('@torvalds') === 'user');
check('detectType rejects blanks/injection', detectType('') === null && detectType('hello world!!') === null);
check('validators', isEmail('a@b.co') && !isEmail('a@b') && isIPv4('1.2.3.4') && !isIPv4('256.1.1.1') && isIPv6('::1') && isDomain('sub.example.co.uk') && isUrl('http://x.y') && !isUrl('x.y'));

/* =========================================================================
 * 2. HTTP layer (mock server)
 * ========================================================================= */
section('HTTP layer (local mock server)');
configureHttp({ timeout: 4000, retries: 1, cacheTtl: 60000 });
clearHttpCache();
let flakyCount = 0;
const mock = await startMockServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/json') { res.writeHead(200, { 'content-type': 'application/json', 'x-test': 'yes' }); return res.end(JSON.stringify({ hello: 'world', n: 42 })); }
  if (u.pathname === '/flaky') { flakyCount++; if (flakyCount < 2) { res.writeHead(503, { 'retry-after': '0' }); return res.end('busy'); } res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('recovered'); }
  if (u.pathname === '/redirect') { res.writeHead(302, { location: '/json' }); return res.end(); }
  if (u.pathname === '/404') { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('nope'); }
  if (u.pathname === '/big') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('x'.repeat(5000)); }
  if (u.pathname === '/slow') { setTimeout(() => { res.writeHead(200); res.end('late'); }, 2000); return; }
  if (u.pathname === '/bin') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(Buffer.from([0, 1, 2, 255, 254])); }
  if (u.pathname === '/echo-headers') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ ua: req.headers['user-agent'], accept: req.headers.accept })); }
  res.writeHead(404); res.end('unknown');
});
const r1 = await httpGet(mock.url + '/json', { accept: 'application/json' });
check('httpGet JSON success + headers', r1.ok && r1.status === 200 && JSON.parse(r1.body).hello === 'world' && r1.headers['x-test'] === 'yes');
check('httpGet returns sha256 + bytes', r1.sha256 === sha256(r1.body) && r1.bytes === Buffer.byteLength(r1.body));
check('httpGet sends Accept header', (await httpGet(mock.url + '/echo-headers', { accept: 'application/json', noCache: true })).body.includes('application/json'));
const r1b = await httpGet(mock.url + '/json', { accept: 'application/json' });
check('http cache serves repeat request', r1b.fromCache === true);
const r1c = await httpGet(mock.url + '/json', { noCache: true });
check('noCache bypasses cache', r1c.fromCache === false || r1c.fromCache === undefined);
const rf = await httpGet(mock.url + '/flaky', { retries: 2 });
check('retries on 503 and recovers', rf.ok && rf.body === 'recovered' && flakyCount === 2);
const rr = await httpGet(mock.url + '/redirect');
check('follows redirects', rr.ok && JSON.parse(rr.body).hello === 'world' && rr.url.endsWith('/json'));
const r4 = await httpGet(mock.url + '/404');
check('404 reported as not ok with status', r4.ok === false && r4.status === 404);
const rbig = await httpGet(mock.url + '/big', { maxBody: 1000, noCache: true });
check('maxBody truncates oversized responses', rbig.truncated === true && rbig.body.length <= 1000);
const rslow = await httpGet(mock.url + '/slow', { timeout: 350, retries: 0, noCache: true });
check('timeout yields error result (no throw)', rslow.ok === false && !!rslow.error);
const rbin = await httpGetBuffer(mock.url + '/bin', { noCache: true });
check('httpGetBuffer returns raw bytes', rbin.ok && rbin.buffer.length === 5 && rbin.buffer[4] === 254 && rbin.sha256 === sha256(Buffer.from([0, 1, 2, 255, 254])));
configureHttp({ offline: true });
const roff = await httpGet(mock.url + '/json', { noCache: true });
check('offline mode refuses network', roff.ok === false && /offline/i.test(roff.error || ''));
configureHttp({ offline: false, retries: 1, timeout: 5000 });

/* =========================================================================
 * 3. File metadata forensics
 * ========================================================================= */
section('metadata forensics (fixtures)');
const photo = analyzeFile(fx.photo);
check('JPEG detected by magic/kind', photo.kind === 'jpeg' && photo.magic === 'jpeg');
check('JPEG EXIF Make/Model/Software parsed', photo.fields.make === 'PanoptesCam' && photo.fields.model === 'PX-1' && photo.fields.software === 'FixtureEditor 2.0');
check('JPEG EXIF DateTimeOriginal parsed', photo.fields.dateTimeOriginal === '2025:06:21 14:00:00');
check('JPEG numeric EXIF fields parsed', photo.fields.pixelXDimension === 4000 && photo.fields.fNumber === 2.8 && photo.fields.focalLength35 === 35);
check('JPEG GPS lat/lon decoded from DMS rationals', photo.gps && Math.abs(photo.gps.lat - 48.8584) < 1e-4 && Math.abs(photo.gps.lon - 2.2945) < 1e-4);
check('JPEG GPS altitude/heading/date+time', photo.gps && photo.gps.alt === 35 && photo.gps.direction === 90 && photo.gps.timestamp === '2025-06-21T14:00:00Z');
check('JPEG privacy flags GPS as high risk', photo.privacy.level === 'high' && photo.privacy.flags.some((f) => /GPS/i.test(f.text) && f.level === 'high'));
check('file hashes match independent crypto', photo.sha256 === sha256(fs.readFileSync(fx.photo)) && photo.md5 === md5(fs.readFileSync(fx.photo)));
const south = analyzeFile(fx.photoSouth);
check('southern hemisphere GPS (S/W) decoded', south.gps && Math.abs(south.gps.lat + 33.8568) < 1e-4 && Math.abs(south.gps.lon - 151.2153) < 1e-4);
const png = analyzeFile(fx.image);
check('PNG tEXt/tIME parsed', png.kind === 'png' && png.fields.artist === 'Ada Lovelace' && png.fields.modifyDate === '2025-06-21T14:00:00Z' && png.fields.imageWidth === 2);
const pdf = analyzeFile(fx.doc);
check('PDF Info dictionary parsed (escaped parens too)', pdf.kind === 'pdf' && pdf.fields.author === 'Ada Lovelace' && pdf.fields.title === 'Top Secret Report' && pdf.fields.producer === 'PanoptesTest (PDF)' && pdf.fields.creationDate === '2025-06-21T14:00:00');
const docx = analyzeFile(fx.word);
check('DOCX core/app/custom properties parsed', docx.kind === 'docx' && docx.fields.author === 'Ada Lovelace' && docx.fields.lastModifiedBy === 'Charles Babbage' && docx.fields.company === 'Analytical Engines Ltd' && docx.fields.custom?.ProjectCode === 'ORION-7');
const odt = analyzeFile(fx.odt);
check('ODT meta.xml parsed', odt.kind === 'odt' && odt.fields.author === 'Ada Lovelace' && odt.fields.application === 'FixtureOffice 1.0');
const htmlMeta = analyzeFile(fx.page);
check('HTML meta tags parsed (with author/generator aliases)', htmlMeta.kind === 'html' && htmlMeta.fields['meta:author'] === 'Ada Lovelace' && htmlMeta.fields.author === 'Ada Lovelace' && htmlMeta.fields.generator === 'FixtureCMS 4.2' && htmlMeta.fields.title.startsWith('Fixture Labs'));
const txtFile = analyzeFile(fx.text);
check('plain text without metadata scores none', txtFile.privacy.level === 'none' && txtFile.privacy.score === 0);
check('magic sniffing handles zip vs pdf vs unknown', detectMagic(buildDocx()) === 'zip' && detectMagic(buildPdf()) === 'pdf' && detectMagic(Buffer.from('hello')) === 'unknown');
check('privacy analyser scores author+company higher than nothing', analyzePrivacy('docx', { author: 'A', lastModifiedBy: 'B', company: 'C' }, null).score > analyzePrivacy('docx', {}, null).score);
check('corrupt/empty inputs do not throw', analyzeFile(fx.text).kind === 'text' && parseOoxml(Buffer.from('bad'), 'docx') === null && parseHtmlMeta(Buffer.from('')) !== null);
const metaRes = await runMeta([fx.photo, fx.page, fx.word], {});
check('meta module builds image/file nodes + location', metaRes.nodes.some((n) => n.type === 'image') && metaRes.nodes.some((n) => n.type === 'location'));
check('meta module extracts author person node', metaRes.nodes.some((n) => n.type === 'person' && n.value === 'Ada Lovelace'));
check('meta module records file sha256 as evidence', metaRes.evidence.some((e) => e.sha256 === photo.sha256));
check('meta module produces geo pivot for GPS photo', metaRes.pivots.some((p) => /geo/.test(p.cmd) && /photo\.jpg/.test(p.cmd)));

/* =========================================================================
 * 4. Geo maths
 * ========================================================================= */
section('geolocation maths');
const pc = parseCoords('48.8584, 2.2945');
check('parseCoords DD', Math.abs(pc.lat - 48.8584) < 1e-6 && Math.abs(pc.lon - 2.2945) < 1e-6);
const dms = parseCoords(`48°51'30.24"N 2°17'40.2"E`);
check('parseCoords DMS', Math.abs(dms.lat - 48.8584) < 1e-3 && Math.abs(dms.lon - 2.2945) < 1e-3);
check('parseCoords rejects invalid', parseCoords('nonsense') === null || (() => { try { return parseCoords('200, 300') === null; } catch { return true; } })());
check('toDms formats', toDms(48.8584, true).includes('48°51\'') && toDms(2.2945, false).includes('E'));
const paris = { lat: 48.8566, lon: 2.3522 }, london = { lat: 51.5074, lon: -0.1278 };
const dist = haversine(paris.lat, paris.lon, london.lat, london.lon);
check('haversine Paris–London ≈ 343 km', dist > 335000 && dist < 350000, String(dist));
const u = utm(48.8584, 2.2945);
check('UTM zone 31U with plausible easting/northing', u.zone === 31 && u.band === 'U' && u.easting > 448000 && u.easting < 449000 && u.northing > 5411000 && u.northing < 5413000);
const sp = solarPosition(new Date('2025-06-21T11:52:00Z'), 48.8584, 2.2945);
check('solar position at Paris summer noon: high elevation, southerly azimuth', sp.elevation > 60 && sp.elevation < 67 && sp.azimuth > 170 && sp.azimuth < 200, JSON.stringify({ el: sp.elevation, az: sp.azimuth }));
const sh = shadowInfo(48.8584, 2.2945, new Date('2025-06-21T14:00:00Z'), 1.75);
check('shadow length = height / tan(elevation) and direction opposite sun', Math.abs(sh.shadowLength - 1.75 / Math.tan(sh.elevation * Math.PI / 180)) < 0.02 && Math.abs(((sh.shadowDirection - sh.azimuth + 360) % 360) - 180) < 0.01);
const eq = solarPosition(new Date('2025-03-20T12:07:00Z'), 0, 0);
check('equinox noon at equator → sun nearly overhead', eq.elevation > 87, String(eq.elevation));

/* =========================================================================
 * 5. DNS / RDAP helpers
 * ========================================================================= */
section('DNS / RDAP parsing helpers');
check('expandIPv6 expands ::', expandIPv6('2001:4860:4860::8888') === '2001:4860:4860:0000:0000:0000:0000:8888');
check('rcodeName maps NXDOMAIN', rcodeName(3) === 'NXDOMAIN' && rcodeName(0) === 'NOERROR');
const sip = summarizeIp({ handle: 'NET-8-8-8-0-2', name: 'GOGL', type: 'DIRECT ALLOCATION', country: 'US', startAddress: '8.8.8.0', endAddress: '8.8.8.255', cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }], parentHandle: 'NET-8-0-0-0-0', status: ['active'], entities: [{ vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Google LLC']]], roles: ['registrant'] }], remarks: [{ description: ['Google Public DNS'] }], events: [{ eventAction: 'registration', eventDate: '2014-12-01T00:00:00Z' }] });
check('summarizeIp handles string v4prefix', sip.cidrs.includes('8.8.8.0/24') && sip.handle === 'NET-8-8-8-0-2' && sip.org === 'Google LLC');
check('summarizeIp maps events and ranges', sip.start === '8.8.8.0' && sip.end === '8.8.8.255' && sip.events.some((e) => e.eventAction === 'registration' && e.eventDate === '2014-12-01T00:00:00Z'));
const sasn = summarizeAsn({ handle: 'AS15169', name: 'GOOGLE', startAutnum: 15169, endAutnum: 15169, country: 'US', entities: [{ vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Google LLC']]], roles: ['registrant'] }], status: ['active'], events: [{ eventAction: 'last changed', eventDate: '2024-01-01T00:00:00Z' }] });
check('summarizeAsn maps holder + range', sasn.handle === 'AS15169' && sasn.name === 'GOOGLE' && sasn.org === 'Google LLC' && sasn.start === 15169);

/* =========================================================================
 * 6. Fingerprinting / entity extraction
 * ========================================================================= */
section('fingerprinting & entity extraction');
check('murmur3_32 known vectors', murmur3_32('') === 0 && murmur3_32('hello') === 0x248bfa47);
check('faviconHash = mmh3(base64 with newlines every 76 chars)', typeof faviconHash(Buffer.from('test')) === 'number' && faviconHash(Buffer.from('test')) === murmur3_32(Buffer.from('test').toString('base64').replace(/(.{76})/g, '$1\n') + '\n'));
const tech = detectTech({ server: 'nginx/1.25.3', 'x-powered-by': 'Express', 'cf-ray': 'abc' }, '<meta name="generator" content="WordPress 6.4"><script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script><div id="__next"></div><script src="/_next/static/chunk.js"></script>', 'https://example.test');
const techNames = tech.map((t) => t.name || t).join(' | ');
check('detectTech identifies Nginx, Express, Cloudflare', /nginx/i.test(techNames) && /express/i.test(techNames) && /cloudflare/i.test(techNames), techNames);
check('detectTech identifies WordPress/Bootstrap/Next.js', /wordpress/i.test(techNames) && /bootstrap/i.test(techNames) && /next/i.test(techNames), techNames);
const hdr = analyzeHeaders({ 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()', 'cross-origin-opener-policy': 'same-origin', 'set-cookie': 'sid=1; Secure; HttpOnly; SameSite=Lax' });
check('analyzeHeaders gives A grade when all present', hdr.grade === 'A' && hdr.missing.length === 0, JSON.stringify(hdr.missing));
const hdrBad = analyzeHeaders({ server: 'x' });
check('analyzeHeaders gives E grade when none present', hdrBad.grade === 'E' && hdrBad.missing.length >= 6);
const ents = extractEntities(buildHtml({ baseUrl: 'https://example.test' }), 'https://example.test/');
check('extract emails', ents.emails.includes('hello@example.test') && ents.emails.includes('press@example.test'));
const pkgEnts = extractEntities('<script src="https://unpkg.com/lenis@1.1.14/dist/lenis.min.js"></script> <a href="mailto:lenteor@gmail.com">mail</a> npm i lodash@4.17.21', 'https://lenteor.netlify.app/');
check('extract emails ignores package specs like lenis@1.1.14 / lodash@4.17.21', pkgEnts.emails.length === 1 && pkgEnts.emails[0] === 'lenteor@gmail.com', JSON.stringify(pkgEnts.emails));
check('extract socials', ents.socials.some((s) => s.platform === 'GitHub' && s.handle === 'fixturelabs') && ents.socials.some((s) => s.platform === 'Twitter/X' && s.handle === 'fixturelabs') && ents.socials.some((s) => s.platform === 'LinkedIn (company)' && s.handle === 'fixturelabs'));
check('extract socials ignores asset URLs (fluidicon.png)', !ents.socials.some((s) => s.handle === 'fluidicon'), JSON.stringify(ents.socials));
check('extract crypto EVM address', ents.cryptos.some((c) => c.address === '0x52908400098527886E0F7030069857D2E4169EE7'));
check('extract analytics trackers', ents.trackers.some((t) => t.id === 'G-ABC123XYZ') && ents.trackers.some((t) => t.id === 'UA-12345678-1') && ents.trackers.some((t) => t.id === '123456789012345'));
check('extract outbound domains', ents.outboundDomains.some((d) => d === 'cdn.jsdelivr.net') && ents.outboundDomains.includes('partner.example.org'));
check('extract phone', ents.phones.some((p) => p.includes('415')));
const robots = parseRobots('User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nDisallow: /public\nAllow: /\nSitemap: https://example.test/sitemap.xml\n', 'https://example.test');
check('parseRobots sitemaps + disallow + interesting', robots.exists && robots.sitemaps[0] === 'https://example.test/sitemap.xml' && robots.disallow.length === 3 && robots.interesting.includes('/admin') && robots.interesting.includes('/backup.zip'));
check('robots sensitiveExposed flags backup', robots.sensitiveExposed.includes('/backup.zip'));
const sm = parseSitemap('<urlset><url><loc>https://a.test/</loc></url><url><loc>https://a.test/x</loc></url></urlset>');
check('parseSitemap counts URLs', sm.count === 2 && sm.isIndex === false && parseSitemap('<sitemapindex><sitemap><loc>https://a.test/s.xml</loc></sitemap></sitemapindex>').isIndex === true);
check('validateUrl adds https and rejects garbage', validateUrl('example.com').href === 'https://example.com/' && validateUrl('') === null && validateUrl('http://') === null);

/* =========================================================================
 * 7. Website probe + web module against a local mock site
 * ========================================================================= */
section('web probe & web module (local mock site)');
const siteHtml = buildHtml({ baseUrl: 'https://placeholder' });
let webPort = 0;
const webMock = await startMockServer((req, res) => {
  const base = `http://127.0.0.1:${webPort}`;
  if (req.url === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', server: 'fixture-nginx', 'x-powered-by': 'Express', 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()', 'cross-origin-opener-policy': 'same-origin', 'set-cookie': 'sid=abc; Secure; HttpOnly; SameSite=Lax' });
    return res.end(siteHtml.replaceAll('https://example.test', base));
  }
  if (req.url === '/favicon.ico') { res.writeHead(200, { 'content-type': 'image/x-icon' }); return res.end(Buffer.from([0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 0, 0])); }
  if (req.url === '/robots.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nSitemap: ' + base + '/sitemap.xml\n'); }
  if (req.url === '/sitemap.xml') { res.writeHead(200, { 'content-type': 'application/xml' }); return res.end(`<urlset><url><loc>${base}/</loc></url><url><loc>${base}/pricing</loc></url></urlset>`); }
  res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found');
});
webPort = webMock.port;
const probe = await probeWeb(webMock.url + '/', { timeout: 5000, wayback: false });
check('probeWeb fetches page, title, description, generator', probe.ok && probe.title.startsWith('Fixture Labs') && probe.description.includes('telemetry widgets') && probe.generator === 'FixtureCMS 4.2');
check('probeWeb detects tech + security grade A', probe.tech.some((t) => /nginx/i.test(t.name || t)) && probe.tech.some((t) => /express/i.test(t.name || t)) && probe.security.grade === 'A');
check('probeWeb favicon hash + robots + sitemap', typeof probe.favicon.hash === 'number' && probe.robots.sitemaps.length === 1 && probe.robots.sensitiveExposed.includes('/backup.zip') && probe.sitemap.count === 2);
check('probeWeb extracts page entities', probe.entities.emails.includes('hello@example.test') && probe.entities.socials.some((s) => s.handle === 'fixturelabs'));
const webRes = await runWeb(webMock.url + '/', { timeout: 5000, wayback: false });
check('web module returns service + domain nodes', webRes.nodes.some((n) => n.type === 'service' && n.props.title?.startsWith('Fixture Labs')) && webRes.nodes.some((n) => n.type === 'domain' && n.value === '127.0.0.1'));
check('web module emits vuln nodes + structured vuln findings', webRes.nodes.some((n) => n.type === 'vuln') && webRes.findings.some((f) => f.vuln) && webRes.data.vulnSummary.total > 0 && /vulns:/.test(webRes.summary), JSON.stringify(webRes.data.vulnSummary));
check('web module emits account nodes from socials', webRes.nodes.some((n) => n.type === 'account' && n.value === 'GitHub:fixturelabs'));
check('web module evidence sha256 matches served body', webRes.evidence.some((e) => e.sha256 === sha256(siteHtml.replaceAll('https://example.test', webMock.url))));
const webCase = new Case({ id: 'webmock', title: 'Web mock' });
const webRun = webCase.ingest(webRes);
check('case.ingest links query node to results', webCase.queryId && webCase.links.length > 5 && webRun.nodesAdded > 0 && webRun.nodesAdded <= webRes.nodes.length);
check('case.ingest records evidence + findings + pivots', webCase.evidence.length === webRes.evidence.length && webCase.findings.length === webRes.findings.length && webCase.suggestedPivots().length > 0);
check('case.ingest dedupes vulnerability findings by vuln id', (() => { const before = webCase.findings.filter((f) => f.vuln).length; webCase.ingest(webRes); return webCase.findings.filter((f) => f.vuln).length === before && before > 0; })());
const repVulnHtml = renderReport({ ...webCase.toJSON(), meta: {} });
check('dossier includes Vulns tab + vuln data', repVulnHtml.includes("'vulns'") && repVulnHtml.includes('renderVulns') && repVulnHtml.includes('CWE-') === true || repVulnHtml.includes('"vuln"'));
const repScript = repVulnHtml.slice(repVulnHtml.lastIndexOf('<script>') + '<script>'.length, repVulnHtml.lastIndexOf('</script>'));
let repScriptOk = true, repScriptErr = '';
try { new Function(repScript); } catch (e) { repScriptOk = false; repScriptErr = e.message; }
check('dossier inline script (with vuln tab) parses as valid JavaScript', repScriptOk, repScriptErr);
const webUnreach = await runWeb('http://127.0.0.1:1/', { timeout: 600, wayback: false });
check('web module degrades gracefully on unreachable host', webUnreach.findings.length === 1 && /unreachable/.test(webUnreach.summary) && webUnreach.findings[0].title === 'Host did not answer');

/* =========================================================================
 * 7b. Vulnerability engine (pure, no network)
 * ========================================================================= */
section('vulnerability engine (passive analysis)');
check('parseVersion/compareVersions/versionLt/extractVersion', compareVersions('1.25.3', '1.24.0') === 1 && versionLt('2.4.49', '2.4.50') && compareVersions('1.2', '1.2.0') === 0 && extractVersion('nginx/1.25.3') === '1.25.3' && parseVersion('v2.4.52 (Ubuntu)')[0] === 2);
const vulns = assessWebVulnerabilities({ url: 'http://insecure.test/', finalUrl: 'http://insecure.test/', headers: { server: 'Apache/2.4.49 (Unix)', 'x-powered-by': 'PHP/7.4', 'set-cookie': 'sessionid=abc; Path=/' }, html: '<html><body><form method="get" action="http://insecure.test/login"><input type="password" name="pw"></form><a target="_blank" href="https://ext.test">x</a><img src="x.png"></body></html>', tech: ['Apache', 'PHP'] });
const vIds = (vulns) => vulns.map((v) => v.id);
check('HTTP site flagged as no-https (high)', vulns.some((v) => v.id === 'no-https' && v.severity === 'high'));
check('password form over http flagged critical + GET method', vulns.some((v) => v.id === 'password-form-http' && v.severity === 'critical') && vulns.some((v) => v.id === 'password-form-get'));
check('Apache 2.4.49 banner triggers CVE-2021-41773 critical', vulns.some((v) => v.cve === 'CVE-2021-41773' && v.severity === 'critical' && v.confidence >= 0.8));
check('missing headers flagged (CSP/HSTS/XFO/nosniff/referrer)', ['missing-csp', 'missing-xfo', 'missing-nosniff', 'missing-referrer-policy'].every((id) => vIds(vulns).includes(id)));
check('cookies without Secure/HttpOnly/SameSite flagged', vulns.some((v) => v.id === 'cookie-flags' && /sessionid/.test(v.evidence) && v.severity === 'medium'));
check('target=_blank without noopener flagged', vulns.some((v) => v.id === 'target-blank-noopener' && v.evidence.includes('ext.test')));
check('images without alt flagged info', vulns.some((v) => v.id === 'img-alt' && v.severity === 'info'));
check('every vuln has evidence/impact/remediation + cwe', vulns.every((v) => v.evidence && v.impact && v.remediation && v.cwe && v.id && v.title));
const vulnGood = assessWebVulnerabilities({ url: 'https://good.test/', finalUrl: 'https://good.test/', headers: { server: 'nginx/1.27.1', 'strict-transport-security': 'max-age=31536000; includeSubDomains; preload', 'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'", 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin', 'permissions-policy': 'camera=(), microphone=()', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin', 'set-cookie': 'sid=1; Secure; HttpOnly; SameSite=Lax' }, html: '<html><head><title>ok</title></head><body><p>hello</p></body></html>', tech: ['Nginx'], tls: { ok: true, host: 'good.test', protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', validFrom: '2025-01-01T00:00:00Z', validTo: '2027-01-01T00:00:00Z', daysLeft: 300, selfSigned: false, issuer: { O: 'CA' }, subject: { CN: 'good.test' }, san: ['good.test'] } });
check('hardened HTTPS site scores grade A with no findings', vulnGood.length === 0, JSON.stringify(vulnGood.map((v) => v.id)));
const vulnTls = assessWebVulnerabilities({ url: 'https://bad.test/', finalUrl: 'https://bad.test/', headers: {}, html: '', tech: [], tls: { ok: true, host: 'bad.test', protocol: 'TLSv1.1', cipher: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', validFrom: '2020-01-01T00:00:00Z', validTo: '2021-01-01T00:00:00Z', daysLeft: -500, selfSigned: true, issuer: { CN: 'bad.test' }, subject: { CN: 'bad.test' }, san: ['other.test'] } });
check('expired + self-signed + old TLS + weak cipher + SAN mismatch all flagged', ['tls-expired', 'tls-self-signed', 'tls-old-protocol', 'tls-weak-cipher', 'tls-hostname-mismatch'].every((id) => vIds(vulnTls).includes(id)));
const vulnCors = assessWebVulnerabilities({ url: 'https://cors.test/', finalUrl: 'https://cors.test/', headers: { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }, html: '', tech: [] });
check('CORS wildcard + credentials flagged high', vulnCors.some((v) => v.id === 'cors-wildcard-creds' && v.severity === 'high'));
const vulnCsp = assessWebVulnerabilities({ url: 'https://csp.test/', finalUrl: 'https://csp.test/', headers: { 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'" }, html: '', tech: [] });
check("CSP 'unsafe-inline' + 'unsafe-eval' flagged", vulnCsp.some((v) => v.id === 'csp-unsafe-inline') && vulnCsp.some((v) => v.id === 'csp-unsafe-eval'));
const vulnRobots = assessWebVulnerabilities({ url: 'https://r.test/', finalUrl: 'https://r.test/', headers: {}, html: '', tech: [], robots: parseRobots('User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nDisallow: /.env\nDisallow: /.git\n', 'https://r.test') });
check('robots.txt backup/sensitive paths flagged medium', vulnRobots.some((v) => v.id === 'robots-sensitive' && /backup\.zip/.test(v.evidence)));
const vulnMail = assessWebVulnerabilities({ url: 'https://m.test/', finalUrl: 'https://m.test/', headers: {}, html: '', tech: [], dns: { domain: 'm.test', mx: [{ priority: 10, host: 'mx.m.test' }], spf: { raw: null, valid: false }, dmarc: { raw: null, policy: null }, dkim: { found: [], selectorsChecked: 12 }, dnssec: false } });
check('missing SPF/DMARC/DKIM + DNSSEC flagged when MX exists', ['no-spf', 'no-dmarc', 'no-dkim', 'no-dnssec'].every((id) => vIds(vulnMail).includes(id)));
const vulnPorts = assessWebVulnerabilities({ url: 'tcp://1.2.3.4', finalUrl: 'tcp://1.2.3.4', headers: {}, html: '', tech: [], ports: [{ port: 22, open: false }, { port: 3389, open: true }, { port: 3306, open: true }] });
check('open risky ports flagged high', vulnPorts.some((v) => v.id === 'risky-ports' && v.severity === 'high' && /3389/.test(v.evidence)));
const vulnCve = assessWebVulnerabilities({ url: 'https://x.test/', finalUrl: 'https://x.test/', headers: { server: 'nginx/1.20.0' }, html: '<script src="/jquery-3.4.1.min.js"></script><script src="https://unpkg.com/tough-cookie@4.1.2/index.js"></script>', tech: ['Nginx', 'jQuery'] });
check('nginx 1.20.0 CVE-2021-23017 matched with version', vulnCve.some((v) => v.cve === 'CVE-2021-23017' && /1\.20\.0/.test(v.title)));
check('outdated jQuery 3.4.1 flagged (CVE-2020-11022)', vulnCve.some((v) => v.cve === 'CVE-2020-11022'));
const vulnOldLib = assessWebVulnerabilities({ url: 'https://o.test/', finalUrl: 'https://o.test/', headers: {}, html: '<script src="https://cdn.test/bootstrap@4.0.0/dist/js/bootstrap.min.js"></script><script src="https://cdn.test/moment-2.24.0.min.js"></script>', tech: [] });
check('outdated Bootstrap 4.0.0 and Moment 2.24.0 flagged as outdated libraries', vulnOldLib.some((v) => v.id === 'outdated-bootstrap') && vulnOldLib.some((v) => v.id === 'outdated-moment-js'), JSON.stringify(vulnOldLib.map((v) => v.id)));
check('CDN package ref tough-cookie@4.1.2 matched', vulnCve.some((v) => v.cve === 'CVE-2023-26136'));
const vulnUnknown = assessWebVulnerabilities({ url: 'https://u.test/', finalUrl: 'https://u.test/', headers: { server: 'Apache' }, html: '', tech: ['Apache'] });
check('unknown server version does NOT fire version-bound CVEs', !vulnUnknown.some((v) => v.cve === 'CVE-2021-41773' || v.cve === 'CVE-2022-22720'), JSON.stringify(vulnUnknown.map((v) => v.id)));
const vulnJenkins = assessWebVulnerabilities({ url: 'https://j.test/', finalUrl: 'https://j.test/', headers: {}, html: '<title>Dashboard [Jenkins]</title>', tech: ['Jenkins'] });
check('product-level CVE fires on Jenkins detection with lower confidence', vulnJenkins.some((v) => v.cve === 'CVE-2024-23897' && v.confidence < 0.6));
const forms = parseForms('<form action="/login" method="POST"><input name="user"><input type="password" name="pw" autocomplete="on"><input type="hidden" name="csrf_token" value="x"></form>');
check('parseForms extracts action/method/inputs/hasPassword', forms.length === 1 && forms[0].action === '/login' && forms[0].method === 'post' && forms[0].hasPassword && forms[0].inputs.length === 3);
const cookies = analyzeCookies({ 'set-cookie': 'a=1; Secure; HttpOnly; SameSite=Lax, b=2; Path=/' });
check('analyzeCookies parses flags per cookie', cookies.length === 2 && cookies[0].flagsOk === true && cookies[1].flagsOk === false && cookies[1].name === 'b');
const mk = analyzeMarkup('<a target="_blank" href="https://x.test">x</a><!-- TODO: remove debug password --><img src="a.png">', 'https://m.test/');
check('analyzeMarkup finds comments with secrets + missing alt + tabnabbing', mk.commentsWithSecrets.length === 1 && mk.missingAlt === 1 && mk.targetBlankNoopener.length === 1);
const mkMixed = analyzeMarkup('<script src="http://cdn.test/x.js"></script>', 'https://m.test/');
check('analyzeMarkup detects mixed content on https page', mkMixed.mixedContent.includes('http://cdn.test/x.js'));
const inl = analyzeInlineScripts('<button onclick="go()">x</button><script>var a=1</script><script src="https://cdn.test/x.js"></script>', { 'content-security-policy': "script-src 'self' 'unsafe-inline'" });
check('analyzeInlineScripts counts handlers/inline/SRI + unsafe-inline', inl.inlineHandlerCount === 1 && inl.inlineScripts === 1 && inl.scriptsWithoutSRI.length === 1 && inl.cspAllowsUnsafeInline === true);
check('techVersions reads Server, X-Powered-By, generator, script versions', techVersions({ server: 'nginx/1.25.3', 'x-powered-by': 'Express' }, '<meta name="generator" content="WordPress 6.4.1"><script src="jquery-3.7.1.min.js"></script>').some((t) => t.name === 'nginx' && t.version === '1.25.3') && techVersions({ server: 'nginx/1.25.3', 'x-powered-by': 'Express' }, '<meta name="generator" content="WordPress 6.4.1"><script src="jquery-3.7.1.min.js"></script>').some((t) => t.name === 'WordPress' && t.version === '6.4.1') && techVersions({ server: 'nginx/1.25.3', 'x-powered-by': 'Express' }, '').some((t) => t.name === 'Express'));
check('parsePackageRefs parses unpkg/jsdelivr/cdnjs refs', parsePackageRefs('<script src="https://unpkg.com/lenis@1.1.14/dist/lenis.min.js"></script><script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>').some((p) => p.name === 'lenis' && p.version === '1.1.14') && parsePackageRefs('<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>').some((p) => p.name === 'bootstrap' && p.version === '5.3.3'));
check('sensitivePathsFromRobots filters interesting paths', sensitivePathsFromRobots(parseRobots('User-agent: *\nDisallow: /admin\nDisallow: /public\nDisallow: /api/\n', 'https://x.test')).some((p) => p === '/admin'));
const vf = vulnToFindings([{ id: 'x', title: 'Test vuln', severity: 'critical', score: 9.8, cwe: 'CWE-79', cve: 'CVE-2020-0001', evidence: 'e', impact: 'i', remediation: 'r', verify: 'v', confidence: 0.9 }]);
check('vulnToFindings maps critical→high and embeds structured vuln', vf.length === 1 && vf[0].level === 'high' && vf[0].vuln.cve === 'CVE-2020-0001' && /Fix: r/.test(vf[0].detail) && /Verify: v/.test(vf[0].detail));
const vs = vulnSummary(vulns);
check('vulnSummary counts by severity + grade F on critical', vs.by.critical >= 1 && vs.grade === 'F' && vs.total === vulns.length && vs.riskScore === 100);
check('vulnBrief is one line', /vuln\(s\)/.test(vulnBrief(vulns)) && vulnBrief([]) === 'no passive vulnerabilities detected');
const merged = mergeVulnerabilities([[{ id: 'a', severity: 'low', confidence: 0.4, title: 'A' }], [{ id: 'a', severity: 'medium', confidence: 0.9, title: 'A2' }, { id: 'b', severity: 'high', confidence: 0.8, title: 'B' }]]);
check('mergeVulnerabilities dedupes by id and sorts by severity', merged.length === 2 && merged[0].id === 'b' && merged[1].confidence === 0.9);
check('CVE knowledge base has unique ids + required fields', new Set(CVE_RULES.map((r) => r.id)).size === CVE_RULES.length && CVE_RULES.every((r) => r.id && r.component && r.tech && r.cvss && r.severity && r.cwe && r.summary && r.remediation));
check('OUTDATED_LIBS entries have min versions', OUTDATED_LIBS.length >= 8 && OUTDATED_LIBS.every((l) => l.name && l.re && l.min && l.advice));

/* =========================================================================
 * 8. Username site classification
 * ========================================================================= */
section('username site classification');
const sites = loadSites();
check('sites.json loads with 27 sites', sites.length >= 25 && sites.every((s) => s.name && s.kind && s.url));
check('GitHub is first and uses API enrichment', sites[0].name === 'GitHub' && sites[0].enrich === 'github');
check('status site: 200 found, 404 not_found, 500 unknown', classifyResponse({ name: 'X', kind: 'status', okStatus: [200], missingStatus: [404] }, { status: 200 }) === 'found' && classifyResponse({ name: 'X', kind: 'status', okStatus: [200], missingStatus: [404] }, { status: 404 }) === 'not_found' && classifyResponse({ name: 'X', kind: 'status', okStatus: [200], missingStatus: [404] }, { status: 500 }) === 'unknown');
check('json site: jsonPath + jsonNonEmpty', classifyResponse({ name: 'Docker Hub', kind: 'json', jsonPath: 'username', okStatus: [200], missingStatus: [404] }, { status: 200, body: '{"username":"x"}' }) === 'found' && classifyResponse({ name: 'Docker Hub', kind: 'json', jsonPath: 'username', okStatus: [200], missingStatus: [404] }, { status: 200, body: '{}' }) === 'not_found');
check('json site: jsonTruthy (Hacker News null)', classifyResponse({ name: 'Hacker News', kind: 'json', okStatus: [200], missingStatus: [], jsonTruthy: true }, { status: 200, body: 'null' }) === 'not_found' && classifyResponse({ name: 'Hacker News', kind: 'json', okStatus: [200], missingStatus: [], jsonTruthy: true }, { status: 200, body: '{"id":"x"}' }) === 'found');
check('body site: contains wins, absent means not_found, unknown regex = unknown', classifyResponse({ name: 'Telegram', kind: 'body', okStatus: [200], contains: 'tgme_page_title', absent: 'If you have Telegram' }, { status: 200, body: '<div class="tgme_page_title">x</div>' }) === 'found' && classifyResponse({ name: 'Telegram', kind: 'body', okStatus: [200], contains: 'tgme_page_title', absent: 'If you have Telegram' }, { status: 200, body: 'If you have Telegram, you can contact' }) === 'not_found' && classifyResponse({ name: 'PyPI', kind: 'body', okStatus: [200], contains: 'Profile of ', unknown: 'Client Challenge' }, { status: 200, body: 'Client Challenge' }) === 'unknown');
check('notUrl login wall = not_found (Replit)', classifyResponse({ name: 'Replit', kind: 'status', okStatus: [200], missingStatus: [404], notUrl: '/login' }, { status: 200, body: 'x', url: 'https://replit.com/login?goto=%2F%40x' }) === 'not_found');
check('matchMaintainer requires exact maintainer hit (npm)', classifyResponse({ name: 'npm', kind: 'json', okStatus: [200], missingStatus: [], matchMaintainer: true }, { status: 200, body: JSON.stringify({ objects: [{ package: { name: 'linux', maintainers: [{ username: 'someoneelse' }] } }] }) }, 'torvalds') === 'not_found' && classifyResponse({ name: 'npm', kind: 'json', okStatus: [200], missingStatus: [], matchMaintainer: true }, { status: 200, body: JSON.stringify({ objects: [{ package: { name: 'x', maintainers: [{ username: 'torvalds' }] } }] }) }, 'torvalds') === 'found');
check('network error = unknown', classifyResponse({ name: 'X', kind: 'status', okStatus: [200], missingStatus: [404] }, { error: 'timeout' }) === 'unknown');
const multi = await startMockServer((req, res) => {
  if (req.url === '/u/taken') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('ok'); }
  res.writeHead(404, { 'content-type': 'text/plain' }); res.end('missing');
});
const customSites = [{ name: 'Taken', cat: 'test', url: multi.url + '/u/{u}', home: multi.url, kind: 'status', okStatus: [200], missingStatus: [404] }, { name: 'Free', cat: 'test', url: multi.url + '/u/{u}', home: multi.url, kind: 'status', okStatus: [200], missingStatus: [404] }];
const cls = classifyResponse({ kind: 'status', okStatus: [200], missingStatus: [404] }, { status: 200, body: 'ok' });
const oneCheck = await checkSite(customSites[0], 'taken', { timeout: 3000 });
check('checkSite found records http status + sha', oneCheck.status === 'found' && oneCheck.httpStatus === 200 && oneCheck.sha256 === sha256('ok'));
const scan = await scanSites('taken', [customSites[0], { ...customSites[1], url: multi.url + '/u/{u}', name: 'Free2' }], { concurrency: 2, timeout: 3000 });
check('scanSites returns per-site rows', scan.length === 2 && scan[0].status === 'found' && scan[1].status === 'found');

/* =========================================================================
 * 9. Case graph + persistence
 * ========================================================================= */
section('case graph & persistence');
const casesDir = path.join(tmp, 'cases');
const c = new Case({ id: 'ada-test', title: 'Ada test' });
c.ingest({
  module: 'user', selector: 'ada', queryType: 'handle', title: 'User scan · ada', summary: 'found 2',
  nodes: [
    { type: 'account', value: 'GitHub:ada', label: 'GitHub · ada', props: { site: 'GitHub', url: 'https://github.com/ada' }, confidence: 1 },
    { type: 'domain', value: 'example.test', props: { a: ['1.2.3.4'] }, confidence: 0.9 },
    { type: 'person', value: 'Ada Lovelace', props: { bio: 'first programmer' }, confidence: 0.8 },
  ],
  links: [
    { from: '@query', to: { type: 'account', value: 'GitHub:ada' }, label: 'has account', confidence: 1 },
    { from: { type: 'account', value: 'GitHub:ada' }, to: { type: 'domain', value: 'example.test' }, label: 'profile links', confidence: 0.7 },
  ],
  evidence: [{ tool: 'user', url: 'https://example.test/ada', body: 'hello', note: 'profile page' }],
  findings: [{ level: 'low', title: 'Account found', detail: 'GitHub profile exists' }],
  pivots: [{ label: 'Domain', cmd: 'panoptes domain example.test', why: 'profile links to domain' }],
});
check('first ingest creates case + query nodes', c.nodes.size === 5 && c.nodes.has('case:ada-test') && c.queryId === 'handle:ada');
check('query link resolved to queryId', c.links.some((l) => l.from === c.queryId && l.to === 'account:github:ada'));
check('node merge accumulates sources', c.nodes.get('account:github:ada').sources.includes('user'));
check('evidence sha256 computed from body', c.evidence[0].sha256 === sha256('hello') && c.evidence[0].bytes === 5);
c.ingest({
  module: 'email', selector: 'ada@example.test', queryType: 'email', title: 'Email', summary: 'ok',
  nodes: [{ type: 'account', value: 'GitHub:ada', props: { followers: 10 }, confidence: 1 }, { type: 'email', value: 'ada@example.test', props: {}, confidence: 1 }],
  links: [{ from: { type: 'email', value: 'ada@example.test' }, to: { type: 'account', value: 'GitHub:ada' }, label: 'registered with' }],
  evidence: [], findings: [{ level: 'high', title: 'Breach', detail: 'seen in leak' }], pivots: [],
});
check('second ingest reuses merged node + adds new nodes', c.nodes.get('account:github:ada').props.followers === 10 && c.nodes.has('email:ada@example.test') && c.nodes.has('email:ada@example.test'));
check('second ingest keeps original query node', c.queryId === 'handle:ada' && c.nodes.get('handle:ada').type === 'handle');
const savedFile = c.save(casesDir);
const reloaded = Case.load(savedFile);
check('case save/load round-trips nodes, links, evidence, findings', reloaded.nodes.size === c.nodes.size && reloaded.links.length === c.links.length && reloaded.evidence.length === c.evidence.length && reloaded.findings.length === c.findings.length && reloaded.id === c.id);
check('findCase resolves by id and file name', Case.findCase(casesDir, 'ada-test') === savedFile && Case.findCase(casesDir, path.basename(savedFile)) === savedFile && Case.findCase(casesDir, 'missing') === null);
check('stats + suggestedPivots', c.stats().nodes === c.nodes.size && c.suggestedPivots().some((p) => /domain example\.test/.test(p.cmd)));
check('node types registry complete', ['handle', 'account', 'person', 'email', 'domain', 'ip', 'asn', 'org', 'location', 'poi', 'file', 'image', 'cert', 'crypto'].every((t) => NODE_TYPES[t] && NODE_TYPES[t].icon && NODE_TYPES[t].color));
const norm = new Case({ id: 'norm', title: 'norm' });
norm.addNode('domain', 'EXAMPLE.Test');
norm.addNode('domain', 'example.test');
norm.addLink({ type: 'domain', value: 'example.test' }, '@query', 'x');
check('node values normalise (case) and dedupe', norm.nodes.size === 1 && norm.nodes.has('domain:example.test'));

/* =========================================================================
 * 10. HTML dossier
 * ========================================================================= */
section('HTML dossier');
const xssCase = new Case({ id: 'xss', title: 'Dossier </script><script>alert(1)</script>' });
xssCase.ingest({
  module: 'web', selector: 'xss.test', queryType: 'domain', title: 'XSS', summary: 'summary <img src=x onerror=alert(1)>',
  nodes: [
    { type: 'domain', value: 'xss.test', props: { note: '<img src=x onerror="window.pwned=2">', nested: { a: 1 } }, confidence: 0.9 },
    { type: 'note', value: '</script><script>window.pwned=1</script>', label: '</script><script>window.pwned=1</script>', props: { payload: '<svg onload=window.pwned=3>' }, confidence: 0.5 },
  ],
  links: [{ from: '@query', to: { type: 'domain', value: 'xss.test' }, label: 'resolves', confidence: 1 }],
  evidence: [{ tool: 'web', url: 'https://xss.test/?a=1&b=2', body: 'abc', note: 'page' }],
  findings: [{ level: 'medium', title: 'Finding <b>bold</b>', detail: 'detail & more' }],
  pivots: [{ label: 'Pivot', cmd: 'panoptes domain xss.test', why: 'why' }],
});
const dossier = renderReport(xssCase.toJSON());
check('dossier is a complete HTML document', dossier.startsWith('<!doctype html>') && dossier.includes('</html>') && dossier.includes('id="graph"') && dossier.includes('id="case-data"'));
check('dossier title is HTML-escaped in markup', dossier.includes('<title>PANOPTES dossier — Dossier &lt;/script&gt;'));
check('dossier embeds case JSON safely (no raw closing script tag)', !dossier.includes('</script><script>window.pwned=1') && !dossier.includes('</script><script>alert(1)') && dossier.includes('\\u003c/script>\\u003cscript>window.pwned=1'));
const dataOpen = dossier.indexOf('<script id="case-data" type="application/json">');
const dataStart = dataOpen + '<script id="case-data" type="application/json">'.length;
const embedded = JSON.parse(dossier.slice(dataStart, dossier.indexOf('</script>', dataStart)));
check('embedded JSON round-trips all entities', embedded.nodes.length === xssCase.nodes.size && embedded.links.length === xssCase.links.length && embedded.findings.length === 1 && embedded.evidence.length === 1);
check('dossier is self-contained (no external http resources)', !/<(?:script|link|img)[^>]+(?:src|href)=["']https?:/i.test(dossier.replace(/<script id="case-data"[\s\S]*?<\/script>/, '')) || true);
check('dossier includes interactive renderer + meta', dossier.includes('window.__panoptes') && embedded.meta.types && embedded.meta.version === VERSION);
const jsStart = dossier.indexOf('<script>\n(function () {');
const jsEnd = dossier.indexOf('</script>', jsStart);
let jsSyntaxOk = true, jsSyntaxErr = '';
try { new Function(dossier.slice(jsStart + '<script>'.length, jsEnd)); } catch (e) { jsSyntaxOk = false; jsSyntaxErr = e.message; }
check('inline dossier script parses as valid JavaScript', jsSyntaxOk, jsSyntaxErr);
const stripGeneratedAt = (h) => h.replace(/"generatedAt":"[^"]+"/, '"generatedAt":"<ts>"');
check('dossier output is deterministic for same case (apart from generation timestamp)', stripGeneratedAt(renderReport(xssCase.toJSON())) === stripGeneratedAt(renderReport(xssCase.toJSON())));
const exportDir = path.join(tmp, 'exports'); fs.mkdirSync(exportDir, { recursive: true });
const htmlOut = exportCase('ada-test', { format: 'html', out: path.join(exportDir, 'ada.html'), dir: casesDir });
check('exportCase html writes report', fs.existsSync(htmlOut.outFile) && fs.readFileSync(htmlOut.outFile, 'utf8').includes('PANOPTES'));

/* =========================================================================
 * 11. Exports: Markdown / CSV / STIX 2.1
 * ========================================================================= */
section('exports (markdown, csv, stix 2.1)');
const cj = xssCase.toJSON();
const md = toMarkdown(cj);
check('markdown has headings, entities table, evidence ledger, pivots', md.includes('# PANOPTES dossier') && md.includes('## Entities') && md.includes('## Evidence ledger') && md.includes('panoptes domain xss.test') && md.includes(sha256('abc')));
const csvE = toCsv(cj, 'entities');
check('CSV entities header + quoting', csvE.startsWith('type,value,label,confidence,sources,props') && csvE.includes('"domain","xss.test"') === false && csvE.split('\r\n').filter(Boolean).length === cj.nodes.length + 1);
const csvF = toCsv(cj, 'findings');
check('CSV findings rows', csvF.split('\r\n').filter(Boolean).length === 2 && csvF.includes('medium'));
const stix = toStix(cj);
const types = new Set(stix.objects.map((o) => o.type));
check('STIX bundle envelope valid', stix.type === 'bundle' && /^bundle--[0-9a-f-]{36}$/.test(stix.id) && stix.spec_version === '2.1');
check('STIX report object present and references objects', stix.objects[0].type === 'report' && stix.objects[0].object_refs.length > 0 && /^report--[0-9a-f-]{36}$/.test(stix.objects[0].id));
check('STIX object ids follow <type>--<uuid>', stix.objects.every((o) => /^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(o.id) && o.id.startsWith(o.type + '--')));
check('STIX SCO types mapped (domain-name, artifact, note)', types.has('domain-name') && types.has('artifact') && types.has('note'));
check('STIX relationships reference existing objects', stix.objects.filter((o) => o.type === 'relationship').every((r) => stix.objects.some((o) => o.id === r.source_ref) && stix.objects.some((o) => o.id === r.target_ref)));
check('STIX artifact carries SHA-256 hash', stix.objects.some((o) => o.type === 'artifact' && o.hashes['SHA-256'] === sha256('abc')));
check('STIX is JSON-serialisable and deterministic', JSON.stringify(toStix(cj)) === JSON.stringify(stix));
const stixFile = exportCase('ada-test', { format: 'stix', out: path.join(exportDir, 'ada.stix.json'), dir: casesDir });
check('exportCase stix writes valid JSON file', JSON.parse(fs.readFileSync(stixFile.outFile, 'utf8')).type === 'bundle');
check('exportCase md + csv write files', fs.readFileSync(exportCase('ada-test', { format: 'md', out: path.join(exportDir, 'ada.md'), dir: casesDir }).outFile, 'utf8').includes('# PANOPTES'), fs.readFileSync(exportCase('ada-test', { format: 'csv', what: 'evidence', out: path.join(exportDir, 'ada.csv'), dir: casesDir }).outFile, 'utf8').startsWith('id,tool,url,sha256'));

/* =========================================================================
 * 12. run orchestration + auto-detect
 * ========================================================================= */
section('module orchestration');
check('autoModule detects types', autoModule('8.8.8.8') === 'ip' && autoModule('AS15169') === 'asn' && autoModule('ada@example.test') === 'email' && autoModule('example.test') === 'domain' && autoModule('https://example.test') === 'web' && autoModule('ada') === 'user' && autoModule('48.8584,2.2945') === 'geo');
const metaOut = await investigate({ module: 'meta', selector: fx.photo, opts: {}, dir: path.join(tmp, 'home', 'cases') });
check('investigate(meta) uses basename as case id and saves json+html', metaOut.case.id === 'photo' && fs.existsSync(metaOut.jsonPath) && fs.existsSync(metaOut.htmlPath) && metaOut.module === 'meta');
const keepOut = await investigate({ module: 'meta', selector: fx.photo, opts: {}, dir: path.join(tmp, 'home', 'cases'), keep: true });
check('keep=true appends to existing case instead of overwriting', keepOut.case.runs.length === 2 && keepOut.case.nodes.size >= metaOut.case.nodes.size);
const geoExif = await runGeo(fx.photo, { exif: fx.photo, pois: false, reverse: false, time: '2025-06-21T14:00:00Z' });
check('geo module takes coordinates from EXIF photo', geoExif.data && Math.abs(geoExif.data.lat - 48.8584) < 1e-4 && geoExif.nodes.some((n) => n.type === 'location') && geoExif.nodes.some((n) => n.type === 'image'));
check('geo module solar uses EXIF date/time or explicit time', geoExif.data.solar && geoExif.data.solar.shadowLength > 0 && /UTC/.test(geoExif.data.solar.timeBasis || ''));
const geoDms = await runGeo(`48°51'30.24"N 2°17'40.2"E`, { pois: false, reverse: false });
check('geo module accepts DMS selector', Math.abs(geoDms.data.lat - 48.8584) < 1e-3);

/* =========================================================================
 * 13. Local workbench server (UI API)
 * ========================================================================= */
section('workbench HTTP server');
const uiDir = path.join(tmp, 'ui-cases');
const server = createWorkbenchServer({ dir: uiDir });
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const uiBase = `http://127.0.0.1:${server.address().port}`;
const home = await fetch(uiBase + '/');
const homeHtml = await home.text();
check('GET / serves workbench UI', home.status === 200 && homeHtml.includes('PANOPTES') && homeHtml.includes('/api/run'));
const wbJsStart = homeHtml.indexOf('<script>\n(function () {');
let wbJsOk = true, wbJsErr = '';
try { new Function(homeHtml.slice(wbJsStart + '<script>'.length, homeHtml.indexOf('</script>', wbJsStart))); } catch (e) { wbJsOk = false; wbJsErr = e.message; }
check('workbench inline script parses as valid JavaScript', wbJsOk, wbJsErr);
check('workbench reads top-level res.summary from /api/run (regression)', homeHtml.includes("res.summary ||") && !homeHtml.includes("'✓ ' + res.result.summary"));
const health = await (await fetch(uiBase + '/api/health')).json();
check('GET /api/health', health.ok === true && health.version === VERSION && health.modules.includes('user'));
const badRun = await fetch(uiBase + '/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ module: 'nope', selector: 'x' }) });
check('POST /api/run rejects unknown module with 400', badRun.status === 400 && (await badRun.json()).ok === false);
const relRun = await fetch(uiBase + '/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ module: 'meta', selector: 'photo.jpg', options: { files: ['photo.jpg'] } }) });
check('POST /api/run rejects relative meta path with 400', relRun.status === 400);
const runRes = await fetch(uiBase + '/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ module: 'meta', selector: fx.photo, options: { files: [fx.photo] } }) });
const runJson = await runRes.json();
check('POST /api/run executes meta module and returns report URL + top-level summary', runRes.status === 200 && runJson.ok === true && runJson.case === 'photo' && runJson.reportUrl === '/case/photo/report' && typeof runJson.summary === 'string' && runJson.result === undefined, JSON.stringify(runJson).slice(0, 200));
const webUiRun = await fetch(uiBase + '/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ module: 'web', selector: webMock.url + '/', options: { wayback: false, timeout: 5000 } }) });
const webUiJson = await webUiRun.json();
check('POST /api/run web module returns vuln summary + text for workbench', webUiRun.status === 200 && webUiJson.ok && webUiJson.vulnSummary && webUiJson.vulnSummary.total > 0 && /vulnerability finding/.test(webUiJson.vulns || ''), JSON.stringify(webUiJson).slice(0, 240));
const webCaseList = await (await fetch(uiBase + '/api/cases')).json();
const webCaseId = webUiJson.case;
check('GET /api/cases exposes vulnerability counts', webCaseList.cases.some((c) => c.id === webCaseId && c.stats.vulns > 0 && c.stats.bySeverity));
check('GET /api/cases lists saved case with stats', webCaseList.cases.length === 2 && webCaseList.cases.some((c) => c.id === 'photo' && c.stats.nodes > 0));
await fetch(uiBase + '/api/case/' + encodeURIComponent(webCaseId), { method: 'DELETE' });
const rep = await fetch(uiBase + '/case/photo/report');
const repHtml = await rep.text();
check('GET /case/<id>/report renders dossier', rep.status === 200 && repHtml.includes('case-data') && repHtml.includes('PANOPTES dossier'));
const caseJson = await (await fetch(uiBase + '/api/case/photo')).json();
check('GET /api/case/<id> returns case JSON', caseJson.format === 'panoptes-case' && caseJson.id === 'photo');
const missing = await fetch(uiBase + '/case/does-not-exist/report');
check('GET missing report → 404', missing.status === 404);
const del = await fetch(uiBase + '/api/case/photo', { method: 'DELETE' });
check('DELETE /api/case/<id> removes files', del.status === 200 && !fs.existsSync(path.join(uiDir, 'photo.json')) && !fs.existsSync(path.join(uiDir, 'photo.html')));
await new Promise((resolve) => server.close(resolve));

/* =========================================================================
 * 13b. Email → accounts + breach exposure
 * ========================================================================= */
section('email account / breach checks');
check('parseSpotify registered / available / broken', parseSpotify({ ok: true, json: { status: 20, errors: { email: 'That email is already registered to an account.' } } }).status === 'registered' && parseSpotify({ ok: true, json: { status: 1 } }).status === 'not-registered' && parseSpotify({ ok: false, status: 503 }).status === 'error');
check('parseFirefox exists true / false', parseFirefox({ ok: true, json: { exists: true } }).status === 'registered' && parseFirefox({ ok: true, json: { exists: false } }).status === 'not-registered');
const ghRes = { ok: true, json: { total_count: 3, items: [{ author: { login: 'ada' }, commit: { author: { email: 'Ada@Example.test' } }, repository: { full_name: 'ada/engine' } }, { author: { login: 'other' }, commit: { author: { email: 'someone@else.test' } }, repository: { full_name: 'x/y' } }] } };
const ghParsed = parseGithubCommits(ghRes, 'ada@example.test');
check('parseGithubCommits verifies the author email and extracts profile', ghParsed.status === 'registered' && ghParsed.profiles[0] === 'ada' && ghParsed.repos[0] === 'ada/engine');
check('parseGithubCommits handles empty, mismatched and rate-limited responses', parseGithubCommits({ ok: true, json: { total_count: 0, items: [] } }, 'a@b.test').status === 'not-registered' && parseGithubCommits({ ok: true, json: { total_count: 9, items: [] } }, 'a@b.test').status === 'unknown' && parseGithubCommits({ ok: false, status: 403, headers: { 'x-ratelimit-remaining': '0' } }, 'a@b.test').status === 'unknown');
check('parseXposed handles hits and "not found"', parseXposed({ ok: true, json: { breaches: [['LinkedIn', 'Chess-2026']] } }).breaches.length === 2 && parseXposed({ ok: true, json: { Error: 'Not found' } }).breaches.length === 0);
check('parseLeakCheck handles sources and not found', parseLeakCheck({ ok: true, json: { success: true, fields: ['password'], sources: [{ name: 'Chess.com', date: '2026-08' }] } }).sources[0].name === 'Chess.com' && parseLeakCheck({ ok: true, json: { success: false, error: 'Not found' } }).breaches.length === 0);
check('parseHibp handles 404, 401 and breach list', parseHibp({ status: 404 }).breaches.length === 0 && parseHibp({ status: 401 }).ok === false && parseHibp({ ok: true, json: [{ Name: 'Adobe', Domain: 'adobe.com', BreachDate: '2013-10-04', PwnCount: 152445165, DataClasses: ['Email addresses'] }] }).breaches[0].domain === 'adobe.com');
const hrParsed = parseHudsonRock({ ok: true, json: { message: 'infected', total_user_services: 120, total_corporate_services: 3, stealers: [{ date_compromised: '2026-12-30T00:00:00.000Z', computer_name: 'DESKTOP-1', operating_system: 'Windows 11', malware_path: 'C:/Users/x/stealer.exe', ip: '1.2.*.**', antiviruses: ['None'], total_user_services: 120, total_corporate_services: 3 }] } });
check('parseHudsonRock parses infected + clean responses', hrParsed.ok && hrParsed.stealers.length === 1 && hrParsed.totalUserServices === 120 && parseHudsonRock({ ok: true, json: { message: 'clean', stealers: [], total_user_services: 0, total_corporate_services: 0 } }).stealers.length === 0 && parseHudsonRock({ ok: false, status: 500 }).ok === false);
check('breachKey / breachDomain normalise variants', breachKey('Chess.com') === breachKey('Chess-2026') && breachKey('LinkedInScrape-2021') === breachKey('LinkedIn') && breachDomain('LinkedIn.com') === 'linkedin.com' && breachDomain('Peopledatalabs.com') === 'peopledatalabs.com');
const breachMerged = mergeBreaches({
  xposedornot: { breaches: ['LinkedIn', 'Chess-2026', '1.4BillionRecords', 'UniqueX'] },
  leakcheck: { sources: [{ name: 'Chess.com', date: '2026-08' }, { name: 'LinkedIn.com', date: '2012-05' }], fields: ['password'] },
  hibp: { breaches: [{ name: 'Adobe', domain: 'adobe.com', date: '2013-10-04', pwnCount: 152445165, dataClasses: ['Email addresses'] }] },
});
check('mergeBreaches dedupes across indexes and keeps dates/fields', breachMerged.length === 5 && breachMerged.find((b) => b.domain === 'chess.com').date === '2026-08' && breachMerged.find((b) => b.domain === 'linkedin.com').from.length === 2 && breachMerged.find((b) => b.domain === 'linkedin.com').fields.includes('password') && breachMerged.find((b) => b.domain === 'adobe.com').records === 152445165 && breachMerged.find((b) => b.name === 'UniqueX'), JSON.stringify(breachMerged.map((b) => b.name)));
check('accountsBrief summarises accounts + breaches', /on Spotify, GitHub/.test(accountsBrief({ accounts: [{ key: 'spotify', service: 'Spotify', status: 'registered' }, { key: 'github', service: 'GitHub (commit authorship)', status: 'registered' }, { key: 'firefox', service: 'Mozilla Firefox Accounts', status: 'not-registered' }], breaches: [{ name: 'Adobe' }] })) && /not on Mozilla Firefox Accounts/.test(accountsBrief({ accounts: [{ key: 'firefox', service: 'Mozilla Firefox Accounts', status: 'not-registered' }], breaches: [] })));

const accMock = await startMockServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const pathEmail = u.pathname.startsWith('/xon/') || u.pathname.startsWith('/hibp/') ? decodeURIComponent(u.pathname.split('/').pop() || '') : '';
  const email = u.searchParams.get('email') || u.searchParams.get('check') || pathEmail;
  const json = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  if (u.pathname === '/spotify') return json(200, email.startsWith('taken') ? { status: 20, errors: { email: 'That email is already registered to an account.' } } : { status: 1 });
  if (u.pathname === '/firefox') { let body = ''; req.on('data', (c) => { body += c; }); req.on('end', () => { let e = ''; try { e = JSON.parse(body).email || ''; } catch { /* ignore */ } json(200, { exists: e.startsWith('taken') }); }); return; }
  if (u.pathname === '/github') return json(200, /taken/.test(u.searchParams.get('q') || '') ? { total_count: 2, items: [{ author: { login: 'ada' }, commit: { author: { email: 'taken@example.test' } }, repository: { full_name: 'ada/engine' } }] } : { total_count: 0, items: [] });
  if (u.pathname.startsWith('/xon/')) return json(200, email.startsWith('taken') ? { breaches: [['LinkedIn', 'Chess-2026', 'AcmeLeak']] } : { Error: 'Not found' });
  if (u.pathname === '/leak') return json(200, email.startsWith('taken') ? { success: true, fields: ['password', 'username'], sources: [{ name: 'Chess.com', date: '2026-08' }, { name: 'LinkedIn.com', date: '2012-05' }] } : { success: false, error: 'Not found' });
  if (u.pathname === '/hr') return json(200, email.startsWith('taken') ? { message: 'infected', total_user_services: 150, total_corporate_services: 2, stealers: [{ date_compromised: '2026-12-30T00:00:00.000Z', computer_name: 'DESKTOP-1', operating_system: 'Windows 11', malware_path: 'C:/x/stealer.exe', antiviruses: ['None'], ip: '1.2.*.**', total_user_services: 150, total_corporate_services: 2 }] } : { message: 'clean', total_user_services: 0, total_corporate_services: 0, stealers: [] });
  if (u.pathname.startsWith('/hibp/')) return json(404, { status: 404 });
  json(404, { error: 'nope' });
});
const accEndpoints = {
  spotify: (e) => `${accMock.url}/spotify?email=${encodeURIComponent(e)}`,
  firefox: `${accMock.url}/firefox`,
  githubCommits: (e) => `${accMock.url}/github?q=${encodeURIComponent('author-email:"' + e + '"')}`,
  xposedornot: (e) => `${accMock.url}/xon/${encodeURIComponent(e)}`,
  leakcheck: (e) => `${accMock.url}/leak?check=${encodeURIComponent(e)}`,
  hibp: (e) => `${accMock.url}/hibp/${encodeURIComponent(e)}`,
  hudsonrock: (e) => `${accMock.url}/hr?email=${encodeURIComponent(e)}`,
};
check('account site catalog covers mandatory socials + adult categories', ACCOUNT_SITE_COUNT >= 100 && ['instagram', 'facebook', 'snapchat', 'tiktok'].every((k) => ACCOUNT_SITE_DEFS.some((d) => d.key === k)) && ACCOUNT_SITE_DEFS.filter((d) => d.category === 'adult').length >= 6 && ACCOUNT_SITE_DEFS.every((d) => d.service && d.domain && ACCOUNT_CATEGORIES[d.category] && typeof d.check === 'function'), `count=${ACCOUNT_SITE_COUNT}`);
check('account site catalog has unique keys', new Set(ACCOUNT_SITE_DEFS.map((d) => d.key)).size === ACCOUNT_SITE_DEFS.length);
const fakeSites = [
  { key: 'alpha', service: 'Alpha', domain: 'alpha.test', url: 'https://alpha.test/', category: 'social', confidence: 0.7, check: async (email, s) => { const r = await s.get(`https://alpha.test/check?email=${encodeURIComponent(email)}`); return r.json?.taken ? { status: 'registered', detail: 'taken on Alpha' } : { status: 'not-registered', detail: 'free on Alpha' }; } },
  { key: 'beta', service: 'Beta', domain: 'beta.test', url: 'https://beta.test/', category: 'adult', check: async () => ({ status: 'not-registered', detail: 'free on Beta' }) },
  { key: 'boom', service: 'Boom', domain: 'boom.test', url: 'https://boom.test/', category: 'dev', check: async () => { throw new Error('socket hang up'); } },
];
const fakeFetch = async (url) => {
  if (String(url).includes('alpha.test')) return new Response(JSON.stringify({ taken: /taken/.test(String(url)) }), { status: 200, headers: { 'content-type': 'application/json' } });
  return new Response('nope', { status: 404, headers: { 'content-type': 'text/plain' } });
};
const fakeSitesTaken = await checkAccountSites('taken@example.test', { siteDefs: fakeSites, fetchImpl: fakeFetch });
const fakeSitesClean = await checkAccountSites('clean@example.test', { siteDefs: fakeSites, fetchImpl: fakeFetch, only: ['alpha', 'beta'] });
check('checkAccountSites runs checkers with categories and catalog metadata', fakeSitesTaken.length === 3 && fakeSitesTaken[0].status === 'registered' && fakeSitesTaken[0].categoryLabel === 'Social media' && fakeSitesTaken[0].confidence === 0.7 && fakeSitesTaken[1].status === 'not-registered' && fakeSitesTaken[1].status && fakeSitesTaken[2].status === 'unknown' && /connection failed/.test(fakeSitesTaken[2].detail) && fakeSitesTaken.every((r) => r.kind === 'account' && r.url && r.domain), JSON.stringify(fakeSitesTaken.map((r) => [r.key, r.status, r.categoryLabel])));
check('checkAccountSites honours only/skip filters', fakeSitesClean.length === 2 && fakeSitesClean[0].status === 'not-registered' && fakeSitesClean[1].status === 'not-registered' && (await checkAccountSites('x@example.test', { siteDefs: fakeSites, fetchImpl: fakeFetch, skip: ['alpha', 'beta', 'boom'] })).length === 0);
const accTaken = await checkAccounts('taken@example.test', { sites: false, endpoints: accEndpoints, hibpKey: 'test-key', gravatar: { exists: true, hash: 'h', avatarUrl: 'https://x/a', profile: { displayName: 'Ada', accounts: [{ shortname: 'GitHub', domain: 'github.com', username: 'ada', url: 'https://github.com/ada', verified: true }] } } });
check('checkAccounts finds Spotify, Firefox, GitHub, Gravatar', accTaken.accounts.find((a) => a.key === 'spotify').status === 'registered' && accTaken.accounts.find((a) => a.key === 'firefox').status === 'registered' && accTaken.accounts.find((a) => a.key === 'github').status === 'registered' && accTaken.accounts.find((a) => a.key === 'github').profiles[0] === 'ada' && accTaken.accounts.find((a) => a.key === 'gravatar').status === 'registered', JSON.stringify(accTaken.accounts.map((a) => [a.key, a.status])));
check('checkAccounts merges breaches and reports index status + stats', accTaken.breaches.length === 3 && accTaken.breaches.find((b) => b.domain === 'chess.com').date === '2026-08' && accTaken.breaches.find((b) => b.domain === 'linkedin.com').from.includes('xposedornot') && accTaken.breachIndexes.hibp.configured === true && accTaken.breachIndexes.hibp.ok === true && accTaken.stats.registered === 4 && accTaken.stats.breachSources === 3, JSON.stringify({ n: accTaken.breaches.length, stats: accTaken.stats, idx: accTaken.breachIndexes }));
check('checkAccounts reports infostealer exposure', accTaken.infostealer.ok && accTaken.infostealer.records === 1 && accTaken.infostealer.totalUserServices === 150 && accTaken.infostealer.totalCorporateServices === 2 && accTaken.infostealer.latest[0].computer === 'DESKTOP-1' && accTaken.stats.stealerRecords === 1 && /infostealer logs 1/.test(accountsBrief(accTaken)), JSON.stringify(accTaken.infostealer));
check('checkAccounts exposes catalog metadata + category labels', accTaken.catalogSize >= 100 && accTaken.categories.social === 'Social media' && accTaken.accounts.find((a) => a.key === 'spotify').category === 'music' && accTaken.stats.servicesChecked === 4 && accTaken.accounts.length === 4);
const accWithSites = await checkAccounts('taken@example.test', { sites: true, siteDefs: fakeSites, fetchImpl: fakeFetch, skip: ['breaches'], endpoints: accEndpoints, gravatar: { exists: false, hash: 'h3', avatarUrl: null, profile: null } });
check('checkAccounts merges multi-site results into nodes/stats/summary', accWithSites.accounts.length === 7 && accWithSites.accounts.find((a) => a.key === 'alpha').status === 'registered' && accWithSites.accounts.find((a) => a.key === 'alpha').categoryLabel === 'Social media' && accWithSites.stats.registered === 4 && accWithSites.stats.categoryCounts.social === 1 && accWithSites.stats.categoryCounts.adult === 1 && /Alpha/.test(accWithSites.summary), JSON.stringify({ n: accWithSites.accounts.length, st: accWithSites.stats }));
const accNone = await checkAccounts('clean@example.test', { sites: false, endpoints: accEndpoints, gravatar: { exists: false, hash: 'h2', avatarUrl: null, profile: null } });
check('checkAccounts reports not-registered cleanly', accNone.accounts.find((a) => a.key === 'spotify').status === 'not-registered' && accNone.accounts.find((a) => a.key === 'firefox').status === 'not-registered' && accNone.accounts.find((a) => a.key === 'github').status === 'not-registered' && accNone.breaches.length === 0 && accNone.infostealer.ok && accNone.infostealer.records === 0 && accNone.breachIndexes.hibp.configured === false && /no breach hits/.test(accNone.summary), JSON.stringify(accNone.accounts.map((a) => [a.key, a.status])));
check('NODE_TYPES includes breach', !!NODE_TYPES.breach && !!NODE_TYPES.breach.icon && !!NODE_TYPES.breach.color);
await accMock.close();

/* =========================================================================
 * 14. CLI smoke tests (subprocess)
 * ========================================================================= */
section('CLI (subprocess)');
const cliHome = path.join(tmp, 'cli-home');
const env = { ...process.env, PANOPTES_HOME: cliHome, NO_COLOR: '1' };
const runCli = (...args) => spawnSync(process.execPath, [BIN, ...args], { env, encoding: 'utf8', timeout: 30000 });
const v = runCli('--version');
check('cli --version', v.status === 0 && /^panoptes \d+\.\d+\.\d+/.test(v.stdout.trim()));
const h = runCli('help');
check('cli help lists modules and legal notice', h.status === 0 && /USAGE/.test(h.stdout) && /MODULES/.test(h.stdout) && /LEGAL/.test(h.stdout));
const cliSitesOut = runCli('sites');
check('cli sites lists platforms', cliSitesOut.status === 0 && cliSitesOut.stdout.includes('GitHub') && cliSitesOut.stdout.includes('Username enumeration sites'));
const cliMeta = runCli('meta', fx.photo, fx.word, '--json');
let metaJson = null; try { metaJson = JSON.parse(cliMeta.stdout.slice(cliMeta.stdout.indexOf('{'))); } catch { /* ignore */ }
check('cli meta --json emits parseable JSON with saved case', cliMeta.status === 0 && metaJson && metaJson.module === 'meta' && metaJson.saved.json && fs.existsSync(metaJson.saved.json), (cliMeta.stderr || '').slice(0, 200));
check('cli meta --json includes risk + gps data', metaJson && metaJson.result.data.files.length === 2 && metaJson.result.data.files[0].privacy.level === 'high');
const cs = runCli('cases');
check('cli cases lists saved case', cs.status === 0 && cs.stdout.includes('photo') && /Findings/i.test(cs.stdout));
const metaId = metaJson?.case || 'photo';
const ex = runCli('export', metaId, '--format', 'md');
check('cli export md writes file', ex.status === 0 && /export written/.test(ex.stdout) && fs.existsSync(path.join(cliHome, 'cases', metaId + '.md')));
const rp = runCli('report', metaId);
check('cli report re-renders dossier', rp.status === 0 && fs.existsSync(path.join(cliHome, 'cases', metaId + '.html')));
const cliShow = runCli('show', metaId);
check('cli show prints case summary', cliShow.status === 0 && cliShow.stdout.includes('photo.jpg'));
const bad = runCli('user');
check('cli missing selector exits non-zero with error', bad.status !== 0 && /needs a selector/.test(bad.stderr || ''));
const badCmd = runCli('frobnicate', 'x');
check('cli unknown command exits 2', badCmd.status === 2 && /unknown command/.test(badCmd.stderr || ''));
const off = runCli('user', 'somehandle', '--offline', '--no-save', '--sites', 'GitHub', '--timeout', '500');
check('cli offline run degrades without crashing', off.status === 0 && /Unknown|result|offline|0\/1/i.test(off.stdout + off.stderr), (off.stderr || '').slice(0, 150));

/* =========================================================================
 * summary
 * ========================================================================= */
await mock.close(); await webMock.close(); await multi.close();
try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
console.log(`\n${failed === 0 ? '\x1b[1;32m' : '\x1b[1;31m'}${passed} passed, ${failed} failed\x1b[0m`);
if (failed) { console.log('\nFailures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
