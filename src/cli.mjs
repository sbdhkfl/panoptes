import fs from 'node:fs';
import path from 'node:path';
import { parseArgs, flagStr, C, VERSION, casesDir, table, fmtBytes, fmtDate, isoNow, truncate, slug } from './core/util.mjs';
import { configureHttp, httpState } from './core/http.mjs';
import { Case, NODE_TYPES } from './core/graph.mjs';
import { investigate, writeReport, MODULES } from './modules/run.mjs';
import { exportCase } from './report/export.mjs';
import { loadSites } from './core/sites.mjs';
import { startWorkbench } from './ui/server.mjs';

const BOOL = ['json', 'no-save', 'no-report', 'fresh', 'offline', 'keep', 'no-github', 'no-gravatar', 'no-ct', 'no-pois', 'no-reverse', 'open', 'help', 'version', 'no-open', 'verbose'];

const LOGO = `
  ${C.cyanBold('╔══════════════════════════════════════════════╗')}
  ${C.cyanBold('║')}  ${C.bold('◉  PANOPTES')}  ${C.dim('OSINT entity-graph workbench')}  ${C.cyanBold('║')}
  ${C.cyanBold('╚══════════════════════════════════════════════╝')}`;

function helpText() {
  return `${LOGO}

${C.bold('USAGE')}
  panoptes <module> <selector> [options]
  panoptes vulns <url>                  passive vulnerability assessment of a website (alias: web --vulns)
  panoptes auto <selector>              detect the selector type and run the right module
  panoptes ui [--port 7777] [--open]    launch the local web workbench
  panoptes report <case> [--out f.html] re-render a case dossier
  panoptes export <case> --format md|json|csv|stix|html [--what entities|links|evidence|findings] [--out file]
  panoptes cases                        list saved cases
  panoptes show <case> [--json]         print a saved case
  panoptes sites                        list the username-enumeration sites
  panoptes geo --at "Eiffel Tower" | --exif photo.jpg | 48.8584,2.2945
  panoptes meta <file...>               offline metadata + EXIF/GPS forensics
  panoptes asn AS15169                  ASN holder + announced prefixes

${C.bold('MODULES')}
  ${C.cyan('user')} <handle>     username scan across ${loadSites().length} platforms + GitHub API (profile, orgs, repos, socials)
  ${C.cyan('email')} <addr>      MX server IPs, SPF/DMARC/DKIM/DNSSEC, Gravatar, account existence across 105+ sites (social, adult, dev, shopping…), breach & infostealer exposure
  ${C.cyan('domain')} <domain>   DNS, RDAP registration, certificate transparency, website headers/tech/TLS, vulnerabilities
  ${C.cyan('ip')} <ip>           RDAP network/ASN, reverse DNS, city geolocation, optional TCP connect scan, vulnerabilities
  ${C.cyan('web')} <url>         full page teardown: tech, security grade, favicon hash, robots/sitemap, entities, vulnerabilities
  ${C.cyan('geo')} <lat,lon>     reverse geocode, nearby OSM POIs, UTM/DMS, sun position & shadow estimate
  ${C.cyan('meta')} <files...>   JPEG EXIF/GPS, PNG chunks, PDF, DOCX/XLSX/PPTX, ODF, HTML metadata, privacy score
  ${C.cyan('asn')} <ASN>         ASN registration + prefixes + associated domains

${C.bold('OPTIONS')}
  --case <name>      case id (default: slug of selector)      --keep           merge into an existing case
  --json             print raw JSON to stdout                 --no-save        do not write cases/<id>.json
  --no-report        skip the HTML dossier                    --fresh          bypass the response cache
  --timeout <ms>     per-request timeout (default 15000)      --offline        no network (meta works offline)
  --sites a,b        user: restrict to these site names       --limit <n>      user: first N sites / geo: POI limit
  --no-github        user: skip GitHub API enrichment         --no-gravatar    email: skip Gravatar
  --no-accounts      email: skip all account-existence & breach checks (HIBP_API_KEY env enables HIBP)
  --no-sites         email: skip the multi-site catalog, keep core accounts + breaches
  --only-sites a,b   email: run only these site keys (e.g. facebook,instagram,snapchat,tiktok,pornhub)
  --site-timeout <ms> email: per-site timeout for the catalog (default 12000)
  --no-ct            domain: skip crt.sh                      --no-pois        geo: skip Overpass POIs
  --near <m>         geo: POI radius (default 150)            --time <iso>     geo: UTC timestamp for solar analysis
  --height <m>       geo: object height for shadow (1.75)     --ports 22,80,443  ip: explicit TCP connect scan
  --at <place>       geo: forward-geocode a place name        --exif <file>    geo: take coordinates/time from a photo

${C.bold('LEGAL')}  Use only on assets you own or are explicitly authorised to assess.
`;
}

function parseCommon(flags) {
  configureHttp({ timeout: flags.timeout ? Number(flags.timeout) : 15000, fresh: !!flags.fresh, offline: !!flags.offline });
}

function optsFor(module, flags, positional) {
  const opts = {};
  if (flags.sites) opts.sites = String(flags.sites).split(',').map((s) => s.trim()).filter(Boolean);
  if (flags.limit) opts.limit = Number(flags.limit);
  if (flags.concurrency) opts.concurrency = Number(flags.concurrency);
  if (flags.timeout) opts.timeout = Number(flags.timeout);
  if (module === 'user') opts.github = !flags['no-github'];
  if (module === 'email') {
    opts.gravatar = !flags['no-gravatar'];
    if (flags['no-accounts']) opts.accounts = false;
    if (flags['no-sites']) opts.sites = false;
    if (flags['only-sites']) opts.onlySites = String(flags['only-sites']).split(',').map((s) => s.trim()).filter(Boolean);
    if (flags['site-timeout']) opts.siteTimeout = Number(flags['site-timeout']);
  }
  if (module === 'domain') opts.ct = !flags['no-ct'];
  if (module === 'ip' && flags.ports) opts.ports = String(flags.ports).split(',').map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0 && n < 65536);
  if (module === 'geo') {
    if (flags.at) opts.at = String(flags.at);
    if (flags.exif) opts.exif = String(flags.exif);
    if (flags.near) opts.near = Number(flags.near);
    if (flags.limit) opts.limit = Number(flags.limit);
    if (flags.time) opts.time = String(flags.time);
    if (flags.height) opts.height = Number(flags.height);
    opts.pois = !flags['no-pois']; opts.reverse = !flags['no-reverse'];
  }
  if (module === 'meta') { opts.files = positional; }
  return opts;
}

const LEVEL_COLOR = { high: C.redBold, medium: C.yellowBold, low: C.cyan, info: C.dim };
const LEVEL_ICON = { high: '■', medium: '▲', low: '●', info: '·' };
const VULN_COLOR = { critical: C.redBold, high: C.redBold, medium: C.yellowBold, low: C.cyan, info: C.dim };
const VULN_ICON = { critical: '✖', high: '✖', medium: '▲', low: '●', info: '·' };
const VULN_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function printVulns(vulns) {
  if (!vulns || !vulns.length) return;
  const sorted = [...vulns].sort((a, b) => (VULN_ORDER[a.severity] ?? 9) - (VULN_ORDER[b.severity] ?? 9) || (b.score || 0) - (a.score || 0));
  console.log(`\n  ${C.bold('VULNERABILITIES')} ${C.dim('(passive analysis — nothing was attacked)')}`);
  for (const v of sorted) {
    const col = VULN_COLOR[v.severity] || C.dim;
    const tags = [v.cve, v.cwe, v.owasp].filter(Boolean).join(' · ');
    console.log(`  ${col((VULN_ICON[v.severity] || '·') + ' ' + String(v.severity).toUpperCase().padEnd(8))} ${C.bold(v.title)}${tags ? C.dim('  (' + tags + ')') : ''}${v.score ? C.dim('  cvss≈' + v.score) : ''}${v.confidence != null && v.confidence < 0.7 ? C.dim('  confidence ' + Math.round(v.confidence * 100) + '%') : ''}`);
    if (v.evidence) console.log(`      ${C.dim('evidence')}  ${truncate(v.evidence, 200)}`);
    if (v.impact) console.log(`      ${C.dim('impact  ')}  ${truncate(v.impact, 200)}`);
    if (v.remediation) console.log(`      ${C.dim('fix     ')}  ${truncate(v.remediation, 200)}`);
    if (v.verify) console.log(`      ${C.dim('verify  ')}  ${truncate(v.verify, 200)}`);
  }
}

function printHuman(out) {
  const { result, case: c } = out;
  console.log('');
  console.log(`  ${C.cyanBold('◉')} ${C.bold(result.title)}  ${C.dim(`(${out.elapsedMs} ms · module ${out.module})`)}`);
  console.log(`  ${C.dim('▸')} ${result.summary}`);
  console.log('');
  const run = c.runs[c.runs.length - 1];
  const addedNodes = (result.nodes || []);
  // pretty tables for key node types
  if (out.module === 'user') {
    const accts = addedNodes.filter((n) => n.type === 'account');
    const rows = accts.map((n) => [n.props.site || n.label, C.green('FOUND'), truncate(n.props.url, 58), truncate(n.props.hints?.title || n.props.hints?.displayName || n.props.hints?.bio || '', 40)]);
    if (rows.length) console.log(table(rows, [C.bold('Platform'), C.bold('Status'), C.bold('Profile URL'), C.bold('Hint')]));
    const unknown = (result.data?.unknown || []);
    if (unknown.length) console.log(`\n  ${C.dim('Unknown (blocked / rate-limited): ' + unknown.join(', '))}`);
  }
  if (out.module === 'domain') {
    const d = c.nodes.get(`domain:${result.selector}`);
    const p = d?.props || {};
    const rows = [
      ['A / AAAA', `${(p.a || []).join(', ') || '—'}${p.aaaa?.length ? ' · ' + p.aaaa.length + ' IPv6' : ''}`],
      ['NS', (p.ns || []).join(', ') || '—'],
      ['MX', (p.mx || []).map((m) => `${m.priority} ${m.host}`).join(', ') || '—'],
      ['Registrar', p.registrar ? p.registrar + (p.rdapScope ? ` (parent domain ${p.rdapScope})` : '') : '—'],
      ['Created', (p.created || '—').toString().slice(0, 10) + ' · expires ' + (p.expires || '—').toString().slice(0, 10)],
      ['Registrant', p.registrant || '—'],
      ['SPF', p.emailSecurity?.spf ? truncate(p.emailSecurity.spf, 70) : 'missing'],
      ['DMARC', p.emailSecurity?.dmarc || 'missing'],
      ['DKIM selectors', (p.emailSecurity?.dkimSelectors || []).join(', ') || 'not found'],
      ['DNSSEC', p.dnssec ? 'signed' : 'not detected'],
      ['Subdomains (CT)', p.subdomains?.length ? `${p.subdomains.length}${p.subdomains.length >= 120 ? '+' : ''} — ${p.subdomains.slice(0, 6).join(', ')}` : '—'],
      ['Website', p.website ? `HTTP ${p.website.status} · ${p.website.title || 'no title'} · ${p.website.server || 'server ?'} · headers ${p.website.security?.grade}` : 'unreachable'],
      ['Favicon hash', p.website?.favicon ?? '—'],
      ['Wayback', p.website?.wayback?.available ? p.website.wayback.url : 'no snapshot'],
    ];
    console.log(table(rows.map(([k, v]) => [C.bold(k), v])));
  }
  if (out.module === 'email') {
    const d = result.data;
    const rows = [
      ['Address', d.email], ['Provider', d.provider || '—'], ['Disposable', d.disposable ? C.yellowBold('YES') : 'no'],
      ['MX', d.dns.mx.map((m) => m.host).join(', ') || 'none'], ['SPF', d.security.spf.raw || 'missing'], ['DMARC', d.security.dmarc?.raw || 'missing'],
      ['DKIM', d.security.dkim.found.map((x) => x.selector).join(', ') || 'not found'], ['DNSSEC', d.security.dnssec ? 'signed' : 'not detected'],
      ['Gravatar', d.gravatar?.exists ? 'found' : 'not found'],
      ['Gravatar name', d.gravatar?.profile?.displayName || '—'], ['Gravatar accounts', (d.gravatar?.profile?.accounts || []).map((a) => a.shortname || a.domain).join(', ') || '—'],
    ];
    rows.push(['Mail server IPs', (d.mxHosts || []).map((m) => `${m.host} → ${[...(m.a || []), ...(m.aaaa || [])].join(', ') || 'no A/AAAA'}`).join(' · ') || 'none']);
    console.log(table(rows.map(([k, v]) => [C.bold(k), v])));
    if (d.accounts) {
      const accs = d.accounts.accounts.filter((a) => a.status !== 'skipped');
      const reg = accs.filter((a) => a.status === 'registered');
      const absent = accs.filter((a) => a.status === 'not-registered');
      const unk = accs.filter((a) => a.status === 'unknown' || a.status === 'error');
      const short = (a) => String(a.service || a.key).split(' (')[0];
      console.log(`\n  ${C.bold('ACCOUNTS')} ${C.dim(`(existence checks - no login attempted) · ${reg.length} registered · ${absent.length} not found · ${unk.length} inconclusive · catalog ${d.accounts.catalogSize || accs.length}`)}`);
      if (reg.length) {
        console.log(table(reg.map((a) => [C.green('✓ ' + short(a)), a.categoryLabel || a.category || 'other', truncate(a.detail || '', 80)]), [C.bold('Registered on'), C.bold('Category'), C.bold('Detail')]));
      } else {
        console.log(`  ${C.dim('No registered accounts found across the sites checked.')}`);
      }
      if (absent.length) {
        const groups = new Map();
        for (const a of absent) {
          const cat = a.categoryLabel || a.category || 'Other';
          if (!groups.has(cat)) groups.set(cat, []);
          groups.get(cat).push(short(a));
        }
        console.log(`\n  ${C.dim('Not found on: ' + [...groups].map(([cat, names]) => `${cat}: ${names.join(', ')}`).join(' · '))}`);
      }
      if (unk.length) {
        console.log(table(unk.map((a) => [C.yellow('? ' + short(a)), a.categoryLabel || a.category || 'other', truncate(a.detail || '', 90)]), [C.bold('Inconclusive'), C.bold('Category'), C.bold('Why (retry from a residential IP when blocked)')]));
      }
    }
    if (d.accounts && d.accounts.breaches.length) {
      console.log(`\n  ${C.bold('BREACH EXPOSURE')} ${C.dim('(sites where this email appeared in a data leak)')}`);
      console.log(table(d.accounts.breaches.map((b) => [b.name, b.domain || '—', b.date || '—', (b.from || []).join(', '), String(b.records || '—')]), [C.bold('Breach'), C.bold('Domain'), C.bold('Date'), C.bold('Index'), C.bold('Records')]));
      console.log(`  ${C.dim('→ change reused passwords and enable 2FA on these sites')}`);
    } else if (d.accounts) {
      console.log(`\n  ${C.dim('No breach exposure found in the public indexes checked.')}`);
    }
    if (d.accounts && d.accounts.infostealer && d.accounts.infostealer.records) {
      const hr = d.accounts.infostealer;
      console.log(`\n  ${C.bold('INFOSTEALER EXPOSURE')} ${C.dim('(credentials saved on infected computers — Hudson Rock)')}`);
      console.log(table([[C.redBold(String(hr.records) + ' record(s)'), hr.totalUserServices + ' user services', hr.totalCorporateServices + ' corporate services', (hr.latest[0] && hr.latest[0].date) || '—']], [C.bold('Records'), C.bold('User services'), C.bold('Corporate services'), C.bold('Latest')]));
      console.log(`  ${C.dim('→ sites this email logged into on those machines are at risk: change saved passwords and enable 2FA')}`);
    } else if (d.accounts && d.accounts.infostealer && d.accounts.infostealer.ok) {
      console.log(`\n  ${C.dim('Hudson Rock infostealer logs: not found.')}`);
    }
  }
  if (out.module === 'ip') {
    const p = c.nodes.get(`ip:${result.selector}`)?.props || {};
    const rows = [
      ['Network', `${p.network || '—'} ${p.networkHandle ? '(' + p.networkHandle + ')' : ''}`], ['Range', p.range || '—'], ['Organisation', p.org || '—'],
      ['ASN', p.asn || '—'], ['Reverse DNS', (p.ptr || []).join(', ') || '—'],
      ['Location', p.geo ? [p.geo.city, p.geo.region, p.geo.country].filter(Boolean).join(', ') + ` (${p.geo.lat}, ${p.geo.lon})` : '—'],
      ['ISP / AS', p.geo ? `${p.geo.isp || '?'} · ${p.geo.as || '?'}` : '—'], ['Timezone', p.geo?.timezone || '—'], ['Flags', [p.geo?.proxy && 'proxy/VPN', p.geo?.hosting && 'hosting', p.geo?.mobile && 'mobile'].filter(Boolean).join(', ') || '—'],
    ];
    if (p.geo?.reverse) rows.push(['Geo reverse', p.geo.reverse]);
    if (result.data?.ports) rows.push(['Ports', result.data.ports.filter((x) => x.open).map((x) => x.port).join(', ') || 'none open']);
    console.log(table(rows.map(([k, v]) => [C.bold(k), v])));
    if (result.data?.vulnSummary) printVulns(result.findings.filter((f) => f.vuln).map((f) => f.vuln));
  }
  if (out.module === 'asn') {
    const d = result.data;
    const rows = [['ASN', d.asn], ['Name', d.rdap.name || d.info?.holder || '—'], ['Organisation', d.rdap.org || '—'], ['Range', `${d.rdap.start} – ${d.rdap.end}`], ['Country', d.rdap.country || '—'], ['Type', d.info?.type || '—'], ['Announced', d.info?.announced === true ? 'yes' : d.info?.announced === false ? 'no' : '—'], ['Prefixes', (d.info?.prefixes || []).slice(0, 8).join(', ') + ((d.info?.prefixes || []).length > 8 ? ` … (+${d.info.prefixes.length - 8})` : '')]];
    console.log(table(rows.map(([k, v]) => [C.bold(k), v || '—'])));
  }
  if (out.module === 'geo') {
    const d = result.data;
    const rows = [
      ['Coordinates', `${d.lat}, ${d.lon}`], ['DMS', d.dms], ['UTM', `zone ${d.utm.zone}${d.utm.band} · ${d.utm.easting} E ${d.utm.northing} N`],
      ['Place', d.reverse?.displayName || '—'], ['Nearby POIs', d.pois?.items?.length ? `${d.pois.items.length} in ${d.radius} m — ${d.pois.items.slice(0, 4).map((p) => `${p.name || p.kind} (${p.distance} m)`).join(', ')}` : 'none / unavailable'],
    ];
    if (d.solar) rows.push(['Sun', `azimuth ${d.solar.azimuth}° · elevation ${d.solar.elevation}°${d.solar.sunrise ? ` · sunrise ${d.solar.sunrise.slice(11, 16)}Z · sunset ${d.solar.sunset.slice(11, 16)}Z` : ''}`], ['Shadow', d.solar.shadowLength != null ? `${d.solar.shadowLength} m toward ${d.solar.shadowDirection}° (${d.solar.shadowCompass}) for a 1.75 m object` : '—']);
    if (d.exif) rows.push(['Source image', `${d.exif.name} · SHA-256 ${d.exif.sha256.slice(0, 16)}…`]);
    console.log(table(rows.map(([k, v]) => [C.bold(k), v])));
  }
  if (out.module === 'web') {
    const d = result.data;
    const rows = [
      ['URL', d.finalUrl || d.url], ['HTTP', d.status ? `${d.status} · ${d.server || 'server ?'} · ${fmtBytes(d.bytes)} · ${d.ms} ms` : d.error || 'unreachable'],
      ['Title', d.title || '—'], ['Description', truncate(d.description || '—', 90)], ['Tech', (d.tech || []).join(', ') || '—'],
      ['Security headers', d.security ? `${d.security.grade} (${d.security.score}/100) · missing: ${d.security.missing.join(', ') || 'none'}` : '—'],
      ['TLS', d.tls?.ok ? `${d.tls.issuer?.O || d.tls.issuer?.CN} · expires ${d.tls.validTo?.slice(0, 10)} (${d.tls.daysLeft} d) · ${d.tls.san?.length} SAN` : '—'],
      ['Favicon hash', d.favicon?.hash ?? '—'], ['robots.txt', d.robots?.exists ? `${d.robots.disallow.length} disallow · ${d.robots.sitemaps.length} sitemap · ${d.robots.interesting.length} interesting paths` : 'none'],
      ['Sitemap', d.sitemap ? `${d.sitemap.count} URLs${d.sitemap.isIndex ? ' (index)' : ''}` : '—'], ['Wayback', d.wayback?.available ? `${String(d.wayback.timestamp).slice(0, 8)} · ${d.wayback.url}` : '—'],
      ['Emails', (d.entities?.emails || []).slice(0, 6).join(', ') || '—'],
      ['Socials', (d.entities?.socials || []).slice(0, 6).map((s) => `${s.platform}:${s.handle}`).join(', ') || '—'],
      ['Trackers', (d.entities?.trackers || []).map((t) => `${t.kind} ${t.id}`).join(', ') || '—'],
      ['Crypto', (d.entities?.cryptos || []).slice(0, 3).map((x) => `${x.chain} ${x.address}`).join(', ') || '—'],
      ['Vulnerabilities', d.vulnSummary ? `${d.vulnSummary.total} finding(s) — grade ${d.vulnSummary.grade} · ${Object.entries(d.vulnSummary.by).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(' / ') || 'none'} · risk ${d.vulnSummary.riskScore}/100` : '—'],
    ];
    console.log(table(rows.map(([k, v]) => [C.bold(k), String(v)])));
    printVulns(d.vulns);
  }
  if (out.module === 'meta') {
    for (const f of result.data.files) {
      console.log(`  ${C.bold(f.name)}  ${C.dim(`(${f.kind}, ${fmtBytes(f.size)})`)}  risk ${C.yellow(f.privacy.score + '/100 ' + f.privacy.level)}`);
      console.log(`    ${C.dim('sha256')} ${f.sha256}`);
      console.log(`    ${C.dim('md5   ')} ${f.md5}`);
      const rows = Object.entries(f.fields || {}).map(([k, v]) => [C.dim(k), truncate(typeof v === 'object' ? JSON.stringify(v) : String(v), 84)]);
      if (f.gps) rows.unshift([C.dim('GPS'), `${f.gps.lat}, ${f.gps.lon}${f.gps.alt != null ? ' ±' + f.gps.alt + ' m' : ''}${f.gps.timestamp ? ' @ ' + f.gps.timestamp : ''}${f.gps.direction != null ? ' heading ' + f.gps.direction + '°' : ''}`]);
      if (rows.length) console.log(table(rows));
      if (f.privacy.flags.length) for (const fl of f.privacy.flags) console.log(`    ${LEVEL_COLOR[fl.level]?.(LEVEL_ICON[fl.level] || '·') || '·'} ${fl.text}`);
    }
  }

  // findings
  if (out.module === 'domain') printVulns(result.data?.website?.vulns || result.data?.vulns);
  const findings = (result.findings || []).filter((f) => !(f.vuln && ['web', 'domain', 'ip'].includes(out.module)));
  if (findings.length) {
    console.log(`\n  ${C.bold('FINDINGS')}`);
    const order = { high: 0, medium: 1, low: 2, info: 3 };
    [...findings].sort((a, b) => (order[a.level] ?? 9) - (order[b.level] ?? 9)).forEach((f) => {
      const col = LEVEL_COLOR[f.level] || C.dim;
      console.log(`  ${col(LEVEL_ICON[f.level] || '·')} ${C.bold(f.title)}`);
      if (f.detail) console.log(`    ${C.dim(truncate(f.detail, 260))}`);
    });
  }
  // pivots
  const pivots = (result.pivots || []).slice(0, 8);
  if (pivots.length) {
    console.log(`\n  ${C.bold('NEXT PIVOTS')}`);
    for (const p of pivots) console.log(`  ${C.green('↪')} ${p.cmd}  ${C.dim('— ' + p.why)}`);
  }
  // save info
  if (out.jsonPath) console.log(`\n  ${C.dim('case JSON')} ${out.jsonPath}`);
  if (out.htmlPath) console.log(`  ${C.dim('dossier  ')} ${out.htmlPath}`);
  console.log(`  ${C.dim(`case "${out.case.id}": ${out.case.stats().nodes} entities · ${out.case.stats().links} links · ${out.case.stats().evidence} evidence items · ${out.case.stats().findings} findings`)}`);
  console.log('');
}

async function cmdRun(module, positional, flags) {
  const selector = positional[0];
  if (module === 'meta') {
    if (!positional.length) throw new Error('meta needs at least one file path');
  } else if (module === 'geo') {
    if (!selector && !flags.at && !flags.exif) throw new Error('geo needs coordinates, --at <place> or --exif <file>');
  } else if (!selector) throw new Error(`${module} needs a selector`);
  parseCommon(flags);
  const opts = optsFor(module, flags, positional);
  const save = !flags['no-save'];
  const out = await investigate({
    module, selector: selector || opts.exif || opts.at || '', opts,
    caseName: flagStr(flags, 'case'), keep: !!flags.keep, save,
  });
  if (flags.report && !flags['no-report'] && save) { /* already written */ }
  if (flags.json) {
    const clone = { module: out.module, selector: out.result.selector, summary: out.result.summary, saved: { json: out.jsonPath, html: out.htmlPath }, case: out.case.id, result: out.result };
    console.log(JSON.stringify(clone, null, 2));
    if (!flags['no-save'] && out.jsonPath) console.error(`saved case: ${out.jsonPath}`);
  } else {
    printHuman(out);
  }
  return 0;
}

export async function main(argv) {
  const args = parseArgs(argv, BOOL);
  const [cmd, ...rest] = args._;
  const flags = args.flags;
  if (flags.version || cmd === 'version') { console.log(`panoptes ${VERSION}`); return 0; }
  if (!cmd || cmd === 'help' || flags.help) { console.log(helpText()); return 0; }
  if (cmd === 'sites') {
    const sites = loadSites();
    console.log(`\n  ${C.bold('Username enumeration sites')} (${sites.length})\n`);
    console.log(table(sites.map((s) => [C.cyan(s.name), s.cat, s.kind, s.url]), [C.bold('Site'), C.bold('Category'), C.bold('Rule'), C.bold('URL template')]));
    console.log('');
    return 0;
  }
  if (cmd === 'cases') {
    const dir = casesDir();
    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
    if (!files.length) { console.log(`\n  No saved cases in ${dir}\n`); return 0; }
    const rows = [];
    for (const f of files) {
      try {
        const c = Case.load(path.join(dir, f)); const s = c.stats();
        rows.push([C.cyan(c.id), truncate(c.title, 44), `${s.nodes} ent`, `${s.links} links`, `${s.evidence} ev`, `${s.findings} find`, fmtDate(c.updatedAt).slice(0, 16)]);
      } catch { /* skip */ }
    }
    console.log('');
    console.log(table(rows, [C.bold('Case'), C.bold('Title'), C.bold('Entities'), C.bold('Links'), C.bold('Evidence'), C.bold('Findings'), C.bold('Updated (UTC)')]));
    console.log(`\n  ${C.dim('directory: ' + dir)}\n`);
    return 0;
  }
  if (cmd === 'show') {
    const ref = rest[0]; if (!ref) throw new Error('show needs a case id');
    const file = Case.findCase(casesDir(), ref); if (!file) throw new Error(`case not found: ${ref}`);
    if (flags.json) { console.log(fs.readFileSync(file, 'utf8')); return 0; }
    const c = Case.load(file); printCase(c); return 0;
  }
  if (cmd === 'report') {
    const ref = rest[0]; if (!ref) throw new Error('report needs a case id');
    const { case: c, htmlPath } = writeReport(ref, casesDir(), flagStr(flags, 'out') || null);
    console.log(`\n  ✓ dossier written: ${htmlPath}\n  ${C.dim(`${c.stats().nodes} entities · ${c.stats().links} links · ${c.stats().evidence} evidence items`)}\n`);
    return 0;
  }
  if (cmd === 'export') {
    const ref = rest[0]; if (!ref) throw new Error('export needs a case id');
    const fmt = flagStr(flags, 'format') || flagStr(flags, 'f') || 'md';
    const res = exportCase(ref, { format: fmt, out: flagStr(flags, 'out') || null, what: flagStr(flags, 'what') || 'entities', dir: casesDir() });
    console.log(`\n  ✓ ${res.format.toUpperCase()} export written: ${res.outFile}  ${C.dim(`(${res.bytes} bytes)`)}\n`);
    return 0;
  }
  if (cmd === 'ui') {
    const port = Number(flagStr(flags, 'port') || 7777);
    const open = !!flags.open || (process.stdout.isTTY && !flags['no-open']);
    const { url, server } = await startWorkbench({ port, open });
    console.log(`\n  ◉ PANOPTES workbench running at ${C.cyanBold(url)}`);
    console.log(`  ${C.dim('cases: ' + casesDir() + '  ·  Ctrl+C to stop')}\n`);
    await new Promise((resolve) => { const stop = () => { server.close(() => resolve()); setTimeout(() => process.exit(0), 500).unref(); }; process.on('SIGINT', stop); process.on('SIGTERM', stop); });
    return 0;
  }
  if (cmd === 'vulns') {
    if (!rest[0]) throw new Error('vulns needs a URL or domain');
    return await cmdRun('web', rest, flags);
  }
  if (cmd === 'auto' || cmd === 'scan') {
    return await cmdRun('auto', rest, flags);
  }
  if (MODULES.includes(cmd) && cmd !== 'auto') {
    return await cmdRun(cmd, rest, flags);
  }
  console.error(`\n  ✖ unknown command: ${cmd}\n  Run ${C.cyan('panoptes help')} for usage.\n`);
  return 2;
}

function printCase(c) {
  console.log('');
  console.log(`  ${C.cyanBold('◉')} ${C.bold(c.title)} ${C.dim(`(${c.id})`)}`);
  console.log(`  ${C.dim('created ' + fmtDate(c.createdAt) + ' · updated ' + fmtDate(c.updatedAt))}`);
  const s = c.stats();
  console.log(`  ${s.nodes} entities · ${s.links} links · ${s.evidence} evidence · ${s.findings} findings · ${s.runs} runs\n`);
  const rows = [...c.nodes.values()].map((n) => [C.cyan(n.type), truncate(n.label, 50), n.sources.join(','), Math.round((n.confidence || 0) * 100) + '%']);
  console.log(table(rows, [C.bold('Type'), C.bold('Value'), C.bold('Sources'), C.bold('Conf')]));
  if (c.findings.length) {
    console.log(`\n  ${C.bold('FINDINGS')}`);
    for (const f of c.findings) console.log(`  ${(LEVEL_COLOR[f.level] || C.dim)(LEVEL_ICON[f.level] || '·')} ${C.bold(f.title)}${f.detail ? '\n    ' + C.dim(truncate(f.detail, 240)) : ''}`);
  }
  const piv = c.suggestedPivots();
  if (piv.length) { console.log(`\n  ${C.bold('PIVOTS')}`); for (const p of piv) console.log(`  ${C.green('↪')} ${p.cmd} ${C.dim('— ' + p.why)}`); }
  console.log('');
}
