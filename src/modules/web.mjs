import { probeWeb } from '../core/fingerprint.mjs';
import { hostOf } from '../core/util.mjs';
import { vulnToFindings, vulnSummary, vulnBrief, sevRank } from '../core/vulns.mjs';

/**
 * Website teardown: HTTP fingerprint + technology stack + security-header grade +
 * favicon hash + TLS certificate + robots/sitemap + Wayback + entity extraction
 * (emails, social profiles, crypto addresses, analytics IDs, outbound domains).
 */
export async function runWeb(input, opts = {}) {
  const started = Date.now();
  const site = await probeWeb(input, { timeout: opts.timeout || 15000, wayback: opts.wayback !== false });
  if (!site.ok) {
    if (site.error && /invalid URL/.test(site.error)) throw new Error('invalid URL');
    // still return a result with a finding, rather than throwing, when the host just does not answer
    const dead = { module: 'web', selector: String(input), queryType: 'service', title: `Website teardown · ${input}`, summary: `unreachable: ${site.error || 'no response'}`, nodes: [], links: [], evidence: [], findings: [{ level: 'low', title: 'Host did not answer', detail: `${input}: ${site.error || 'connection failed'}` }], pivots: [], data: { url: site.url || String(input), error: site.error || 'unreachable' }, ms: Date.now() - started };
    return dead;
  }
  const domain = site.host.replace(/^www\./, '');
  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  const serviceVal = site.finalUrl;
  nodes.push({
    type: 'service', value: serviceVal, label: site.title ? `${site.title} — ${domain}` : domain,
    props: {
      url: site.url, finalUrl: site.finalUrl, host: domain, status: site.status, title: site.title, description: site.description, lang: site.lang, generator: site.generator, canonical: site.canonical, ogImage: site.ogImage,
      server: site.server, poweredBy: site.poweredBy, contentType: site.contentType, bytes: site.bytes, sha256: site.sha256, ms: site.ms,
      tech: site.tech, security: { grade: site.security.grade, score: site.security.score, missing: site.security.missing, checks: site.security.checks },
      favicon: site.favicon, tls: site.tls?.ok ? { subject: site.tls.subject, issuer: site.tls.issuer, validFrom: site.tls.validFrom, validTo: site.tls.validTo, daysLeft: site.tls.daysLeft, sanCount: site.tls.san?.length, selfSigned: site.tls.selfSigned, protocol: site.tls.protocol, cipher: site.tls.cipher } : null,
      wayback: site.wayback, robots: site.robots?.exists ? { exists: true, disallow: site.robots.disallow.length, allow: site.robots.allow.length, sitemaps: site.robots.sitemaps, interesting: site.robots.interesting, sensitiveExposed: site.robots.sensitiveExposed } : { exists: false },
      sitemap: site.sitemap, cookies: site.cookies,
    }, confidence: 1,
  });
  nodes.push({ type: 'domain', value: domain, props: { seenOnWeb: serviceVal }, confidence: 0.95 });
  links.push({ from: '@query', to: { type: 'domain', value: domain }, label: 'hosted on', confidence: 0.95 });

  if (site.tls?.ok) {
    const t = site.tls;
    const certVal = t.fingerprint256 || t.subject?.CN || domain;
    nodes.push({ type: 'cert', value: certVal, label: t.subject?.CN || domain, props: { subject: t.subject, issuer: t.issuer, validFrom: t.validFrom, validTo: t.validTo, daysLeft: t.daysLeft, san: (t.san || []).slice(0, 60), serial: t.serial, selfSigned: t.selfSigned, protocol: t.protocol }, confidence: 1 });
    links.push({ from: '@query', to: { type: 'cert', value: certVal }, label: 'TLS certificate', confidence: 1 });
  }
  for (const t of site.tech) {
    nodes.push({ type: 'tech', value: t, props: { seenOn: domain }, confidence: 0.8 });
    links.push({ from: '@query', to: { type: 'tech', value: t }, label: 'technology', confidence: 0.8 });
  }
  for (const tr of site.entities.trackers) {
    nodes.push({ type: 'tracker', value: `${tr.kind}:${tr.id}`, label: `${tr.kind} ${tr.id}`, props: tr, confidence: 0.85 });
    links.push({ from: '@query', to: { type: 'tracker', value: `${tr.kind}:${tr.id}` }, label: 'tracker', confidence: 0.85 });
  }
  const emails = site.entities.emails;
  for (const em of emails.slice(0, 30)) {
    nodes.push({ type: 'email', value: em, props: { seenOn: domain, source: 'web-scrape' }, confidence: 0.75 });
    links.push({ from: '@query', to: { type: 'email', value: em }, label: 'email on website', confidence: 0.75 });
  }
  const socials = site.entities.socials;
  for (const s of socials.slice(0, 30)) {
    nodes.push({ type: 'account', value: `${s.platform}:${s.handle}`, label: `${s.platform} · ${s.handle}`, props: { site: s.platform, handle: s.handle, url: s.url, seenOn: domain }, confidence: 0.75 });
    links.push({ from: '@query', to: { type: 'account', value: `${s.platform}:${s.handle}` }, label: 'social profile link', confidence: 0.75 });
    if (!nodes.some((n) => n.type === 'handle' && n.value.toLowerCase() === s.handle.toLowerCase())) {
      nodes.push({ type: 'handle', value: s.handle, props: { platform: s.platform, url: s.url, seenOn: domain }, confidence: 0.7 });
      links.push({ from: '@query', to: { type: 'handle', value: s.handle }, label: `${s.platform} handle`, confidence: 0.7 });
    }
  }
  for (const c of site.entities.cryptos) {
    nodes.push({ type: 'crypto', value: c.address, label: `${c.chain} ${c.address.slice(0, 10)}…`, props: c, confidence: 0.85 });
    links.push({ from: '@query', to: { type: 'crypto', value: c.address }, label: 'crypto address on site', confidence: 0.85 });
  }
  for (const d of (site.entities.outboundDomains || []).slice(0, 25)) {
    if (d === domain) continue;
    nodes.push({ type: 'domain', value: d, props: { linkedFrom: domain }, confidence: 0.6 });
    links.push({ from: '@query', to: { type: 'domain', value: d }, label: 'links out to', confidence: 0.6 });
  }
  for (const ph of site.entities.phones.slice(0, 10)) nodes.push({ type: 'note', value: `phone:${ph}`, label: `☎ ${ph}`, props: { phone: ph, seenOn: domain }, confidence: 0.75 });

  // passive vulnerability nodes (one per finding, linked to the service)
  const vulns = site.vulns || [];
  for (const v of vulns) {
    const vVal = `${v.id}`;
    nodes.push({
      type: 'vuln', value: vVal, label: `[${String(v.severity || 'info').toUpperCase()}] ${v.title}`,
      props: { severity: v.severity, score: v.score, cwe: v.cwe, owasp: v.owasp, cve: v.cve, confidence: v.confidence, category: v.category, evidence: v.evidence, impact: v.impact, remediation: v.remediation, verify: v.verify, source: v.source },
      confidence: v.confidence ?? 0.7,
    });
    links.push({ from: '@query', to: { type: 'vuln', value: vVal }, label: `vulnerable: ${v.severity}`, confidence: v.confidence ?? 0.7 });
  }

  evidence.push({ tool: 'web', url: site.finalUrl, sha256: site.sha256, bytes: site.bytes, note: `HTML of ${site.finalUrl} (HTTP ${site.status})` });
  if (site.favicon?.hash != null) evidence.push({ tool: 'web', url: site.favicon.url, sha256: site.favicon.sha256, bytes: site.favicon.bytes, note: `favicon mmh3=${site.favicon.hash}` });
  evidence.push({ tool: 'web', url: `headers:${site.finalUrl}`, body: JSON.stringify(site.headers), note: 'HTTP response headers' });
  if (site.robots?.exists) evidence.push({ tool: 'web', url: site.origin + '/robots.txt', body: site.robots.raw, note: 'robots.txt' });

  // findings
  findings.push({ level: 'info', title: `${site.title || domain} — HTTP ${site.status}${site.server ? ' · ' + site.server : ''}`, detail: `${site.description || 'No description meta tag.'}${site.generator ? ' · generator: ' + site.generator : ''}` });
  findings.push({ level: ['D', 'E'].includes(site.security.grade) ? 'medium' : 'info', title: `Security headers: grade ${site.security.grade} (${site.security.score}/100)`, detail: site.security.missing.length ? `Missing: ${site.security.missing.join(', ')}` : 'All checked headers present.' });
  // vulnerability findings first (highest severity first)
  findings.unshift(...vulnToFindings(vulns, 'web'));
  const vSum = vulnSummary(vulns);
  if (vSum.total) findings.push({ level: vSum.by.critical || vSum.by.high ? 'high' : vSum.by.medium ? 'medium' : 'info', title: `Vulnerability assessment: ${vSum.total} finding(s) — grade ${vSum.grade}`, detail: Object.entries(vSum.by).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(' · ') + ` · risk score ${vSum.riskScore}/100 (passive analysis only — nothing was attacked).` });
  if (site.security.checks.some((c) => c.name.startsWith('Cookie') && !c.present)) findings.push({ level: 'low', title: 'Cookies without Secure/HttpOnly flags', detail: site.security.checks.find((c) => c.name.startsWith('Cookie')).detail });
  if (site.tech.length) findings.push({ level: 'info', title: `Technology stack (${site.tech.length})`, detail: site.tech.join(', ') });
  if (site.favicon?.hash != null) findings.push({ level: 'info', title: `Favicon hash (Shodan): ${site.favicon.hash}`, detail: `Search https://www.shodan.io/search?query=http.favicon.hash%3A${site.favicon.hash} for other hosts serving the same favicon.` });
  if (site.tls?.ok) {
    findings.push({ level: 'info', title: `TLS: ${site.tls.issuer?.O || site.tls.issuer?.CN || 'issuer unknown'} · expires ${site.tls.validTo?.slice(0, 10)}`, detail: `Subject ${site.tls.subject?.CN || '?'} · ${site.tls.san?.length || 0} SAN entries · ${site.tls.protocol} · ${site.tls.cipher}${site.tls.selfSigned ? ' · SELF-SIGNED' : ''}` });
    const otherNames = (site.tls.san || []).filter((s) => s !== domain && !s.endsWith('.' + domain) && !s.endsWith('www.' + domain));
    if (otherNames.length) findings.push({ level: 'low', title: `${otherNames.length} unrelated name(s) on the shared certificate`, detail: otherNames.slice(0, 12).join(', ') + ' — shared hosting or multi-tenant infrastructure.' });
    if (site.tls.daysLeft != null && site.tls.daysLeft < 14) findings.push({ level: 'medium', title: `Certificate expires in ${site.tls.daysLeft} day(s)`, detail: site.tls.validTo });
  }
  if (site.robots?.exists) {
    findings.push({ level: 'info', title: `robots.txt: ${site.robots.disallow.length} disallow rule(s)${site.robots.sitemaps.length ? ', ' + site.robots.sitemaps.length + ' sitemap(s)' : ''}`, detail: site.robots.sitemaps.slice(0, 3).join(', ') || 'No sitemap declared.' });
    if (site.robots.interesting.length) findings.push({ level: 'low', title: 'robots.txt names interesting paths', detail: site.robots.interesting.join(', ') });
    if (site.robots.sensitiveExposed.length) findings.push({ level: 'medium', title: 'robots.txt hints at sensitive paths', detail: site.robots.sensitiveExposed.join(', ') });
  } else findings.push({ level: 'info', title: 'No robots.txt', detail: 'Crawlers are unrestricted (or the file is blocked/absent).' });
  if (site.sitemap) findings.push({ level: 'info', title: `Sitemap: ${site.sitemap.count} URL(s)${site.sitemap.isIndex ? ' in index' : ''}`, detail: site.sitemap.sample?.slice(0, 6).join(' · ') || '' });
  if (site.wayback?.available) findings.push({ level: 'info', title: 'Wayback Machine has snapshots', detail: `Closest snapshot ${String(site.wayback.timestamp || '').slice(0, 8)} — ${site.wayback.url}` });
  if (emails.length) findings.push({ level: 'low', title: `${emails.length} email address(es) on the page`, detail: emails.slice(0, 12).join(', ') });
  if (socials.length) findings.push({ level: 'info', title: `${socials.length} social profile link(s)`, detail: socials.slice(0, 10).map((s) => `${s.platform} @${s.handle}`).join(' · ') });
  if (site.entities.trackers.length) findings.push({ level: 'info', title: `Analytics / ad IDs: ${site.entities.trackers.length}`, detail: site.entities.trackers.map((t) => `${t.kind} ${t.id}`).join(' · ') });
  if (site.entities.cryptos.length) findings.push({ level: 'info', title: `${site.entities.cryptos.length} crypto address(es) on the page`, detail: site.entities.cryptos.slice(0, 4).map((c) => `${c.chain} ${c.address}`).join(' · ') });
  if (site.entities.outboundDomains.length) findings.push({ level: 'info', title: `${site.entities.outboundDomains.length} external domains referenced`, detail: site.entities.outboundDomains.slice(0, 12).join(', ') });

  // pivots
  if (socials.length) pivots.push({ label: `Scan handle "${socials[0].handle}" (${socials[0].platform})`, cmd: `panoptes user ${socials[0].handle}`, why: 'Social handle scraped from the page' });
  if (emails.length) pivots.push({ label: `Email recon on ${emails[0]}`, cmd: `panoptes email ${emails[0]}`, why: 'Email address scraped from the page' });
  pivots.push({ label: `Domain recon on ${domain}`, cmd: `panoptes domain ${domain}`, why: 'DNS, RDAP, certificate transparency and subdomains' });
  if (site.favicon?.hash != null) pivots.push({ label: `Shodan favicon search (${site.favicon.hash})`, cmd: `https://www.shodan.io/search?query=http.favicon.hash%3A${site.favicon.hash}`, why: 'Find other hosts using the same favicon' });
  if (site.wayback?.url) pivots.push({ label: 'Open archived snapshot', cmd: site.wayback.url, why: 'Historical version of this page' });

  if (vSum.by.critical || vSum.by.high) pivots.push({ label: `Vulnerability details (${vSum.by.critical} critical, ${vSum.by.high} high)`, cmd: `panoptes web ${site.finalUrl}`, why: 'Re-run with full evidence to review remediation steps for each vulnerability' });
  if (vulns.some((v) => v.id === 'missing-csp' || v.id === 'missing-hsts' || v.id === 'missing-xfo')) pivots.push({ label: 'Security headers reference (OWASP Secure Headers)', cmd: 'https://owasp.org/www-project-secure-headers/', why: 'Missing CSP/HSTS/X-Frame-Options are one config block away from fixed' });
  for (const v of vulns.filter((x) => x.cve).slice(0, 2)) pivots.push({ label: `Look up ${v.cve} (${v.title.slice(0, 50)})`, cmd: `https://nvd.nist.gov/vuln/detail/${v.cve}`, why: 'Official NVD entry with affected versions and references' });

  const summary = `${site.finalUrl} · HTTP ${site.status}${site.title ? ' · "' + site.title.slice(0, 60) + '"' : ''} · headers ${site.security.grade} (${site.security.score}) · ${site.tech.length} tech · ${emails.length} emails · ${socials.length} socials · ${site.entities.trackers.length} trackers${site.wayback?.available ? ' · archived' : ''} · vulns: ${vulnBrief(vulns)}`;
  return {
    module: 'web', selector: input, queryType: 'service', title: `Website teardown · ${domain}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { ...site, headers: site.headers, vulns, vulnSummary: vSum }, ms: Date.now() - started,
  };
}
