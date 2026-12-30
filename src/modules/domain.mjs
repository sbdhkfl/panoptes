import { dnsRecords, emailSecurity } from '../core/dns.mjs';
import { rdapDomain } from '../core/rdap.mjs';
import { probeWeb } from '../core/fingerprint.mjs';
import { httpGet } from '../core/http.mjs';
import { sha256, unique, sleep } from '../core/util.mjs';
import { assessWebVulnerabilities, vulnToFindings, vulnSummary, vulnBrief } from '../core/vulns.mjs';

const SENSITIVE_SUB = /^(admin|administrator|staging|stage|dev|develop|development|test|testing|qa|uat|preprod|pre-prod|internal|intranet|vpn|remote|backup|backups|legacy|old|jenkins|gitlab|git|jira|confluence|phpmyadmin|pma|webmail|mail|autodiscover|exchange|owa|api-dev|api-test|sandbox|demo|portal|sso|auth|db|database|sql|monitor|grafana|kibana|prometheus|metrics|debug|trace|files|ftp|s3|assets|static|cdn|beta|alpha|preview|ci|cd|drone|registry|harbor|nexus|sonar|vault|secrets|k8s|kubernetes|docker|proxy|gw|gateway|ns1|ns2|mx1|mx2)(\.|$|-)/i;

export function normalizeDomain(input) {
  let s = String(input || '').trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, '').split('/')[0].split('?')[0].split('#')[0].replace(/^www\./, '').replace(/\.$/, '').replace(/:\d+$/, '');
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s)) throw new Error('invalid domain name');
  return s;
}

export async function fetchCrtSh(domain, { timeout = 20000 } = {}) {
  // crt.sh intermittently returns 502 / an HTML interstitial under load — retry, then fall back
  // to the Identity query form, and treat non-JSON bodies as a retryable failure.
  const variants = [
    `https://crt.sh/?q=${encodeURIComponent('%25.' + domain)}&output=json&exclude=expired`,
    `https://crt.sh/?Identity=${encodeURIComponent('%.' + domain)}&output=json&exclude=expired`,
    `https://crt.sh/?q=${encodeURIComponent('%25.' + domain)}&output=json`,
  ];
  let url = variants[0], r = null, arr = null, lastError = null;
  const timeouts = [Math.min(timeout, 12000), Math.min(timeout, 10000), Math.min(timeout, 12000)];
  for (let i = 0; i < variants.length; i++) {
    url = variants[i];
    // the three query variants act as retries; keep each attempt short so a crt.sh outage doesn't stall a scan
    r = await httpGet(url, { accept: 'application/json', timeout: timeouts[i], retries: 0, cacheTtl: 30 * 60 * 1000 });
    if (!r.ok || !r.body) { lastError = r?.error || `HTTP ${r?.status}`; await sleep(300); continue; }
    try {
      const parsed = JSON.parse(r.body);
      if (Array.isArray(parsed)) { arr = parsed; break; }
      lastError = 'unexpected crt.sh payload';
    } catch { lastError = 'invalid crt.sh JSON (interstitial or truncated response)'; }
    await sleep(400);
  }
  if (!arr) return { ok: false, error: lastError || 'crt.sh unavailable', url, subdomains: [], certs: 0 };
  const subs = new Set(), issuers = new Set();
  let first = null, last = null;
  for (const c of arr) {
    for (const n of String(c.name_value || '').split('\n')) {
      const name = n.trim().toLowerCase().replace(/^\*\./, '');
      if (name === domain || (name.endsWith('.' + domain) && /^[a-z0-9_.-]+$/.test(name))) subs.add(name);
      if (name.startsWith('*.')) subs.add('wildcard:*.' + name.slice(2));
    }
    const iss = String(c.issuer_name || '').replace(/^C\s*=\s*\w+,\s*/i, '').replace(/^O\s*=\s*/, '');
    if (iss) issuers.add(iss.slice(0, 80));
    if (c.not_before && (!first || c.not_before < first)) first = c.not_before;
    if (c.not_after && (!last || c.not_after > last)) last = c.not_after;
  }
  return { ok: true, url, certs: arr.length, subdomains: [...subs].sort(), issuers: [...issuers].slice(0, 20), firstCert: first, lastCertExpiry: last, sha256: r.sha256, bytes: r.bytes };
}

export async function runDomain(input, opts = {}) {
  const started = Date.now();
  const domain = normalizeDomain(input);
  const [dns, sec, rdap, ct] = await Promise.all([
    dnsRecords(domain), emailSecurity(domain), rdapDomain(domain), opts.ct === false ? Promise.resolve({ ok: false, skipped: true, subdomains: [], certs: 0 }) : fetchCrtSh(domain, { timeout: opts.timeout || 20000 }),
  ]);
  let site = null;
  try {
    site = await probeWeb('https://' + domain, { timeout: opts.timeout || 15000 });
    if (!site.ok) { const alt = await probeWeb('http://' + domain, { timeout: opts.timeout || 12000 }); if (alt.ok) site = alt; }
  } catch (e) { site = { ok: false, error: e.message }; }

  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  // Subdomains (e.g. lenteor.netlify.app) have no RDAP record of their own — fall back to the parent domain's registration.
  const labels = domain.split('.');
  let rdapScope = null, rdapUsed = rdap;
  if (!rdap.ok && labels.length > 2) {
    const parent = labels.slice(-2).join('.');
    const pr = await rdapDomain(parent).catch(() => null);
    if (pr?.ok) { rdapUsed = pr; rdapScope = parent; }
  }
  const rd = rdapUsed.ok ? rdapUsed.summary : null;
  const realSubs = ct.ok ? ct.subdomains.filter((s) => !s.startsWith('wildcard:')) : [];
  const wildcards = ct.ok ? ct.subdomains.filter((s) => s.startsWith('wildcard:')).map((s) => s.slice(9)) : [];
  const props = {
    domain, a: dns.a, aaaa: dns.aaaa, mx: dns.mx, ns: dns.ns, txt: dns.txt.slice(0, 12), soa: dns.soa, caa: dns.caa, cname: dns.cname,
    registrar: rd?.registrar || null, registrarAbuseEmail: rd?.registrarAbuseEmail || null, registrant: rd?.registrant || null,
    created: rd?.created || null, updated: rd?.updated || null, expires: rd?.expires || null, statuses: rd?.statuses || [], nameservers: rd?.nameservers || [], dnssec: rd?.dnssec ?? sec.dnssec,
    rdapScope,
    emailSecurity: { spf: sec.spf.raw, spfAll: sec.spf.all, dmarc: sec.dmarc?.policy || null, dmarcRaw: sec.dmarc?.raw || null, dkimSelectors: sec.dkim.found.map((d) => d.selector), dkim: sec.dkim.found, dnssec: sec.dnssec, score: sec.score },
    subdomains: realSubs.slice(0, 120), wildcardCert: wildcards,
    website: site?.ok ? {
      url: site.url, finalUrl: site.finalUrl, status: site.status, title: site.title, description: site.description, server: site.server, poweredBy: site.poweredBy,
      tech: site.tech, security: { grade: site.security.grade, score: site.security.score, missing: site.security.missing },
      favicon: site.favicon?.hash ?? null, tls: site.tls?.ok ? { subject: site.tls.subject, issuer: site.tls.issuer, validTo: site.tls.validTo, daysLeft: site.tls.daysLeft, sanCount: site.tls.san?.length ?? 0, selfSigned: site.tls.selfSigned } : null,
      wayback: site.wayback, robots: site.robots?.exists ? { disallow: site.robots.disallow.length, interesting: site.robots.interesting } : null, sitemap: site.sitemap ? { count: site.sitemap.count, isIndex: site.sitemap.isIndex } : null,
    } : null,
  };
  nodes.push({ type: 'domain', value: domain, label: domain, props, confidence: 1 });

  // IPs
  for (const ip of unique([...(dns.a || []), ...(dns.aaaa || [])])) {
    nodes.push({ type: 'ip', value: ip, props: { resolvedFrom: domain, record: dns.a.includes(ip) ? 'A' : 'AAAA' }, confidence: 0.9 });
    links.push({ from: '@query', to: { type: 'ip', value: ip }, label: dns.a.includes(ip) ? 'A record' : 'AAAA record', confidence: 0.9 });
  }
  // MX hosts
  for (const m of dns.mx) {
    if (m.host === domain) continue;
    nodes.push({ type: 'domain', value: m.host, props: { role: 'MX', priority: m.priority }, confidence: 0.85 });
    links.push({ from: '@query', to: { type: 'domain', value: m.host }, label: `MX (priority ${m.priority})`, confidence: 0.85 });
  }
  // registrar / registrant orgs
  if (rd?.registrar) {
    nodes.push({ type: 'org', value: rd.registrar, label: rd.registrar, props: { role: 'registrar', handle: rd.registrarHandle, abuseEmail: rd.registrarAbuseEmail }, confidence: 0.95 });
    links.push({ from: '@query', to: { type: 'org', value: rd.registrar }, label: 'registrar', confidence: 0.95 });
  }
  if (rd?.registrant && !/redacted|not disclosed|privacy|proxy|whoisguard|withheld/i.test(rd.registrant) && rd.registrant !== rd.registrar) {
    nodes.push({ type: 'org', value: rd.registrant, props: { role: 'registrant', org: rd.registrantOrg }, confidence: 0.7 });
    links.push({ from: '@query', to: { type: 'org', value: rd.registrant }, label: 'registrant', confidence: 0.7 });
  }
  // subdomains from certificate transparency
  const sensitive = [];
  for (const sub of realSubs.slice(0, 50)) {
    if (sub === domain) continue;
    nodes.push({ type: 'subdomain', value: sub, props: { discoveredVia: 'crt.sh', sensitive: SENSITIVE_SUB.test(sub.replace(domain, '')) }, confidence: 0.85 });
    links.push({ from: '@query', to: { type: 'subdomain', value: sub }, label: 'certificate transparency', confidence: 0.85 });
    if (SENSITIVE_SUB.test(sub.replace(domain, ''))) sensitive.push(sub);
  }
  if (sensitive.length) findings.push({ level: 'medium', title: `${sensitive.length} interesting subdomain(s) in certificate transparency`, detail: sensitive.slice(0, 14).join(', ') + (sensitive.length > 14 ? ' …' : '') + ' — staging/admin/VPN panels are common soft targets and may be less hardened.' });
  if (ct.ok && ct.certs) findings.push({ level: 'info', title: `Certificate transparency: ${ct.certs} certificate(s), ${realSubs.length} subdomain(s)`, detail: `${ct.issuers?.slice(0, 6).join(' · ') || 'issuers unknown'}${ct.firstCert ? ` · earliest cert ${String(ct.firstCert).slice(0, 10)}` : ''}` });
  else if (ct.skipped) findings.push({ level: 'info', title: 'Certificate transparency lookup skipped', detail: 'Disabled with --no-ct.' });
  else findings.push({ level: 'low', title: 'crt.sh lookup failed', detail: ct.error || 'Transient certificate-transparency outage.' });

  // TLS certificate
  if (site?.tls?.ok) {
    const t = site.tls;
    const certVal = t.fingerprint256 || t.subject?.CN || 'tls';
    nodes.push({ type: 'cert', value: certVal, label: t.subject?.CN || domain, props: { subject: t.subject, issuer: t.issuer, validFrom: t.validFrom, validTo: t.validTo, daysLeft: t.daysLeft, sanCount: t.san?.length, san: (t.san || []).slice(0, 40), serial: t.serial, selfSigned: t.selfSigned, protocol: t.protocol, cipher: t.cipher }, confidence: 1 });
    links.push({ from: '@query', to: { type: 'cert', value: certVal }, label: 'TLS certificate', confidence: 1 });
    if (t.daysLeft != null && t.daysLeft < 14) findings.push({ level: 'medium', title: `TLS certificate expires in ${t.daysLeft} day(s)`, detail: `${t.subject?.CN || domain} — issuer ${t.issuer?.O || t.issuer?.CN || '?'}` });
    if (t.selfSigned) findings.push({ level: 'medium', title: 'Self-signed TLS certificate', detail: 'Certificate issuer equals subject — clients cannot verify the server identity.' });
  }

  // website surface
  if (site?.ok) {
    for (const t of site.tech) { nodes.push({ type: 'tech', value: t, props: { seenOn: domain }, confidence: 0.8 }); links.push({ from: '@query', to: { type: 'tech', value: t }, label: 'technology', confidence: 0.8 }); }
    for (const tr of site.entities.trackers) { nodes.push({ type: 'tracker', value: `${tr.kind}:${tr.id}`, label: `${tr.kind} ${tr.id}`, props: tr, confidence: 0.85 }); links.push({ from: '@query', to: { type: 'tracker', value: `${tr.kind}:${tr.id}` }, label: 'tracker', confidence: 0.85 }); }
    for (const em of site.entities.emails.slice(0, 30)) { nodes.push({ type: 'email', value: em, props: { seenOn: domain, source: 'web-scrape' }, confidence: 0.75 }); links.push({ from: '@query', to: { type: 'email', value: em }, label: 'email on website', confidence: 0.75 }); }
    for (const s of site.entities.socials.slice(0, 25)) {
      const val = `${s.platform}:${s.handle}`;
      nodes.push({ type: 'account', value: val, label: `${s.platform} · ${s.handle}`, props: { site: s.platform, handle: s.handle, url: s.url, seenOn: domain }, confidence: 0.75 });
      links.push({ from: '@query', to: { type: 'account', value: val }, label: 'social link', confidence: 0.75 });
    }
    for (const c of site.entities.cryptos) { nodes.push({ type: 'crypto', value: c.address, label: `${c.chain} ${c.address.slice(0, 10)}…`, props: c, confidence: 0.85 }); links.push({ from: '@query', to: { type: 'crypto', value: c.address }, label: 'crypto address on site', confidence: 0.85 }); }
    evidence.push({ tool: 'domain', url: site.finalUrl || site.url, sha256: site.sha256, bytes: site.bytes, note: `homepage of ${domain} (HTTP ${site.status})` });
    if (site.security.grade && ['D', 'E'].includes(site.security.grade)) findings.push({ level: 'medium', title: `Weak HTTP security headers (grade ${site.security.grade}, ${site.security.score}/100)`, detail: `Missing: ${site.security.missing.join(', ')}` });
    else findings.push({ level: 'info', title: `HTTP security headers grade ${site.security.grade} (${site.security.score}/100)`, detail: site.security.missing.length ? `Missing: ${site.security.missing.join(', ')}` : 'All checked headers present.' });
    if (site.robots?.sensitiveExposed?.length) findings.push({ level: 'medium', title: 'robots.txt hints at sensitive paths', detail: site.robots.sensitiveExposed.join(', ') });
    if (site.entities.emails.length) findings.push({ level: 'low', title: `${site.entities.emails.length} email address(es) scraped from the homepage`, detail: site.entities.emails.slice(0, 10).join(', ') });
    if (site.entities.trackers.length) findings.push({ level: 'info', title: `Trackers / analytics IDs: ${site.entities.trackers.length}`, detail: site.entities.trackers.map((t) => `${t.kind} ${t.id}`).join(' · ') });
    if (site.favicon?.hash != null) findings.push({ level: 'info', title: `Favicon hash (Shodan): ${site.favicon.hash}`, detail: `mmh3 of base64 favicon — search https://www.shodan.io/search?query=http.favicon.hash%3A${site.favicon.hash} to find other hosts with the same favicon.` });
    if (site.wayback?.available) findings.push({ level: 'info', title: 'Wayback Machine snapshot available', detail: `Most recent closest snapshot: ${String(site.wayback.timestamp || '').slice(0, 8)} — ${site.wayback.url}` });
    if (site.title) findings.push({ level: 'info', title: `Website: ${site.title}`, detail: `${site.finalUrl} · HTTP ${site.status} · ${site.server || 'server unknown'} · ${site.tech.slice(0, 8).join(', ') || 'no fingerprints'}` });
    // passive vulnerability assessment — includes DNS/mail posture, which the web module does not see
    const vulns = assessWebVulnerabilities({ url: site.url, finalUrl: site.finalUrl, headers: site.headers, html: '', tech: site.tech, tls: site.tls, robots: site.robots, sitemap: site.sitemap, security: site.security, server: site.server, dns: { domain, mx: dns.mx, spf: sec.spf, dmarc: sec.dmarc, dkim: sec.dkim, dnssec: sec.dnssec } });
    const vSum = vulnSummary(vulns);
    findings.unshift(...vulnToFindings(vulns, 'domain'));
    if (vSum.total) findings.push({ level: vSum.by.critical || vSum.by.high ? 'high' : vSum.by.medium ? 'medium' : 'info', title: `Vulnerability assessment: ${vSum.total} finding(s) — grade ${vSum.grade}`, detail: Object.entries(vSum.by).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(' · ') + ` · risk score ${vSum.riskScore}/100 (passive analysis only).` });
    for (const v of vulns) {
      nodes.push({ type: 'vuln', value: v.id, label: `[${String(v.severity).toUpperCase()}] ${v.title}`, props: { severity: v.severity, score: v.score, cwe: v.cwe, owasp: v.owasp, cve: v.cve, confidence: v.confidence, category: v.category, evidence: v.evidence, impact: v.impact, remediation: v.remediation, verify: v.verify, source: v.source }, confidence: v.confidence ?? 0.7 });
      links.push({ from: '@query', to: { type: 'vuln', value: v.id }, label: `vulnerable: ${v.severity}`, confidence: v.confidence ?? 0.7 });
    }
    props.website.vulns = vulns;
    props.website.vulnSummary = vSum;
  } else if (site && !site.ok) {
    findings.push({ level: 'low', title: 'No reachable website on 80/443', detail: site.error || 'The domain does not answer HTTP(S) requests — it may be parked, mail-only or offline.' });
  }

  // DNS posture findings
  if (dns.exists === false) findings.push({ level: 'high', title: 'Domain does not resolve (NXDOMAIN)', detail: `${domain} has no DNS records.` });
  if (dns.a.length) findings.push({ level: 'info', title: `A records: ${dns.a.join(', ')}${dns.aaaa.length ? ` · AAAA: ${dns.aaaa.length}` : ''}`, detail: `NS: ${dns.ns.join(', ') || 'none'} · MX: ${dns.mx.map((m) => m.host).join(', ') || 'none'}` });
  if (dns.mx.length) {
    if (!sec.spf.valid) findings.push({ level: 'low', title: 'No SPF record', detail: 'Anyone can spoof mail from this domain.' });
    else if (['-all'].includes(sec.spf.all)) findings.push({ level: 'info', title: 'SPF present with hard fail (-all)', detail: sec.spf.raw.slice(0, 200) });
    else if (['~all', '?all'].includes(sec.spf.all)) findings.push({ level: 'low', title: `SPF ends with ${sec.spf.all} (soft/neutral)`, detail: 'Spoofed mail is not rejected outright.' });
    if (!sec.dmarc?.raw) findings.push({ level: 'low', title: 'No DMARC record', detail: 'No policy for handling unauthenticated mail using this domain.' });
    else if (sec.dmarc.policy === 'none') findings.push({ level: 'low', title: 'DMARC policy is p=none', detail: 'Monitoring only — spoofed mail is not quarantined or rejected.' });
    else findings.push({ level: 'info', title: `DMARC policy p=${sec.dmarc.policy}`, detail: sec.dmarc.raw.slice(0, 200) });
    if (!sec.dkim.found.length) findings.push({ level: 'low', title: 'No DKIM key at common selectors', detail: 'Checked: ' + sec.dkim.selectorsChecked + ' selectors (default, google, selector1/2, k1, s1…). A custom selector may still exist.' });
  } else {
    findings.push({ level: 'info', title: 'No MX records — mail security not applicable', detail: 'This host does not receive mail; SPF/DMARC/DKIM are not evaluated as issues. Mail for a hosted subdomain is governed by its parent domain.' });
  }
  findings.push({ level: 'info', title: `DNSSEC ${sec.dnssec ? 'enabled (AD flag on NS query)' : 'not detected'}`, detail: sec.dnssec ? 'Resolver validated the NS RRset.' : 'No AD flag — zone is probably unsigned.' });
  if (rd) {
    const created = rd.created ? new Date(rd.created) : null;
    const ageY = created ? ((Date.now() - created.getTime()) / (365.25 * 86400000)) : null;
    findings.push({ level: 'info', title: `Registration${rdapScope ? ` of parent domain ${rdapScope}` : ''}: ${rd.registrar || 'registrar unknown'}${ageY != null ? ` · ${ageY.toFixed(1)} years old` : ''}`, detail: `Created ${rd.created || '?'} · expires ${rd.expires || '?'} · status ${(rd.statuses || []).slice(0, 4).join(', ') || 'n/a'}${rd.dnssec != null ? ' · registry DNSSEC ' + (rd.dnssec ? 'signed' : 'unsigned') : ''}` });
    if (rd.expires) { const days = Math.round((new Date(rd.expires).getTime() - Date.now()) / 86400000); if (days >= 0 && days < 30) findings.push({ level: 'medium', title: `Domain expires in ${days} day(s)`, detail: 'Expiring domains are hijack targets — monitor closely.' }); }
    if (ageY != null && ageY < 1) findings.push({ level: 'info', title: 'Young domain (< 1 year old)', detail: 'Recently registered domains are more often tied to phishing or short-lived campaigns.' });
    if (rd.registrant && !/redacted/i.test(rd.registrant)) findings.push({ level: 'info', title: `Registrant: ${rd.registrant}`, detail: 'Public registrant information in RDAP.' });
    else findings.push({ level: 'info', title: 'Registrant redacted for privacy', detail: 'RDAP exposes no registrant identity (common with privacy/proxy services).' });
  } else if (labels.length > 2) findings.push({ level: 'info', title: 'No RDAP record for this subdomain', detail: `${domain} is a platform subdomain (${labels.slice(-2).join('.')}); its registration is managed by that parent domain.` });
  else findings.push({ level: 'low', title: 'RDAP lookup failed', detail: rdap.error || 'No registry RDAP response.' });

  // evidence
  if (rdapUsed.ok) evidence.push({ tool: 'domain', url: rdapUsed.source, body: JSON.stringify(rdapUsed.data), note: `RDAP domain object for ${rdapScope || domain}` });
  evidence.push({ tool: 'domain', url: `dns:${domain}`, body: JSON.stringify({ dns, emailSecurity: sec }), note: 'DNS records + email security snapshot' });
  if (ct.ok) evidence.push({ tool: 'domain', url: ct.url, sha256: ct.sha256, bytes: ct.bytes, note: `crt.sh certificate transparency manifest (${ct.certs} certs, sha256 of JSON response)` });

  // pivots
  if (site?.entities?.socials?.length) {
    const s = site.entities.socials[0];
    pivots.push({ label: `Scan handle "${s.handle}" (${s.platform})`, cmd: `panoptes user ${s.handle}`, why: 'Social account linked from the website' });
  }
  for (const sub of (sensitive.length ? sensitive : realSubs).slice(0, 2)) pivots.push({ label: `Probe subdomain ${sub}`, cmd: `panoptes web https://${sub}`, why: 'Certificate-transparency subdomain worth a closer look' });
  if (dns.a[0]) pivots.push({ label: `Inspect IP ${dns.a[0]}`, cmd: `panoptes ip ${dns.a[0]}`, why: 'Hosting network, ASN and geolocation' });
  for (const em of (site?.entities?.emails || []).slice(0, 1)) pivots.push({ label: `Email recon on ${em}`, cmd: `panoptes email ${em}`, why: 'Email address published on the website' });
  if (ct.ok && ct.url) pivots.push({ label: 'Open full certificate list', cmd: ct.url, why: 'All certificates ever issued for this domain (crt.sh)' });

  const summary = `${domain} · A ${dns.a.length || 0} · NS ${dns.ns.length} · MX ${dns.mx.length} · ${rd?.registrar ? rd.registrar.split(',')[0] + (rdapScope ? ` (${rdapScope})` : '') : 'RDAP n/a'}${rd?.created ? ' since ' + String(rd.created).slice(0, 10) : ''} · ${ct.ok ? ct.certs + ' certs / ' + realSubs.length + ' subs' : 'CT n/a'} · site ${site?.ok ? 'HTTP ' + site.status + ' (' + site.security.grade + ')' : 'unreachable'}${site?.ok ? ' · vulns: ' + vulnBrief(props.website.vulns) : ''}`;
  return {
    module: 'domain', selector: domain, queryType: 'domain', title: `Domain recon · ${domain}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { domain, dns, security: sec, rdap: rd ? { source: rdapUsed.source, scope: rdapScope || domain, ...rd } : { ok: false, error: rdap.error }, ct: { ok: ct.ok, certs: ct.certs, subdomains: ct.subdomains, issuers: ct.issuers, firstCert: ct.firstCert, lastCertExpiry: ct.lastCertExpiry, error: ct.error }, website: site, vulns: props.website?.vulns || [], vulnSummary: props.website?.vulnSummary || null },
    ms: Date.now() - started,
  };
}
