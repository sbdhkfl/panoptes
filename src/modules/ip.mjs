import net from 'node:net';
import { rdapIp, rdapAsn } from '../core/rdap.mjs';
import { reverseDns } from '../core/dns.mjs';
import { httpGet } from '../core/http.mjs';
import { isIPv4, isIPv6 } from '../core/util.mjs';
import { assessWebVulnerabilities, vulnToFindings, vulnSummary, vulnBrief } from '../core/vulns.mjs';

const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017];
const RISKY_PORTS = new Set([21, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 27017]);

export function tcpProbe(host, port, timeout = 1500) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = net.connect({ host, port });
    let settled = false;
    const done = (open, error) => { if (settled) return; settled = true; try { sock.destroy(); } catch { /* ignore */ } resolve({ port, open, ms: Date.now() - started, error: error || undefined }); };
    sock.setTimeout(timeout);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false, 'timeout'));
    sock.once('error', (e) => done(false, e.code || e.message));
  });
}

export async function scanPorts(host, ports, { timeout = 1500, concurrency = 24 } = {}) {
  const out = new Array(ports.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, async () => {
    while (i < ports.length) { const idx = i++; out[idx] = await tcpProbe(host, ports[idx], timeout); }
  }));
  return out;
}

async function geoLookup(ip, timeout) {
  const fields = 'status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query';
  const r = await httpGet(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${fields}`, { accept: 'application/json', timeout, retries: 1, cacheTtl: 24 * 3600 * 1000 });
  if (r.ok) {
    try {
      const j = JSON.parse(r.body);
      if (j.status === 'success') return { ok: true, source: 'ip-api', ...j, sha256: r.sha256, bytes: r.bytes };
    } catch { /* fall through */ }
  }
  const fb = await httpGet(`https://ipwho.is/${encodeURIComponent(ip)}`, { accept: 'application/json', timeout: Math.min(timeout, 10000), retries: 0, cacheTtl: 24 * 3600 * 1000 });
  if (fb.ok) {
    try {
      const j = JSON.parse(fb.body);
      if (j.success !== false) return { ok: true, source: 'ipwho.is', country: j.country, countryCode: j.country_code, regionName: j.region, city: j.city, zip: j.postal, lat: j.latitude, lon: j.longitude, timezone: j.timezone?.id, isp: j.connection?.isp, org: j.connection?.org, as: j.connection?.asn ? `AS${j.connection.asn} ${j.connection.org || ''}` : '', sha256: fb.sha256, bytes: fb.bytes };
    } catch { /* ignore */ }
  }
  return { ok: false, error: r.error || 'geolocation unavailable' };
}

export async function runIp(ip, opts = {}) {
  const started = Date.now();
  ip = String(ip || '').trim();
  if (!isIPv4(ip) && !isIPv6(ip)) throw new Error('invalid IP address');
  const timeout = opts.timeout || 15000;
  const [rdap, ptr, geo] = await Promise.all([rdapIp(ip), reverseDns(ip), geoLookup(ip, timeout)]);

  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  const rd = rdap.ok ? rdap.summary : null;
  const geoInfo = geo.ok ? geo : null;
  const asnFromGeo = geoInfo?.as ? (/^AS(\d+)\s*(.*)$/i.exec(geoInfo.as) || []) : null;
  const asns = [...new Set([...(rd?.asns || []), ...(asnFromGeo ? ['AS' + asnFromGeo[1]] : [])])];

  nodes.push({
    type: 'ip', value: ip, label: ip,
    props: {
      ptr, country: rd?.country || geoInfo?.countryCode || null, city: geoInfo?.city || null, region: geoInfo?.regionName || null,
      org: rd?.org || geoInfo?.org || geoInfo?.isp || null, isp: geoInfo?.isp || null, asn: asns.join(', ') || null,
      network: rd?.name || null, networkHandle: rd?.handle || null, range: rd?.start ? `${rd.start} – ${rd.end}` : null, cidrs: rd?.cidrs || [],
      type: rd?.type || null, statuses: rd?.statuses || [], geo: geoInfo ? { lat: geoInfo.lat, lon: geoInfo.lon, city: geoInfo.city, region: geoInfo.regionName, country: geoInfo.country, countryCode: geoInfo.countryCode, zip: geoInfo.zip, timezone: geoInfo.timezone, isp: geoInfo.isp, org: geoInfo.org, as: geoInfo.as, asname: geoInfo.asname, mobile: geoInfo.mobile, proxy: geoInfo.proxy, hosting: geoInfo.hosting } : null,
      reverse: geoInfo?.reverse || null, rdapSource: rdap.source || null,
    }, confidence: 1,
  });

  if (rd?.org) {
    nodes.push({ type: 'org', value: rd.org, label: rd.org, props: { role: 'network holder', handle: rd.orgHandle, country: rd.country, network: rd.name }, confidence: 0.9 });
    links.push({ from: '@query', to: { type: 'org', value: rd.org }, label: 'allocated to', confidence: 0.9 });
  }
  for (const asn of asns) {
    const label = `AS${asn.replace(/^AS/i, '')}`;
    nodes.push({ type: 'asn', value: label, label, props: { name: asnFromGeo?.[2] || null }, confidence: 0.9 });
    links.push({ from: '@query', to: { type: 'asn', value: label }, label: 'announced by', confidence: 0.9 });
    const asnData = await rdapAsn(label).catch(() => null);
    if (asnData?.ok) {
      const s = asnData.summary;
      const node = nodes.find((n) => n.type === 'asn' && n.value === label);
      if (node) node.props = { ...node.props, ...s, range: s.start != null ? `${s.start} – ${s.end}` : null };
      if (s.org && s.org !== rd?.org) { nodes.push({ type: 'org', value: s.org, props: { role: 'AS organisation', asn: label }, confidence: 0.85 }); links.push({ from: { type: 'asn', value: label }, to: { type: 'org', value: s.org }, label: 'operated by', confidence: 0.85 }); }
      evidence.push({ tool: 'ip', url: asnData.source, body: JSON.stringify(asnData.data), note: `RDAP autnum ${label}` });
    }
  }
  if (geoInfo && geoInfo.lat != null) {
    const locVal = `${Number(geoInfo.lat).toFixed(4)},${Number(geoInfo.lon).toFixed(4)}`;
    nodes.push({ type: 'location', value: locVal, label: geoInfo.city ? `${geoInfo.city}${geoInfo.countryCode ? ', ' + geoInfo.countryCode : ''}` : locVal, props: { lat: geoInfo.lat, lon: geoInfo.lon, city: geoInfo.city, region: geoInfo.regionName, country: geoInfo.country, countryCode: geoInfo.countryCode, timezone: geoInfo.timezone, accuracy: 'city-level (IP geolocation)' }, confidence: 0.55 });
    links.push({ from: '@query', to: { type: 'location', value: locVal }, label: 'geolocated near', confidence: 0.55 });
  }
  if (ptr.length) {
    const d = ptr[0].toLowerCase();
    nodes.push({ type: 'domain', value: d, props: { role: 'PTR', ptr: ptr }, confidence: 0.85 });
    links.push({ from: '@query', to: { type: 'domain', value: d }, label: 'reverse DNS', confidence: 0.85 });
  }

  // optional active port check (explicitly requested only)
  let ports = null, portVulnSummary = null, portVulnBrief = '';
  if (opts.ports && opts.ports.length) {
    const list = Array.isArray(opts.ports) ? opts.ports : String(opts.ports).split(',').map((p) => Number(p.trim())).filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
    const targets = list.length ? list : COMMON_PORTS;
    ports = await scanPorts(ip, targets, { timeout: opts.portTimeout || 1500 });
    const open = ports.filter((p) => p.open);
    for (const p of open) {
      nodes.push({ type: 'port', value: `${ip}:${p.port}`, label: `${p.port}/tcp open`, props: { port: p.port, ip, latencyMs: p.ms }, confidence: 1 });
      links.push({ from: '@query', to: { type: 'port', value: `${ip}:${p.port}` }, label: 'open TCP port', confidence: 1 });
    }
    const risky = open.filter((p) => RISKY_PORTS.has(p.port));
    findings.push({ level: open.length ? 'info' : 'low', title: `Port scan: ${open.length}/${targets.length} open`, detail: open.length ? open.map((p) => p.port).join(', ') : 'No checked ports answered.' });
    if (risky.length) findings.push({ level: 'medium', title: `${risky.length} sensitive port(s) reachable`, detail: risky.map((p) => p.port).join(', ') + ' — database/remote-access services should not be exposed to the internet.' });
    evidence.push({ tool: 'ip', url: `tcp:${ip}`, body: JSON.stringify(ports.map((p) => ({ port: p.port, open: p.open }))), note: `TCP connect scan of ${targets.length} ports` });
    // vulnerability assessment from the (explicitly requested) port scan
    const portVulns = assessWebVulnerabilities({ url: 'tcp://' + ip, finalUrl: 'tcp://' + ip, headers: {}, html: '', tech: [], ports });
    findings.unshift(...vulnToFindings(portVulns, 'ip'));
    for (const v of portVulns) {
      nodes.push({ type: 'vuln', value: v.id, label: `[${String(v.severity).toUpperCase()}] ${v.title}`, props: { severity: v.severity, score: v.score, cwe: v.cwe, owasp: v.owasp, evidence: v.evidence, impact: v.impact, remediation: v.remediation, verify: v.verify, category: v.category, confidence: v.confidence }, confidence: v.confidence ?? 0.7 });
      links.push({ from: '@query', to: { type: 'vuln', value: v.id }, label: `vulnerable: ${v.severity}`, confidence: v.confidence ?? 0.7 });
    }
    portVulnSummary = vulnSummary(portVulns);
    portVulnBrief = vulnBrief(portVulns);
  }

  // findings
  if (rd) {
    findings.push({ level: 'info', title: `Network: ${rd.name || rd.handle || 'unknown'}${rd.country ? ' (' + rd.country + ')' : ''}`, detail: `${rd.start || '?'} – ${rd.end || '?'}${rd.type ? ' · type ' + rd.type : ''}${rd.cidrs?.length ? ' · ' + rd.cidrs.join(', ') : ''}` });
    if (rd.remarks?.length) findings.push({ level: 'info', title: 'Registry remarks', detail: rd.remarks.join(' | ').slice(0, 300) });
  } else findings.push({ level: 'low', title: 'RDAP lookup failed', detail: rdap.error || 'No registry RDAP response.' });
  if (geoInfo) {
    findings.push({ level: 'info', title: `Geolocation: ${[geoInfo.city, geoInfo.regionName, geoInfo.country].filter(Boolean).join(', ') || 'unknown'}`, detail: `ISP ${geoInfo.isp || '?'} · AS ${geoInfo.as || '?'} · timezone ${geoInfo.timezone || '?'}${geoInfo.zip ? ' · postal ' + geoInfo.zip : ''} · source ${geoInfo.source}. City-level accuracy only.` });
    if (geoInfo.proxy) findings.push({ level: 'medium', title: 'Geolocation service flags this IP as proxy / VPN / Tor', detail: 'Treat the location as an exit-node location, not the user\'s.' });
    if (geoInfo.hosting) findings.push({ level: 'info', title: 'Datacenter / hosting IP', detail: 'Likely a server or cloud egress, not a residential connection.' });
    if (geoInfo.mobile) findings.push({ level: 'info', title: 'Mobile carrier IP', detail: 'Traffic may be shared across many subscribers behind CGNAT.' });
  } else findings.push({ level: 'low', title: 'Geolocation unavailable', detail: geo.error || 'Free geo APIs did not answer.' });
  if (ptr.length) findings.push({ level: 'info', title: `Reverse DNS (PTR): ${ptr.join(', ')}`, detail: 'PTR names often reveal hosting providers or service roles.' });

  if (rdap.ok) evidence.push({ tool: 'ip', url: rdap.source, body: JSON.stringify(rdap.data), note: `RDAP IP object for ${ip} (matched ${rdap.matchedCidr})` });
  if (geo.ok) evidence.push({ tool: 'ip', url: `geo:${geo.source}:${ip}`, sha256: geo.sha256, bytes: geo.bytes, note: `geolocation JSON (${geo.source})` });
  evidence.push({ tool: 'ip', url: `dns:PTR:${ip}`, body: JSON.stringify(ptr), note: 'PTR lookup via DNS-over-HTTPS' });

  if (geoInfo?.lat != null) pivots.push({ label: `Geolocate ${geoInfo.lat.toFixed(3)}, ${geoInfo.lon.toFixed(3)}`, cmd: `panoptes geo ${geoInfo.lat.toFixed(4)},${geoInfo.lon.toFixed(4)}`, why: 'City-level IP location — see nearby landmarks' });
  for (const asn of asns.slice(0, 1)) pivots.push({ label: `Inspect ${asn}`, cmd: `panoptes asn ${asn}`, why: 'ASN registration and other declared networks' });
  if (geoInfo?.reverse) pivots.push({ label: `Domain recon on ${geoInfo.reverse}`, cmd: `panoptes domain ${geoInfo.reverse}`, why: 'Reverse DNS hostname' });

  const summary = `${ip} · ${rd?.name || rd?.handle || 'network unknown'}${rd?.country ? ' (' + rd.country + ')' : ''}${asns.length ? ' · ' + asns.join(',') : ''}${geoInfo ? ` · ${[geoInfo.city, geoInfo.country].filter(Boolean).join(', ')}` : ''}${ptr.length ? ' · PTR ' + ptr[0] : ''}${ports ? ' · ' + ports.filter((p) => p.open).length + ' open ports' : ''}${portVulnBrief ? ' · vulns: ' + portVulnBrief : ''}`;
  return {
    module: 'ip', selector: ip, queryType: 'ip', title: `IP intelligence · ${ip}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { ip, rdap: rd ? { source: rdap.source, matchedCidr: rdap.matchedCidr, ...rd } : { ok: false, error: rdap.error }, ptr, geolocation: geoInfo, ports, vulnSummary: portVulnSummary },
    ms: Date.now() - started,
  };
}

/** ASN-only module (used by `panoptes asn AS15169` and pivots). */
export async function runAsn(input, opts = {}) {
  const started = Date.now();
  const asn = 'AS' + String(input || '').replace(/^AS/i, '').trim();
  if (!/^AS\d+$/.test(asn)) throw new Error('invalid ASN (e.g. AS15169)');
  const [rdap, ripe, overview] = await Promise.all([
    rdapAsn(asn),
    httpGet(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${asn}`, { accept: 'application/json', timeout: 12000, retries: 1, cacheTtl: 3600 * 1000 }),
    httpGet(`https://stat.ripe.net/data/as-overview/data.json?resource=${asn}`, { accept: 'application/json', timeout: 9000, retries: 1, cacheTtl: 3600 * 1000 }),
  ]);
  let extra = null;
  if (ripe.ok) {
    try {
      const j = JSON.parse(ripe.body);
      const prefixes = (j.data?.prefixes || []).map((p) => p.prefix).filter(Boolean);
      const info = { source: 'RIPEstat', prefixes };
      if (overview.ok) {
        try { const o = JSON.parse(overview.body); Object.assign(info, { holder: o.data?.holder || null, announced: o.data?.announced ?? null, type: o.data?.type || null, block: o.data?.block || null }); } catch { /* ignore */ }
      }
      extra = info;
    } catch { /* ignore */ }
  }
  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  if (!rdap.ok) throw new Error(`RDAP ASN lookup failed: ${rdap.error}`);
  const s = rdap.summary;
  const holder = s.name || extra?.holder || s.org || 'unnamed';
  nodes.push({ type: 'asn', value: asn, label: asn, props: { ...s, range: s.start != null ? `${s.start} – ${s.end}` : null, info: extra ? { holder: extra.holder, type: extra.type, announced: extra.announced, block: extra.block, prefixes: extra.prefixes } : null }, confidence: 1 });
  if (s.org) { nodes.push({ type: 'org', value: s.org, props: { asn }, confidence: 0.9 }); links.push({ from: '@query', to: { type: 'org', value: s.org }, label: 'operated by', confidence: 0.9 }); }
  for (const p of (extra?.prefixes || []).slice(0, 24)) { nodes.push({ type: 'note', value: `prefix:${p}`, label: `prefix ${p}`, props: { prefix: p, asn }, confidence: 0.7 }); links.push({ from: '@query', to: { type: 'note', value: `prefix:${p}` }, label: 'announces', confidence: 0.7 }); }
  evidence.push({ tool: 'asn', url: rdap.source, body: JSON.stringify(rdap.data), note: `RDAP autnum ${asn}` });
  if (ripe.ok && extra) evidence.push({ tool: 'asn', url: `https://stat.ripe.net/data/announced-prefixes/data.json?resource=${asn}`, sha256: ripe.sha256, bytes: ripe.bytes, note: `RIPEstat announced prefixes for ${asn}` });
  findings.push({ level: 'info', title: `${asn} · ${holder}`, detail: `Range ${s.start ?? '?'} – ${s.end ?? '?'}${s.country ? ' · ' + s.country : ''}${s.org ? ' · ' + s.org : ''}${extra?.type ? ' · type ' + extra.type : ''}` });
  if (extra?.prefixes?.length) findings.push({ level: 'info', title: `${extra.prefixes.length} announced prefix(es)`, detail: extra.prefixes.slice(0, 12).join(', ') + (extra.prefixes.length > 12 ? ' …' : '') });
  const samplePrefix = (extra?.prefixes || []).find((p) => /^\d+\.\d+\.\d+\.\d+\//.test(p)) || (extra?.prefixes || [])[0];
  if (samplePrefix) {
    const sampleIp = samplePrefix.split('/')[0];
    pivots.push({ label: `Inspect an address in ${samplePrefix}`, cmd: `panoptes ip ${sampleIp}`, why: 'Sample address from a prefix announced by this ASN' });
  }

  const summary = `${asn} · ${holder} · ${s.start ?? '?'}–${s.end ?? '?'}${s.country ? ' · ' + s.country : ''}${extra?.prefixes?.length ? ' · ' + extra.prefixes.length + ' prefixes' : ''}`;
  return { module: 'asn', selector: asn, queryType: 'asn', title: `ASN intelligence · ${asn}`, summary, nodes, links, evidence, findings, pivots, data: { asn, rdap: { source: rdap.source, ...rdap.summary }, info: extra }, ms: Date.now() - started };
}
