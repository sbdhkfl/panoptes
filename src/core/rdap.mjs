import { httpGet } from './http.mjs';
import { isIPv4, isIPv6, unique } from './util.mjs';
import { expandIPv6 } from './dns.mjs';

/**
 * RDAP client using the IANA bootstrap registries (data.iana.org) so it always
 * queries the authoritative registry for any domain, IP or ASN.
 */

const BOOT = {
  dns: ['https://data.iana.org/rdap/dns.json', 'dns'],
  ipv4: ['https://data.iana.org/rdap/ipv4.json', 'ipv4'],
  ipv6: ['https://data.iana.org/rdap/ipv6.json', 'ipv6'],
  asn: ['https://data.iana.org/rdap/asn.json', 'asn'],
};
const bootCache = new Map();
const FAIL_TTL = 60 * 1000;

export async function bootstrap(kind) {
  const hit = bootCache.get(kind);
  if (hit && hit.expires > Date.now()) return hit.data;
  if (hit && hit.error && hit.expires > Date.now()) return null;
  const spec = BOOT[kind];
  if (!spec) return null;
  const r = await httpGet(spec[0], { accept: 'application/rdap+json, application/json', timeout: 15000, retries: 1, cacheTtl: 24 * 60 * 60 * 1000 });
  let data = null;
  if (r.ok) {
    try {
      const j = JSON.parse(r.body);
      if (Array.isArray(j.services)) data = j.services;
    } catch { /* ignore */ }
  }
  if (data) bootCache.set(kind, { data, expires: Date.now() + 24 * 60 * 60 * 1000 });
  else bootCache.set(kind, { data: null, error: true, expires: Date.now() + FAIL_TTL });
  return data;
}

export function clearBootstrapCache() { bootCache.clear(); }

function v4ToInt(ip) { return ip.split('.').reduce((a, p) => (a << 8n) + BigInt(Number(p)), 0n); }
function v6ToInt(ip) { return BigInt('0x' + expandIPv6(ip).replace(/:/g, '')); }

function cidrMatches(ipInt, bits, cidr) {
  const [base, pfxStr] = cidr.split('/');
  const pfx = Number(pfxStr);
  if (!Number.isFinite(pfx) || pfx <= 0) return false;
  const shift = BigInt(bits - pfx);
  const b = base.includes('.') ? v4ToInt(base) : (base.includes(':') ? v6ToInt(base) : BigInt(Number(base)));
  return (ipInt >> shift) === (b >> shift);
}

export function makeDomainLookup(ip) {
  if (!isIPv4(ip)) return null;
  return (ip.split('.').length === 4) ? ip : null;
}

export async function rdapDomain(domain) {
  domain = String(domain || '').toLowerCase().replace(/\.$/, '');
  const tld = domain.split('.').pop();
  const services = await bootstrap('dns');
  let base = null;
  if (services) {
    for (const [keys, urls] of services) if (keys.map((k) => k.toLowerCase()).includes(tld) && urls?.length) { base = urls[0]; break; }
  }
  if (!base) return { ok: false, error: `no RDAP bootstrap entry for .${tld}`, source: null };
  const url = base.replace(/\/?$/, '/') + 'domain/' + encodeURIComponent(domain);
  const r = await httpGet(url, { accept: 'application/rdap+json, application/json', timeout: 15000, retries: 1 });
  if (!r.ok || !r.body) return { ok: false, error: r.error || `HTTP ${r.status}`, status: r.status, source: url };
  let data;
  try { data = JSON.parse(r.body); } catch { return { ok: false, error: 'invalid RDAP JSON', source: url }; }
  return { ok: true, source: url, httpStatus: r.status, sha256: r.sha256, data, summary: summarizeDomain(data) };
}

export function vcardOf(entity) {
  const out = {};
  const arr = entity?.vcardArray?.[1];
  if (!Array.isArray(arr)) return out;
  for (const item of arr) {
    if (!Array.isArray(item) || item.length < 4) continue;
    const [name, , , value] = item;
    if (value && value !== '') out[name] = Array.isArray(value) ? value.filter((v) => typeof v === 'string').join(' ') : String(value);
  }
  return out;
}

export function flattenEntities(entities, out = [], depth = 0) {
  if (!Array.isArray(entities) || depth > 6) return out;
  for (const e of entities) {
    if (!e || typeof e !== 'object') continue;
    out.push(e);
    if (e.entities) flattenEntities(e.entities, out, depth + 1);
  }
  return out;
}

function eventDate(events, ...actions) {
  for (const a of actions) {
    const e = (events || []).find((ev) => String(ev.eventAction || '').toLowerCase() === a);
    if (e?.eventDate) return e.eventDate;
  }
  return null;
}

export function summarizeDomain(data) {
  const ents = flattenEntities(data.entities);
  const registrarEnt = ents.find((e) => (e.roles || []).includes('registrar')) || ents.find((e) => vcardOf(e).fn && /registrar/i.test(vcardOf(e).fn));
  const registrarV = registrarEnt ? vcardOf(registrarEnt) : {};
  const registrar = registrarV.fn || registrarV.org || null;
  const abuse = registrarV.email || (registrarEnt?.entities ? (flattenEntities(registrarEnt.entities).map(vcardOf).find((v) => v.email)?.email || null) : null);
  const registrantEnt = ents.find((e) => (e.roles || []).includes('registrant'));
  const registrantV = registrantEnt ? vcardOf(registrantEnt) : {};
  const statuses = Array.isArray(data.status) ? data.status : (data.status ? [data.status] : []);
  const ns = unique((data.nameservers || []).map((n) => String(n.ldhName || '').toLowerCase().replace(/\.$/, '')).filter(Boolean));
  return {
    name: String(data.ldhName || '').toLowerCase(), handle: data.handle || null,
    registrar, registrarHandle: registrarEnt?.handle || null, registrarAbuseEmail: abuse,
    registrant: registrantV.fn || registrantV.org || registrantEnt?.handle || null,
    registrantOrg: registrantV.org || null,
    created: eventDate(data.events, 'registration'), updated: eventDate(data.events, 'last changed', 'last update of rdap database'),
    expires: eventDate(data.events, 'expiration'),
    statuses, nameservers: ns,
    dnssec: data.secureDNS ? !!data.secureDNS.delegationSigned : null,
    entities: ents.length,
  };
}

export function summarizeIp(data) {
  const ents = flattenEntities(data.entities);
  const orgEnt = ents.find((e) => (e.roles || []).some((r) => ['registrant', 'administrative', 'technical'].includes(r)) && vcardOf(e).fn) || ents.find((e) => vcardOf(e).fn);
  const v = orgEnt ? vcardOf(orgEnt) : {};
  let asns = [];
  for (const e of ents) {
    if (/^AS\d+$/i.test(String(e.handle || ''))) asns.push(String(e.handle).toUpperCase());
    for (const id of e.publicIds || []) {
      if (/asn/i.test(String(id.type || '')) && id.identifier) asns.push(/^AS/i.test(String(id.identifier)) ? String(id.identifier).toUpperCase() : 'AS' + id.identifier);
    }
  }
  if (Array.isArray(data.arin_originas0_originautnums)) asns.push(...data.arin_originas0_originautnums.map((n) => 'AS' + n));
  asns = unique(asns);
  const cidrs = (data.cidr0_cidrs || []).map((c) => {
    const v4 = Array.isArray(c.v4prefix) ? c.v4prefix.join('.') : (c.v4prefix || '');
    const v6 = Array.isArray(c.v6prefix) ? c.v6prefix.join(':') : (c.v6prefix || '');
    return `${v4 || v6}/${c.length}`;
  });
  const statuses = Array.isArray(data.status) ? data.status : [];
  return {
    handle: data.handle || null, name: data.name || null, type: data.type || null,
    country: data.country || null, start: data.startAddress || null, end: data.endAddress || null,
    cidrs, parentHandle: data.parentHandle || null, statuses,
    org: v.fn || v.org || null, orgHandle: orgEnt?.handle || null, asns,
    events: data.events || [], remarks: (data.remarks || []).map((r) => (r.description || []).join(' ')).filter(Boolean).slice(0, 3),
  };
}

export function summarizeAsn(data) {
  const ents = flattenEntities(data.entities);
  const orgEnt = ents.find((e) => vcardOf(e).fn) || ents[0];
  const v = orgEnt ? vcardOf(orgEnt) : {};
  return {
    handle: data.handle || null, name: data.name || null, country: data.country || null,
    start: data.startAutnum ?? null, end: data.endAutnum ?? null,
    org: v.fn || v.org || null, orgHandle: orgEnt?.handle || null,
    statuses: Array.isArray(data.status) ? data.status : [],
    events: data.events || [],
  };
}

export async function rdapIp(ip) {
  const v4 = isIPv4(ip), v6 = isIPv6(ip);
  if (!v4 && !v6) return { ok: false, error: 'not an IP address' };
  const kind = v4 ? 'ipv4' : 'ipv6';
  const bits = v4 ? 32 : 128;
  const ipInt = v4 ? v4ToInt(ip) : v6ToInt(ip);
  const services = await bootstrap(kind);
  if (!services) return { ok: false, error: `RDAP ${kind} bootstrap unavailable` };
  let best = null;
  for (const [keys, urls] of services) {
    if (!urls?.length) continue;
    for (const k of keys) {
      const pfx = Number(String(k).split('/')[1]);
      if (!Number.isFinite(pfx)) continue;
      if (!best || pfx > best.pfx) {
        if (cidrMatches(ipInt, bits, k)) best = { base: urls[0], pfx, cidr: k };
      }
    }
  }
  if (!best) return { ok: false, error: 'no RDAP bootstrap range matched this IP' };
  const url = best.base.replace(/\/?$/, '/') + 'ip/' + encodeURIComponent(ip);
  const r = await httpGet(url, { accept: 'application/rdap+json, application/json', timeout: 15000, retries: 1 });
  if (!r.ok || !r.body) return { ok: false, error: r.error || `HTTP ${r.status}`, status: r.status, source: url, matchedCidr: best.cidr };
  let data;
  try { data = JSON.parse(r.body); } catch { return { ok: false, error: 'invalid RDAP JSON', source: url }; }
  return { ok: true, source: url, httpStatus: r.status, sha256: r.sha256, matchedCidr: best.cidr, data, summary: summarizeIp(data) };
}

export async function rdapAsn(asn) {
  const num = Number(String(asn).replace(/^AS/i, ''));
  if (!Number.isInteger(num) || num < 0) return { ok: false, error: 'invalid ASN' };
  const services = await bootstrap('asn');
  if (!services) return { ok: false, error: 'RDAP ASN bootstrap unavailable' };
  let base = null;
  for (const [keys, urls] of services) {
    if (!urls?.length) continue;
    for (const k of keys) {
      const m = /^(\d+)(?:-(\d+))?$/.exec(String(k));
      if (!m) continue;
      const lo = Number(m[1]), hi = Number(m[2] ?? m[1]);
      if (num >= lo && num <= hi) { base = urls[0]; break; }
    }
    if (base) break;
  }
  if (!base) return { ok: false, error: 'no RDAP bootstrap entry for this ASN' };
  const url = base.replace(/\/?$/, '/') + 'autnum/' + num;
  const r = await httpGet(url, { accept: 'application/rdap+json, application/json', timeout: 15000, retries: 1 });
  if (!r.ok || !r.body) return { ok: false, error: r.error || `HTTP ${r.status}`, status: r.status, source: url };
  let data;
  try { data = JSON.parse(r.body); } catch { return { ok: false, error: 'invalid RDAP JSON', source: url }; }
  return { ok: true, source: url, httpStatus: r.status, sha256: r.sha256, data, summary: summarizeAsn(data) };
}
