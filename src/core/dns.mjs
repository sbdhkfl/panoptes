import { httpGet } from './http.mjs';
import { isIPv4, isIPv6, unique } from './util.mjs';

/**
 * DNS intelligence over DNS-over-HTTPS (Google + Cloudflare JSON APIs) — no native
 * resolver needed, works behind restrictive networks, and returns the full record set.
 */

const RESOLVERS = ['https://dns.google/resolve', 'https://cloudflare-dns.com/dns-query'];
export const TYPE = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV',
  43: 'DS', 46: 'RRSIG', 48: 'DNSKEY', 52: 'TLSA', 64: 'SVCB', 65: 'HTTPS', 257: 'CAA',
};
const RCODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };
export const rcodeName = (s) => RCODES[s] || `RCODE${s}`;

export async function doh(name, type = 'A', { doBit = false, timeout = 9000 } = {}) {
  let lastErr = 'no resolver reachable';
  for (const base of RESOLVERS) {
    const url = `${base}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}${doBit ? '&do=1' : ''}`;
    const r = await httpGet(url, { headers: { accept: 'application/dns-json' }, timeout, retries: 0, cacheTtl: 60 * 1000 });
    if (!r.ok || !r.body) { lastErr = r.error || `HTTP ${r.status}`; continue; }
    try {
      const j = JSON.parse(r.body);
      const map = (arr) => (arr || []).map((a) => ({ name: a.name, type: TYPE[a.type] || String(a.type), ttl: a.TTL, data: a.data }));
      return { ok: true, status: j.Status ?? 0, rcode: rcodeName(j.Status ?? 0), ad: !!j.AD, answers: map(j.Answer), authority: map(j.Authority), raw: j };
    } catch (e) { lastErr = 'bad DoH JSON'; }
  }
  return { ok: false, status: -1, rcode: 'UNREACHABLE', ad: false, answers: [], authority: [], error: lastErr };
}

const unquote = (s) => String(s || '').replace(/^"|"$/g, '').replace(/"\s+"/g, '');

/** Resolve many record types for a domain in parallel and normalise the answers. */
export async function dnsRecords(domain) {
  domain = String(domain || '').toLowerCase().replace(/\.$/, '');
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'CAA'];
  const res = await Promise.all(types.map((t) => doh(domain, t)));
  const by = Object.fromEntries(types.map((t, i) => [t, res[i]]));
  const answers = (t) => (by[t].ok ? by[t].answers.filter((a) => a.type === t).map((a) => a.data) : []);
  const a = unique(answers('A').filter(isIPv4));
  const aaaa = unique(answers('AAAA').filter(isIPv6));
  const mxRaw = answers('MX');
  const mx = mxRaw.map((d) => {
    const m = /^(\d+)\s+(\S+)/.exec(d);
    return m ? { priority: Number(m[1]), host: m[2].replace(/\.$/, '').toLowerCase() } : { priority: 0, host: d };
  }).sort((x, y) => x.priority - y.priority);
  const ns = unique(answers('NS').map((d) => d.replace(/\.$/, '').toLowerCase()));
  const txt = answers('TXT').map(unquote);
  const cname = answers('CNAME').map((d) => d.replace(/\.$/, '').toLowerCase());
  const caa = answers('CAA').map((d) => {
    const m = /^(\d+)\s+(\w+)\s+"?([^"]*)"?$/.exec(d);
    return m ? { flags: Number(m[1]), tag: m[2], value: m[3] } : { raw: d };
  });
  const soaRaw = answers('SOA')[0] || null;
  const soa = soaRaw ? (() => { const p = soaRaw.split(/\s+/); return { mname: p[0]?.replace(/\.$/, ''), rname: p[1]?.replace(/\.$/, ''), serial: Number(p[2]) || null, refresh: Number(p[3]) || null, retry: Number(p[4]) || null, expire: Number(p[5]) || null, minimum: Number(p[6]) || null }; })() : null;
  const status = by.A.status;
  return { domain, status, rcode: by.A.rcode, exists: by.A.ok ? (status !== 3) : null, a, aaaa, mx, ns, txt, cname, caa, soa };
}

/** Reverse DNS (PTR) for IPv4 / IPv6 via DoH. */
export async function reverseDns(ip) {
  let name = ip;
  if (isIPv4(ip)) name = ip.split('.').reverse().join('.') + '.in-addr.arpa';
  else if (isIPv6(ip)) {
    const full = expandIPv6(ip);
    name = full.replace(/:/g, '').split('').reverse().join('.') + '.ip6.arpa';
  } else return [];
  const r = await doh(name, 'PTR');
  return r.ok ? unique(r.answers.filter((a) => a.type === 'PTR').map((a) => a.data.replace(/\.$/, ''))) : [];
}

export function expandIPv6(ip) {
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const fill = tail !== undefined ? 8 - h.length - t.length : 0;
  const parts = [...h, ...Array(Math.max(0, fill)).fill('0'), ...t].map((p) => p.padStart(4, '0'));
  return parts.slice(0, 8).join(':');
}

/** SPF / DMARC / DKIM / DNSSEC / MTA-STS posture for a domain. */
export async function emailSecurity(domain) {
  domain = String(domain || '').toLowerCase();
  const [txtRes, dmarcRes, aNsRes] = await Promise.all([
    doh(domain, 'TXT'),
    doh(`_dmarc.${domain}`, 'TXT'),
    doh(domain, 'NS', { doBit: true }),
  ]);
  const txts = txtRes.ok ? txtRes.answers.map((a) => unquote(a.data)) : [];
  const spf = txts.find((t) => /^v=spf1\b/i.test(t)) || null;
  const spfAll = spf ? (/\s([+\-~?]?all)\b/.exec(spf)?.[1] || null) : null;
  const otherTxt = txts.filter((t) => t !== spf);
  const dmarcTxt = dmarcRes.ok ? (dmarcRes.answers.map((a) => unquote(a.data)).find((t) => /^v=DMARC1/i.test(t)) || null) : null;
  const dmarc = dmarcTxt ? {
    policy: /\bp=(\w+)/.exec(dmarcTxt)?.[1] || null,
    subdomainPolicy: /\bsp=(\w+)/.exec(dmarcTxt)?.[1] || null,
    pct: /\bpct=(\d+)/.exec(dmarcTxt)?.[1] ? Number(/\bpct=(\d+)/.exec(dmarcTxt)[1]) : 100,
    rua: /\brua=([^;]+)/.exec(dmarcTxt)?.[1]?.trim() || null,
    ruf: /\bruf=([^;]+)/.exec(dmarcTxt)?.[1]?.trim() || null,
    raw: dmarcTxt,
  } : null;
  const selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'mta', '2023', '2024'];
  const dkimHits = await Promise.all(selectors.map(async (sel) => {
    const r = await doh(`${sel}._domainkey.${domain}`, 'TXT');
    const key = r.ok ? r.answers.map((a) => unquote(a.data)).find((t) => /v=DKIM1|^k=rsa|^p=/.test(t)) : null;
    return key ? { selector: sel, key: key.slice(0, 140) } : null;
  }));
  const dkim = dkimHits.filter(Boolean);
  const dnssec = !!aNsRes.ad;
  const mtaSts = await doh(`_mta-sts.${domain}`, 'TXT');
  const sts = mtaSts.ok ? (mtaSts.answers.map((a) => unquote(a.data)).find((t) => /^v=STSv1/i.test(t)) || null) : null;
  return {
    spf: { raw: spf, all: spfAll, valid: !!spf && /v=spf1/.test(spf) },
    dmarc: dmarc || { raw: null, policy: null },
    dkim: { selectorsChecked: selectors.length, found: dkim },
    dnssec, mtaSts: sts, txt: otherTxt,
    score: (spf ? 30 : 0) + (dmarc ? (dmarc.policy === 'reject' ? 40 : dmarc.policy === 'quarantine' ? 30 : 15) : 0) + (dkim.length ? 20 : 0) + (dnssec ? 10 : 0),
  };
}
