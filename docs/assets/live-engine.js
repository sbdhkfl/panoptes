/*!
 * PANOPTES live demo engine — runs the OSINT toolkit's core lookups directly in the browser.
 * Zero dependencies, no backend. Uses only CORS-enabled public APIs:
 *   DNS-over-HTTPS (dns.google / cloudflare-dns.com), IANA RDAP bootstrap + registry RDAP,
 *   ipwho.is, BigDataCloud, Photon (komoot), GitHub API, HN Algolia, npm registry, Gravatar,
 *   and a public CORS relay (AllOrigins / WhateverOrigin) for fetching page HTML.
 * The full Node CLI additionally does TLS inspection, header grading, 27-platform username scans,
 * port scanning, SHA-256 evidence hashing and offline interactive dossiers.
 */
(function () {
  'use strict';

  /* ============================== tiny helpers ============================== */

  var enc = encodeURIComponent;
  function strip(s) {
    return String(s == null ? '' : s)
      .replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
      .replace(/\s+/g, ' ').trim();
  }
  function uniq(arr) { return Array.from(new Set(arr)); }
  function unquote(s) { return String(s || '').replace(/^"|"$/g, '').replace(/"\s+"/g, ''); }
  function fmtBytes(n) { if (n == null) return '—'; if (n < 1024) return n + ' B'; if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'; return (n / 1048576).toFixed(2) + ' MB'; }
  function isoDate(v) { return v ? String(v).slice(0, 10) : null; }
  function safeUrl(u) { try { return new URL(u).href; } catch (e) { return null; } }

  async function jfetch(url, opts, ms) {
    opts = opts || {};
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, ms || 13000);
    try {
      var r = await fetch(url, Object.assign({ signal: ctrl.signal, headers: Object.assign({ accept: '*/*' }, opts.headers || {}) }, opts, { signal: ctrl.signal }));
      return r;
    } finally { clearTimeout(timer); }
  }
  async function jget(url, opts, ms) {
    try {
      var r = await jfetch(url, opts, ms);
      var text = await r.text();
      var json = null; try { json = JSON.parse(text); } catch (e) { /* not json */ }
      return { ok: r.ok, status: r.status, text: text, json: json, url: r.url };
    } catch (e) {
      return { ok: false, status: 0, text: '', json: null, error: (e && e.name === 'AbortError') ? 'timeout' : (e && e.message) || String(e) };
    }
  }
  async function pool(items, limit, fn) {
    var out = new Array(items.length), i = 0;
    var workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async function () {
      while (i < items.length) { var idx = i++; try { out[idx] = await fn(items[idx], idx); } catch (e) { out[idx] = { error: (e && e.message) || String(e) }; } }
    });
    await Promise.all(workers);
    return out;
  }

  var rad = function (d) { return d * Math.PI / 180; };
  var deg = function (r) { return r * 180 / Math.PI; };

  /* ============================== MD5 (for Gravatar) ============================== */

  function md5(input) {
    var bytes = new TextEncoder().encode(String(input));
    function add32(a, b) { return (a + b) & 0xffffffff; }
    function rol(n, c) { return ((n << c) | (n >>> (32 - c))) & 0xffffffff; }
    function cmn(q, a, b, x, s, t) { a = add32(add32(a, q), add32(x, t)); return add32(rol(a, s), b); }
    function ff(a, b, c, d, x, s, t) { return cmn((b & c) | (~b & d), a, b, x, s, t); }
    function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & ~d), a, b, x, s, t); }
    function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
    function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | ~d), a, b, x, s, t); }
    var len = bytes.length, nlen = (((len + 8) >> 6) + 1) * 16;
    var x = new Array(nlen).fill(0);
    for (var i = 0; i < len; i++) x[i >> 2] |= bytes[i] << ((i % 4) * 8);
    x[len >> 2] |= 0x80 << ((len % 4) * 8);
    x[nlen - 2] = (len * 8) | 0; x[nlen - 1] = Math.floor((len * 8) / 0x100000000);
    var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
    for (var k = 0; k < nlen; k += 16) {
      var oa = a, ob = b, oc = c, od = d;
      a = ff(a, b, c, d, x[k], 7, -680876936); d = ff(d, a, b, c, x[k + 1], 12, -389564586); c = ff(c, d, a, b, x[k + 2], 17, 606105819); b = ff(b, c, d, a, x[k + 3], 22, -1044525330);
      a = ff(a, b, c, d, x[k + 4], 7, -176418897); d = ff(d, a, b, c, x[k + 5], 12, 1200080426); c = ff(c, d, a, b, x[k + 6], 17, -1473231341); b = ff(b, c, d, a, x[k + 7], 22, -45705983);
      a = ff(a, b, c, d, x[k + 8], 7, 1770035416); d = ff(d, a, b, c, x[k + 9], 12, -1958414417); c = ff(c, d, a, b, x[k + 10], 17, -42063); b = ff(b, c, d, a, x[k + 11], 22, -1990404162);
      a = ff(a, b, c, d, x[k + 12], 7, 1804603682); d = ff(d, a, b, c, x[k + 13], 12, -40341101); c = ff(c, d, a, b, x[k + 14], 17, -1502002290); b = ff(b, c, d, a, x[k + 15], 22, 1236535329);
      a = gg(a, b, c, d, x[k + 1], 5, -165796510); d = gg(d, a, b, c, x[k + 6], 9, -1069501632); c = gg(c, d, a, b, x[k + 11], 14, 643717713); b = gg(b, c, d, a, x[k], 20, -373897302);
      a = gg(a, b, c, d, x[k + 5], 5, -701558691); d = gg(d, a, b, c, x[k + 10], 9, 38016083); c = gg(c, d, a, b, x[k + 15], 14, -660478335); b = gg(b, c, d, a, x[k + 4], 20, -405537848);
      a = gg(a, b, c, d, x[k + 9], 5, 568446438); d = gg(d, a, b, c, x[k + 14], 9, -1019803690); c = gg(c, d, a, b, x[k + 3], 14, -187363961); b = gg(b, c, d, a, x[k + 8], 20, 1163531501);
      a = gg(a, b, c, d, x[k + 13], 5, -1444681467); d = gg(d, a, b, c, x[k + 2], 9, -51403784); c = gg(c, d, a, b, x[k + 7], 14, 1735328473); b = gg(b, c, d, a, x[k + 12], 20, -1926607734);
      a = hh(a, b, c, d, x[k + 5], 4, -378558); d = hh(d, a, b, c, x[k + 8], 11, -2022574463); c = hh(c, d, a, b, x[k + 11], 16, 1839030562); b = hh(b, c, d, a, x[k + 14], 23, -35309556);
      a = hh(a, b, c, d, x[k + 1], 4, -1530992060); d = hh(d, a, b, c, x[k + 4], 11, 1272893353); c = hh(c, d, a, b, x[k + 7], 16, -155497632); b = hh(b, c, d, a, x[k + 10], 23, -1094730640);
      a = hh(a, b, c, d, x[k + 13], 4, 681279174); d = hh(d, a, b, c, x[k], 11, -358537222); c = hh(c, d, a, b, x[k + 3], 16, -722521979); b = hh(b, c, d, a, x[k + 6], 23, 76029189);
      a = hh(a, b, c, d, x[k + 9], 4, -640364487); d = hh(d, a, b, c, x[k + 12], 11, -421815835); c = hh(c, d, a, b, x[k + 15], 16, 530742520); b = hh(b, c, d, a, x[k + 2], 23, -995338651);
      a = ii(a, b, c, d, x[k], 6, -198630844); d = ii(d, a, b, c, x[k + 7], 10, 1126891415); c = ii(c, d, a, b, x[k + 14], 15, -1416354905); b = ii(b, c, d, a, x[k + 5], 21, -57434055);
      a = ii(a, b, c, d, x[k + 12], 6, 1700485571); d = ii(d, a, b, c, x[k + 3], 10, -1894986606); c = ii(c, d, a, b, x[k + 10], 15, -1051523); b = ii(b, c, d, a, x[k + 1], 21, -2054922799);
      a = ii(a, b, c, d, x[k + 8], 6, 1873313359); d = ii(d, a, b, c, x[k + 15], 10, -30611744); c = ii(c, d, a, b, x[k + 6], 15, -1560198380); b = ii(b, c, d, a, x[k + 13], 21, 1309151649);
      a = ii(a, b, c, d, x[k + 4], 6, -145523070); d = ii(d, a, b, c, x[k + 11], 10, -1120210379); c = ii(c, d, a, b, x[k + 2], 15, 718787259); b = ii(b, c, d, a, x[k + 9], 21, -343485551);
      a = add32(a, oa); b = add32(b, ob); c = add32(c, oc); d = add32(d, od);
    }
    function hex(n) { var s = ''; for (var j = 0; j < 4; j++) s += ((n >> (j * 8)) & 0xff).toString(16).padStart(2, '0'); return s; }
    return hex(a) + hex(b) + hex(c) + hex(d);
  }

  async function sha256Hex(buf) {
    try { var h = await crypto.subtle.digest('SHA-256', buf); return Array.from(new Uint8Array(h)).map(function (b) { return b.toString(16).padStart(2, '0'); }).join(''); }
    catch (e) { return null; }
  }

  /* ============================== DNS over HTTPS ============================== */

  async function doh(name, type, opts) {
    opts = opts || {};
    var q = 'name=' + enc(name) + '&type=' + enc(type) + (opts.doBit ? '&do=1' : '');
    var urls = [
      { url: 'https://dns.google/resolve?' + q, headers: { accept: 'application/dns-json' } },
      { url: 'https://cloudflare-dns.com/dns-query?' + q, headers: { accept: 'application/dns-json' } }
    ];
    for (var i = 0; i < urls.length; i++) {
      var r = await jget(urls[i].url, { headers: urls[i].headers }, 9000);
      if (r.ok && r.json) {
        var j = r.json;
        return { ok: true, status: j.Status == null ? 0 : j.Status, ad: !!j.AD, answers: (j.Answer || []).map(function (a) { return { name: a.name, type: a.type, TTL: a.TTL, data: a.data }; }) };
      }
    }
    return { ok: false, status: -1, ad: false, answers: [] };
  }

  var DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 43: 'DS', 46: 'RRSIG', 48: 'DNSKEY', 257: 'CAA' };

  async function dnsRecords(domain) {
    domain = String(domain || '').toLowerCase().replace(/\.$/, '');
    var types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'CAA'];
    var res = await Promise.all(types.map(function (t) { return doh(domain, t); }));
    var by = {}; types.forEach(function (t, i) { by[t] = res[i]; });
    var answers = function (t) { return by[t].ok ? by[t].answers.filter(function (a) { return DNS_TYPES[a.type] === t; }).map(function (a) { return a.data; }) : []; };
    var a = uniq(answers('A').filter(function (x) { return /^\d+\.\d+\.\d+\.\d+$/.test(x); }));
    var aaaa = uniq(answers('AAAA').filter(function (x) { return x.indexOf(':') >= 0; }));
    var mx = answers('MX').map(function (d) { var m = /^(\d+)\s+(\S+)/.exec(d); return m ? { priority: +m[1], host: m[2].replace(/\.$/, '').toLowerCase() } : { priority: 0, host: d }; }).sort(function (x, y) { return x.priority - y.priority; });
    var ns = uniq(answers('NS').map(function (d) { return d.replace(/\.$/, '').toLowerCase(); }));
    var txt = answers('TXT').map(unquote);
    var caa = answers('CAA').map(function (d) { var m = /^(\d+)\s+(\w+)\s+"?([^"]*)"?$/.exec(d); return m ? { flags: +m[1], tag: m[2], value: m[3] } : { raw: d }; });
    var cname = answers('CNAME').map(function (d) { return d.replace(/\.$/, '').toLowerCase(); });
    var soaRaw = answers('SOA')[0] || null;
    return { domain: domain, a: a, aaaa: aaaa, mx: mx, ns: ns, txt: txt, cname: cname, caa: caa, soa: soaRaw, exists: by.A.ok ? by.A.status !== 3 : null };

    function answersTxt(t) { return by[t].ok ? by[t].answers.map(function (x) { return unquote(x.data); }) : []; }
    // (answersTxt kept for clarity; values already extracted above)
  }

  async function emailSecurity(domain) {
    domain = String(domain || '').toLowerCase();
    var selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1'];
    var results = await Promise.all([
      doh(domain, 'TXT'), doh('_dmarc.' + domain, 'TXT'), doh(domain, 'NS', { doBit: true })
    ].concat(selectors.map(function (sel) { return doh(sel + '._domainkey.' + domain, 'TXT'); })));
    var txtRes = results[0], dmarcRes = results[1], nsRes = results[2];
    var txts = txtRes.ok ? txtRes.answers.map(function (a) { return unquote(a.data); }) : [];
    var spf = txts.find(function (t) { return /^v=spf1\b/i.test(t); }) || null;
    var spfAll = spf ? ((/\s([+\-~?]?all)\b/.exec(spf) || [])[1] || null) : null;
    var dmarcTxt = dmarcRes.ok ? (dmarcRes.answers.map(function (a) { return unquote(a.data); }).find(function (t) { return /^v=DMARC1/i.test(t); }) || null) : null;
    var dmarc = dmarcTxt ? { raw: dmarcTxt, policy: (/\bp=(\w+)/.exec(dmarcTxt) || [])[1] || null } : { raw: null, policy: null };
    var dkim = [];
    selectors.forEach(function (sel, i) {
      var r = results[3 + i];
      var key = r && r.ok ? (r.answers.map(function (a) { return unquote(a.data); }).find(function (t) { return /v=DKIM1|^k=rsa|^p=/.test(t); }) || null) : null;
      if (key) dkim.push({ selector: sel, key: key.slice(0, 100) });
    });
    var dnssec = !!nsRes.ad;
    return {
      spf: { raw: spf, all: spfAll, valid: !!spf },
      dmarc: dmarc, dkim: { selectorsChecked: selectors.length, found: dkim }, dnssec: dnssec,
      score: (spf ? 30 : 0) + (dmarc.raw ? (dmarc.policy === 'reject' ? 40 : dmarc.policy === 'quarantine' ? 30 : 15) : 0) + (dkim.length ? 20 : 0) + (dnssec ? 10 : 0)
    };
  }

  /* ============================== RDAP via IANA bootstrap ============================== */

  var bootCache = {};
  async function bootstrap(kind) {
    if (bootCache[kind]) return bootCache[kind];
    var r = await jget('https://data.iana.org/rdap/' + kind + '.json', {}, 12000);
    if (!r.ok || !r.json || !r.json.services) return null;
    bootCache[kind] = r.json.services;
    return bootCache[kind];
  }
  function ipv4ToInt(ip) { var p = ip.split('.').map(Number); return ((p[0] * 16777216) + (p[1] * 65536) + (p[2] * 256) + p[3]) >>> 0; }
  function ipv6ToBig(ip) {
    var parts = ip.toLowerCase().split('::'); var head = parts[0] ? parts[0].split(':') : []; var tail = parts.length > 1 ? (parts[1] ? parts[1].split(':') : []) : [];
    var fill = parts.length > 1 ? 8 - head.length - tail.length : 0; var all = head.concat(Array(Math.max(0, fill)).fill('0'), tail);
    var n = 0n; for (var i = 0; i < 8; i++) n = (n << 16n) + BigInt(parseInt(all[i] || '0', 16)); return n;
  }
  async function rdapDomain(domain) {
    var svc = await bootstrap('dns'); if (!svc) return { ok: false, error: 'RDAP bootstrap unavailable' };
    var labels = domain.split('.'); var best = null;
    for (var i = 0; i < labels.length; i++) { var suffix = labels.slice(i).join('.'); var hit = svc.find(function (s) { return s[0].indexOf(suffix) >= 0; }); if (hit) { best = hit; break; } }
    if (!best) return { ok: false, error: 'no RDAP server for this TLD' };
    var bases = best[1]; var base = bases[0]; if (!/\/$/.test(base)) base += '/';
    var r = await jget(base + 'domain/' + enc(domain), { headers: { accept: 'application/rdap+json' } }, 12000);
    if (!r.ok || !r.json) return { ok: false, error: r.error || ('RDAP HTTP ' + r.status) };
    return { ok: true, source: base + 'domain/' + enc(domain), json: r.json, summary: summarizeDomain(r.json) };
  }
  async function rdapIp(ip) {
    var isV6 = ip.indexOf(':') >= 0;
    var svc = await bootstrap(isV6 ? 'ipv6' : 'ipv4'); if (!svc) return { ok: false, error: 'RDAP bootstrap unavailable' };
    var base = null;
    if (!isV6) {
      var val = ipv4ToInt(ip);
      for (var i = 0; i < svc.length && !base; i++) {
        for (var k = 0; k < svc[i][0].length; k++) {
          var p = svc[i][0][k].split('/'); var pfx = +p[1] || 32; var net = ipv4ToInt(p[0]);
          var mask = pfx === 0 ? 0 : (0xffffffff << (32 - pfx)) >>> 0;
          if ((val & mask) === (net & mask)) { base = svc[i][1][0]; break; }
        }
      }
    } else {
      var v6 = ipv6ToBig(ip);
      for (var j = 0; j < svc.length && !base; j++) {
        for (var m = 0; m < svc[j][0].length; m++) {
          var q = svc[j][0][m].split('/'); var bits = +q[1] || 128; var net6 = ipv6ToBig(q[0]);
          var shift = BigInt(128 - bits); var mask6 = ((1n << 128n) - 1n) ^ ((1n << shift) - 1n);
          if ((v6 & mask6) === (net6 & mask6)) { base = svc[j][1][0]; break; }
        }
      }
    }
    if (!base) return { ok: false, error: 'no RDAP server found' };
    if (!/\/$/.test(base)) base += '/';
    var r = await jget(base + 'ip/' + enc(ip), { headers: { accept: 'application/rdap+json' } }, 12000);
    if (!r.ok || !r.json) return { ok: false, error: r.error || ('RDAP HTTP ' + r.status) };
    return { ok: true, source: base + 'ip/' + enc(ip), json: r.json, summary: summarizeIp(r.json) };
  }
  function vcardFn(ent) {
    try {
      var v = ent.vcardArray && ent.vcardArray[1]; if (!Array.isArray(v)) return null;
      var fn = v.find(function (x) { return x[0] === 'fn'; }); if (!fn) return null;
      var val = fn[3]; if (Array.isArray(val)) val = val.join(' ');
      return val ? String(val) : null;
    } catch (e) { return null; }
  }
  function summarizeDomain(j) {
    var ev = {}; (j.events || []).forEach(function (e) { ev[e.eventAction] = e.eventDate; });
    var ent = j.entities || [];
    var reg = ent.find(function (e) { return (e.roles || []).indexOf('registrar') >= 0; });
    var registrant = ent.find(function (e) { return (e.roles || []).indexOf('registrant') >= 0; });
    return {
      handle: j.handle || null, name: j.ldhName || null,
      statuses: j.status || [],
      registrar: reg ? (vcardFn(reg) || reg.handle || null) : null,
      registrarAbuseEmail: reg ? ((reg.entities || []).map(function (s) { return vcardFn(s); }).find(Boolean) || null) : null,
      registrant: registrant ? (vcardFn(registrant) || registrant.handle || null) : null,
      created: ev.registration || null, updated: ev['last changed'] || ev['last update of RDAP database'] || null, expires: ev.expiration || null,
      nameservers: (j.nameservers || []).map(function (n) { return n.ldhName; }).filter(Boolean),
      dnssec: j.secureDNS ? !!j.secureDNS.delegationSigned : null,
    };
  }
  function summarizeIp(j) {
    var ent = (j.entities || []).map(function (e) { return vcardFn(e) || e.handle; }).filter(Boolean);
    var start = j.startAddress || null, end = j.endAddress || null;
    if (!start && j.cidr0_cidrs && j.cidr0_cidrs.length) {
      var c = j.cidr0_cidrs[0];
      if (c.v4prefix) { var base = ipv4ToInt(c.v4prefix); start = start || c.v4prefix; }
    }
    return { handle: j.handle || null, name: j.name || null, type: j.type || null, country: j.country || null, start: start, end: end, org: ent[0] || null, entities: ent, statuses: j.status || [], remarks: (j.remarks || []).map(function (r) { return (r.description || []).join(' '); }).filter(Boolean), events: (j.events || []).map(function (e) { return e.eventAction + ' ' + isoDate(e.eventDate); }) };
  }

  /* ============================== versions + vulnerability checks ============================== */

  function parseVersion(s) { var m = /(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/.exec(String(s || '')); return m ? [+m[1], +(m[2] || 0), +(m[3] || 0), +(m[4] || 0)] : null; }
  function cmpVer(a, b) { var pa = parseVersion(a), pb = parseVersion(b); if (!pa || !pb) return 0; for (var i = 0; i < 4; i++) { if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1; } return 0; }
  var verLt = function (a, b) { return cmpVer(a, b) < 0; };
  function sevRank(s) { return ({ critical: 4, high: 3, medium: 2, low: 1, info: 0 })[String(s || '').toLowerCase()] || 0; }
  function vulnSummary(vulns) {
    var by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    (vulns || []).forEach(function (v) { var s = String(v.severity || 'info').toLowerCase(); if (by[s] != null) by[s]++; });
    var weighted = by.critical * 10 + by.high * 6 + by.medium * 3 + by.low * 1;
    var grade = by.critical ? 'F' : by.high ? 'E' : by.medium >= 2 ? 'D' : by.medium === 1 ? 'C' : by.low ? 'B' : 'A';
    return { total: (vulns || []).length, by: by, weighted: weighted, grade: grade, riskScore: Math.min(100, weighted * 4) };
  }
  function mkVuln(o) {
    var sev = o.severity || 'info';
    return { id: o.id, title: o.title, severity: sev, score: o.score != null ? o.score : (sev === 'critical' ? 9.5 : sev === 'high' ? 7.5 : sev === 'medium' ? 5.5 : sev === 'low' ? 3 : 0), cwe: o.cwe || null, owasp: o.owasp || null, cve: o.cve || null, confidence: o.confidence != null ? o.confidence : 0.7, evidence: o.evidence || '', impact: o.impact || '', remediation: o.remediation || '', verify: o.verify || '', category: o.category || 'web', source: o.source || 'browser' };
  }
  function dedupeVulns(list) { var m = {}; (list || []).forEach(function (v) { if (!m[v.id] || (v.confidence || 0) > (m[v.id].confidence || 0)) m[v.id] = v; }); return Object.keys(m).map(function (k) { return m[k]; }).sort(function (a, b) { return (sevRank(b.severity) - sevRank(a.severity)) || (b.score - a.score); }); }

  function mailVulns(domain, dns, sec) {
    var out = [];
    var hasMx = dns.mx && dns.mx.length > 0;
    if (hasMx) {
      if (!sec.spf.raw) out.push(mkVuln({ id: 'no-spf', title: 'No SPF record', severity: 'medium', cwe: 'CWE-290', owasp: 'A07:2021', evidence: 'No v=spf1 TXT record on ' + domain, impact: 'Anyone can send mail claiming to be this domain; receivers cannot validate the sender.', remediation: 'Publish v=spf1 include:<your provider> -all and keep it under 10 DNS lookups.', verify: 'nslookup -type=txt ' + domain }));
      else if (!/\s-all\b/.test(sec.spf.raw)) out.push(mkVuln({ id: 'spf-soft', title: 'SPF is permissive (' + (sec.spf.all || '~all') + ')', severity: 'low', cwe: 'CWE-290', evidence: sec.spf.raw, impact: 'Spoofed mail is accepted or marked rather than rejected.', remediation: 'Finish the SPF record with -all after confirming all legitimate senders are listed.', verify: 'nslookup -type=txt ' + domain }));
      if (!sec.dmarc.raw) out.push(mkVuln({ id: 'no-dmarc', title: 'No DMARC record', severity: 'medium', cwe: 'CWE-290', owasp: 'A07:2021', evidence: 'No v=DMARC1 TXT record at _dmarc.' + domain, impact: 'Attackers can spoof mail from this domain (phishing, BEC) — receivers have no policy to quarantine or reject it.', remediation: 'Publish _dmarc.' + domain + ' TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain + '" (start with p=none to monitor, then enforce).', verify: 'nslookup -type=txt _dmarc.' + domain }));
      else if (sec.dmarc.policy === 'none') out.push(mkVuln({ id: 'dmarc-none', title: 'DMARC policy is p=none (monitor only)', severity: 'low', cwe: 'CWE-290', evidence: sec.dmarc.raw, impact: 'Spoofed mail is not quarantined or rejected.', remediation: 'Move to p=quarantine, then p=reject after reviewing reports.', verify: 'nslookup -type=txt _dmarc.' + domain }));
      if (!sec.dkim.found.length) out.push(mkVuln({ id: 'no-dkim', title: 'No DKIM key at common selectors', severity: 'low', cwe: 'CWE-290', evidence: 'Checked selectors: ' + sec.dkim.selectorsChecked, impact: 'Mail integrity is not cryptographically signed (or uses a custom selector not checked).', remediation: 'Configure DKIM signing and publish the public key at <selector>._domainkey.' + domain, verify: 'nslookup -type=txt default._domainkey.' + domain }));
    }
    if (!sec.dnssec) out.push(mkVuln({ id: 'no-dnssec', title: 'DNSSEC not detected', severity: 'low', cwe: 'CWE-350', evidence: 'No AD flag on the DNS response', impact: 'DNS answers can be spoofed/cache-poisoned without detection.', remediation: 'Sign the zone (DS record at the registrar) if the registrar/TLD supports it.', verify: 'dig +dnssec ' + domain + ' NS' }));
    return out;
  }

  var EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,24}/g;
  var BAD_EMAIL = /\.(png|jpe?g|gif|webp|svg|css|js|woff2?|ttf|ico)$|^(example|test|user|name|email|your|you|someone|info)@(example\.(com|org|net)|domain\.com|email\.com|test\.com)$|@(sentry\.io|wixpress\.com|example\.com)$/i;
  var RESERVED = ['login', 'signup', 'features', 'explore', 'about', 'pricing', 'contact', 'privacy', 'terms', 'home', 'index', 'share', 'intent', 'search', 'settings', 'help', 'status', 'blog', 'jobs', 'legal', 'security', 'enterprise', 'marketplace', 'sponsors', 'topics', 'trending', 'collections', 'events', 'notifications', 'messages', 'account', 'accounts', 'download', 'downloads', 'apps', 'developers', 'watch', 'feed', 'hashtag', 'channel', 'user', 'users', 'company', 'in', 'pages', 'groups', 'people', 'sharer', 'dialog', 'plugins', 'tr', 'fluidicon', 'orgs', 'site', 'sitemap', 'robots'];

  var TECH_RULES = [
    ['WordPress', function (b) { return /wp-content\/|wp-json|\/wp-includes\//.test(b); }],
    ['Drupal', function (b) { return /sites\/default\/files|Drupal\.settings/i.test(b); }],
    ['Joomla', function (b) { return /\/media\/jui\/|joomla/i.test(b); }],
    ['Shopify', function (b) { return /cdn\.shopify\.com|Shopify\.theme/i.test(b); }],
    ['Wix', function (b) { return /wixstatic\.com|wix\.com/i.test(b); }],
    ['Squarespace', function (b) { return /static1\.squarespace\.com/i.test(b); }],
    ['Webflow', function (b) { return /data-wf-page|webflow(\.js|\.css)/i.test(b); }],
    ['Ghost', function (b) { return /content="Ghost|ghost-url/.test(b); }],
    ['Hugo', function (b) { return /<meta[^>]+generator[^>]+Hugo/i.test(b); }],
    ['Gatsby', function (b) { return /___gatsby|gatsby-plugin/.test(b); }],
    ['Next.js', function (b) { return /__NEXT_DATA__|\/_next\/static\//.test(b); }],
    ['Nuxt', function (b) { return /__NUXT__|\/_nuxt\//.test(b); }],
    ['React', function (b) { return /data-reactroot|react\.production|react\.development|__REACT_DEVTOOLS/.test(b); }],
    ['Vue.js', function (b) { return /data-v-[0-9a-f]{6,}|vue(\.runtime)?(\.global)?(\.prod)?\.js|__VUE__/.test(b); }],
    ['Angular', function (b) { return /ng-version=|ng-app=/.test(b); }],
    ['AngularJS', function (b) { return /angular(\.min)?\.js/i.test(b); }],
    ['Svelte', function (b) { return /data-sveltekit|svelte-[0-9a-z]{5,}/.test(b); }],
    ['Vite', function (b) { return /\/@vite\/client|vite\/client/.test(b); }],
    ['Bootstrap', function (b) { return /bootstrap(?:@[\d.]+)?(?:[/.-](?:dist|bundle|min))?[^\s"'<>]{0,60}\.(?:css|js)|bootstrap@[\d.]+/i.test(b); }],
    ['Tailwind CSS', function (b) { return /tailwind(\.min)?\.css|tailwindcss/i.test(b); }],
    ['jQuery', function (b) { return /jquery[.-]?[0-9.]*(\.min)?\.js|jquery\.min\.js/i.test(b); }],
    ['Alpine.js', function (b) { return /alpinejs|x-data=/i.test(b); }],
    ['htmx', function (b) { return /htmx(\.min)?\.js|hx-get=|hx-post=/.test(b); }],
    ['Three.js', function (b) { return /three(\.min)?[.-]?\d|three\.module\.js/i.test(b); }],
    ['GSAP', function (b) { return /gsap(\.min)?\.js|ScrollTrigger/i.test(b); }],
    ['Lenis', function (b) { return /lenis(@|\.min|\.js)/i.test(b); }],
    ['Google Fonts', function (b) { return /fonts\.googleapis\.com|fonts\.gstatic\.com/.test(b); }],
    ['Font Awesome', function (b) { return /font-awesome|fontawesome/i.test(b); }],
    ['Swiper', function (b) { return /swiper(\.min)?\.(js|css)/i.test(b); }],
    ['Google Analytics (GA4)', function (b) { return /gtag\/js\?id=G-|googletagmanager\.com\/gtag/.test(b); }],
    ['Google Tag Manager', function (b) { return /googletagmanager\.com\/gtm\.js|GTM-[A-Z0-9]{4,}/.test(b); }],
    ['Facebook Pixel', function (b) { return /connect\.facebook\.net\/.*fbevents\.js|fbq\(/.test(b); }],
    ['Hotjar', function (b) { return /static\.hotjar\.com|hjid:/.test(b); }],
    ['Matomo', function (b) { return /matomo\.js|_paq\.push/.test(b); }],
    ['Plausible', function (b) { return /plausible\.io\/js/.test(b); }],
    ['Stripe', function (b) { return /js\.stripe\.com/.test(b); }],
    ['reCAPTCHA', function (b) { return /google\.com\/recaptcha|grecaptcha/.test(b); }],
    ['Cloudflare Turnstile', function (b) { return /challenges\.cloudflare\.com\/turnstile/.test(b); }],
    ['Sentry', function (b) { return /browser\.sentry-cdn\.com|Sentry\.init/.test(b); }],
    ['Intercom', function (b) { return /widget\.intercom\.io|intercomSettings/.test(b); }],
    ['Tawk.to', function (b) { return /embed\.tawk\.to/.test(b); }]
  ];
  var OUTDATED_LIBS = [
    { name: 'jQuery', re: /jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '3.7.1', severity: 'medium', cwe: 'CWE-1104', advice: 'jQuery < 3.5.0 has known XSS (CVE-2020-11022/11023); upgrade to 3.7.1.' },
    { name: 'Bootstrap', re: /bootstrap[@/-]?(\d+\.\d+(?:\.\d+)?)/i, min: '5.3.3', severity: 'low', cwe: 'CWE-1104', advice: 'Older Bootstrap versions have XSS issues in tooltip/popover plugins.' },
    { name: 'Lodash', re: /lodash[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '4.17.21', severity: 'high', cwe: 'CWE-1321', advice: 'Lodash < 4.17.21 is vulnerable to command injection and prototype pollution (CVE-2021-23337).' },
    { name: 'AngularJS', re: /angular(?:\.min)?\.js/i, min: '1.8.3', severity: 'high', cwe: 'CWE-79', advice: 'AngularJS is end-of-life and has unfixed XSS / template injection issues (CVE-2022-25869).' },
    { name: 'Vue.js', re: /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '3.4.0', severity: 'low', cwe: 'CWE-1104', advice: 'Older Vue builds have known prototype-pollution / XSS issues.' },
    { name: 'Moment.js', re: /moment[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '2.29.4', severity: 'high', cwe: 'CWE-1333', advice: 'Moment.js < 2.29.4 has ReDoS (CVE-2022-24785).' },
    { name: 'DOMPurify', re: /dompurify[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '3.1.3', severity: 'high', cwe: 'CWE-79', advice: 'DOMPurify < 3.1.3 allows XSS via nesting-based mXSS (CVE-2024-45801).' },
    { name: 'Axios', re: /axios[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '1.6.0', severity: 'medium', cwe: 'CWE-918', advice: 'Axios < 1.6.0 has SSRF/CSRF issues (CVE-2023-45857).' }
  ];
  var CVE_RULES = [
    { id: 'CVE-2020-11022', component: 'jQuery XSS (< 3.5.0)', tech: /^jquery$/i, cwe: 'CWE-79', cvss: 6.1, severity: 'medium', match: function (v) { return verLt(v, '3.5.0'); }, summary: 'Passing HTML to jQuery DOM manipulation methods may execute untrusted script.', remediation: 'Upgrade jQuery to >= 3.5.0 (3.7.x preferred).', verify: 'Check jquery script URL/version in page source.' },
    { id: 'CVE-2025-29927', component: 'Next.js middleware authorization bypass (< 13.5.1 / < 14.2.25 / < 15.2.3)', tech: /^next(\.js)?$/i, cwe: 'CWE-288', cvss: 9.1, severity: 'critical', match: function (v) { return verLt(v, '13.5.1') || (cmpVer(v, '14.0.0') >= 0 && verLt(v, '14.2.25')) || (cmpVer(v, '15.0.0') >= 0 && verLt(v, '15.2.3')); }, summary: 'Missing authorization in Next.js middleware when using the x-middleware-subrequest header.', remediation: 'Upgrade Next.js to >= 13.5.1 / 14.2.25 / 15.2.3.', verify: 'X-Powered-By or _next/static assets reveal Next.js version.' },
    { id: 'CVE-2018-6389', component: 'WordPress load-scripts.php DoS (< 4.9.4)', tech: /^wordpress$/i, cwe: 'CWE-400', cvss: 7.5, severity: 'high', match: function (v) { return verLt(v, '4.9.4'); }, summary: 'WordPress load-scripts.php allows CPU/memory exhaustion DoS.', remediation: 'Upgrade WordPress to >= 4.9.4 and put a WAF in front.', verify: 'WordPress version in generator meta / readme.html.' },
    { id: 'CVE-2022-31144', component: 'Drupal core XSS (< 9.3.16)', tech: /^drupal$/i, cwe: 'CWE-79', cvss: 6.1, severity: 'medium', match: function (v) { return verLt(v, '9.3.16'); }, summary: 'Cross-site scripting in Drupal core.', remediation: 'Upgrade Drupal core to >= 9.3.16 / 9.4.3.', verify: 'Drupal version in generator meta.' }
  ];

  function parseForms(html) {
    var out = [], src = String(html || ''), re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi, m;
    var attr = function (attrs, name) { var r = new RegExp('\\b' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(attrs); return r ? (r[1] != null ? r[1] : r[2] != null ? r[2] : r[3] || '') : null; };
    while ((m = re.exec(src))) {
      var attrs = m[1] || '', body = m[2] || '', inputs = [], ire = /<(input|textarea|select)\b([^>]*)>/gi, im;
      while ((im = ire.exec(body))) { var ia = im[2] || ''; inputs.push({ tag: im[1].toLowerCase(), type: (attr(ia, 'type') || 'text').toLowerCase(), name: attr(ia, 'name'), autocomplete: attr(ia, 'autocomplete') }); }
      out.push({ action: attr(attrs, 'action'), method: (attr(attrs, 'method') || 'get').toLowerCase(), hasPassword: inputs.some(function (i) { return i.type === 'password'; }), inputs: inputs });
    }
    return out;
  }

  function analyzeHtml(html, baseUrl) {
    var b = String(html || '');
    var host = ''; try { host = new URL(baseUrl).hostname.toLowerCase().replace(/^www\./, ''); } catch (e) { /* ignore */ }
    var isHttps = /^https:/i.test(baseUrl);
    var title = strip((/<title[^>]*>([\s\S]*?)<\/title>/i.exec(b) || [])[1] || '').slice(0, 180) || null;
    var desc = (/<meta[^>]+(?:name|property)=["'](?:description|og:description)["'][^>]*content=["']([^"']{1,400})["']/i.exec(b) || [])[1] || null;
    var generator = (/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(b) || [])[1] || null;
    var lang = (/<html[^>]+lang=["']([^"']+)["']/i.exec(b) || [])[1] || null;
    var canonical = (/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i.exec(b) || [])[1] || null;
    var ogImage = (/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i.exec(b) || [])[1] || null;
    var viewport = /<meta[^>]+name=["']viewport["']/i.test(b);
    var tech = [];
    TECH_RULES.forEach(function (t) { try { if (t[1](b)) tech.push(t[0]); } catch (e) { /* ignore */ } });
    if (generator) tech.push('generator: ' + strip(generator).slice(0, 50));

    var emails = uniq(((b.match(EMAIL_RE) || []).map(function (e) { return e.toLowerCase(); })).filter(function (e) { return !BAD_EMAIL.test(e) && e.length < 80; }));
    var socials = [];
    var SOCIAL = [
      ['GitHub', /https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/g],
      ['Twitter/X', /https?:\/\/(?:www\.)?(?:twitter|x)\.com\/([A-Za-z0-9_]{1,15})(?![A-Za-z0-9_/])/g],
      ['Instagram', /https?:\/\/(?:www\.)?instagram\.com\/([A-Za-z0-9_.]{1,30})/g],
      ['LinkedIn', /https?:\/\/(?:[a-z]{2,3}\.)?linkedin\.com\/(?:in|company)\/([A-Za-z0-9_-]{2,60})/g],
      ['YouTube', /https?:\/\/(?:www\.)?youtube\.com\/(@[A-Za-z0-9_.-]{3,40})/g],
      ['Telegram', /https?:\/\/t\.me\/([A-Za-z0-9_]{4,40})/g],
      ['Facebook', /https?:\/\/(?:www\.)?facebook\.com\/([A-Za-z0-9.]{3,60})/g],
      ['TikTok', /https?:\/\/(?:www\.)?tiktok\.com\/@([A-Za-z0-9_.]{2,40})/g],
      ['Mastodon', /https?:\/\/[A-Za-z0-9.-]+\/@([A-Za-z0-9_]{2,40})/g],
      ['Discord', /https?:\/\/(?:discord\.gg|discord\.com\/invite)\/([A-Za-z0-9-]{2,40})/g]
    ];
    SOCIAL.forEach(function (sp) {
      var re = sp[1]; re.lastIndex = 0; var m;
      while ((m = re.exec(b))) {
        var h = (m[1] || '').replace(/\/+$/, '').replace(/^@/, '');
        if (!h || RESERVED.indexOf(h.toLowerCase()) >= 0 || h.length < 2) continue;
        if (/^\.(png|jpe?g|gif|svg|webp|ico|css|js|json|xml|txt)$/i.test(b.slice(re.lastIndex, re.lastIndex + 8).split(/[?#/]/)[0])) continue;
        if (!socials.some(function (s) { return s.platform === sp[0] && s.handle.toLowerCase() === h.toLowerCase(); })) socials.push({ platform: sp[0], handle: h });
      }
    });
    var trackers = [];
    var addT = function (kind, id) { if (!trackers.some(function (t) { return t.kind === kind && t.id === id; })) trackers.push({ kind: kind, id: id }); };
    for (var m1 of b.matchAll(/\bG-[A-Z0-9]{6,12}\b/g)) addT('Google Analytics 4', m1[0]);
    for (var m2 of b.matchAll(/\bUA-\d{4,10}-\d{1,4}\b/g)) addT('Universal Analytics', m2[0]);
    for (var m3 of b.matchAll(/\bGTM-[A-Z0-9]{4,10}\b/g)) addT('Google Tag Manager', m3[0]);
    for (var m4 of b.matchAll(/fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]/g)) addT('Meta Pixel', m4[1]);
    var outbound = {};
    for (var m5 of b.matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?/gi)) { var d = m5[1].toLowerCase().replace(/^www\./, ''); if (d !== host && !d.endsWith('.' + host)) outbound[d] = 1; }

    var forms = parseForms(b);
    var vulns = [];
    var tab = function (tag, re) { var c = 0, m; re.lastIndex = 0; while ((m = re.exec(b))) c++; return c; };
    if (isHttps) {
      var mixed = uniq([].concat(
        Array.from(b.matchAll(/(?:src|href|action)\s*=\s*["'](http:\/\/[^"']+)["']/gi)).map(function (m) { return m[1]; }),
        Array.from(b.matchAll(/url\(\s*["']?(http:\/\/[^)"']+)/gi)).map(function (m) { return m[1]; })
      )).slice(0, 20);
      if (mixed.length) vulns.push(mkVuln({ id: 'mixed-content', title: mixed.length + ' mixed-content resource(s) on an HTTPS page', severity: 'medium', cwe: 'CWE-319', evidence: mixed.slice(0, 5).join(', '), impact: 'Active mixed content is blocked by modern browsers; passive mixed content can be read or tampered with by a network attacker.', remediation: 'Load every script, stylesheet, image and form target over https://.', verify: 'Search page source for http:// resource URLs.' }));
    }
    var blank = [];
    for (var mb of b.matchAll(/<a\b[^>]*target\s*=\s*["']_blank["'][^>]*>/gi)) { if (!/rel\s*=\s*["'][^"']*(noopener|noreferrer)/i.test(mb[0])) { var href = (/href\s*=\s*["']([^"']+)["']/i.exec(mb[0]) || [])[1]; if (/^https?:\/\//i.test(href || '')) blank.push(href); } }
    blank = uniq(blank).slice(0, 15);
    if (blank.length) vulns.push(mkVuln({ id: 'target-blank-noopener', title: blank.length + ' link(s) use target="_blank" without rel="noopener"', severity: 'low', cwe: 'CWE-1022', evidence: blank.slice(0, 4).join(', '), impact: 'The opened page gets a window.opener reference and can redirect the original tab (reverse tabnabbing).', remediation: 'Add rel="noopener noreferrer" to every target="_blank" link.', verify: 'Inspect <a target="_blank"> tags.' }));
    var jsUris = (b.match(/javascript\s*:/gi) || []).length;
    if (jsUris) vulns.push(mkVuln({ id: 'javascript-uris', title: jsUris + ' javascript: URI(s) in the page', severity: 'low', cwe: 'CWE-79', evidence: jsUris + ' javascript: link(s)', impact: 'javascript: links execute in the page origin and are a common XSS injection sink.', remediation: 'Replace javascript: links with buttons and event listeners.', verify: 'Search page source for "javascript:".' }));
    var handlers = uniq(Array.from(b.matchAll(/\son[a-z]{3,20}\s*=\s*(?:"[^"]*"|'[^']*')/gi)).map(function (m) { return m[0].trim().slice(0, 40); }));
    if (handlers.length >= 3) vulns.push(mkVuln({ id: 'inline-event-handlers', title: handlers.length + ' inline event handler(s) in the HTML', severity: 'low', cwe: 'CWE-79', evidence: handlers.slice(0, 4).join(', '), impact: 'Inline handlers are the easiest XSS sink and force any CSP to allow unsafe-inline.', remediation: 'Move handlers into external scripts and use a strict CSP.', verify: 'Search page source for on* attributes.' }));
    var extScripts = Array.from(b.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi)).map(function (m) { return { url: m[1], sri: /\bintegrity\s*=/i.test(m[0]) }; });
    var noSri = extScripts.filter(function (s) { return !s.sri && /^https?:\/\//i.test(s.url); });
    if (noSri.length) vulns.push(mkVuln({ id: 'scripts-no-sri', title: noSri.length + ' third-party script(s) without Subresource Integrity', severity: 'low', cwe: 'CWE-353', evidence: noSri.slice(0, 4).map(function (s) { return s.url; }).join(', '), impact: 'If the CDN or third-party host is compromised, it can inject arbitrary JavaScript into every visitor.', remediation: 'Add integrity="sha384-…" crossorigin="anonymous" to external scripts or self-host them.', verify: 'Inspect <script src> tags for the integrity attribute.' }));
    var smaps = uniq(Array.from(b.matchAll(/\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/g)).map(function (m) { return m[1]; }));
    if (smaps.length) vulns.push(mkVuln({ id: 'source-maps', title: smaps.length + ' source map reference(s) exposed in production', severity: 'low', cwe: 'CWE-540', evidence: smaps.join(', '), impact: 'Source maps expose unminified application source code and comments.', remediation: 'Do not deploy .map files to production.', verify: 'Fetch the sourceMappingURL files and confirm they return 200.' }));
    var secrets = [];
    for (var mc of b.matchAll(/<!--([\s\S]*?)-->/g)) { if (/todo|fixme|hack|debug|password|passwd|secret|api[_-]?key|token|admin|backdoor/i.test(mc[1])) secrets.push(mc[1].trim().replace(/\s+/g, ' ').slice(0, 140)); }
    secrets = uniq(secrets).slice(0, 8);
    if (secrets.length) vulns.push(mkVuln({ id: 'html-comments', title: 'HTML comments contain suspicious content (' + secrets.length + ')', severity: 'low', cwe: 'CWE-615', evidence: secrets.slice(0, 3).join(' | '), impact: 'Developer comments can leak internal paths, credentials or debug flags.', remediation: 'Strip comments in the build step; never commit secrets to templates.', verify: 'View page source and search <!-- comments -->.' }));
    var imgs = Array.from(b.matchAll(/<img\b[^>]*>/gi)).map(function (m) { return m[0]; });
    var noAlt = imgs.filter(function (t) { return !/\balt\s*=/i.test(t); }).length;
    if (noAlt > 0) vulns.push(mkVuln({ id: 'img-alt', title: noAlt + '/' + imgs.length + ' image(s) without alt text', severity: 'info', cwe: 'CWE-1059', evidence: 'Missing alt attributes', impact: 'Accessibility failure (WCAG 1.1.1); screen readers cannot describe the image.', remediation: 'Add meaningful alt text, or alt="" for decorative images.', verify: 'Inspect <img> tags.' }));
    if (/Index of \/|Directory listing for/i.test(b)) vulns.push(mkVuln({ id: 'directory-listing', title: 'Directory listing appears enabled', severity: 'medium', cwe: 'CWE-548', evidence: 'Page contains "Index of /" / directory listing text', impact: 'Exposes files that were never meant to be browsed.', remediation: 'Disable auto-indexing.', verify: 'Browse the directory URL.' }));

    var pwForms = forms.filter(function (f) { return f.hasPassword; });
    if (pwForms.length) {
      var insecure = pwForms.filter(function (f) { return !isHttps || (f.action && /^http:\/\//i.test(f.action)); });
      if (insecure.length) vulns.push(mkVuln({ id: 'password-form-http', title: 'Password form submits over plain HTTP', severity: 'critical', cwe: 'CWE-319', evidence: 'form action=' + (insecure[0].action || '(current page)'), impact: 'Credentials are sent in cleartext and can be captured or modified by a network attacker.', remediation: 'Serve the form and its action over HTTPS and redirect all HTTP to HTTPS.', verify: 'Inspect the <form> tag in page source.' }));
      if (pwForms.some(function (f) { return f.method !== 'post'; })) vulns.push(mkVuln({ id: 'password-form-get', title: 'Login form uses GET', severity: 'medium', cwe: 'CWE-598', evidence: 'method="get"', impact: 'Credentials end up in the URL, browser history, server logs and Referer headers.', remediation: 'Use method="post" for all credential forms.', verify: 'Inspect the <form> tag in page source.' }));
      var acOn = pwForms.some(function (f) { return f.inputs.some(function (i) { return i.type === 'password' && i.autocomplete && /^on$/i.test(i.autocomplete); }); });
      if (acOn) vulns.push(mkVuln({ id: 'password-autocomplete-on', title: 'Password field explicitly enables autocomplete', severity: 'low', cwe: 'CWE-521', evidence: 'input[type=password][autocomplete=on]', impact: 'Weakens password-manager hygiene.', remediation: 'Use autocomplete="current-password" or "new-password".', verify: 'Inspect the password input tag.' }));
      var hasCsrf = forms.some(function (f) { return f.inputs.some(function (i) { return /csrf|xsrf|authenticity_token|_token/i.test(i.name || ''); }); });
      if (!hasCsrf) vulns.push(mkVuln({ id: 'no-csrf-token', title: 'Password form has no visible CSRF token', severity: 'low', cwe: 'CWE-352', confidence: 0.5, evidence: 'No csrf/xsrf/_token hidden input found', impact: 'Without SameSite cookies an attacker site can perform login CSRF.', remediation: 'Add a per-session CSRF token validated server-side, and set SameSite=Lax/Strict on cookies.', verify: 'Inspect all <form> hidden inputs.' }));
    }
    var loginForm = forms.find(function (f) { return f.hasPassword && f.action && /^https?:\/\//i.test(f.action); });
    if (loginForm) {
      var fh = ''; try { fh = new URL(loginForm.action).host; } catch (e) { /* ignore */ }
      if (fh && host.replace(/^www\./, '') !== fh.replace(/^www\./, '') && !/login|auth|sso|account/i.test(loginForm.action)) vulns.push(mkVuln({ id: 'login-form-cross-origin', title: 'Login form posts credentials to a different origin', severity: 'medium', cwe: 'CWE-346', evidence: 'form action=' + loginForm.action, impact: 'If the destination host is not owned by the site operator, credentials are exfiltrated (phishing).', remediation: "Post credentials only to the site's own HTTPS origin.", verify: 'Inspect the <form action>.' }));
    }

    // versions + CVEs from HTML
    var versions = [];
    if (generator) { var gm = /^([A-Za-z][A-Za-z0-9 ._-]*?)[\s\/]*(\d+(?:\.\d+)*)?$/.exec(strip(generator)); if (gm) versions.push({ name: gm[1].trim(), version: gm[2] || null, source: 'meta generator' }); }
    [['jQuery', /jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i], ['Bootstrap', /bootstrap[@/-]?(\d+\.\d+(?:\.\d+)?)/i], ['Lodash', /lodash[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['Moment.js', /moment[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i], ['Vue.js', /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i], ['Three.js', /three(?:\.min)?[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['Axios', /axios[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['DOMPurify', /dompurify[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['Next.js', /next@(\d+\.\d+(?:\.\d+)?)/i]].forEach(function (p) { var m = p[1].exec(b); if (m) versions.push({ name: p[0], version: m[1], source: 'page source' }); });
    CVE_RULES.forEach(function (rule) {
      var tv = versions.find(function (t) { return rule.tech.test(t.name); });
      if (!tv || !tv.version || !rule.match(tv.version)) return;
      vulns.push(mkVuln({ id: rule.id, title: rule.component + ' — detected ' + tv.version, severity: rule.severity, score: rule.cvss, cwe: rule.cwe, cve: rule.id, confidence: 0.85, category: 'component', source: tv.source + ': ' + tv.name + ' ' + tv.version, evidence: tv.source + ': ' + tv.name + ' ' + tv.version, impact: rule.summary, remediation: rule.remediation, verify: rule.verify }));
    });
    OUTDATED_LIBS.forEach(function (lib) {
      var m = lib.re.exec(b); if (!m) return;
      var ver = m[1] || null;
      if (ver && !verLt(ver, lib.min)) return;
      if (lib.name !== 'AngularJS' && !ver) return;
      if (vulns.some(function (v) { return v.category === 'component' && v.title.toLowerCase().indexOf(lib.name.toLowerCase()) >= 0 && v.id.indexOf('CVE-') === 0; })) return;
      vulns.push(mkVuln({ id: 'outdated-' + lib.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), title: 'Outdated ' + lib.name + (ver ? ' ' + ver : '') + ' detected (recommended ≥ ' + lib.min + ')', severity: lib.severity, cwe: lib.cwe, confidence: ver ? 0.85 : 0.5, category: 'component', evidence: 'Page source references ' + m[0].slice(0, 90), impact: lib.advice, remediation: 'Upgrade ' + lib.name + ' to ' + lib.min + ' or later.', verify: 'Inspect the script URL/version in page source.' }));
    });

    return {
      title: title, description: desc ? strip(desc).slice(0, 300) : null, generator: generator ? strip(generator) : null, lang: lang, canonical: canonical, ogImage: ogImage, viewport: viewport,
      tech: tech, emails: emails, socials: socials, trackers: trackers, outbound: Object.keys(outbound).slice(0, 60),
      forms: forms, images: imgs.length, missingAlt: noAlt, scripts: extScripts.length, scriptsNoSri: noSri.length,
      htmlComments: (b.match(/<!--/g) || []).length, bytes: b.length, vulns: dedupeVulns(vulns)
    };
  }

  /* ============================== HTML relay (CORS) ============================== */

  /** Convert Jina's markdown output into minimal HTML so the HTML analyzer can still run. */
  function markdownToPseudoHtml(md) {
    var t = String(md || '');
    var title = (/^Title:\s*(.+)$/m.exec(t) || [])[1] || '';
    var src = (/^URL Source:\s*(\S+)/m.exec(t) || [])[1] || '';
    var body = (/Markdown Content:\s*([\s\S]+)$/.exec(t) || [])[1] || t;
    var text = body.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, '<img alt="$1" src="$2">')
      .replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, '<a href="$2">$1</a>')
      .replace(/^#{1,6}\s+(.+)$/gm, '<h2>$1</h2>')
      .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>');
    var desc = body.replace(/[#*`>\[\]()!]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 200);
    return '<!doctype html><html><head><title>' + title.replace(/</g, '&lt;') + '</title><meta name="description" content="' + desc.replace(/"/g, '&quot;') + '"><link rel="canonical" href="' + src + '"></head><body>' + text + '</body></html>';
  }
  function looksLikeHtml(t) { return /^\s*(<!doctype|<html|<head|<body|<meta|<div|<section|<main|<title)/i.test(t) || /<html[\s>]|<head[\s>]|<body[\s>]/i.test(t.slice(0, 2000)); }

  async function fetchHtml(url) {
    var e = enc(url);
    function ok(out) { return out && out.html && out.html.length > 20 ? { ok: true, html: out.html, status: out.status, via: out.via } : null; }
    function viaJina() {
      return jinaRaw(url, 'html', 16000).then(function (r) {
        if (r.status === 429) throw new Error('Jina reader rate limit (20 req/min) — retry shortly');
        if (!r.ok || !r.text) throw new Error(r.error || ('reader HTTP ' + r.status));
        var txt = r.text;
        if (looksLikeHtml(txt)) return ok({ html: txt, status: 200, via: 'r.jina.ai' });
        if (/^Title:|Markdown Content:/.test(txt)) return ok({ html: markdownToPseudoHtml(txt), status: 200, via: 'r.jina.ai (markdown)' });
        throw new Error('reader returned unexpected content');
      });
    }
    function viaAll() {
      return jget('https://api.allorigins.win/get?url=' + e, {}, 9000).then(function (r) {
        if (!r.json || !r.json.contents) throw new Error(r.error || 'empty body');
        return ok({ html: r.json.contents, status: r.json.status && r.json.status.http_code, via: 'api.allorigins.win' });
      });
    }
    var first = await Promise.allSettled([viaJina(), viaAll()]);
    for (var i = 0; i < first.length; i++) { if (first[i].status === 'fulfilled' && first[i].value) return first[i].value; }
    var errs = first.map(function (s) { return s.status === 'fulfilled' ? 'empty body' : ((s.reason && s.reason.message) || String(s.reason)); });
    return { ok: false, error: errs.join(' | ') };
  }

  /** Extract JSON from a Jina reader response (raw, "Markdown Content:" or <pre>-wrapped). */
  function extractJson(text) {
    var t = String(text || '').trim();
    if (!t) return null;
    try { return JSON.parse(t); } catch (e) { /* not raw */ }
    var mk = /Markdown Content:\s*([\s\S]+)$/.exec(t);
    if (mk) { try { return JSON.parse(mk[1].trim().replace(/^```(?:json)?\s*|\s*```$/g, '')); } catch (e) { /* ignore */ } }
    var plain = t.replace(/<[^>]+>/g, '').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    var a = plain.indexOf('{'), b = plain.lastIndexOf('}');
    if (a >= 0 && b > a) { try { return JSON.parse(plain.slice(a, b + 1)); } catch (e) { /* ignore */ } }
    return null;
  }

  /** GET any URL as HTML through the CORS-enabled r.jina.ai reader (supports X-Return-Format: html). */
  async function jinaRaw(url, format, ms) {
    var r = await jget('https://r.jina.ai/' + url, { headers: format ? { 'x-return-format': format } : {} }, ms || 15000);
    return r;
  }

  /** JSON GET through a public CORS relay (for APIs that do not send CORS headers). Jina reader races AllOrigins. */
  async function proxyJson(url) {
    var e = enc(url);
    function viaJina() {
      return jinaRaw(url, 'html', 14000).then(function (r) {
        if (r.status === 429) return { ok: false, error: 'Jina reader rate limit (20 req/min) — retry shortly' };
        if (!r.ok) return { ok: false, error: r.error || ('reader HTTP ' + r.status) };
        var j = extractJson(r.text);
        if (j && typeof j === 'object') return { ok: true, json: j, status: 200, via: 'r.jina.ai' };
        return { ok: false, error: 'reader returned non-JSON' };
      });
    }
    function viaAll() {
      return jget('https://api.allorigins.win/get?url=' + e, {}, 7000).then(function (r) {
        if (r.json && typeof r.json.contents === 'string' && r.json.contents) {
          try { return { ok: true, json: JSON.parse(r.json.contents), status: (r.json.status && r.json.status.http_code) || 200, via: 'allorigins' }; } catch (x) { return { ok: false, error: 'bad json' }; }
        }
        return { ok: false, error: r.error || 'empty' };
      });
    }
    var out = await Promise.all([viaJina(), viaAll()]);
    return out.filter(function (o) { return o.ok; })[0] || { ok: false, json: null, error: out.map(function (o) { return o.error; }).filter(Boolean).join(' | ') || 'relay unavailable' };
  }

  var BREACH_DOMAINS = { linkedin: 'linkedin.com', linkedinscrape: 'linkedin.com', instagram: 'instagram.com', gravatar: 'gravatar.com', chess: 'chess.com', evite: 'evite.com', peopledatalabs: 'peopledatalabs.com', exploitin: 'exploit.in', adobe: 'adobe.com', dropbox: 'dropbox.com', myspace: 'myspace.com', tumblr: 'tumblr.com', twitter: 'x.com', canva: 'canva.com', verifications: 'verifications.io', zenbusiness: 'zenbusiness.com', iimjobs: 'iimjobs.com', mspy: 'mspy.com', apollo: 'apollo.io', mosaic: 'mosaic.com', telegram: 'telegram.org', facebook: 'facebook.com', yahoo: 'yahoo.com', ebay: 'ebay.com', quora: 'quora.com', chegg: 'chegg.com', myfitnesspal: 'myfitnesspal.com', lastfm: 'last.fm', zynga: 'zynga.com', stratfor: 'stratfor.com', dataenrichment: 'dataenrichment.com' };
  function breachKey(name) {
    var s = String(name || '').toLowerCase().trim();
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(s)) s = s.replace(/\.[a-z]{2,}$/, '');
    s = s.replace(/[^a-z0-9]/g, '').replace(/(19|20)\d{2}$/, '');
    var t = s.replace(/(scrape|breach|leak|combo|records|collection|verified|verifications)$/g, '');
    return t || s;
  }
  function breachDomain(name) {
    if (!name) return null;
    var raw = String(name).trim();
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw)) return raw.toLowerCase().replace(/^www\./, '');
    var key = raw.toLowerCase().replace(/\.(com|net|org|io)$/i, '').replace(/[^a-z0-9]/g, '');
    if (key in BREACH_DOMAINS) return BREACH_DOMAINS[key];
    for (var k in BREACH_DOMAINS) { if (key === k || key.indexOf(k) === 0 || key.indexOf(k) === key.length - k.length) return BREACH_DOMAINS[k]; }
    return null;
  }
  function mergeBreachSources(xonList, leakList) {
    var map = {}, order = [];
    function add(name, extra) {
      var clean = String(name || '').trim(); if (!clean || /^\d+$/.test(clean)) return;
      var key = breachKey(clean); if (!key) return;
      if (!map[key]) { map[key] = { key: key, name: clean, domain: breachDomain((extra && extra.domain) || clean), date: (extra && extra.date) || null, fields: [], records: null, from: [] }; order.push(key); }
      var p = map[key];
      if (!p.domain && extra && extra.domain) p.domain = breachDomain(extra.domain);
      if (!p.date && extra && extra.date) p.date = extra.date;
      for (var i = 0; i < ((extra && extra.fields) || []).length; i++) { var f = extra.fields[i]; if (f && p.fields.indexOf(f) < 0) p.fields.push(f); }
      if (extra && extra.from && p.from.indexOf(extra.from) < 0) p.from.push(extra.from);
    }
    (leakList || []).forEach(function (s) { add(s.name, { date: s.date, from: 'leakcheck' }); });
    (xonList || []).forEach(function (n) { add(n, { from: 'xposedornot' }); });
    return order.map(function (k) { return map[k]; }).sort(function (a, b) { return String(b.date || '').localeCompare(String(a.date || '')); });
  }
  async function mxAddresses(mx) {
    var top = (mx || []).slice(0, 2);
    var out = await Promise.all(top.map(async function (m) {
      var r = await Promise.all([doh(m.host, 'A'), doh(m.host, 'AAAA')]);
      var a = r[0].ok ? uniq(r[0].answers.filter(function (x) { return x.type === 1 && /^\d+\.\d+\.\d+\.\d+$/.test(x.data); }).map(function (x) { return x.data; })).slice(0, 2) : [];
      var aaaa = r[1].ok ? uniq(r[1].answers.filter(function (x) { return x.type === 28 && x.data.indexOf(':') >= 0; }).map(function (x) { return x.data; })).slice(0, 1) : [];
      return { host: m.host, priority: m.priority, a: a, aaaa: aaaa };
    }));
    return out;
  }

  /* ============================== geospatial maths ============================== */

  function toDms(dec, isLat) {
    var hemi = isLat ? (dec >= 0 ? 'N' : 'S') : (dec >= 0 ? 'E' : 'W'), a = Math.abs(dec);
    var d = Math.floor(a), mFull = (a - d) * 60, m = Math.floor(mFull), sec = (mFull - m) * 60;
    return d + '°' + String(m).padStart(2, '0') + "'" + sec.toFixed(1).padStart(4, '0') + '"' + hemi;
  }
  function utm(lat, lon) {
    var a = 6378137, f = 1 / 298.257223563, k0 = 0.9996, e2 = f * (2 - f), ep2 = e2 / (1 - e2);
    var zone = Math.floor((lon + 180) / 6) + 1, lon0 = ((zone - 1) * 6 - 180 + 3) * Math.PI / 180;
    var phi = rad(lat), lam = rad(lon), N = a / Math.sqrt(1 - e2 * Math.pow(Math.sin(phi), 2));
    var T = Math.pow(Math.tan(phi), 2), C = ep2 * Math.pow(Math.cos(phi), 2), A = Math.cos(phi) * (lam - lon0);
    var M = a * ((1 - e2 / 4 - 3 * e2 * e2 / 64 - 5 * e2 * e2 * e2 / 256) * phi - (3 * e2 / 8 + 3 * e2 * e2 / 32 + 45 * e2 * e2 * e2 / 1024) * Math.sin(2 * phi) + (15 * e2 * e2 / 256 + 45 * e2 * e2 * e2 / 1024) * Math.sin(4 * phi) - (35 * e2 * e2 * e2 / 3072) * Math.sin(6 * phi));
    var x = k0 * N * (A + (1 - T + C) * Math.pow(A, 3) / 6 + (5 - 18 * T + T * T + 72 * C - 58 * ep2) * Math.pow(A, 5) / 120) + 500000;
    var y = k0 * (M + N * Math.tan(phi) * (A * A / 2 + (5 - T + 9 * C + 4 * C * C) * Math.pow(A, 4) / 24 + (61 - 58 * T + T * T + 600 * C - 330 * ep2) * Math.pow(A, 6) / 720));
    if (lat < 0) y += 10000000;
    var bands = 'CDEFGHJKLMNPQRSTUVWX', band = lat >= -80 && lat < 84 ? bands[Math.floor((lat + 80) / 8)] : '?';
    return { zone: zone, band: band, easting: Math.round(x), northing: Math.round(y) };
  }
  function solarPosition(date, lat, lon) {
    var d = date instanceof Date ? date : new Date(date);
    var jd = d.getTime() / 86400000 + 2440587.5, n = jd - 2451545.0, T = n / 36525;
    var L0 = ((280.46646 + T * (36000.76983 + 0.0003032 * T)) % 360 + 360) % 360;
    var M = 357.52911 + T * (35999.05029 - 0.0001537 * T), e = 0.016708634 - T * (0.000042037 + 0.0000001267 * T);
    var Cc = Math.sin(rad(M)) * (1.914602 - T * (0.004817 + 0.000014 * T)) + Math.sin(rad(2 * M)) * (0.019993 - 0.000101 * T) + Math.sin(rad(3 * M)) * 0.000289;
    var trueLong = L0 + Cc, omega = 125.04 - 1934.136 * T, lambda = trueLong - 0.00569 - 0.00478 * Math.sin(rad(omega));
    var eps0 = 23 + (26 + (21.448 - T * (46.815 + T * (0.00059 - T * 0.001813))) / 60) / 60, eps = eps0 + 0.00256 * Math.cos(rad(omega));
    var decl = Math.asin(Math.sin(rad(eps)) * Math.sin(rad(lambda))), y = Math.pow(Math.tan(rad(eps / 2)), 2);
    var eqTime = 4 * deg(y * Math.sin(2 * rad(L0)) - 2 * e * Math.sin(rad(M)) + 4 * e * y * Math.sin(rad(M)) * Math.cos(2 * rad(L0)) - 0.5 * y * y * Math.sin(4 * rad(L0)) - 1.25 * e * e * Math.sin(2 * rad(M)));
    var utcMin = d.getUTCHours() * 60 + d.getUTCMinutes() + d.getUTCSeconds() / 60 + d.getUTCMilliseconds() / 60000;
    var tst = (utcMin + eqTime + 4 * lon) % 1440; if (tst < 0) tst += 1440;
    var ha = tst / 4 - 180, latR = rad(lat), haR = rad(ha);
    var east = -Math.cos(decl) * Math.sin(haR), north = Math.sin(decl) * Math.cos(latR) - Math.cos(decl) * Math.cos(haR) * Math.sin(latR), up = Math.sin(decl) * Math.sin(latR) + Math.cos(decl) * Math.cos(haR) * Math.cos(latR);
    var elevation = deg(Math.asin(Math.max(-1, Math.min(1, up)))), azimuth = deg(Math.atan2(east, north)); if (azimuth < 0) azimuth += 360;
    var cosH = (Math.sin(rad(-0.833)) - Math.sin(latR) * Math.sin(decl)) / (Math.cos(latR) * Math.cos(decl));
    var noonMin = 720 - 4 * lon - eqTime, dayStart = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
    var sunrise = null, sunset = null, polar = null, dayLen = null;
    if (cosH > 1) { polar = 'polar-night'; dayLen = 0; }
    else if (cosH < -1) { polar = 'polar-day'; dayLen = 1440; }
    else { var H = deg(Math.acos(cosH)); sunrise = new Date(dayStart + (noonMin - 4 * H) * 60000); sunset = new Date(dayStart + (noonMin + 4 * H) * 60000); dayLen = 8 * H; }
    return { elevation: +elevation.toFixed(2), azimuth: +azimuth.toFixed(1), sunrise: sunrise ? sunrise.toISOString() : null, sunset: sunset ? sunset.toISOString() : null, solarNoon: new Date(dayStart + noonMin * 60000).toISOString(), dayLengthMinutes: dayLen != null ? Math.round(dayLen) : null, polar: polar, declination: +deg(decl).toFixed(2) };
  }
  function shadowInfo(lat, lon, date, objectHeight) {
    var sp = solarPosition(date, lat, lon), h = Math.max(0, Number(objectHeight) || 1.75);
    if (sp.elevation <= 0) return Object.assign({}, sp, { shadowLength: null, shadowDirection: null, note: 'The sun is below the horizon at this time — no shadow.' });
    var length = h / Math.tan(rad(Math.max(0.5, sp.elevation))), dir = (sp.azimuth + 180) % 360;
    var compass = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'][Math.round(dir / 22.5) % 16];
    return Object.assign({}, sp, { shadowLength: +length.toFixed(2), shadowDirection: +dir.toFixed(1), shadowCompass: compass, objectHeight: h });
  }

  /* ============================== EXIF / metadata reader (client-side) ============================== */

  function parseExif(buf) {
    var u8 = new Uint8Array(buf);
    if (u8.length < 4 || u8[0] !== 0xFF || u8[1] !== 0xD8) return { kind: 'not-jpeg' };
    var dv = new DataView(buf), off = 2, exif = null;
    while (off + 4 <= u8.length) {
      if (u8[off] !== 0xFF) break;
      var marker = u8[off + 1], len = (u8[off + 2] << 8) | u8[off + 3];
      if (marker === 0xE1 && len > 8) {
        var s = off + 4;
        if (u8[s] === 0x45 && u8[s + 1] === 0x78 && u8[s + 2] === 0x69 && u8[s + 3] === 0x66) { exif = { start: s + 6, end: off + 2 + len, dv: dv }; break; }
      }
      if (marker === 0xDA) break;
      off += 2 + len;
    }
    if (!exif) return { kind: 'jpeg', fields: {}, gps: null };
    var dv2 = exif.dv, base = exif.start;
    var little = dv2.getUint16(base) === 0x4949;
    function u16(o) { return dv2.getUint16(o, little); }
    function u32(o) { return dv2.getUint32(o, little); }
    function s32(o) { return dv2.getInt32(o, little); }
    function ifdEntries(ifdOff) {
      var out = {}; if (!ifdOff || ifdOff <= 0 || ifdOff + 2 > dv2.byteLength) return out;
      var n = u16(base + ifdOff);
      for (var i = 0; i < n; i++) {
        var e = base + ifdOff + 2 + i * 12; if (e + 12 > dv2.byteLength) break;
        var tag = u16(e), type = u16(e + 2), count = u32(e + 4);
        out[tag] = { type: type, count: count, entry: e, valueOff: e + 8 };
      }
      return out;
    }
    function readValue(t) {
      var type = t.type, count = t.count, e = t.entry;
      var size = type === 3 ? 2 : type === 4 ? 4 : type === 5 ? 8 : type === 9 ? 4 : type === 10 ? 8 : type === 2 ? 1 : type === 1 ? 1 : 4;
      var total = size * count; var valOff = total <= 4 ? t.valueOff : base + u32(t.valueOff);
      if (type === 2) { var str = ''; for (var i = 0; i < count; i++) { var ch = dv2.getUint8(valOff + i); if (ch === 0) break; str += String.fromCharCode(ch); } return str.trim(); }
      if (type === 3) return count === 1 ? u16(valOff) : Array.from({ length: count }, function (_, i) { return u16(valOff + i * 2); });
      if (type === 4) return count === 1 ? u32(valOff) : Array.from({ length: count }, function (_, i) { return u32(valOff + i * 4); });
      if (type === 5) {
        var rats = []; for (var r5 = 0; r5 < count; r5++) { var num = u32(valOff + r5 * 8), den = u32(valOff + r5 * 8 + 4); rats.push(den ? num / den : 0); }
        return count === 1 ? rats[0] : rats;
      }
      if (type === 10) {
        var srats = []; for (var r10 = 0; r10 < count; r10++) { var n2 = s32(valOff + r10 * 8), d2 = s32(valOff + r10 * 8 + 4); srats.push(d2 ? n2 / d2 : 0); }
        return count === 1 ? srats[0] : srats;
      }
      if (type === 9) return s32(valOff);
      if (type === 1) return dv2.getUint8(valOff);
      return null;
    }
    var ifd0Off = u32(base + 4);
    var ifd0 = ifdEntries(ifd0Off);
    var fields = {};
    var get = function (ifd, tag) { var t = ifd[tag]; if (!t) return null; try { return readValue(t); } catch (e) { return null; } };
    var setF = function (k, v) { if (v !== null && v !== '' && v !== undefined) fields[k] = v; };
    setF('make', get(ifd0, 0x010F)); setF('model', get(ifd0, 0x0110)); setF('software', get(ifd0, 0x0131)); setF('orientation', get(ifd0, 0x0112));
    setF('dateTime', get(ifd0, 0x0132)); setF('artist', get(ifd0, 0x013B)); setF('copyright', get(ifd0, 0x8298));
    var width = get(ifd0, 0x0100) || get(ifd0, 0x0101), height = get(ifd0, 0x0100) ? get(ifd0, 0x0101) : null;
    if (width) setF('width', width); if (height) setF('height', height);
    var exifIfdPtr = get(ifd0, 0x8769);
    if (exifIfdPtr) {
      var ex = ifdEntries(exifIfdPtr);
      setF('exposureTime', get(ex, 0x829A)); setF('fNumber', get(ex, 0x829D)); setF('iso', get(ex, 0x8827));
      setF('dateTimeOriginal', get(ex, 0x9003)); setF('dateTimeDigitized', get(ex, 0x9004)); setF('focalLength', get(ex, 0x920A));
      setF('lensModel', get(ex, 0xA434)); setF('exposureBias', get(ex, 0x9204)); setF('whiteBalance', get(ex, 0xA403));
    }
    var gps = null;
    var gpsPtr = get(ifd0, 0x8825);
    if (gpsPtr) {
      var g = ifdEntries(gpsPtr);
      var latRef = get(g, 1), lat = get(g, 2), lonRef = get(g, 3), lon = get(g, 4);
      var dms = function (arr) { if (!Array.isArray(arr) || arr.length < 3) return null; return arr[0] + arr[1] / 60 + arr[2] / 3600; };
      // (readValue returns an array for count > 1 so DMS rationals decode correctly)
      if (lat && lon) {
        var la = dms(lat), lo = dms(lon);
        if (la != null && lo != null) {
          if (latRef === 'S') la = -la; if (lonRef === 'W') lo = -lo;
          gps = { lat: +la.toFixed(6), lon: +lo.toFixed(6), alt: get(g, 6), direction: get(g, 17) };
          var ts = get(g, 7), ds = get(g, 29);
          if (ts != null && ds) {
            var tstr = Array.isArray(ts) ? ts.map(function (v) { return String(Math.floor(v)).padStart(2, '0'); }).join(':') : String(ts).slice(0, 8);
            gps.timestamp = String(ds).slice(0, 10).replace(/^(\d{4}):(\d{2}):(\d{2})$/, '$1-$2-$3') + 'T' + tstr + 'Z';
          }
        }
      }
    }
    return { kind: 'jpeg', fields: fields, gps: gps };
  }
  function analyzePhoto(buf, name) {
    var ex = parseExif(buf);
    var fields = ex.fields || {}, gps = ex.gps || null, flags = [], score = 0;
    if (gps) { score += 40; flags.push({ level: 'high', text: 'Exact GPS position embedded: ' + gps.lat + ', ' + gps.lon + (gps.alt != null ? ' (' + Math.round(gps.alt) + ' m)' : '') + (gps.timestamp ? ' · GPS time ' + gps.timestamp : '') }); }
    if (fields.make || fields.model || fields.lensModel) { score += 4; flags.push({ level: 'low', text: 'Camera / lens model present: ' + [fields.make, fields.model, fields.lensModel].filter(Boolean).join(' ') }); }
    if (fields.artist || fields.copyright) { score += 12; flags.push({ level: 'medium', text: 'Author / artist identity embedded: ' + [fields.artist, fields.copyright].filter(Boolean).join(' / ') }); }
    if (fields.software) { score += 3; flags.push({ level: 'low', text: 'Software / generator fingerprint present: ' + fields.software }); }
    if (fields.dateTimeOriginal || fields.dateTime) { score += 3; flags.push({ level: 'low', text: 'Creation / modification timestamps present: ' + (fields.dateTimeOriginal || fields.dateTime) }); }
    score = Math.min(100, score);
    return { name: name, kind: ex.kind, bytes: buf.byteLength, fields: fields, gps: gps, flags: flags, risk: { score: score, level: score >= 50 ? 'high' : score >= 25 ? 'medium' : score > 0 ? 'low' : 'none' } };
  }

  /* ============================== result builders ============================== */

  function normalizeDomain(input) {
    var s = String(input || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').split('/')[0].split('?')[0].split('#')[0].replace(/^www\./, '').replace(/\.$/, '').replace(/:\d+$/, '');
    if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s)) throw new Error('Invalid domain name — try example.com');
    return s;
  }
  function normalizeUrl(input) {
    var s = String(input || '').trim();
    if (!s) throw new Error('Enter a URL');
    if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
    try { return new URL(s); } catch (e) { throw new Error('Invalid URL'); }
  }
  function isIPv4(s) { return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(String(s || '')); }
  function isIPv6(s) { return /^[0-9a-f:]+$/i.test(String(s || '')) && String(s || '').indexOf(':') >= 0 && !/^[0-9a-f:]*:{3,}/.test(String(s || '')); }

  function result(o) { return Object.assign({ module: '', selector: '', title: '', summary: '', badges: [], tables: [], findings: [], vulns: [], entities: [], raw: {}, note: '' }, o); }

  /* ============================== LIVE TOOLS ============================== */

  async function domain(input) {
    var domainName = normalizeDomain(input);
    var recsP = dnsRecords(domainName);
    var secP = emailSecurity(domainName);
    var rdapP = rdapDomain(domainName);
    var res = await Promise.all([recsP, secP, rdapP]);
    var dns = res[0], sec = res[1], rdap = res[2];
    if (!rdap.ok && domainName.split('.').length > 2) {
      var parent = domainName.split('.').slice(-2).join('.');
      var pr = await rdapDomain(parent).catch(function () { return null; });
      if (pr && pr.ok) { rdap = pr; rdap.scope = parent; }
    }
    var rd = rdap.ok ? rdap.summary : null;
    var vulns = dedupeVulns(mailVulns(domainName, dns, sec));
    var findings = [];
    if (dns.exists === false) findings.push({ level: 'high', title: 'Domain does not resolve (NXDOMAIN)', detail: domainName + ' has no DNS A record.' });
    if (dns.a.length) findings.push({ level: 'info', title: 'A records: ' + dns.a.join(', ') + (dns.aaaa.length ? ' · AAAA: ' + dns.aaaa.length : ''), detail: 'NS: ' + (dns.ns.join(', ') || 'none') + ' · MX: ' + (dns.mx.map(function (m) { return m.host; }).join(', ') || 'none') });
    if (dns.mx.length) {
      findings.push({ level: sec.spf.valid ? 'info' : 'low', title: sec.spf.raw ? 'SPF: ' + (sec.spf.all || 'present') : 'No SPF record', detail: sec.spf.raw || 'Anyone can spoof mail from this domain.' });
      findings.push({ level: sec.dmarc.raw ? (sec.dmarc.policy === 'none' ? 'low' : 'info') : 'low', title: sec.dmarc.raw ? 'DMARC policy: p=' + sec.dmarc.policy : 'No DMARC record', detail: sec.dmarc.raw || 'No policy for handling unauthenticated mail.' });
      findings.push({ level: sec.dkim.found.length ? 'info' : 'low', title: sec.dkim.found.length ? 'DKIM selectors: ' + sec.dkim.found.map(function (d) { return d.selector; }).join(', ') : 'No DKIM key at common selectors', detail: 'Checked ' + sec.dkim.selectorsChecked + ' common selectors.' });
    } else findings.push({ level: 'info', title: 'No MX records — mail security not applicable', detail: 'This host does not receive mail; SPF/DMARC/DKIM are not evaluated.' });
    findings.push({ level: 'info', title: 'DNSSEC ' + (sec.dnssec ? 'enabled (AD flag on NS query)' : 'not detected'), detail: sec.dnssec ? 'Resolver validated the NS RRset.' : 'No AD flag — zone is probably unsigned.' });
    if (rd) {
      findings.push({ level: 'info', title: 'Registration' + (rdap.scope ? ' of parent ' + rdap.scope : '') + ': ' + (rd.registrar || 'registrar unknown'), detail: 'Created ' + (isoDate(rd.created) || '?') + ' · expires ' + (isoDate(rd.expires) || '?') + ' · ' + (rd.statuses || []).slice(0, 3).join(', ') });
    } else findings.push({ level: 'info', title: 'RDAP registration unavailable', detail: rdap.error || 'No RDAP record.' });
    if (dns.caa.length) findings.push({ level: 'info', title: 'CAA: ' + dns.caa.map(function (c) { return (c.tag || '') + '=' + (c.value || c.raw || ''); }).join(' · '), detail: 'Certificate issuance is restricted to these CAs.' });
    else findings.push({ level: 'low', title: 'No CAA record', detail: 'Any public CA may issue certificates for this domain.' });

    var vs = vulnSummary(vulns);
    var tables = [
      { title: 'DNS records', rows: [['A / AAAA', (dns.a.join(', ') || '—') + (dns.aaaa.length ? ' · ' + dns.aaaa.length + ' IPv6' : '')], ['MX', dns.mx.map(function (m) { return m.priority + ' ' + m.host; }).join(', ') || '—'], ['NS', dns.ns.join(', ') || '—'], ['TXT', dns.txt.slice(0, 4).join(' | ') || '—'], ['CAA', dns.caa.map(function (c) { return (c.tag || '') + ' ' + (c.value || ''); }).join(', ') || '—'], ['SOA', dns.soa || '—']] },
      { title: 'Registration (RDAP)', rows: [['Registrar', rd ? (rd.registrar || '—') + (rdap.scope ? ' (parent ' + rdap.scope + ')' : '') : '—'], ['Created', isoDate(rd && rd.created) || '—'], ['Expires', isoDate(rd && rd.expires) || '—'], ['Registrant', rd ? (rd.registrant || 'redacted / private') : '—'], ['Status', rd ? (rd.statuses || []).join(', ') : '—'], ['Nameservers', rd ? (rd.nameservers || []).join(', ') : '—']] },
      { title: 'Mail authentication', rows: [['SPF', sec.spf.raw || 'missing'], ['DMARC', sec.dmarc.raw || 'missing'], ['DKIM', sec.dkim.found.map(function (d) { return d.selector; }).join(', ') || 'not found'], ['DNSSEC', sec.dnssec ? 'signed' : 'not detected'], ['Posture score', sec.score + '/100']] }
    ];
    var entities = [];
    dns.a.forEach(function (ip) { entities.push({ type: 'ip', value: ip, detail: 'A record' }); });
    dns.mx.forEach(function (m) { entities.push({ type: 'domain', value: m.host, detail: 'MX ' + m.priority }); });
    dns.ns.forEach(function (n) { entities.push({ type: 'domain', value: n, detail: 'nameserver' }); });
    if (rd && rd.registrar) entities.push({ type: 'org', value: rd.registrar, detail: 'registrar' });
    return result({
      module: 'domain', selector: domainName, title: 'Domain recon · ' + domainName,
      summary: domainName + ' · A ' + dns.a.length + ' · NS ' + dns.ns.length + ' · MX ' + dns.mx.length + ' · ' + (rd && rd.registrar ? rd.registrar.split(',')[0] : 'RDAP n/a') + ' · mail score ' + sec.score + '/100',
      badges: [{ label: 'A ' + dns.a.length, cls: '' }, { label: 'MX ' + dns.mx.length, cls: '' }, { label: 'SPF ' + (sec.spf.valid ? 'ok' : 'missing'), cls: sec.spf.valid ? 'ok' : 'warn' }, { label: 'DMARC ' + (sec.dmarc.raw ? sec.dmarc.policy : 'missing'), cls: sec.dmarc.raw && sec.dmarc.policy !== 'none' ? 'ok' : 'warn' }, { label: 'vulns ' + vs.total + ' · grade ' + vs.grade, cls: vs.grade === 'A' ? 'ok' : vs.grade === 'B' ? '' : 'warn' }],
      tables: tables, findings: findings, vulns: vulns, entities: entities,
      raw: { domain: domainName, dns: dns, emailSecurity: sec, rdap: rd ? { scope: rdap.scope || domainName, source: rdap.source, summary: rd } : { error: rdap.error } },
      note: 'Browser demo: DNS-over-HTTPS + RDAP only. The CLI adds certificate-transparency subdomains, the website probe, header/TLS grading and an evidence-hashed dossier.'
    });
  }

  async function website(input) {
    var urlObj = normalizeUrl(input); var url = urlObj.href;
    var domainName = urlObj.hostname.replace(/^www\./, '');
    var fetched = await fetchHtml(url);
    if (!fetched.ok) {
      return result({
        module: 'web', selector: url, title: 'Website teardown · ' + domainName,
        summary: 'Could not fetch the page HTML — public CORS relay unavailable (' + (fetched.error || 'error') + ')',
        findings: [{ level: 'low', title: 'Page HTML fetch failed', detail: 'Free CORS relays rate-limit or time out occasionally. Try again, or run `panoptes web ' + url + '` locally for direct fetching, headers, TLS and the full dossier.' }],
        note: 'No data changed — the relay is a third-party service.'
      });
    }
    var html = fetched.html;
    var a = analyzeHtml(html, url);

    // DNS + mail checks on the host (skip for IP hosts / localhost)
    var dnsVulns = [], dnsInfo = null, secInfo = null;
    if (/\.[a-z]{2,}$/i.test(domainName) && !isIPv4(domainName) && !isIPv6(domainName)) {
      try {
        var dres = await Promise.all([dnsRecords(domainName), emailSecurity(domainName)]);
        dnsInfo = dres[0]; secInfo = dres[1];
        if (dnsInfo.mx.length) dnsVulns = mailVulns(domainName, dnsInfo, secInfo);
      } catch (e) { /* ignore */ }
    }
    var vulns = dedupeVulns(a.vulns.concat(dnsVulns));
    var vs = vulnSummary(vulns);
    var findings = [];
    findings.push({ level: 'info', title: 'Page: ' + (a.title || '(no title)'), detail: (a.description || 'No meta description.') + ' · ' + a.bytes + ' bytes fetched via ' + fetched.via + (a.lang ? ' · lang ' + a.lang : '') + (a.viewport ? '' : ' · no viewport meta') });
    if (a.generator) findings.push({ level: 'info', title: 'Generator: ' + a.generator, detail: 'Revealed by the meta generator tag.' });
    if (a.tech.length) findings.push({ level: 'info', title: 'Technology fingerprints (' + a.tech.length + ')', detail: a.tech.join(', ') });
    if (a.emails.length) findings.push({ level: 'low', title: a.emails.length + ' email address(es) scraped from the page', detail: a.emails.slice(0, 8).join(', ') });
    if (a.socials.length) findings.push({ level: 'info', title: a.socials.length + ' social profile link(s)', detail: a.socials.map(function (s) { return s.platform + ' @' + s.handle; }).join(' · ') });
    if (a.trackers.length) findings.push({ level: 'info', title: 'Analytics / ad IDs: ' + a.trackers.length, detail: a.trackers.map(function (t) { return t.kind + ' ' + t.id; }).join(' · ') });
    if (a.outbound.length) findings.push({ level: 'info', title: a.outbound.length + ' external domains referenced', detail: a.outbound.slice(0, 10).join(', ') });
    if (a.forms.length) findings.push({ level: 'info', title: a.forms.length + ' HTML form(s)', detail: a.forms.map(function (f) { return (f.method || 'get').toUpperCase() + ' ' + (f.action || '(self)') + (f.hasPassword ? ' [password]' : ''); }).join(' · ') });
    if (!a.description) findings.push({ level: 'low', title: 'Missing meta description', detail: 'Search engines and social previews pick random page text.' });
    if (!a.viewport) findings.push({ level: 'low', title: 'Missing mobile viewport meta', detail: 'The page may not scale on phones.' });
    if (!a.canonical) findings.push({ level: 'info', title: 'No canonical link', detail: 'Duplicate URL variants may compete in search.' });
    if (!a.ogImage) findings.push({ level: 'info', title: 'No og:image', detail: 'Shared links will not show a preview image.' });
    if (a.missingAlt) findings.push({ level: 'info', title: a.missingAlt + '/' + a.images + ' image(s) without alt', detail: 'Accessibility (WCAG 1.1.1).' });

    var tables = [
      { title: 'Page', rows: [['URL', url], ['Fetched via', fetched.via + (fetched.status ? ' · HTTP ' + fetched.status : '')], ['Title', a.title || '—'], ['Description', a.description || '—'], ['Language', a.lang || '—'], ['Canonical', a.canonical || '—'], ['OG image', a.ogImage || '—'], ['HTML size', a.bytes + ' bytes · ' + a.scripts + ' script(s) · ' + a.forms.length + ' form(s)']] },
      { title: 'Entities', rows: [['Emails', a.emails.join(', ') || '—'], ['Socials', a.socials.map(function (s) { return s.platform + ':' + s.handle; }).join(', ') || '—'], ['Trackers', a.trackers.map(function (t) { return t.kind + ' ' + t.id; }).join(', ') || '—'], ['Outbound domains', a.outbound.slice(0, 12).join(', ') || '—']] }
    ];
    var entities = [];
    a.emails.slice(0, 20).forEach(function (e) { entities.push({ type: 'email', value: e, detail: 'scraped' }); });
    a.socials.slice(0, 20).forEach(function (s) { entities.push({ type: 'handle', value: s.handle, detail: s.platform + ' profile link' }); });
    a.trackers.forEach(function (t) { entities.push({ type: 'tracker', value: t.kind + ':' + t.id, detail: 'analytics' }); });
    a.tech.forEach(function (t) { entities.push({ type: 'tech', value: t, detail: 'fingerprint' }); });
    a.outbound.slice(0, 15).forEach(function (d) { entities.push({ type: 'domain', value: d, detail: 'referenced' }); });

    return result({
      module: 'web', selector: url, title: 'Website teardown · ' + domainName,
      summary: url + ' · "' + (a.title || 'no title') + '" · ' + a.tech.length + ' tech · ' + a.emails.length + ' emails · ' + a.socials.length + ' socials · ' + a.trackers.length + ' trackers · vulns: ' + vs.total + ' (' + (vs.total ? vs.by.critical + vs.by.high + ' critical/high / ' + vs.by.medium + ' medium / ' + vs.by.low + ' low' : 'none') + ') · grade ' + vs.grade,
      badges: [{ label: 'HTTP ' + (fetched.status || '200'), cls: 'ok' }, { label: a.tech.length + ' tech', cls: '' }, { label: a.emails.length + ' emails', cls: '' }, { label: a.socials.length + ' socials', cls: '' }, { label: 'vulns ' + vs.total + ' · grade ' + vs.grade, cls: vs.grade === 'A' ? 'ok' : vs.grade === 'B' ? '' : 'warn' }],
      tables: tables, findings: findings, vulns: vulns, entities: entities,
      raw: { url: url, via: fetched.via, status: fetched.status, analysis: a, mail: dnsInfo ? { dns: dnsInfo, security: secInfo } : null, vulnSummary: vs },
      note: 'Browser demo: HTML fetched through a public CORS relay (response headers and TLS are not visible from the browser). Missing-CSP/HSTS/cookie checks and the interactive dossier live in the local CLI & workbench.'
    });
  }

  async function ip(input) {
    var ipStr = String(input || '').trim();
    var v6 = isIPv6(ipStr), v4 = isIPv4(ipStr);
    if (!v4 && !v6) throw new Error('Invalid IPv4 / IPv6 address');
    var ptrName = null;
    if (v4) ptrName = ipStr.split('.').reverse().join('.') + '.in-addr.arpa';
    var jobs = [rdapIp(ipStr), jget('https://ipwho.is/' + enc(ipStr), {}, 12000), ptrName ? doh(ptrName, 'PTR') : Promise.resolve({ ok: false, answers: [] })];
    var res = await Promise.all(jobs);
    var rdap = res[0], who = res[1], ptrRes = res[2];
    var w = (who.ok && who.json && who.json.success !== false) ? who.json : null;
    var ptr = ptrRes.ok ? ptrRes.answers.filter(function (a) { return a.type === 12; }).map(function (a) { return a.data.replace(/\.$/, ''); }) : [];
    var rd = rdap.ok ? rdap.summary : null;
    var conn = w && w.connection ? w.connection : null;
    var findings = [];
    if (rd) findings.push({ level: 'info', title: 'Network: ' + (rd.name || rd.handle || 'unknown') + (rd.country ? ' (' + rd.country + ')' : ''), detail: (rd.start || '?') + ' – ' + (rd.end || '?') + (rd.org ? ' · ' + rd.org : '') + (rd.type ? ' · type ' + rd.type : '') });
    else findings.push({ level: 'low', title: 'RDAP network lookup failed', detail: rdap.error || 'No RDAP response.' });
    if (w) {
      findings.push({ level: 'info', title: 'Geolocation: ' + [w.city, w.region, w.country].filter(Boolean).join(', '), detail: 'ISP ' + ((conn && (conn.isp || conn.org)) || '?') + ' · AS ' + ((conn && conn.asn) ? 'AS' + conn.asn + ' ' + (conn.org || '') : '?') + ' · timezone ' + ((w.timezone && w.timezone.id) || '?') });
      var sec = w.security || {};
      if (sec.proxy || sec.vpn || sec.tor || sec.anonymous) findings.push({ level: 'medium', title: 'Flagged as proxy / VPN / Tor exit', detail: 'Treat the location as an exit-node location, not the user\'s.' });
      if (sec.hosting) findings.push({ level: 'info', title: 'Datacenter / hosting IP', detail: 'Likely a server or cloud egress, not a residential connection.' });
    } else findings.push({ level: 'low', title: 'IP geolocation unavailable', detail: who.error || ('HTTP ' + (who.status || 0)) });
    if (ptr.length) findings.push({ level: 'info', title: 'Reverse DNS (PTR): ' + ptr.join(', '), detail: 'PTR names often reveal hosting providers or service roles.' });
    var asn = conn && conn.asn ? 'AS' + conn.asn : null;
    var tables = [
      { title: 'Network (RDAP)', rows: [['Network name', (rd && rd.name) || '—'], ['Handle', (rd && rd.handle) || '—'], ['Range', rd ? (rd.start || '?') + ' – ' + (rd.end || '?') : '—'], ['Organisation', (rd && rd.org) || '—'], ['Country', (rd && rd.country) || '—'], ['Type', (rd && rd.type) || '—'], ['Status', rd ? (rd.statuses || []).join(', ') : '—']] },
      { title: 'Geolocation (ipwho.is)', rows: [['City / region', w ? [w.city, w.region].filter(Boolean).join(', ') || '—' : '—'], ['Country', w ? (w.country || '—') + (w.country_code ? ' (' + w.country_code + ')' : '') : '—'], ['Postal', (w && w.postal) || '—'], ['Coordinates', w ? w.latitude + ', ' + w.longitude : '—'], ['Timezone', (w && w.timezone && w.timezone.id) || '—'], ['ISP / org', (conn && (conn.isp || conn.org)) || '—'], ['ASN', asn || '—'], ['Flags', (w && w.security) ? [w.security.proxy && 'proxy', w.security.vpn && 'vpn', w.security.tor && 'tor', w.security.hosting && 'hosting'].filter(Boolean).join(', ') || 'none' : '—']] },
      { title: 'Reverse DNS', rows: [['PTR', ptr.join(', ') || '—']] }
    ];
    var entities = [{ type: 'ip', value: ipStr, detail: 'queried' }];
    if (asn) entities.push({ type: 'asn', value: asn, detail: (conn && conn.org) || '' });
    if (rd && rd.org) entities.push({ type: 'org', value: rd.org, detail: 'network holder' });
    if (w && w.latitude != null) entities.push({ type: 'location', value: w.latitude.toFixed(4) + ',' + w.longitude.toFixed(4), detail: [w.city, w.country].filter(Boolean).join(', ') });
    ptr.forEach(function (p) { entities.push({ type: 'domain', value: p, detail: 'PTR' }); });
    return result({
      module: 'ip', selector: ipStr, title: 'IP intelligence · ' + ipStr,
      summary: ipStr + ' · ' + ((rd && (rd.name || rd.handle)) || 'network unknown') + (rd && rd.country ? ' (' + rd.country + ')' : '') + (asn ? ' · ' + asn : '') + (w ? ' · ' + [w.city, w.country].filter(Boolean).join(', ') : '') + (ptr.length ? ' · PTR ' + ptr[0] : ''),
      badges: [{ label: (rd && rd.country) || 'network', cls: '' }, { label: asn || 'ASN ?', cls: '' }, { label: ptr.length ? 'PTR ' + ptr[0] : 'no PTR', cls: '' }],
      tables: tables, findings: findings, entities: entities,
      raw: { ip: ipStr, rdap: rd ? { source: rdap.source, summary: rd } : { error: rdap.error }, ipwho: w, ptr: ptr },
      note: 'Browser demo: RDAP + ipwho.is + reverse DNS. Port scanning is not available in the browser — run `panoptes ip ' + ipStr + ' --ports 22,80,443` locally.'
    });
  }

  async function geo(input, when) {
    var s = String(input || '').trim();
    var lat = null, lon = null, placeName = null;
    var m = /^(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)$/.exec(s);
    if (m) { lat = parseFloat(m[1]); lon = parseFloat(m[2]); }
    else {
      var ph = await jget('https://photon.komoot.io/api/?q=' + enc(s) + '&limit=1', {}, 12000);
      var feat = ph.json && ph.json.features && ph.json.features[0];
      if (!feat) throw new Error('Could not geocode "' + s + '" — try "48.8584,2.2945" or a well-known place');
      lon = feat.geometry.coordinates[0]; lat = feat.geometry.coordinates[1];
      var pr = feat.properties || {}; placeName = [pr.name, pr.street, pr.city, pr.state, pr.country].filter(Boolean).join(', ');
    }
    if (lat == null || isNaN(lat) || isNaN(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) throw new Error('Coordinates out of range');
    var now = new Date();
    var whenDate = now;
    if (when) { whenDate = new Date(String(when).trim()); if (isNaN(whenDate.getTime())) throw new Error('Invalid UTC time — use e.g. 2025-06-21T14:00:00Z'); }
    var revP = jget('https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=' + lat + '&longitude=' + lon + '&localityLanguage=en', {}, 12000);
    var wbP = jget('https://en.wikipedia.org/api/rest_v1/page/summary/' + enc(lat + '_' + lon) + '?redirect=true', {}, 9000);
    var res = await Promise.all([revP, wbP]);
    var rev = res[0].ok && res[0].json ? res[0].json : null;
    var display = rev ? [rev.city || rev.locality, rev.principalSubdivision, rev.countryName].filter(Boolean).join(', ') : (placeName || '');
    var u = utm(lat, lon), sun = shadowInfo(lat, lon, whenDate, 1.75);
    var findings = [];
    findings.push({ level: 'info', title: 'Place: ' + (placeName || display || (lat + ', ' + lon)), detail: display || 'Reverse geocoding unavailable.' });
    findings.push({ level: 'info', title: 'Sun now: azimuth ' + sun.azimuth + '° · elevation ' + sun.elevation + '°' + (sun.sunrise ? ' · sunrise ' + sun.sunrise.slice(11, 16) + 'Z · sunset ' + sun.sunset.slice(11, 16) + 'Z' : ''), detail: sun.note || ('A 1.75 m object casts a ' + sun.shadowLength + ' m shadow toward ' + sun.shadowDirection + '° (' + sun.shadowCompass + ').') });
    findings.push({ level: 'info', title: 'UTM ' + u.zone + u.band + ' · ' + u.easting + ' E ' + u.northing + ' N', detail: 'DMS: ' + toDms(lat, true) + ' ' + toDms(lon, false) });
    var tables = [
      { title: 'Coordinates', rows: [['Decimal', lat.toFixed(6) + ', ' + lon.toFixed(6)], ['DMS', toDms(lat, true) + ' ' + toDms(lon, false)], ['UTM', 'zone ' + u.zone + u.band + ' · ' + u.easting + ' E ' + u.northing + ' N'], ['Resolved place', placeName || '—']] },
      { title: 'Reverse geocode (BigDataCloud)', rows: [['Locality', (rev && (rev.locality || rev.city)) || '—'], ['Subdivision', (rev && rev.principalSubdivision) || '—'], ['Country', rev ? (rev.countryName || '—') + (rev.countryCode ? ' (' + rev.countryCode + ')' : '') : '—'], ['Postcode', (rev && rev.postcode) || '—'], ['Timezone', (rev && rev.timezone && rev.timezone.ianaTimeId) || (rev && rev.localityInfo && '') || '—']] },
      { title: 'Sun & shadow', rows: [['UTC time', whenDate.toISOString().slice(0, 19) + 'Z'], ['Azimuth / elevation', sun.azimuth + '° / ' + sun.elevation + '°'], ['Sunrise / sunset (UTC)', (sun.sunrise ? sun.sunrise.slice(11, 16) : '—') + ' / ' + (sun.sunset ? sun.sunset.slice(11, 16) : '—') + (sun.polar ? ' (' + sun.polar + ')' : '')], ['Shadow (1.75 m object)', sun.shadowLength != null ? sun.shadowLength + ' m toward ' + sun.shadowDirection + '° (' + sun.shadowCompass + ')' : 'sun below horizon'], ['Declination', sun.declination + '°']] }
    ];
    return result({
      module: 'geo', selector: s, title: 'Geolocation · ' + (placeName || display || (lat.toFixed(4) + ',' + lon.toFixed(4))),
      summary: lat.toFixed(5) + ', ' + lon.toFixed(5) + ' · ' + (placeName || display || 'place') + ' · UTM ' + u.zone + u.band + ' · sun ' + sun.azimuth + '°/' + sun.elevation + '°',
      badges: [{ label: lat.toFixed(4) + ', ' + lon.toFixed(4), cls: '' }, { label: 'UTM ' + u.zone + u.band, cls: '' }, { label: 'sun ' + sun.elevation + '°', cls: sun.elevation > 0 ? 'ok' : '' }],
      tables: tables, findings: findings,
      entities: [{ type: 'location', value: lat.toFixed(4) + ',' + lon.toFixed(4), detail: placeName || display }, { type: 'poi', value: placeName || display, detail: lat.toFixed(4) + ', ' + lon.toFixed(4) }],
      raw: { lat: lat, lon: lon, placeName: placeName, timeUtc: whenDate.toISOString(), reverse: rev, utm: u, solar: sun },
      note: 'Browser demo: geocoding (Photon), reverse geocoding (BigDataCloud), UTM/DMS and sun/shadow maths. Nearby OSM POIs and EXIF-photo intake work in the CLI: `panoptes geo --exif photo.jpg`.'
    });
  }

  async function username(input) {
    var handle = String(input || '').trim().replace(/^@+/, '').replace(/^https?:\/\/(?:www\.)?(?:github\.com|x\.com|twitter\.com|instagram\.com)\//i, '').split(/[/?#]/)[0];
    if (!/^[A-Za-z0-9_.-]{1,40}$/.test(handle)) throw new Error('Invalid handle');
    var ghHeaders = { accept: 'application/vnd.github+json' };
    var res = await Promise.all([
      jget('https://api.github.com/users/' + enc(handle), { headers: ghHeaders }, 12000),
      jget('https://api.github.com/users/' + enc(handle) + '/orgs', { headers: ghHeaders }, 12000),
      jget('https://api.github.com/users/' + enc(handle) + '/repos?per_page=6&sort=updated', { headers: ghHeaders }, 12000),
      jget('https://registry.npmjs.org/-/v1/search?text=maintainer:' + enc(handle) + '&size=5', {}, 12000),
      jget('https://hn.algolia.com/api/v1/search_by_date?tags=' + enc('author_' + handle) + '&hitsPerPage=3', {}, 12000),
      jget('https://dev.to/api/users/by_username?url=' + enc(handle), {}, 10000)
    ]);
    var gh = res[0], orgs = res[1], repos = res[2], npm = res[3], hn = res[4], devto = res[5];
    var ghUser = (gh.ok && gh.json && gh.json.login) ? gh.json : null;
    var rateLimited = !gh.ok && gh.status === 403;
    var orgList = (orgs.ok && Array.isArray(orgs.json)) ? orgs.json : [];
    var repoList = (repos.ok && Array.isArray(repos.json)) ? repos.json : [];
    var npmHits = (npm.ok && npm.json && npm.json.objects) ? npm.json.objects.filter(function (o) { return (o.package.maintainers || []).some(function (m) { return m.username.toLowerCase() === handle.toLowerCase(); }); }) : [];
    var hnHits = (hn.ok && hn.json && hn.json.hits) ? hn.json.hits : [];
    var devUser = (devto.ok && devto.json && devto.json.username) ? devto.json : null;
    var findings = [];
    if (ghUser) {
      findings.push({ level: 'info', title: 'GitHub: ' + (ghUser.name || ghUser.login), detail: (ghUser.bio || 'No bio.') + ' · ' + ghUser.public_repos + ' repos · ' + ghUser.followers + ' followers · joined ' + String(ghUser.created_at || '').slice(0, 10) + (ghUser.location ? ' · ' + ghUser.location : '') + (ghUser.company ? ' · ' + ghUser.company : '') });
      if (ghUser.blog) findings.push({ level: 'low', title: 'Blog / website: ' + ghUser.blog, detail: 'Linked from the GitHub profile.' });
      if (ghUser.twitter_username) findings.push({ level: 'info', title: 'Twitter/X: @' + ghUser.twitter_username, detail: 'Linked from the GitHub profile.' });
      if (orgList.length) findings.push({ level: 'info', title: orgList.length + ' GitHub organisation(s)', detail: orgList.map(function (o) { return o.login; }).join(', ') });
      if (repoList.length) findings.push({ level: 'info', title: 'Top recent repositories', detail: repoList.map(function (r) { return r.name + ' ★' + r.stargazers_count + (r.language ? ' (' + r.language + ')' : ''); }).join(' · ') });
    } else if (rateLimited) findings.push({ level: 'low', title: 'GitHub API rate limit reached (60 req/h per IP)', detail: 'Wait a few minutes and retry, or run `panoptes user ' + handle + '` locally.' });
    else findings.push({ level: 'info', title: 'No GitHub account named "' + handle + '"', detail: 'HTTP ' + gh.status + (gh.json && gh.json.message ? ' · ' + gh.json.message : '') });
    if (npmHits.length) findings.push({ level: 'info', title: 'npm packages maintained (' + npmHits.length + ')', detail: npmHits.map(function (o) { return o.package.name + '@' + (o.package.version || '?'); }).join(', ') });
    if (hnHits.length) findings.push({ level: 'info', title: 'Hacker News author activity (' + hnHits.length + ')', detail: hnHits.map(function (h) { return (h.title || h.story_title || 'comment') + (h.points != null ? ' · ' + h.points + ' pts' : ''); }).join(' | ').slice(0, 200) });
    if (devUser) findings.push({ level: 'info', title: 'DEV Community: ' + (devUser.name || devUser.username), detail: (devUser.summary || '') + ' · ' + (devUser.joined_at || '').slice(0, 10) });

    var tables = [];
    if (ghUser) tables.push({ title: 'GitHub profile', rows: [['Login', ghUser.login], ['Name', ghUser.name || '—'], ['Bio', ghUser.bio || '—'], ['Company', ghUser.company || '—'], ['Location', ghUser.location || '—'], ['Blog', ghUser.blog || '—'], ['Twitter/X', ghUser.twitter_username ? '@' + ghUser.twitter_username : '—'], ['Public repos / gists', ghUser.public_repos + ' / ' + ghUser.public_gists], ['Followers / following', ghUser.followers + ' / ' + ghUser.following], ['Joined', String(ghUser.created_at || '').slice(0, 10)]] });
    if (orgList.length) tables.push({ title: 'Organisations', rows: orgList.map(function (o) { return [o.login, o.description || o.url || '']; }) });
    if (repoList.length) tables.push({ title: 'Recent repositories', rows: repoList.map(function (r) { return [r.name, '★ ' + r.stargazers_count + ' · ' + (r.language || '?') + ' · updated ' + String(r.updated_at || '').slice(0, 10) + (r.fork ? ' · fork' : '')]; }) });
    if (npmHits.length) tables.push({ title: 'npm packages', rows: npmHits.map(function (o) { return [o.package.name, 'v' + (o.package.version || '?') + ' · ' + (o.package.description || '').slice(0, 70)]; }) });
    if (hnHits.length) tables.push({ title: 'Hacker News', rows: hnHits.map(function (h) { return [h.title || h.story_title || 'comment', (h.points != null ? h.points + ' pts · ' : '') + String(h.created_at || '').slice(0, 10)]; }) });

    var entities = [];
    if (ghUser) {
      entities.push({ type: 'account', value: 'GitHub:' + ghUser.login, detail: ghUser.name || 'GitHub profile' });
      if (ghUser.twitter_username) entities.push({ type: 'account', value: 'Twitter/X:' + ghUser.twitter_username, detail: 'linked from GitHub' });
      orgList.forEach(function (o) { entities.push({ type: 'org', value: o.login, detail: 'GitHub org' }); });
      if (ghUser.blog) { var bd = String(ghUser.blog).replace(/^https?:\/\//i, '').split('/')[0]; if (/\./.test(bd)) entities.push({ type: 'domain', value: bd, detail: 'profile blog' }); }
    }
    if (devUser) entities.push({ type: 'account', value: 'DEV:' + devUser.username, detail: devUser.name || '' });
    npmHits.forEach(function (o) { entities.push({ type: 'note', value: 'npm:' + o.package.name, detail: 'maintained package' }); });

    var summary = handle + ' · ' + (ghUser ? ('GitHub ' + (ghUser.name || ghUser.login) + ' · ' + ghUser.public_repos + ' repos · ' + ghUser.followers + ' followers') : (rateLimited ? 'GitHub rate-limited' : 'no GitHub profile')) + (npmHits.length ? ' · ' + npmHits.length + ' npm pkg' : '') + (hnHits.length ? ' · HN active' : '') + (devUser ? ' · DEV' : '');
    return result({
      module: 'user', selector: handle, title: 'Username scan · ' + handle, summary: summary,
      badges: [{ label: ghUser ? 'GitHub ✓' : rateLimited ? 'GitHub rate-limited' : 'GitHub —', cls: ghUser ? 'ok' : 'warn' }, { label: 'npm ' + npmHits.length, cls: npmHits.length ? 'ok' : '' }, { label: 'HN ' + hnHits.length, cls: hnHits.length ? 'ok' : '' }, { label: 'DEV ' + (devUser ? '✓' : '—'), cls: devUser ? 'ok' : '' }],
      tables: tables, findings: findings, entities: entities,
      raw: { handle: handle, github: ghUser, orgs: orgList, repos: repoList, npm: npmHits, hackernews: hnHits, devto: devUser },
      note: 'Browser demo: GitHub API + npm + Hacker News + DEV (all CORS-enabled). The CLI scans 27 platforms with per-site rules, OSINT pivots and an evidence-hashed case graph.'
    });
  }

  async function email(input) {
    var addr = String(input || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(addr)) throw new Error('Invalid email address');
    var parts = addr.split('@'), local = parts[0], domainName = parts[1];
    var md5hex = md5(addr);
    var first = await Promise.all([dnsRecords(domainName), emailSecurity(domainName), jget('https://www.gravatar.com/avatar/' + md5hex + '?d=404&s=80', {}, 9000)]);
    var dns = first[0], sec = first[1], gravAv = first[2];
    var gravExists = !!gravAv.ok;
    var second = await Promise.all([
      gravExists ? proxyJson('https://www.gravatar.com/' + md5hex + '.json') : Promise.resolve({ ok: false }),
      mxAddresses(dns.mx),
      proxyJson('https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email=' + enc(addr)),
      proxyJson('https://api.xposedornot.com/v1/check-email/' + enc(addr)),
      proxyJson('https://leakcheck.io/api/public?check=' + enc(addr)),
      jget('https://api.github.com/search/commits?q=' + enc('author-email:"' + addr + '"') + '&per_page=5', { headers: { accept: 'application/vnd.github+json' } }, 12000),
      proxyJson('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=' + enc(addr)),
      // WordPress.com allows CORS directly — no relay needed.
      jget('https://public-api.wordpress.com/rest/v1.1/users/' + enc(addr) + '/auth-options?http_envelope=1', { headers: { accept: 'application/json' } }, 10000),
      // CORS-open public signup validators reached through the reader relay (GET only).
      proxyJson('https://api.twitter.com/i/users/email_available.json?email=' + enc(addr)),
      proxyJson('https://www.duolingo.com/2017-06-30/users?email=' + enc(addr)),
      proxyJson('https://www.chess.com/callback/email/available?email=' + enc(addr)),
      proxyJson('https://www.xda-developers.com/check-user-exists/?email=' + enc(addr) + '&subscribe=true'),
      proxyJson('https://www.howtogeek.com/check-user-exists/?email=' + enc(addr)),
      proxyJson('https://api.classdojo.com/api/user/emailValidation/' + enc(addr) + '?skipDomainValidation=false'),
      proxyJson('https://www.myfitnesspal.com/api/idm/user-exists?email=' + enc(addr))
    ]);
    var gjsonRes = second[0], mxAddr = second[1], spotRes = second[2], xonRes = second[3], leakRes = second[4], ghRes = second[5], hrRes = second[6];
    var wpRes = second[7], twRes = second[8], duoRes = second[9], chessRes = second[10], xdaRes = second[11], htgRes = second[12], cdRes = second[13], mfpRes = second[14];
    var gjson = (gjsonRes.ok && gjsonRes.json && gjsonRes.json.entry && gjsonRes.json.entry[0]) ? gjsonRes.json.entry[0] : null;

    var provider = 'unknown';
    var mxHosts = dns.mx.map(function (m) { return m.host; });
    if (mxHosts.some(function (h) { return /google|gmail|aspmx/.test(h); })) provider = 'Google Workspace / Gmail';
    else if (mxHosts.some(function (h) { return /outlook|protection\.outlook|hotmail/.test(h); })) provider = 'Microsoft 365 / Outlook';
    else if (mxHosts.some(function (h) { return /proton/.test(h); })) provider = 'Proton Mail';
    else if (mxHosts.some(function (h) { return /zoho/.test(h); })) provider = 'Zoho Mail';
    else if (mxHosts.some(function (h) { return /cloudflare/.test(h); })) provider = 'Cloudflare Email Routing';
    else if (mxHosts.some(function (h) { return /yahoo|aol/.test(h); })) provider = 'Yahoo Mail';
    else if (mxHosts.some(function (h) { return /icloud|me\.com/.test(h); })) provider = 'iCloud Mail';
    else if (mxHosts.length) provider = 'self-hosted / other (' + mxHosts[0] + ')';
    var disposable = /(mailinator\.com|guerrillamail\.com|10minutemail\.com|tempmail\.com|yopmail\.com|trashmail\.com|sharklasers\.com|dispostable\.com|getnada\.com|maildrop\.cc|throwaway\.|temp-mail\.)/i.test(domainName);

    // ---- account-existence checks (no login attempted) ----
    var accounts = [];
    // Gravatar
    accounts.push({
      service: 'Gravatar / WordPress.com', status: gravExists ? 'registered' : 'not-registered',
      detail: gravExists ? (gjson && gjson.displayName ? 'Gravatar profile: ' + gjson.displayName : 'Gravatar avatar is registered for this email hash') : 'No Gravatar registered for this email hash',
      linked: (gjson && gjson.accounts) || [],
    });
    // Spotify via relay
    var spot = { service: 'Spotify', status: 'unknown', detail: '' };
    if (spotRes.ok && spotRes.json) {
      var sj = spotRes.json, msg = (sj.errors && sj.errors.email) || '';
      if (sj.status === 20 || /already registered|already exists/i.test(msg)) { spot.status = 'registered'; spot.detail = msg || 'Spotify signup validator reports the email as taken'; }
      else if (sj.status === 1) { spot.status = 'not-registered'; spot.detail = 'Spotify signup validator reports the email as available'; }
      else spot.detail = 'unexpected response (status ' + sj.status + ')';
    } else spot.detail = 'relay unavailable (' + (spotRes.error || 'error') + ')';
    accounts.push(spot);
    // GitHub commit authorship (direct CORS, rate-limited 10 searches/min unauthenticated)
    var gh = { service: 'GitHub (commit authorship)', status: 'unknown', detail: '', profiles: [], repos: [] };
    if (ghRes.status === 403 || ghRes.status === 429) gh.detail = 'GitHub API rate limit reached (60 req/h per IP) - retry in a few minutes';
    else if (ghRes.ok && ghRes.json) {
      var items = ghRes.json.items || [], total = ghRes.json.total_count || 0;
      var matches = items.filter(function (it) { return String((it.commit && it.commit.author && it.commit.author.email) || '').toLowerCase() === addr; });
      if (matches.length) {
        gh.status = 'registered';
        matches.forEach(function (m) {
          var login = m.author && m.author.login; var repo = m.repository && m.repository.full_name;
          if (login && gh.profiles.indexOf(login) < 0) gh.profiles.push(login);
          if (repo && gh.repos.indexOf(repo) < 0) gh.repos.push(repo);
        });
        gh.detail = (total > 0 && total <= 10000 ? total + ' commit(s) authored with this email' : 'Public commits authored with this email') + (gh.profiles.length ? ' · GitHub user @' + gh.profiles[0] : '') + (gh.repos.length ? ' · e.g. ' + gh.repos[0] : '');
      } else if (total === 0) { gh.status = 'not-registered'; gh.detail = 'No public GitHub commits authored with this email'; }
      else gh.detail = 'GitHub reports ' + total + ' result(s) but none of the top hits carry this author email';
    } else gh.detail = ghRes.error || ('HTTP ' + ghRes.status);
    accounts.push(gh);

    // ---- more email-existence validators (GET-only, browser-safe) ----
    var wp = { service: 'WordPress.com', status: 'unknown', detail: '' };
    if (wpRes.ok && wpRes.json) {
      var wj = wpRes.json, wb = (wj.body && typeof wj.body === 'object') ? wj.body : wj, wcode = wb.code != null ? wb.code : wj.code;
      if (wcode === 200) { wp.status = 'registered'; wp.detail = 'WordPress.com reports an account for this email'; }
      else if (wcode === 404 || wb.error === 'unknown_user') { wp.status = 'not-registered'; wp.detail = 'WordPress.com reports no account for this email'; }
      else wp.detail = 'WordPress.com gave no verdict (code ' + wcode + ')';
    } else wp.detail = wpRes.error || ('HTTP ' + wpRes.status);
    accounts.push(wp);

    function flagAccount(res, service, parse, label) {
      var a = { service: service, status: 'unknown', detail: '' };
      if (res.ok && res.json) {
        var v = parse(res.json);
        if (v === 'registered') { a.status = 'registered'; a.detail = service + ' reports this email is already registered'; }
        else if (v === 'not-registered') { a.status = 'not-registered'; a.detail = service + ' reports this email is available'; }
        else a.detail = label || (service + ' returned an unexpected response');
      } else a.detail = res.error || label || ('relay unavailable (' + (res.error || ('HTTP ' + res.status)) + ')');
      accounts.push(a);
    }
    flagAccount(twRes, 'Twitter/X', function (j) { return j.taken === true ? 'registered' : (j.valid === true && j.taken === false ? 'not-registered' : 'unknown'); }, 'Twitter/X returned no verdict');
    flagAccount(duoRes, 'Duolingo', function (j) { return Array.isArray(j.users) ? (j.users.length ? 'registered' : 'not-registered') : 'unknown'; }, 'Duolingo returned no verdict');
    flagAccount(chessRes, 'Chess.com', function (j) { return j.isEmailAvailable === false ? 'registered' : (j.isEmailAvailable === true ? 'not-registered' : 'unknown'); }, 'Chess.com blocked the relay with a browser challenge — use the CLI for this site');
    flagAccount(xdaRes, 'XDA Developers', function (j) { return j.userExists === true ? 'registered' : (j.userExists === false ? 'not-registered' : 'unknown'); }, 'XDA returned no verdict');
    flagAccount(htgRes, 'How-To Geek', function (j) { return j.userExists === true ? 'registered' : (j.userExists === false ? 'not-registered' : 'unknown'); }, 'How-To Geek returned no verdict');
    flagAccount(cdRes, 'ClassDojo', function (j) { return j.isAvailableForSignUp === false ? 'registered' : (j.isAvailableForSignUp === true ? 'not-registered' : 'unknown'); }, 'ClassDojo returned no verdict');
    flagAccount(mfpRes, 'MyFitnessPal', function (j) { return j.emailExists === true ? 'registered' : (j.emailExists === false ? 'not-registered' : 'unknown'); }, 'MyFitnessPal returned no verdict');

    // ---- breach indexes via relay ----
    var xonList = [], xonOk = false, xonErr = null;
    if (xonRes.ok && xonRes.json) {
      if (xonRes.json.Error) { xonOk = true; } else if (Array.isArray(xonRes.json.breaches)) { xonOk = true; xonList = xonRes.json.breaches.flat ? xonRes.json.breaches.flat(Infinity).map(String).filter(Boolean) : [] }
    } else xonErr = xonRes.error || 'failed';
    var leakList = [], leakOk = false, leakErr = null, leakFields = [];
    if (leakRes.ok && leakRes.json) {
      if (leakRes.json.success) { leakOk = true; leakList = (leakRes.json.sources || []).filter(function (s) { return s && s.name; }); leakFields = leakRes.json.fields || []; } else { leakOk = true; }
    } else leakErr = leakRes.error || 'failed';
    var breaches = mergeBreachSources(xonList, leakList);

    // ---- infostealer exposure: sites this email actually logged into on infected machines ----
    var hr = { ok: false, count: 0, users: 0, corp: 0, rows: [], message: '', error: null };
    if (hrRes.ok && hrRes.json) {
      hr.ok = true; hr.message = hrRes.json.message || '';
      hr.rows = Array.isArray(hrRes.json.stealers) ? hrRes.json.stealers : [];
      hr.count = hr.rows.length; hr.users = Number(hrRes.json.total_user_services) || 0; hr.corp = Number(hrRes.json.total_corporate_services) || 0;
    } else hr.error = hrRes.error || 'unavailable';

    var vulns = dedupeVulns(mailVulns(domainName, dns, sec));
    var vs = vulnSummary(vulns);
    var findings = [];
    var mxIpText = mxAddr.map(function (m) { return m.host + ' → ' + (m.a.concat(m.aaaa).join(', ') || 'no A/AAAA'); }).join(' · ');
    findings.push({ level: disposable ? 'medium' : 'info', title: 'Provider: ' + provider, detail: 'Mail servers: ' + (mxHosts.join(', ') || 'none') + (mxIpText ? ' · IPs: ' + mxIpText : '') + (disposable ? ' · disposable email domain' : '') });
    findings.push({ level: sec.spf.valid ? 'info' : 'low', title: sec.spf.valid ? 'SPF present' : 'No SPF record', detail: sec.spf.raw || 'Domain can be spoofed.' });
    findings.push({ level: sec.dmarc.raw ? 'info' : 'low', title: sec.dmarc.raw ? 'DMARC p=' + sec.dmarc.policy : 'No DMARC record', detail: sec.dmarc.raw || 'No anti-spoofing policy.' });
    findings.push({ level: sec.dkim.found.length ? 'info' : 'low', title: sec.dkim.found.length ? 'DKIM: ' + sec.dkim.found.map(function (d) { return d.selector; }).join(', ') : 'No DKIM at common selectors', detail: 'Mail posture score ' + sec.score + '/100 · DNSSEC ' + (sec.dnssec ? 'signed' : 'not detected') });
    findings.push({ level: 'info', title: 'Gravatar: ' + (gravExists ? 'profile exists' : 'not found'), detail: gravExists ? (gjson ? [(gjson.displayName || gjson.preferredUsername), (gjson.profileUrl || '')].filter(Boolean).join(' · ') + ((gjson.accounts || []).length ? ' · ' + gjson.accounts.map(function (a) { return a.shortname || a.domain; }).join(', ') : '') : 'avatar hash ' + md5hex) : 'No Gravatar registered for this address.' });
    if (gjson && (gjson.accounts || []).length) findings.push({ level: 'low', title: (gjson.accounts || []).length + ' linked Gravatar account(s)', detail: gjson.accounts.map(function (a) { return (a.shortname || a.domain || '') + (a.username ? ' @' + a.username : ''); }).join(' · ') });
    var found = accounts.filter(function (a) { return a.status === 'registered'; });
    if (found.length > 1 || (found.length === 1 && found[0].service !== 'Gravatar / WordPress.com')) findings.push({ level: 'low', title: 'Email is registered on ' + found.length + ' service(s): ' + found.map(function (a) { return a.service.split(' /')[0].split(' (')[0]; }).join(', '), detail: found.map(function (a) { return a.service + ': ' + a.detail; }).join(' · ') + ' · Existence checks only — no login was attempted.' });
    if (breaches.length) findings.push({ level: breaches.length >= 3 ? 'high' : 'medium', title: 'Email appears in ' + breaches.length + ' breach source(s): ' + breaches.slice(0, 6).map(function (b) { return b.name; }).join(', ') + (breaches.length > 6 ? ' …' : ''), detail: 'Sites where this address was exposed in a data breach: ' + breaches.slice(0, 16).map(function (b) { return b.name + (b.date ? ' (' + b.date + ')' : ''); }).join(' · ') + '. Change reused passwords and enable 2FA on these services.' });
    else findings.push({ level: 'info', title: 'No breach exposure found in public indexes', detail: 'Checked XposedOrNot' + (leakOk ? ', LeakCheck' : '') + (hr.ok ? ' and Hudson Rock' : '') + ' via the CORS reader.' });
    if (xonErr || leakErr) findings.push({ level: 'info', title: 'Some breach indexes were unreachable from the browser', detail: [xonErr ? 'xposedornot: ' + xonErr : '', leakErr ? 'leakcheck: ' + leakErr : ''].filter(Boolean).join(' · ') + ' — retry, or use the CLI which calls these APIs directly.' });
    if (hr.count) findings.push({ level: 'high', title: 'Email found in infostealer logs (' + hr.count + ' record' + (hr.count === 1 ? '' : 's') + ') — sites it logged into are exposed', detail: 'Hudson Rock reports ' + hr.users + ' user services and ' + hr.corp + ' corporate services saved on computers infected by info-stealer malware. Latest compromise: ' + hr.rows.map(function (s) { return String(s.date_compromised || '').slice(0, 10); }).filter(Boolean).sort().reverse()[0] + '. Any site credentials saved in the browser on those machines must be treated as compromised — change passwords and enable 2FA everywhere, starting with email and banking.' });
    else if (hr.ok) findings.push({ level: 'info', title: 'Not found in Hudson Rock infostealer index', detail: hr.message || 'No infected computer with saved credentials for this email is known to Hudson Rock.' });
    else findings.push({ level: 'info', title: 'Hudson Rock stealer-log check unavailable', detail: hr.error || 'reader error' });

    var tables = [
      { title: 'Email', rows: [['Address', addr], ['Local part', local], ['Domain', domainName], ['Provider', provider], ['Disposable', disposable ? 'YES' : 'no'], ['MD5 (Gravatar)', md5hex]] },
      { title: 'Accounts & registrations (existence checks)', rows: accounts.map(function (a) { return [a.service, a.status === 'registered' ? 'REGISTERED' : a.status === 'not-registered' ? 'not found' : 'unknown', a.detail || '—']; }) },
      { title: 'Breach exposure', rows: breaches.length ? breaches.map(function (b) { return [b.name, (b.domain || '—') + (b.date ? ' · ' + b.date : ''), (b.from || []).join(', ') + (b.fields && b.fields.length ? ' · ' + b.fields.slice(0, 5).join(', ') : '')]; }) : [['No breach hits', leakOk || xonOk ? 'no results from the indexes reached' : 'relays unavailable', '']] },
      { title: 'Infostealer exposure (Hudson Rock)', rows: hr.count ? [['Status', 'FOUND in ' + hr.count + ' stealer-log record(s) — credentials saved on infected computers'], ['Credentials at risk', hr.users + ' user services · ' + hr.corp + ' corporate services'], ['Latest compromises', hr.rows.slice(0, 4).map(function (s) { return String(s.date_compromised || '').slice(0, 10) + ' · ' + (s.computer_name && s.computer_name !== 'Not Found' ? s.computer_name : 'unknown PC') + ' · OS ' + (s.operating_system && s.operating_system !== 'Not Found' ? s.operating_system : '?'); }).join(' · ')], ['Antivirus on infected PC', hr.rows.map(function (s) { return (s.antiviruses || []).join('/'); }).filter(function (x) { return x && x !== 'None'; }).slice(0, 3).join(' · ') || 'none / not found'], ['IPs seen (masked)', hr.rows.map(function (s) { return s.ip; }).filter(function (x) { return x && x !== 'Not Found'; }).slice(0, 5).join(', ') || '—']] : [['Status', hr.ok ? 'Not found in Hudson Rock\'s public infostealer index' : 'Hudson Rock unavailable (' + (hr.error || 'error') + ')']] },
      { title: 'Mail infrastructure', rows: [['MX', dns.mx.map(function (m) { return m.priority + ' ' + m.host; }).join(', ') || 'none'], ['MX host IPs', mxAddr.map(function (m) { return m.host + ' → ' + (m.a.concat(m.aaaa).join(', ') || 'no A/AAAA'); }).join(' · ') || '—'], ['SPF', sec.spf.raw || 'missing'], ['DMARC', sec.dmarc.raw || 'missing'], ['DKIM', sec.dkim.found.map(function (d) { return d.selector; }).join(', ') || 'not found'], ['DNSSEC', sec.dnssec ? 'signed' : 'not detected'], ['Posture score', sec.score + '/100']] }
    ];
    if (gjson) tables.push({ title: 'Gravatar profile', rows: [['Name', gjson.displayName || gjson.preferredUsername || '—'], ['About', (gjson.aboutMe || '—').slice(0, 140)], ['Location', gjson.currentLocation || '—'], ['Profile URL', gjson.profileUrl || '—']] });
    var entities = [{ type: 'email', value: addr, detail: 'queried' }, { type: 'handle', value: local, detail: 'email local-part' }, { type: 'domain', value: domainName, detail: 'email domain' }];
    mxAddr.forEach(function (m) { m.a.concat(m.aaaa).forEach(function (ip) { entities.push({ type: 'ip', value: ip, detail: 'MX host ' + m.host }); }); });
    dns.mx.slice(0, 3).forEach(function (m) { entities.push({ type: 'domain', value: m.host, detail: 'MX' }); });
    accounts.forEach(function (a) { if (a.status === 'registered') entities.push({ type: 'account', value: a.service + ': ' + addr, detail: a.detail }); if (a.profiles) a.profiles.forEach(function (p) { entities.push({ type: 'account', value: 'GitHub:' + p, detail: 'commit author' }); }); });
    breaches.forEach(function (b) { entities.push({ type: 'breach', value: b.name, detail: 'breach source' }); if (b.domain) entities.push({ type: 'domain', value: b.domain, detail: 'breached service' }); });
    if (hr.count) entities.push({ type: 'breach', value: 'Infostealer logs (Hudson Rock)', detail: hr.count + ' record(s) · ' + hr.users + ' saved logins at risk' });
    if (gjson && gjson.profileUrl) entities.push({ type: 'note', value: gjson.profileUrl, detail: 'Gravatar profile' });

    var acctBrief = found.length ? 'on ' + found.map(function (a) { return a.service === 'Gravatar / WordPress.com' ? 'Gravatar' : a.service.split(' /')[0].split(' (')[0]; }).join(', ') : 'no accounts found';
    return result({
      module: 'email', selector: addr, title: 'Email recon · ' + addr,
      summary: addr + ' · ' + provider + (disposable ? ' · DISPOSABLE' : '') + (mxAddr[0] && mxAddr[0].a[0] ? ' · mail IP ' + mxAddr[0].a[0] : '') + ' · ' + acctBrief + ' · ' + (breaches.length ? breaches.length + ' breach site' + (breaches.length === 1 ? '' : 's') : 'no breach hits') + (hr.count ? ' · infostealer logs ' + hr.count : '') + ' · Gravatar ' + (gravExists ? 'found' : 'none') + ' · vulns ' + vs.total + ' (grade ' + vs.grade + ')',
      badges: [{ label: provider.split(' /')[0], cls: '' }, { label: found.length + ' account' + (found.length === 1 ? '' : 's'), cls: found.length > 1 ? 'warn' : '' }, { label: breaches.length + ' breach', cls: breaches.length ? 'warn' : 'ok' }, { label: hr.count ? 'stealer logs ' + hr.count : 'no stealer logs', cls: hr.count ? 'warn' : hr.ok ? 'ok' : '' }, { label: disposable ? 'disposable' : 'not disposable', cls: disposable ? 'warn' : 'ok' }, { label: 'vulns ' + vs.total + ' · grade ' + vs.grade, cls: vs.grade === 'A' ? 'ok' : vs.grade === 'B' ? '' : 'warn' }],
      tables: tables, findings: findings, vulns: vulns, entities: entities,
      raw: { email: addr, provider: provider, disposable: disposable, md5: md5hex, dns: dns, security: sec, mxHosts: mxAddr, gravatar: gjson, gravatarExists: gravExists, accounts: accounts, breaches: breaches, breachIndexes: { xposedornot: { ok: xonOk, error: xonErr }, leakcheck: { ok: leakOk, error: leakErr } }, infostealer: hr, vulnSummary: vs },
      note: 'Browser demo: DNS-over-HTTPS, MX host IPs, mail posture, Gravatar, and account/breach/infostealer checks (Spotify, GitHub commits, Gravatar, WordPress.com, Twitter/X, Duolingo, Chess.com, XDA, How-To Geek, ClassDojo, MyFitnessPal + XposedOrNot, LeakCheck, Hudson Rock; relay-based lookups use the r.jina.ai CORS reader, ~20 requests/min per IP). The CLI and workbench call the APIs directly and run the full 105-site catalog — including Facebook (browser-assisted recovery lookup), Instagram, Snapchat (Bitmoji lookup), TikTok, and adult sites like Pornhub, XVideos, XNXX and RedTube — plus Firefox Accounts, Have I Been Pwned (with your API key), evidence hashing and an interactive dossier.'
    });
  }

  function photo(buffer, name) {
    var res = analyzePhoto(buffer, name || 'upload');
    var fl = res.fields || {}, g = res.gps;
    var risk = res.risk;
    var findings = (res.flags || []).map(function (f) { return { level: f.level, title: f.text, detail: '' }; });
    if (!findings.length) findings.push({ level: 'info', title: 'No EXIF privacy flags found', detail: 'No GPS, camera, author or timestamp metadata was present in this file.' });
    var tables = [
      { title: 'Metadata (EXIF)', rows: Object.keys(fl).length ? Object.keys(fl).map(function (k) { return [k, String(fl[k])]; }) : [['—', 'No EXIF fields']] },
      { title: 'Privacy risk', rows: [['Risk score', risk.score + '/100 · ' + risk.level.toUpperCase()], ['Flags', (res.flags || []).map(function (f) { return f.text; }).join(' · ') || 'none'], ['File', res.name + ' · ' + res.kind + ' · ' + fmtBytes(res.bytes)]] }
    ];
    if (g) tables.splice(1, 0, { title: 'Embedded GPS', rows: [['Latitude', String(g.lat)], ['Longitude', String(g.lon)], ['Altitude', g.alt != null ? Math.round(g.alt) + ' m' : '—'], ['Direction', g.direction != null ? Math.round(g.direction) + '°' : '—'], ['GPS timestamp', g.timestamp || '—'], ['Decimal', g.lat + ', ' + g.lon]] });
    var entities = [{ type: 'file', value: res.name, detail: fmtBytes(res.bytes) }];
    if (g) entities.push({ type: 'location', value: g.lat + ',' + g.lon, detail: 'EXIF GPS' });
    if (fl.make || fl.model) entities.push({ type: 'tech', value: [fl.make, fl.model].filter(Boolean).join(' '), detail: 'camera' });
    if (fl.software) entities.push({ type: 'tech', value: fl.software, detail: 'software' });
    if (fl.artist) entities.push({ type: 'person', value: fl.artist, detail: 'EXIF artist' });
    return result({
      module: 'meta', selector: res.name, title: 'Photo metadata · ' + res.name,
      summary: res.name + ' (' + res.kind + ', ' + fmtBytes(res.bytes) + ') · risk ' + risk.score + '/100 (' + risk.level + ')' + (g ? ' · GPS ' + g.lat + ', ' + g.lon : ' · no GPS') + (fl.make || fl.model ? ' · ' + [fl.make, fl.model].filter(Boolean).join(' ') : '') + (fl.dateTimeOriginal || fl.dateTime ? ' · ' + (fl.dateTimeOriginal || fl.dateTime) : ''),
      badges: [{ label: 'risk ' + risk.score + '/100 · ' + risk.level, cls: risk.level === 'low' ? 'ok' : 'warn' }, { label: g ? 'GPS embedded' : 'no GPS', cls: g ? 'warn' : 'ok' }, { label: Object.keys(fl).length + ' EXIF fields', cls: '' }],
      tables: tables, findings: findings, entities: entities,
      raw: res,
      note: 'Browser demo: EXIF/GPS is parsed locally in your browser — the file is never uploaded. The CLI reads JPEG/PNG/PDF/DOCX/XLSX/PPTX/ODF/HTML and hashes files as evidence.'
    });
  }

  window.PanoptesLive = {
    version: '1.0.0',
    domain: domain, website: website, ip: ip, geo: geo, username: username, email: email, photo: photo,
    helpers: { doh: doh, dnsRecords: dnsRecords, emailSecurity: emailSecurity, rdapDomain: rdapDomain, rdapIp: rdapIp, md5: md5, vulnSummary: vulnSummary, analyzeHtml: analyzeHtml, fetchHtml: fetchHtml, solarPosition: solarPosition, shadowInfo: shadowInfo, utm: utm, parseExif: parseExif }
  };
})();
