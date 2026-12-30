import { dnsRecords, doh, emailSecurity } from '../core/dns.mjs';
import { httpGet, httpJson } from '../core/http.mjs';
import { isEmail, isIPv4, isIPv6, md5, unique } from '../core/util.mjs';
import { checkAccounts, accountsBrief } from '../core/accounts.mjs';

/** Resolve the A/AAAA addresses of the top mail exchangers (never the apex web A record). */
async function mxAddresses(mx) {
  const top = mx.slice(0, 3);
  return Promise.all(top.map(async (m) => {
    const [a, aaaa] = await Promise.all([doh(m.host, 'A'), doh(m.host, 'AAAA')]);
    return {
      host: m.host, priority: m.priority,
      a: a.ok ? unique(a.answers.filter((x) => x.type === 'A').map((x) => x.data).filter(isIPv4)).slice(0, 3) : [],
      aaaa: aaaa.ok ? unique(aaaa.answers.filter((x) => x.type === 'AAAA').map((x) => x.data).filter(isIPv6)).slice(0, 2) : [],
    };
  }));
}

const ACCOUNT_SHORT = { spotify: 'Spotify', firefox: 'Firefox', github: 'GitHub', gravatar: 'Gravatar' };
function accountNodeValue(a, addr) {
  if (a.key === 'github' && a.profiles?.length) return `GitHub:${a.profiles[0]}`;
  return `${ACCOUNT_SHORT[a.key] || String(a.service || a.key).split(' (')[0]}:${addr}`;
}

/** Well-known consumer mailbox providers (for quick context). */
export const PROVIDERS = {
  'gmail.com': 'Google Gmail', 'googlemail.com': 'Google Gmail', 'outlook.com': 'Microsoft Outlook', 'hotmail.com': 'Microsoft Outlook',
  'live.com': 'Microsoft Outlook', 'msn.com': 'Microsoft Outlook', 'yahoo.com': 'Yahoo Mail', 'ymail.com': 'Yahoo Mail',
  'icloud.com': 'Apple iCloud', 'me.com': 'Apple iCloud', 'mac.com': 'Apple iCloud', 'proton.me': 'Proton Mail', 'protonmail.com': 'Proton Mail',
  'pm.me': 'Proton Mail', 'aol.com': 'AOL', 'zoho.com': 'Zoho', 'gmx.com': 'GMX', 'gmx.net': 'GMX', 'mail.com': 'Mail.com',
  'yandex.ru': 'Yandex', 'yandex.com': 'Yandex', 'fastmail.com': 'Fastmail', 'tutanota.com': 'Tuta', 'tuta.com': 'Tuta',
  'hey.com': 'HEY', 'qq.com': 'Tencent QQ', '163.com': 'NetEase 163', '126.com': 'NetEase 126', 'mail.ru': 'Mail.ru',
};
export const DISPOSABLE = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'yopmail.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org',
  'throwawaymail.com', 'trashmail.com', 'sharklasers.com', 'getnada.com', 'dispostable.com', 'maildrop.cc', 'fakeinbox.com',
  'mintemail.com', 'mailnesia.com', 'spamgourmet.com', 'tempinbox.com', 'mohmal.com', 'emailondeck.com', 'burnermail.io',
  'getairmail.com', 'mytemp.email', 'mailcatch.com', 'tempr.email', 'discard.email', 'spam4.me', 'grr.la', 'mail.tm',
]);

async function gravatarCheck(email) {
  const hash = md5(email.trim().toLowerCase());
  const avatarUrl = `https://www.gravatar.com/avatar/${hash}?d=404&s=200`;
  const [av, prof] = await Promise.all([
    httpGet(avatarUrl, { accept: 'image/*', timeout: 10000, retries: 1, cacheTtl: 60 * 60 * 1000 }),
    httpJson(`https://www.gravatar.com/${hash}.json`, { timeout: 10000, retries: 0, cacheTtl: 60 * 60 * 1000 }),
  ]);
  const exists = av.ok && /image\//i.test(av.headers?.['content-type'] || '');
  let profile = null;
  if (prof.ok && prof.json?.entry?.[0]) {
    const e = prof.json.entry[0];
    profile = {
      hash, displayName: e.displayName || null, profileUrl: e.profileUrl || null, preferredUsername: e.preferredUsername || null,
      aboutMe: e.aboutMe || null, thumbnailUrl: e.thumbnailUrl || null, currentLocation: e.currentLocation || null,
      accounts: (e.accounts || []).map((a) => ({ shortname: a.shortname, domain: a.domain, url: a.url, username: a.username, verified: a.verified })),
      photos: (e.photos || []).map((p) => p.value),
    };
  }
  return { hash, exists, avatarUrl, profile, avatarSha256: av.sha256 || null, avatarBytes: av.bytes || 0, profileSha256: prof.sha256 || null, profileBytes: prof.bytes || 0, profileRaw: prof.ok ? prof.body : null };
}

export async function runEmail(email, opts = {}) {
  const started = Date.now();
  const addr = String(email || '').trim().toLowerCase().replace(/^mailto:/, '');
  if (!isEmail(addr)) throw new Error('invalid email address');
  const [local, domain] = addr.split('@');
  const provider = PROVIDERS[domain] || null;
  const disposable = DISPOSABLE.has(domain) || /(^|\.)(temp|throwaway|guerrilla|mailinator|yopmail|10minute)/i.test(domain);

  const [dns, sec, grav] = await Promise.all([
    dnsRecords(domain),
    emailSecurity(domain),
    opts.gravatar === false ? Promise.resolve(null) : gravatarCheck(addr),
  ]);
  const [mxAddr, accounts] = await Promise.all([
    mxAddresses(dns.mx),
    opts.accounts === false ? Promise.resolve(null) : checkAccounts(addr, {
      gravatar: grav ? { exists: grav.exists, hash: grav.hash, profile: grav.profile } : null,
      endpoints: opts.accountEndpoints,
      sites: opts.sites, siteDefs: opts.siteDefs, fetchImpl: opts.fetchImpl,
      onlySites: opts.onlySites, skipSites: opts.skipSites, skip: opts.skip,
      siteTimeout: opts.siteTimeout, siteConcurrency: opts.siteConcurrency,
    }),
  ]);

  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  const mxHosts = dns.mx.map((m) => m.host);
  const canReceive = dns.mx.length > 0;
  nodes.push({
    type: 'email', value: addr, label: addr,
    props: {
      local, domain, provider, disposable, validSyntax: true, canReceiveMail: canReceive,
      mx: dns.mx, a: dns.a, gravatar: grav ? { exists: grav.exists, hash: grav.hash, avatarUrl: grav.exists ? grav.avatarUrl : null, profile: grav.profile } : null,
    }, confidence: 1,
  });
  // domain node
  nodes.push({
    type: 'domain', value: domain, label: domain,
    props: {
      mx: dns.mx, ns: dns.ns, a: dns.a, aaaa: dns.aaaa, txt: dns.txt.slice(0, 10), exists: dns.exists,
      spf: sec.spf.raw, spfAll: sec.spf.all, dmarc: sec.dmarc?.policy || null, dkimSelectors: sec.dkim.found.map((d) => d.selector), dnssec: sec.dnssec,
    }, confidence: 1,
  });
  links.push({ from: '@query', to: { type: 'domain', value: domain }, label: 'mailbox domain', confidence: 1 });
  if (provider) {
    nodes.push({ type: 'org', value: provider, label: provider, props: { kind: 'mail provider', domains: [domain] }, confidence: 0.95 });
    links.push({ from: '@query', to: { type: 'org', value: provider }, label: 'hosted by', confidence: 0.95 });
  }
  for (const mx of dns.mx) {
    nodes.push({ type: 'domain', value: mx.host, label: mx.host, props: { role: 'MX', priority: mx.priority }, confidence: 0.9 });
    links.push({ from: { type: 'domain', value: domain }, to: { type: 'domain', value: mx.host }, label: `MX priority ${mx.priority}`, confidence: 0.9 });
  }
  // Mail-server addresses: resolve the MX hosts themselves (the domain's apex A record is the
  // website, NOT the mailbox — showing it as the email's IP was misleading and identical for
  // every address on large providers).
  for (const m of mxAddr) {
    const mxNode = { type: 'domain', value: m.host };
    for (const [list, record] of [[m.a, 'A'], [m.aaaa, 'AAAA']]) {
      for (const ip of list) {
        const label = `${ip} · ${m.host}`;
        nodes.push({ type: 'ip', value: ip, label, props: { role: 'mx', mxHost: m.host, mxPriority: m.priority, record }, confidence: 0.95 });
        links.push({ from: mxNode, to: { type: 'ip', value: ip }, label: `MX host ${record} address`, confidence: 0.95 });
      }
    }
  }

  // Account-existence checks + breach exposure
  if (accounts) {
    for (const a of accounts.accounts) {
      if (a.key === 'gravatar' || a.status !== 'registered') continue;
      const value = accountNodeValue(a, addr);
      nodes.push({
        type: 'account', value, label: value,
        props: { service: a.service, domain: a.domain, url: a.url, status: a.status, detail: a.detail, category: a.category || 'other', categoryLabel: a.categoryLabel || null, profiles: a.profiles || [], repos: a.repos || [], from: 'email-enumeration' },
        confidence: a.confidence || 0.85,
      });
      links.push({ from: '@query', to: { type: 'account', value }, label: 'registered on', confidence: a.confidence || 0.85 });
      if (a.domain) {
        nodes.push({ type: 'domain', value: a.domain, props: { role: 'account-service' }, confidence: 0.85 });
        links.push({ from: { type: 'account', value }, to: { type: 'domain', value: a.domain }, label: 'service domain', confidence: 0.85 });
      }
      for (const p of a.profiles || []) pivots.push({ label: `Scan GitHub handle ${p}`, cmd: `panoptes user ${p}`, why: `GitHub user @${p} authored commits with this address` });
    }
    for (const b of accounts.breaches) {
      nodes.push({ type: 'breach', value: b.name, label: b.name, props: { domain: b.domain, date: b.date, fields: b.fields, records: b.records, indexes: b.from }, confidence: 0.8 });
      links.push({ from: '@query', to: { type: 'breach', value: b.name }, label: 'exposed in breach', confidence: 0.8 });
      if (b.domain) {
        nodes.push({ type: 'domain', value: b.domain, props: { role: 'breached-service' }, confidence: 0.8 });
        links.push({ from: { type: 'breach', value: b.name }, to: { type: 'domain', value: b.domain }, label: 'breached service', confidence: 0.8 });
      }
    }
    const hr = accounts.infostealer;
    if (hr && hr.records) {
      const val = 'Infostealer logs (Hudson Rock)';
      nodes.push({ type: 'breach', value: val, label: val, props: { records: hr.records, totalUserServices: hr.totalUserServices, totalCorporateServices: hr.totalCorporateServices, latest: hr.latest, from: 'hudsonrock' }, confidence: 0.85 });
      links.push({ from: '@query', to: { type: 'breach', value: val }, label: `saved logins on ${hr.records} infected computer(s)`, confidence: 0.85 });
    }
  }

  // gravatar
  if (grav) {
    evidence.push({ tool: 'email', url: grav.exists ? grav.avatarUrl : `https://www.gravatar.com/avatar/${grav.hash}?d=404`, sha256: grav.exists ? grav.avatarSha256 : undefined, bytes: grav.exists ? grav.avatarBytes : undefined, note: grav.exists ? 'Gravatar avatar exists for this email hash' : 'No Gravatar avatar (404)' });
    if (grav.profile) {
      evidence.push({ tool: 'email', url: `https://www.gravatar.com/${grav.hash}.json`, sha256: grav.profileSha256, bytes: grav.profileBytes, note: 'Gravatar public profile JSON' });
      const p = grav.profile;
      const personVal = p.displayName || p.preferredUsername || addr;
      nodes.push({ type: 'person', value: personVal, label: personVal, props: { gravatar: p.hash, aboutMe: p.aboutMe, location: p.currentLocation, profileUrl: p.profileUrl, avatar: p.thumbnailUrl }, confidence: 0.8 });
      links.push({ from: '@query', to: { type: 'person', value: personVal }, label: 'Gravatar profile', confidence: 0.8 });
      for (const a of p.accounts) {
        if (!a.url && !a.shortname) continue;
        const label = `${a.shortname || a.domain}:${a.username || a.shortname}`;
        nodes.push({ type: 'account', value: label, label, props: { site: a.shortname, domain: a.domain, url: a.url, verified: a.verified, from: 'gravatar' }, confidence: a.verified ? 0.9 : 0.7 });
        links.push({ from: { type: 'person', value: personVal }, to: { type: 'account', value: label }, label: 'Gravatar linked account', confidence: a.verified ? 0.9 : 0.7 });
        if (a.username && a.domain === 'github.com') pivots.push({ label: `Scan GitHub handle ${a.username}`, cmd: `panoptes user ${a.username}`, why: 'GitHub account linked from Gravatar' });
        if (a.domain === 'twitter.com' && a.username) pivots.push({ label: `Scan handle @${a.username}`, cmd: `panoptes user ${a.username}`, why: 'Twitter account linked from Gravatar' });
      }
      if (p.aboutMe) findings.push({ level: 'info', title: 'Gravatar profile text', detail: p.aboutMe.slice(0, 260) });
    }
    if (grav.exists && !grav.profile) findings.push({ level: 'info', title: 'Gravatar avatar registered', detail: 'The email hash maps to an existing Gravatar image (account exists at wordpress.com/gravatar).' });
    if (grav.profile?.accounts?.length) findings.push({ level: 'low', title: `Gravatar exposes ${grav.profile.accounts.length} linked account(s)`, detail: grav.profile.accounts.map((a) => `${a.shortname || ''}${a.url ? ' → ' + a.url : ''}`).join(' · ') });
  }

  // findings / posture
  if (!canReceive) findings.push({ level: 'medium', title: 'Domain has no MX records', detail: `${domain} cannot receive email; the address is likely unmonitored, parked or spoofed.` });
  if (disposable) findings.push({ level: 'medium', title: 'Disposable / throwaway email domain', detail: `${domain} is a known temporary-mail provider.` });
  if (provider) findings.push({ level: 'info', title: `Consumer mailbox provider: ${provider}`, detail: 'Mailbox content cannot be enumerated passively; rely on breach indexes and account recovery flows.' });
  if (dns.exists === false) findings.push({ level: 'high', title: 'Domain does not resolve (NXDOMAIN)', detail: `${domain} has no DNS records — the email domain no longer exists.` });
  findings.push({ level: sec.dmarc?.policy === 'reject' ? 'info' : 'low', title: `Email security: SPF ${sec.spf.valid ? '✓' : '✗'} · DMARC ${sec.dmarc?.policy || 'none'} · DKIM ${sec.dkim.found.length ? sec.dkim.found.map((d) => d.selector).join(',') : 'not found'} · DNSSEC ${sec.dnssec ? '✓' : '✗'}`, detail: `Domain mail posture score ${sec.score}/100. SPF: ${sec.spf.raw || 'missing'}${sec.dmarc?.raw ? ' · DMARC: ' + sec.dmarc.raw : ''}` });
  findings.push({ level: 'info', title: `Gravatar: ${grav?.exists ? 'found' : 'not found'}`, detail: grav?.exists ? 'Avatar image exists for the MD5 hash of this address.' : 'No avatar registered for this address hash.' });
  if (dns.mx.length) {
    const mxIps = mxAddr.map((m) => `${m.host} → ${[...m.a, ...m.aaaa].join(', ') || 'no A/AAAA'}`);
    findings.push({ level: 'info', title: `MX: ${mxHosts.join(', ')}`, detail: 'Mail exchangers accepting mail for this domain. Mail-server IPs: ' + mxIps.join(' · ') });
  }

  // accounts + breaches
  if (accounts) {
    const registered = accounts.accounts.filter((a) => a.status === 'registered' && a.key !== 'gravatar');
    const absent = accounts.accounts.filter((a) => a.status === 'not-registered' && a.key !== 'gravatar');
    const unknown = accounts.accounts.filter((a) => (a.status === 'unknown' || a.status === 'error') && a.key !== 'gravatar');
    const shortName = (a) => String(a.service || a.key).split(' (')[0];
    const byCategory = {};
    for (const a of registered) {
      const cat = a.categoryLabel || a.category || 'Other';
      if (!byCategory[cat]) byCategory[cat] = [];
      byCategory[cat].push(shortName(a));
    }
    if (registered.length) findings.push({
      level: 'low', title: `Email is registered on ${registered.length} of ${accounts.stats?.servicesChecked || accounts.accounts.length} checked services: ${registered.slice(0, 12).map(shortName).join(', ')}${registered.length > 12 ? ` … (+${registered.length - 12})` : ''}`,
      detail: Object.entries(byCategory).map(([cat, names]) => `${cat}: ${names.join(', ')}`).join(' · ') + ' · Existence checks only — no login was attempted, no mail was sent.',
    });
    if (absent.length) findings.push({
      level: 'info', title: `No account found on ${absent.length} service(s)`,
      detail: absent.slice(0, 60).map((a) => `${shortName(a)}: ${a.detail}`).join(' · ') + (absent.length > 60 ? ` · … +${absent.length - 60} more` : ''),
    });
    if (unknown.length) findings.push({ level: 'info', title: `Account check inconclusive (${unknown.length})`, detail: unknown.slice(0, 40).map((a) => `${shortName(a)}: ${a.detail}`).join(' · ') + (unknown.length > 40 ? ` · … +${unknown.length - 40} more` : '') });
    if (accounts.breaches.length) {
      const names = accounts.breaches.map((b) => `${b.name}${b.date ? ' (' + b.date + ')' : ''}`);
      findings.push({
        level: accounts.breaches.length >= 3 ? 'high' : 'medium',
        title: `Email appears in ${accounts.breaches.length} breach source(s): ${accounts.breaches.slice(0, 6).map((b) => b.name).join(', ')}${accounts.breaches.length > 6 ? ' …' : ''}`,
        detail: `Sites where this address was exposed in a data breach: ${names.slice(0, 16).join(' · ')}${names.length > 16 ? ` … (+${names.length - 16})` : ''}. Indexes: XposedOrNot${accounts.breachIndexes.leakcheck.ok ? ', LeakCheck' : ''}${accounts.breachIndexes.hibp.configured ? ', HIBP' : ''}. Change reused passwords and enable 2FA on these services.`,
      });
    } else {
      findings.push({ level: 'info', title: 'No breach exposure found in public indexes', detail: `Checked XposedOrNot${accounts.breachIndexes.leakcheck.ok ? ', LeakCheck' : ''}${accounts.breachIndexes.hibp.configured ? ', Have I Been Pwned' : ''}${accounts.breachIndexes.hibp.configured ? '' : ' (set HIBP_API_KEY for the official HIBP API)'}${accounts.infostealer?.ok ? ' and Hudson Rock infostealer logs' : ''}.` });
    }
    if (accounts.infostealer?.records) {
      const hr = accounts.infostealer;
      findings.push({
        level: 'high',
        title: `Email found in infostealer logs (${hr.records} record${hr.records === 1 ? '' : 's'}) — saved logins at risk`,
        detail: `Hudson Rock reports ${hr.totalUserServices} user services and ${hr.totalCorporateServices} corporate services saved on computers infected by info-stealer malware${hr.latest[0]?.date ? ` (latest compromise ${hr.latest[0].date})` : ''}. Sites this email logged into on those machines must be treated as compromised: change every saved password (start with email and banking) and enable 2FA.`,
      });
    } else if (accounts.infostealer?.ok) {
      findings.push({ level: 'info', title: 'Not found in Hudson Rock infostealer index', detail: accounts.infostealer.message || 'No infected computer with saved credentials for this email is known to Hudson Rock.' });
    } else if (accounts.infostealer?.error && accounts.infostealer.error !== 'skipped') {
      findings.push({ level: 'info', title: 'Hudson Rock stealer-log check unavailable', detail: accounts.infostealer.error });
    }
    const failed = Object.entries(accounts.breachIndexes).filter(([, v]) => !v.ok && !(v.configured === false && v.ok)).map(([k, v]) => `${k}: ${v.error || 'failed'}`);
    if (failed.length) findings.push({ level: 'info', title: 'Some breach indexes were unreachable', detail: failed.join(' · ') });
    evidence.push({ tool: 'email', url: `accounts:${addr}`, body: JSON.stringify({ accounts: accounts.accounts, breaches: accounts.breaches, infostealer: accounts.infostealer }), note: 'Account-existence checks, breach-index and infostealer results (raw JSON)' });
  }

  evidence.push({ tool: 'email', url: `dns:${domain}`, body: JSON.stringify({ dns, sec, mxAddresses: mxAddr }), note: 'DNS + SPF/DMARC/DKIM/DNSSEC snapshot + MX host addresses' });

  pivots.push({ label: `Scan username "${local}" across platforms`, cmd: `panoptes user ${local}`, why: 'Email local-parts are frequently reused as public usernames' });
  pivots.push({ label: `Enumerate domain ${domain}`, cmd: `panoptes domain ${domain}`, why: 'Domain infrastructure, certificates and subdomains' });
  pivots.push({ label: `Breach check on Have I Been Pwned`, cmd: `https://haveibeenpwned.com/account/${addr}`, why: 'Open in browser — or set HIBP_API_KEY to query the official API from the CLI' });
  for (const b of accounts?.breaches || []) {
    if (b.domain) pivots.push({ label: `Inspect ${b.domain} for account ${local}`, cmd: `https://${b.domain}`, why: `Email exposed in the ${b.name} breach — review/close the account and change the password` });
    if (pivots.length > 12) break;
  }
  if (grav?.profile?.preferredUsername) pivots.push({ label: `Scan username "${grav.profile.preferredUsername}"`, cmd: `panoptes user ${grav.profile.preferredUsername}`, why: 'Gravatar preferred username' });

  const shownMx = mxHosts.slice(0, 2).join(', ') + (mxHosts.length > 2 ? ` (+${mxHosts.length - 2})` : '');
  const firstMxIp = mxAddr.find((m) => m.a.length || m.aaaa.length);
  const summary = `${addr} · ${provider || domain}${disposable ? ' (disposable)' : ''} · MX ${mxHosts.length ? shownMx : 'none'}${firstMxIp ? ` · mail IP ${(firstMxIp.a[0] || firstMxIp.aaaa[0])}` : ''} · ${accounts ? accountsBrief(accounts) || 'accounts n/a' : 'accounts skipped'} · Gravatar ${grav?.exists ? 'yes' : 'no'} · DMARC ${sec.dmarc?.policy || 'none'}`;
  return {
    module: 'email', selector: addr, queryType: 'email', title: `Email recon · ${addr}`, summary,
    nodes, links, evidence, findings, pivots,
    data: {
      email: addr, local, domain, provider, disposable, dns, security: sec,
      mxHosts: mxAddr,
      accounts: accounts ? { email: accounts.email, checkedAt: accounts.checkedAt, accounts: accounts.accounts, breaches: accounts.breaches, breachIndexes: accounts.breachIndexes, infostealer: accounts.infostealer, stats: accounts.stats, summary: accounts.summary, categories: accounts.categories, catalogSize: accounts.catalogSize } : null,
      gravatar: grav ? { exists: grav.exists, hash: grav.hash, avatarUrl: grav.avatarUrl, profile: grav.profile } : null,
    },
    ms: Date.now() - started,
  };
}
