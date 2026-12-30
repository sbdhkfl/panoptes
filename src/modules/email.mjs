import { dnsRecords, emailSecurity } from '../core/dns.mjs';
import { httpGet, httpJson } from '../core/http.mjs';
import { isEmail, md5, unique } from '../core/util.mjs';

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
  for (const ip of dns.a) nodes.push({ type: 'ip', value: ip, props: { resolvedFrom: domain }, confidence: 0.8 }), links.push({ from: { type: 'domain', value: domain }, to: { type: 'ip', value: ip }, label: 'A record', confidence: 0.8 });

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
  if (dns.mx.length) findings.push({ level: 'info', title: `MX: ${mxHosts.join(', ')}`, detail: 'Mail exchangers accepting mail for this domain.' });

  evidence.push({ tool: 'email', url: `dns:${domain}`, body: JSON.stringify({ dns, sec }), note: 'DNS + SPF/DMARC/DKIM/DNSSEC snapshot' });

  pivots.push({ label: `Scan username "${local}" across platforms`, cmd: `panoptes user ${local}`, why: 'Email local-parts are frequently reused as public usernames' });
  pivots.push({ label: `Enumerate domain ${domain}`, cmd: `panoptes domain ${domain}`, why: 'Domain infrastructure, certificates and subdomains' });
  pivots.push({ label: `Breach check on Have I Been Pwned`, cmd: `https://haveibeenpwned.com/account/${addr}`, why: 'Open in browser — HIBP API requires a key, the website does not' });
  if (grav?.profile?.preferredUsername) pivots.push({ label: `Scan username "${grav.profile.preferredUsername}"`, cmd: `panoptes user ${grav.profile.preferredUsername}`, why: 'Gravatar preferred username' });

  const summary = `${addr} · ${provider || domain}${disposable ? ' (disposable)' : ''} · MX ${mxHosts.length ? mxHosts.join(', ') : 'none'} · Gravatar ${grav?.exists ? 'yes' : 'no'} · DMARC ${sec.dmarc?.policy || 'none'}`;
  return {
    module: 'email', selector: addr, queryType: 'email', title: `Email recon · ${addr}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { email: addr, local, domain, provider, disposable, dns, security: sec, gravatar: grav ? { exists: grav.exists, hash: grav.hash, avatarUrl: grav.avatarUrl, profile: grav.profile } : null },
    ms: Date.now() - started,
  };
}
