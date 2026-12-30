import tls from 'node:tls';
import { httpGet, httpGetBuffer } from './http.mjs';
import { stripHtml, unique, sha256 } from './util.mjs';
import { assessWebVulnerabilities, vulnBrief, vulnSummary, vulnToFindings, parseForms } from './vulns.mjs';

/* ----------------------------- MurmurHash3 (32-bit) for favicon hashes ----------------------------- */

export function murmur3_32(data, seed = 0) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  let h1 = seed >>> 0;
  const nblocks = Math.floor(buf.length / 4);
  for (let i = 0; i < nblocks; i++) {
    let k1 = buf.readUInt32LE(i * 4);
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = (h1 << 13) | (h1 >>> 19); h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }
  const tail = buf.length & 3;
  const base = nblocks * 4;
  let k1 = 0;
  if (tail === 3) k1 ^= buf[base + 2] << 16;
  if (tail >= 2) k1 ^= buf[base + 1] << 8;
  if (tail >= 1) {
    k1 ^= buf[base];
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2); h1 ^= k1;
  }
  h1 ^= buf.length;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b) >>> 0;
  h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35) >>> 0;
  h1 ^= h1 >>> 16;
  return h1 | 0;
}

/** Shodan-compatible favicon hash: mmh3(base64 with newlines every 76 chars + trailing newline). */
export function faviconHash(buf) {
  const b64 = Buffer.from(buf).toString('base64');
  let wrapped = '';
  for (let i = 0; i < b64.length; i += 76) wrapped += b64.slice(i, i + 76) + '\n';
  return murmur3_32(wrapped, 0);
}

/* ----------------------------- technology signatures ----------------------------- */

const TECH = [
  ['Cloudflare', (h, b) => !!h['cf-ray'] || /cloudflare/i.test(h.server || '')],
  ['Vercel', (h) => !!h['x-vercel-id'] || /vercel/i.test(h.server || '')],
  ['Netlify', (h) => !!h['x-nf-request-id'] || /netlify/i.test(h.server || '')],
  ['GitHub Pages', (h) => /^github\.com$/i.test(h.server || '') || !!h['x-github-request-id']],
  ['Fastly', (h) => !!h['x-fastly-request-id'] || /fastly/i.test(h.via || '')],
  ['AWS CloudFront', (h) => !!h['x-amz-cf-id'] || /cloudfront/i.test(h.via || '')],
  ['Amazon S3', (h) => /amazons3/i.test(h.server || '') || !!h['x-amz-request-id']],
  ['Azure', (h) => /azure/i.test(h.server || '') || !!h['x-azure-ref']],
  ['Google Cloud', (h) => /gws|google frontend/i.test(h.server || '') || !!h['x-goog-generation']],
  ['Nginx', (h) => /nginx/i.test(h.server || '')],
  ['Apache', (h) => /apache/i.test(h.server || '')],
  ['IIS', (h) => /microsoft-iis/i.test(h.server || '')],
  ['LiteSpeed', (h) => /litespeed/i.test(h.server || '')],
  ['Caddy', (h) => /caddy/i.test(h.server || '')],
  ['OpenResty', (h) => /openresty/i.test(h.server || '')],
  ['PHP', (h) => /php/i.test(h['x-powered-by'] || '') || /PHPSESSID=/.test(h['set-cookie'] || '')],
  ['ASP.NET', (h) => /asp\.net/i.test(h['x-powered-by'] || '') || !!h['x-aspnet-version'] || /ASP\.NET_SessionId=/.test(h['set-cookie'] || '')],
  ['Express', (h) => /express/i.test(h['x-powered-by'] || '')],
  ['Next.js', (h, b) => b.includes('__NEXT_DATA__') || !!h['x-nextjs-cache'] || /\/_next\/static\//.test(b)],
  ['Nuxt', (h, b) => b.includes('__NUXT__') || /\/_nuxt\//.test(b)],
  ['React', (h, b) => /data-reactroot|react\.production|react\.development|__REACT_DEVTOOLS/.test(b)],
  ['Vue.js', (h, b) => /data-v-[0-9a-f]{6,}|vue(\.runtime)?(\.global)?(\.prod)?\.js|__VUE__/.test(b)],
  ['Angular', (h, b) => /ng-version=|ng-app=/.test(b)],
  ['Svelte', (h, b) => /data-sveltekit|svelte-[0-9a-z]{5,}/.test(b)],
  ['Vite', (h, b) => /\/@vite\/client|vite\/client/.test(b)],
  ['WordPress', (h, b) => /wp-content\/|wp-json|\/wp-includes\//.test(b) || /wordpress/i.test(b)],
  ['Drupal', (h, b) => /sites\/default\/files|Drupal\.settings|drupal/i.test(b)],
  ['Joomla', (h, b) => /\/media\/jui\/|joomla/i.test(b)],
  ['Ghost', (h, b) => /content="Ghost|ghost-url/.test(b)],
  ['Hugo', (h, b) => /<meta[^>]+generator[^>]+Hugo/i.test(b)],
  ['Gatsby', (h, b) => /___gatsby|gatsby-image|gatsby-plugin/.test(b)],
  ['Webflow', (h, b) => /data-wf-page|webflow(\.js|\.css)/i.test(b)],
  ['Wix', (h, b) => /wix\.com|wixstatic\.com|X-Wix/i.test(b) || !!h['x-wix-request-id']],
  ['Squarespace', (h, b) => /static1\.squarespace\.com|squarespace\.com/i.test(b)],
  ['Shopify', (h, b) => /cdn\.shopify\.com|Shopify\.theme|shopify/i.test(b)],
  ['Magento', (h, b) => /Mage\.Cookies|\/static\/version\d+\//.test(b)],
  ['Laravel', (h) => /laravel_session/i.test(h['set-cookie'] || '')],
  ['Django', (h, b) => /csrfmiddlewaretoken/i.test(b) && /django/i.test(b)],
  ['Ruby on Rails', (h, b) => /csrf-param|_rails_session|rails-ujs/.test(b) || /_session_id=/.test(h['set-cookie'] || '')],
  ['Bootstrap', (h, b) => /bootstrap(?:@[\d.]+)?(?:[/.-](?:dist|bundle|min))?[^\s"'<>]{0,60}\.(?:css|js)|bootstrap@[\d.]+/i.test(b)],
  ['Tailwind CSS', (h, b) => /tailwind(\.min)?\.css|tailwindcss/i.test(b)],
  ['jQuery', (h, b) => /jquery[.-]?[0-9.]*(\.min)?\.js|jquery\.min\.js/i.test(b)],
  ['Alpine.js', (h, b) => /alpinejs|x-data=/i.test(b)],
  ['htmx', (h, b) => /htmx(\.min)?\.js|hx-get=|hx-post=/.test(b)],
  ['Google Analytics (GA4)', (h, b) => /gtag\/js\?id=G-|googletagmanager\.com\/gtag/.test(b)],
  ['Google Tag Manager', (h, b) => /googletagmanager\.com\/gtm\.js|GTM-[A-Z0-9]{4,}/.test(b)],
  ['Universal Analytics', (h, b) => /UA-\d{4,}-\d+/.test(b)],
  ['Facebook Pixel', (h, b) => /connect\.facebook\.net\/.*fbevents\.js|fbq\(/.test(b)],
  ['Hotjar', (h, b) => /static\.hotjar\.com|hjid:/.test(b)],
  ['Matomo', (h, b) => /matomo\.js|_paq\.push/.test(b)],
  ['Plausible', (h, b) => /plausible\.io\/js/.test(b)],
  ['Sentry', (h, b) => /browser\.sentry-cdn\.com|Sentry\.init/.test(b)],
  ['Stripe', (h, b) => /js\.stripe\.com/.test(b)],
  ['reCAPTCHA', (h, b) => /google\.com\/recaptcha|grecaptcha/.test(b)],
  ['hCaptcha', (h, b) => /hcaptcha\.com/.test(b)],
  ['Cloudflare Turnstile', (h, b) => /challenges\.cloudflare\.com\/turnstile/.test(b)],
  ['Intercom', (h, b) => /widget\.intercom\.io|intercomSettings/.test(b)],
  ['Crisp', (h, b) => /client\.crisp\.chat/.test(b)],
  ['Tawk.to', (h, b) => /embed\.tawk\.to/.test(b)],
  ['Disqus', (h, b) => /disqus\.com\/embed/.test(b)],
  ['PayPal', (h, b) => /paypal\.com\/sdk|paypalobjects\.com/.test(b)],
  ['Google Fonts', (h, b) => /fonts\.googleapis\.com|fonts\.gstatic\.com/.test(b)],
  ['Font Awesome', (h, b) => /font-awesome|fontawesome/.test(b)],
  ['Slick carousel', (h, b) => /slick(\.min)?\.js|slick-carousel/.test(b)],
  ['Swiper', (h, b) => /swiper(\.min)?\.(js|css)/.test(b)],
  ['Google AdSense', (h, b) => /pagead2\.googlesyndication\.com/.test(b)],
  ['Mailchimp', (h, b) => /chimpstatic\.com|list-manage\.com/.test(b)],
];

export function detectTech(headers, html, url = '') {
  const h = headers || {}, b = String(html || '').slice(0, 800000);
  const out = [];
  for (const [name, fn] of TECH) {
    try { if (fn(h, b, url)) out.push(name); } catch { /* ignore */ }
  }
  // powered-by / generator hints
  const gen = (/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(b) || [])[1];
  if (gen) out.push(`generator: ${stripHtml(gen).slice(0, 60)}`);
  return unique(out);
}

/* ----------------------------- TLS certificate ----------------------------- */

export function tlsCert(host, { port = 443, timeout = 9000 } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (val) => { if (!done) { done = true; resolve(val); } };
    let socket;
    try {
      socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
        try {
          const c = socket.getPeerCertificate(true);
          const subject = c.subject || {}, issuer = c.issuer || {};
          const san = String(c.subjectaltname || '').split(',').map((s) => s.trim()).filter((s) => s.startsWith('DNS:') || s.startsWith('IP Address:')).map((s) => s.replace(/^DNS:|^IP Address:/, ''));
          const validFrom = c.valid_from ? new Date(c.valid_from) : null;
          const validTo = c.valid_to ? new Date(c.valid_to) : null;
          finish({
            ok: true, host, port, protocol: socket.getProtocol(), cipher: socket.getCipher()?.name || null,
            subject: { CN: subject.CN || null, O: subject.O || null, C: subject.C || null },
            issuer: { CN: issuer.CN || null, O: issuer.O || null, C: issuer.C || null },
            validFrom: validFrom ? validFrom.toISOString() : null, validTo: validTo ? validTo.toISOString() : null,
            daysLeft: validTo ? Math.round((validTo.getTime() - Date.now()) / 86400000) : null,
            san, serial: c.serialNumber || null, fingerprint256: c.fingerprint256 || null,
            selfSigned: !!issuer.CN && issuer.CN === subject.CN,
            altNamesCount: san.length,
          });
        } catch (e) { finish({ ok: false, error: e.message }); }
        socket.end();
      });
      socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
      socket.on('timeout', () => { socket.destroy(); finish({ ok: false, error: 'timeout' }); });
    } catch (e) { finish({ ok: false, error: e.message }); }
  });
}

/* ----------------------------- security headers ----------------------------- */

export function analyzeHeaders(headers) {
  const h = headers || {};
  const checks = [];
  const add = (name, present, detail, weight = 10, advice = '') => checks.push({ name, present: !!present, detail: detail || '', weight, advice });
  const hsts = h['strict-transport-security'];
  add('Strict-Transport-Security', hsts, hsts ? hsts : 'missing', 15, 'Add HSTS with max-age ≥ 15552000');
  if (hsts) {
    const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] || 0);
    if (age < 15552000) { checks[checks.length - 1].detail += ` (max-age ${age} is short)`; }
  }
  const csp = h['content-security-policy'];
  add('Content-Security-Policy', csp, csp ? 'present' : 'missing', 20, 'Restrict script-src / object-src');
  add('X-Frame-Options / frame-ancestors', h['x-frame-options'] || /frame-ancestors/i.test(csp || ''), h['x-frame-options'] || (/frame-ancestors/i.test(csp || '') ? 'via CSP' : 'missing'), 10, 'Clickjacking protection');
  add('X-Content-Type-Options', /nosniff/i.test(h['x-content-type-options'] || ''), h['x-content-type-options'] || 'missing', 10, 'Set to nosniff');
  add('Referrer-Policy', h['referrer-policy'], h['referrer-policy'] || 'missing', 10, 'e.g. strict-origin-when-cross-origin');
  add('Permissions-Policy', h['permissions-policy'], h['permissions-policy'] ? 'present' : 'missing', 5, 'Restrict camera/microphone/geolocation');
  add('Cross-Origin-Opener-Policy', h['cross-origin-opener-policy'], h['cross-origin-opener-policy'] || 'missing', 5, 'same-origin');
  const cookies = h['set-cookie'];
  if (cookies) {
    const list = String(cookies).split(/,(?=\s*[A-Za-z0-9_\-]+=)/);
    const insecure = list.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c));
    add('Cookie flags (Secure + HttpOnly)', insecure.length === 0, `${list.length} cookie header(s), ${insecure.length} without Secure or HttpOnly`, 10, 'Set Secure; HttpOnly; SameSite=Lax on session cookies');
  }
  const total = checks.reduce((a, c) => a + c.weight, 0);
  const got = checks.reduce((a, c) => a + (c.present ? c.weight : 0), 0);
  const score = total ? Math.round((got / total) * 100) : 0;
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'E';
  return { score, grade, checks, missing: checks.filter((c) => !c.present).map((c) => c.name) };
}

/* ----------------------------- entity extraction from HTML ----------------------------- */

// final label must be alphabetic (≥2 chars) so package specs like "lenis@1.1.14" are not scraped as emails
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,24}/g;
const BAD_EMAIL = /\.(png|jpe?g|gif|webp|svg|css|js|woff2?|ttf|ico)$|^(example|test|user|name|email|your|you|someone|info)@(example\.(com|org|net)|domain\.com|email\.com|test\.com)$|@(sentry\.io|wixpress\.com|example\.com|sentry-next\.wixpress\.com|2x\.png|3x\.png)$/i;

export function extractEntities(html, baseUrl = '') {
  const b = String(html || '');
  let host = ''; try { host = new URL(baseUrl).hostname.toLowerCase().replace(/^www\./, ''); } catch { /* ignore */ }
  const emails = unique((b.match(EMAIL_RE) || []).map((e) => e.toLowerCase()).filter((e) => !BAD_EMAIL.test(e) && e.length < 80));
  // social profiles
  const socials = [];
  const addS = (platform, handle, url, extra = {}) => { if (handle && !socials.some((s) => s.platform === platform && s.handle.toLowerCase() === handle.toLowerCase())) socials.push({ platform, handle, url, ...extra }); };
  const SOCIAL_PATTERNS = [
    ['GitHub', /https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/g],
    ['Twitter/X', /https?:\/\/(?:www\.)?(?:twitter|x)\.com\/([A-Za-z0-9_]{1,15})(?![A-Za-z0-9_/])/g],
    ['Instagram', /https?:\/\/(?:www\.)?instagram\.com\/([A-Za-z0-9_.]{1,30})/g],
    ['LinkedIn (person)', /https?:\/\/(?:[a-z]{2,3}\.)?linkedin\.com\/in\/([A-Za-z0-9_-]{2,60})/g],
    ['LinkedIn (company)', /https?:\/\/(?:[a-z]{2,3}\.)?linkedin\.com\/company\/([A-Za-z0-9_-]{2,80})/g],
    ['YouTube', /https?:\/\/(?:www\.)?youtube\.com\/(@[A-Za-z0-9_.-]{3,40}|\/channel\/(UC[\w-]{20,})|\/c\/([A-Za-z0-9_-]{2,60}))/g],
    ['Telegram', /https?:\/\/t\.me\/([A-Za-z0-9_]{4,40})/g],
    ['Facebook', /https?:\/\/(?:www\.)?facebook\.com\/([A-Za-z0-9.]{3,60})/g],
    ['TikTok', /https?:\/\/(?:www\.)?tiktok\.com\/@([A-Za-z0-9_.]{2,40})/g],
    ['Reddit', /https?:\/\/(?:www\.)?reddit\.com\/(?:user|u)\/([A-Za-z0-9_-]{3,30})/g],
    ['Pinterest', /https?:\/\/(?:www\.)?pinterest\.(?:com|[a-z]{2})\/([A-Za-z0-9_]{2,40})/g],
    ['Medium', /https?:\/\/(?:medium\.com\/@|([A-Za-z0-9_.-]+)\.medium\.com)/g],
    ['Keybase', /https?:\/\/keybase\.io\/([A-Za-z0-9_]{2,40})/g],
    ['GitLab', /https?:\/\/gitlab\.com\/([A-Za-z0-9_.-]{2,60})/g],
    ['Mastodon', /https?:\/\/[A-Za-z0-9.-]+\/@([A-Za-z0-9_]{2,40})/g],
    ['Discord', /https?:\/\/(?:discord\.gg|discord\.com\/invite)\/([A-Za-z0-9-]{2,40})/g],
  ];
  const RESERVED = new Set(['login', 'signup', 'features', 'explore', 'about', 'pricing', 'contact', 'privacy', 'terms', 'home', 'index', 'share', 'intent', 'search', 'settings', 'help', 'status', 'blog', 'jobs', 'legal', 'security', 'enterprise', 'marketplace', 'sponsors', 'topics', 'trending', 'collections', 'events', 'notifications', 'messages', 'account', 'accounts', 'download', 'downloads', 'apps', 'developers', 'pricing', 'watch', 'feed', 'hashtag', 'channel', 'user', 'users', 'company', 'in', 'pages', 'groups', 'people', 'sharer', 'sharer.php', 'dialog', 'plugins', 'tr', 'fluidicon', 'orgs', 'site', 'sitemap', 'robots']);
  for (const [platform, re] of SOCIAL_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(b))) {
      let handle = m[2] || m[1];
      if (!handle) continue;
      handle = handle.replace(/\/+$/, '').replace(/^@/, '');
      if (!handle || RESERVED.has(handle.toLowerCase()) || handle.length < 2) continue;
      // skip asset URLs like github.com/fluidicon.png or /logo.svg
      if (/^\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|json|xml|txt|woff2?)$/i.test(b.slice(re.lastIndex, re.lastIndex + 8).split(/[?#/]/)[0])) continue;
      if (platform === 'Medium' && m[2] === undefined && !/@/.test(m[0])) continue;
      addS(platform, handle, (m[0] || '').replace(/[),.;]+$/, ''));
    }
  }
  // crypto addresses
  const cryptos = [];
  const addC = (chain, address) => { if (!cryptos.some((c) => c.address === address)) cryptos.push({ chain, address }); };
  for (const m of b.matchAll(/\bbc1[02-9ac-hj-np-z]{11,71}\b/g)) addC('BTC (bech32)', m[0]);
  for (const m of b.matchAll(/\b(?:bc1p)[02-9ac-hj-np-z]{58}\b/g)) addC('BTC (taproot)', m[0]);
  for (const m of b.matchAll(/\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g)) addC('Monero', m[0]);
  for (const m of b.matchAll(/\b0x[a-fA-F0-9]{40}\b/g)) addC('EVM (ETH/BSC…)', m[0]);
  // legacy BTC (validate base58 length & avoid words)
  for (const m of b.matchAll(/(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])/g)) {
    const a = m[0];
    if (/^1[1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a) || /^3[1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a)) addC('BTC (legacy)', a);
  }
  // trackers / analytics IDs
  const trackers = [];
  const addT = (kind, id) => { if (!trackers.some((t) => t.kind === kind && t.id === id)) trackers.push({ kind, id }); };
  for (const m of b.matchAll(/\bG-[A-Z0-9]{6,12}\b/g)) addT('Google Analytics 4', m[0]);
  for (const m of b.matchAll(/\bUA-\d{4,10}-\d{1,4}\b/g)) addT('Universal Analytics', m[0]);
  for (const m of b.matchAll(/\bGTM-[A-Z0-9]{4,10}\b/g)) addT('Google Tag Manager', m[0]);
  for (const m of b.matchAll(/\bAW-\d{6,12}\b/g)) addT('Google Ads', m[0]);
  for (const m of b.matchAll(/fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]/g)) addT('Meta Pixel', m[1]);
  for (const m of b.matchAll(/hjid['"]?\s*[:=]\s*['"]?(\d{4,12})/g)) addT('Hotjar', m[1]);
  for (const m of b.matchAll(/['"]pub-(\d{16})['"]/g)) addT('Google AdSense', 'pub-' + m[1]);
  for (const m of b.matchAll(/dataLayer\s*=\s*\[\s*\{\s*['"]GTM-([A-Z0-9]+)/g)) addT('Google Tag Manager', 'GTM-' + m[1]);
  // external domains
  const outbound = new Set();
  for (const m of b.matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?/gi)) {
    const d = m[1].toLowerCase().replace(/^www\./, '');
    if (d !== host && !d.endsWith('.' + host)) outbound.add(d);
  }
  const internal = new Set();
  for (const m of b.matchAll(new RegExp(`https?://([a-z0-9.-]+\\.)?${host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'gi'))) internal.add(m[0]);
  // phones
  const phones = unique([...b.matchAll(/href=["']tel:([+\d][\d\s().-]{6,})["']/gi)].map((m) => m[1].trim()));
  return { emails, socials, cryptos, trackers, outboundDomains: [...outbound].slice(0, 80), phones };
}

/* ----------------------------- robots / sitemap / wayback ----------------------------- */

export function parseRobots(text, base = '') {
  const lines = String(text || '').split(/\r?\n/);
  const out = { exists: false, sitemaps: [], disallow: [], allow: [], agents: [], raw: String(text || '').slice(0, 4000) };
  let current = null;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase(), val = m[2].trim();
    if (key === 'user-agent') { current = val; out.agents.push(val); out.exists = true; }
    else if (key === 'sitemap') out.sitemaps.push(val);
    else if (key === 'disallow' && val) out.disallow.push({ rule: val, agent: current || '*' });
    else if (key === 'allow' && val) out.allow.push({ rule: val, agent: current || '*' });
    else if (key === 'crawl-delay') out.crawlDelay = Number(val) || null;
  }
  out.disallow = out.disallow.slice(0, 100);
  const interesting = out.disallow.filter((d) => /admin|login|internal|private|secret|backup|staging|test|dev|config|\.git|api\/|graphql|debug|db|database|phpmyadmin|wp-admin|dashboard|portal|upload/i.test(d.rule)).map((d) => d.rule);
  out.interesting = unique(interesting).slice(0, 20);
  out.sensitiveExposed = out.interesting.filter((r) => /backup|secret|private|internal|staging|\.git|db|database|config|phpmyadmin/i.test(r));
  return out;
}

export function parseSitemap(text) {
  const locs = unique([...String(text || '').matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gi)].map((m) => m[1].trim()));
  const isIndex = /<sitemapindex/i.test(text || '');
  return { isIndex, count: locs.length, urls: locs };
}

/* ----------------------------- full web probe ----------------------------- */

export function validateUrl(u) {
  let s = String(u || '').trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try { const url = new URL(s); if (!url.hostname) return null; return url; } catch { return null; }
}

export async function probeWeb(rawUrl, { timeout = 15000, wayback: useWayback = true } = {}) {
  const urlObj = validateUrl(rawUrl);
  if (!urlObj) return { ok: false, error: 'invalid URL' };
  const url = urlObj.href;
  const pageRes = await httpGet(url, { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', timeout, retries: 1 });
  if (pageRes.error && !pageRes.status) return { ok: false, url, error: pageRes.error };
  const finalUrl = pageRes.url || url;
  let finalObj; try { finalObj = new URL(finalUrl); } catch { finalObj = urlObj; }
  const html = pageRes.body || '';
  const headers = pageRes.headers || {};
  const title = stripHtml((/<title[^>]*>([\s\S]*?)<\/title>/i.exec(html) || [])[1] || '').slice(0, 200) || null;
  const metaDesc = (/<meta[^>]+(?:name|property)=["'](?:description|og:description|twitter:description)["'][^>]*content=["']([^"']{1,400})["']/i.exec(html) || /<meta[^>]+content=["']([^"']{1,400})["'][^>]+(?:name|property)=["'](?:description|og:description|twitter:description)["']/i.exec(html) || [])[1] || null;
  const generator = (/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const lang = (/<html[^>]+lang=["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const canonical = (/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const ogImage = (/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const tech = detectTech(headers, html, finalUrl);
  const security = analyzeHeaders(headers);
  const entities = extractEntities(html, finalUrl);
  const origin = finalObj.origin;
  const host = finalObj.hostname;
  const forms = parseForms(html);

  // favicon
  let iconHref = (/<link[^>]+rel=["'][^"']*(?:shortcut icon|icon)[^"']*["'][^>]+href=["']([^"']+)["']/i.exec(html) || /<link[^>]+href=["']([^"']+)["'][^>]+rel=["'][^"']*(?:shortcut icon|icon)[^"']*["']/i.exec(html) || [])[1];
  let favUrl = null;
  try { favUrl = iconHref ? new URL(iconHref, finalUrl).href : new URL('/favicon.ico', origin).href; } catch { favUrl = origin + '/favicon.ico'; }
  const fav = await httpGetBuffer(favUrl, { timeout: 9000 });
  const favicon = fav.ok && fav.buffer.length ? { url: fav.url, bytes: fav.bytes, sha256: fav.sha256, hash: faviconHash(fav.buffer), contentType: fav.headers['content-type'] || null } : { url: favUrl, error: fav.error || `HTTP ${fav.status}` };

  // robots + sitemap + wayback + TLS in parallel
  const [robotsRes, smRes, wbRes, tlsRes] = await Promise.all([
    httpGet(origin + '/robots.txt', { timeout: 9000, retries: 0, accept: 'text/plain,*/*' }),
    httpGet(origin + '/sitemap.xml', { timeout: 9000, retries: 0, accept: 'application/xml,text/xml,*/*' }),
    useWayback ? httpGet(`https://archive.org/wayback/available?url=${encodeURIComponent(finalObj.hostname + finalObj.pathname)}`, { timeout: 12000, retries: 0, accept: 'application/json' }) : Promise.resolve({ ok: false, skipped: true }),
    finalObj.protocol === 'https:' ? tlsCert(host, { port: Number(finalObj.port) || 443, timeout: 9000 }) : Promise.resolve(null),
  ]);
  const robots = robotsRes.ok ? parseRobots(robotsRes.body, origin) : { exists: false, sitemaps: [], disallow: [], allow: [], agents: [], interesting: [], sensitiveExposed: [] };
  let sitemap = null;
  if (smRes.ok && /<urlset|<sitemapindex/i.test(smRes.body)) {
    sitemap = parseSitemap(smRes.body);
    if (sitemap.isIndex && sitemap.urls.length) {
      const child = await httpGet(sitemap.urls[0], { timeout: 10000, retries: 0 });
      if (child.ok) {
        const cs = parseSitemap(child.body);
        sitemap.childCount = cs.count; sitemap.sample = cs.urls.slice(0, 20); sitemap.childUrl = sitemap.urls[0];
      }
      sitemap.childSitemaps = sitemap.urls.length;
    } else {
      sitemap.sample = sitemap.urls.slice(0, 20);
    }
    delete sitemap.urls;
  }
  let wayback = null;
  if (wbRes.ok) { try { const j = JSON.parse(wbRes.body); const snap = j?.archived_snapshots?.closest; wayback = snap ? { available: true, url: snap.url, timestamp: snap.timestamp, status: snap.status } : { available: false }; } catch { /* ignore */ } }
  const serverIp = pageRes.headers?.['x-server-ip'] || null;

  // passive vulnerability assessment (no extra requests — interprets what was already collected)
  const vulns = assessWebVulnerabilities({ url, finalUrl, headers, html, tech, tls: tlsRes, robots, sitemap, security, forms, server: headers.server || null });

  return {
    ok: true, url, finalUrl, host, origin, status: pageRes.status, statusText: pageRes.statusText, bytes: pageRes.bytes, ms: pageRes.ms,
    sha256: pageRes.sha256, title, description: metaDesc ? stripHtml(metaDesc).slice(0, 400) : null, generator, lang, canonical, ogImage,
    server: headers.server || null, poweredBy: headers['x-powered-by'] || null, contentType: headers['content-type'] || null,
    headers: headers, tech, security, favicon, entities, robots, sitemap, wayback, tls: tlsRes, serverIp, forms,
    vulns, vulnSummary: vulnSummary(vulns), vulnBrief: vulnBrief(vulns),
    cookies: (headers['set-cookie'] || '').split(/,(?=\s*[A-Za-z0-9_\-]+=)/).map((c) => c.split('=')[0].trim()).filter(Boolean),
    hsts: headers['strict-transport-security'] || null,
  };
}
