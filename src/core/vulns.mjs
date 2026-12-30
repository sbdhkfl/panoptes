import { stripHtml, unique, sha256 } from './util.mjs';

/**
 * Passive, evidence-backed vulnerability assessment.
 *
 * Nothing in this file attacks a target: it only interprets data the other modules
 * already collected (HTML, headers, cookies, TLS, DNS, tech stack, forms, ports)
 * against public CWE / OWASP / CVE knowledge. Every finding carries:
 *   { id, title, severity, score, cwe, owasp, cve, confidence, evidence, impact, remediation, verify }
 */

export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function sevRank(s) { return SEVERITY_RANK[String(s || '').toLowerCase()] ?? 0; }

/* ----------------------------- version comparison ----------------------------- */

export function parseVersion(s) {
  const m = /(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/.exec(String(s || ''));
  if (!m) return null;
  return [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0), Number(m[4] || 0)];
}

/** -1 / 0 / 1 comparison of the numeric version found in two strings. */
export function compareVersions(a, b) {
  const pa = parseVersion(a), pb = parseVersion(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 4; i++) { if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1; }
  return 0;
}

export function versionLt(a, b) { return compareVersions(a, b) < 0; }

/** First version number embedded in a banner, e.g. "nginx/1.25.3" -> "1.25.3". */
export function extractVersion(text) {
  const m = /(\d+\.\d+(?:\.\d+)?)/.exec(String(text || ''));
  return m ? m[1] : null;
}

/* ----------------------------- vulnerability knowledge base ----------------------------- */

/**
 * Known CVEs matched against *detected versions* of server/framework components.
 * - `tech` matches the component name (from Server / X-Powered-By / meta generator / script URLs)
 * - `match(v)` receives the detected version (may be null); `requireVersion` skips when unknown
 * - product-level rules (Jenkins, Confluence…) fire on detection alone, with lower confidence
 */
export const CVE_RULES = [
  // --- web servers (version-bound)
  { id: 'CVE-2021-41773', component: 'Apache HTTP Server 2.4.49 path traversal / RCE', tech: /^apache$/i, requireVersion: true, cwe: 'CWE-22', cvss: 9.8, severity: 'critical', match: (v) => compareVersions(v, '2.4.49') === 0, summary: 'Path traversal and remote code execution in Apache 2.4.49 via crafted URI.', remediation: 'Upgrade Apache HTTP Server to >= 2.4.50 (2.4.60+ preferred).', verify: 'Server banner reports Apache/2.4.49.' },
  { id: 'CVE-2021-42013', component: 'Apache HTTP Server 2.4.50 path traversal / RCE', tech: /^apache$/i, requireVersion: true, cwe: 'CWE-22', cvss: 9.8, severity: 'critical', match: (v) => compareVersions(v, '2.4.50') === 0, summary: 'Incomplete fix for CVE-2021-41773 — path traversal/RCE still possible.', remediation: 'Upgrade Apache HTTP Server to >= 2.4.51 (2.4.60+ preferred).', verify: 'Server banner reports Apache/2.4.50.' },
  { id: 'CVE-2022-22720', component: 'Apache 2.4.52 and earlier HTTP request smuggling', tech: /^apache$/i, requireVersion: true, cwe: 'CWE-444', cvss: 9.8, severity: 'critical', match: (v) => versionLt(v, '2.4.53'), summary: 'HTTP request smuggling in Apache HTTP Server 2.4.52 and earlier.', remediation: 'Upgrade Apache HTTP Server to >= 2.4.53.', verify: 'Server banner reports Apache 2.4.52 or older.' },
  { id: 'CVE-2021-23017', component: 'nginx 1.20.0 DNS resolver off-by-one', tech: /^nginx$/i, requireVersion: true, cwe: 'CWE-193', cvss: 7.7, severity: 'high', match: (v) => compareVersions(v, '1.20.0') === 0, summary: 'Off-by-one in nginx DNS resolver can lead to worker crash or memory disclosure.', remediation: 'Upgrade nginx to >= 1.20.1 / 1.21.0.', verify: 'Server banner reports nginx/1.20.0.' },
  { id: 'CVE-2022-2588', component: 'nginx 1.23.1/1.23.2 DNS resolver use-after-free', tech: /^nginx$/i, requireVersion: true, cwe: 'CWE-416', cvss: 7.8, severity: 'high', match: (v) => compareVersions(v, '1.23.1') >= 0 && versionLt(v, '1.23.3'), summary: 'Use-after-free in nginx resolver can allow local privilege escalation or worker crash.', remediation: 'Upgrade nginx to >= 1.23.3.', verify: 'Server banner reports nginx 1.23.1 or 1.23.2.' },
  { id: 'CVE-2021-44228', component: 'Log4Shell (Apache Log4j 2)', tech: /log4j/i, cwe: 'CWE-502', cvss: 10.0, severity: 'critical', match: (v) => !v || versionLt(v, '2.15.0'), summary: 'JNDI lookup in Log4j 2 message lookups allows unauthenticated remote code execution.', remediation: 'Upgrade Log4j 2 to >= 2.17.1 (or >= 2.15.0 minimum) and remove JNDI lookups.', verify: 'grep for log4j-core versions in the dependency tree; check /actuator, /solr, /druid endpoints.' },
  { id: 'CVE-2014-0160', component: 'Heartbleed (OpenSSL 1.0.1)', tech: /openssl/i, requireVersion: true, cwe: 'CWE-125', cvss: 7.5, severity: 'high', match: (v) => versionLt(v, '1.0.1g') && compareVersions(v, '1.0.1') >= 0, summary: 'TLS heartbeat extension leaks up to 64 KB of process memory per request.', remediation: 'Upgrade OpenSSL to >= 1.0.1g and rotate all keys/certificates.', verify: 'TLS server hello rarely exposes the OpenSSL version — confirm at the host level.' },
  // --- high-profile internet-facing appliances / portals (product detection)
  { id: 'CVE-2024-23897', component: 'Jenkins CLI arbitrary file read → RCE', tech: /jenkins/i, cwe: 'CWE-22', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Jenkins CLI allows unauthenticated arbitrary file read leading to RCE.', remediation: 'Upgrade Jenkins to >= 2.442 / LTS 2.426.3 and disable CLI if unused.', verify: 'Jenkins instance exposed without authentication.' },
  { id: 'CVE-2023-34362', component: 'MOVEit Transfer SQL injection → RCE', tech: /moveit/i, cwe: 'CWE-89', cvss: 9.8, severity: 'critical', match: () => true, summary: 'SQL injection in MOVEit Transfer leads to remote code execution (Cl0p ransomware campaign).', remediation: 'Patch MOVEit Transfer to vendor fixed release and audit webshells.', verify: 'MOVEit Transfer web portal exposed.' },
  { id: 'CVE-2023-22515', component: 'Atlassian Confluence privilege escalation', tech: /confluence/i, cwe: 'CWE-284', cvss: 10.0, severity: 'critical', match: () => true, summary: 'Broken access control in Confluence Data Center/Server allows admin account creation.', remediation: 'Upgrade Confluence to >= 8.3.3 / 8.4.3 / 8.5.2 and restrict external access.', verify: 'Confluence login page reachable from the internet.' },
  { id: 'CVE-2023-4966', component: 'Citrix NetScaler session token leak (Citrix Bleed)', tech: /citrix|netscaler/i, cwe: 'CWE-119', cvss: 9.4, severity: 'critical', match: () => true, summary: 'Sensitive information disclosure in NetScaler ADC/Gateway leaks session tokens.', remediation: 'Upgrade NetScaler firmware and terminate all active sessions.', verify: 'NetScaler login portal reachable.' },
  { id: 'CVE-2021-3129', component: 'Laravel Ignition debug-mode RCE', tech: /laravel|ignition/i, cwe: 'CWE-94', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Ignition (Laravel < 8.4.2) in debug mode allows unauthenticated RCE.', remediation: 'Upgrade facade/ignition to >= 2.5.2 and disable APP_DEBUG in production.', verify: 'Laravel debug page / Ignition endpoint exposed.' },
  { id: 'CVE-2022-22965', component: 'Spring4Shell (Spring Framework data binding RCE)', tech: /spring/i, cwe: 'CWE-94', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Data binding RCE in Spring Framework on JDK 9+ with WAR deployment on Tomcat.', remediation: 'Upgrade Spring Framework to >= 5.3.18 / 5.2.20.', verify: 'Spring Boot/Tomcat stack exposed.' },
  { id: 'CVE-2022-22963', component: 'Spring Cloud Function SpEL RCE', tech: /spring/i, cwe: 'CWE-94', cvss: 9.8, severity: 'critical', match: () => true, summary: 'SpEL injection in Spring Cloud Function routes leads to RCE.', remediation: 'Upgrade Spring Cloud Function to >= 3.1.7 / 3.2.3.', verify: 'Spring Cloud Function endpoints exposed.' },
  { id: 'CVE-2024-27348', component: 'Apache HugeGraph RCE', tech: /hugegraph/i, cwe: 'CWE-94', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Remote command execution in Apache HugeGraph Server via Gremlin.', remediation: 'Upgrade to >= 1.3.0 and enable authentication.', verify: 'HugeGraph REST endpoint exposed.' },
  { id: 'CVE-2024-3400', component: 'Palo Alto PAN-OS GlobalProtect command injection', tech: /globalprotect|pan-os/i, cwe: 'CWE-78', cvss: 10.0, severity: 'critical', match: () => true, summary: 'Unauthenticated command injection in GlobalProtect gateway.', remediation: 'Apply PAN-OS hotfix and enable threat prevention signatures.', verify: 'GlobalProtect portal exposed.' },
  { id: 'CVE-2023-27350', component: 'PaperCut NG/MF authentication bypass', tech: /papercut/i, cwe: 'CWE-284', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Authentication bypass in PaperCut leads to RCE.', remediation: 'Upgrade PaperCut to >= 22.1.3 / 20.1.7 and restrict admin interface.', verify: 'PaperCut login page exposed.' },
  { id: 'CVE-2022-40684', component: 'Fortinet FortiOS/FortiProxy auth bypass', tech: /fortios|fortiproxy|fortigate/i, cwe: 'CWE-288', cvss: 9.8, severity: 'critical', match: () => true, summary: 'Authentication bypass on Fortinet admin interface via crafted HTTP requests.', remediation: 'Upgrade FortiOS to >= 7.2.2 / 7.0.7 / 6.4.9.', verify: 'Fortinet admin portal exposed.' },
  // --- JavaScript / npm ecosystem (version-bound, detected from banners or CDN refs)
  { id: 'CVE-2023-26136', component: 'tough-cookie prototype pollution (< 4.1.3)', tech: /tough-cookie/i, requireVersion: true, cwe: 'CWE-1321', cvss: 6.5, severity: 'medium', match: (v) => versionLt(v, '4.1.3'), summary: 'Prototype pollution in tough-cookie via cookie jar.', remediation: 'Upgrade tough-cookie to >= 4.1.3.', verify: 'Dependency version in lockfile.' },
  { id: 'CVE-2022-29078', component: 'ejs server-side template injection (< 3.1.7)', tech: /^ejs$/i, requireVersion: true, cwe: 'CWE-94', cvss: 9.8, severity: 'critical', match: (v) => versionLt(v, '3.1.7'), summary: 'Server-side template injection in ejs via settings[view options][outputFunctionName].', remediation: 'Upgrade ejs to >= 3.1.7.', verify: 'Dependency version in lockfile.' },
  { id: 'CVE-2024-21508', component: 'mysql2 remote code execution (< 3.9.4)', tech: /mysql2/i, requireVersion: true, cwe: 'CWE-94', cvss: 8.1, severity: 'high', match: (v) => versionLt(v, '3.9.4'), summary: 'Remote code execution via supportBigNumbers / bigNumberStrings options.', remediation: 'Upgrade mysql2 to >= 3.9.4.', verify: 'Dependency version in lockfile.' },
  { id: 'CVE-2024-27980', component: 'Node.js command injection on Windows (<= 20.12.1)', tech: /^node(\.js)?$/i, requireVersion: true, cwe: 'CWE-78', cvss: 7.5, severity: 'high', match: (v) => versionLt(v, '20.12.2'), summary: 'Command injection via child_process spawn on Windows without shell.', remediation: 'Upgrade Node.js to >= 18.20.2 / 20.12.2 / 21.7.3 / 22.0.0.', verify: 'Server header / X-Powered-By reveals Node version.' },
  // --- common libraries / front-end (version-bound)
  { id: 'CVE-2020-11022', component: 'jQuery XSS (< 3.5.0)', tech: /^jquery$/i, requireVersion: true, cwe: 'CWE-79', cvss: 6.1, severity: 'medium', match: (v) => versionLt(v, '3.5.0'), summary: 'Passing HTML to jQuery DOM manipulation methods may execute untrusted script.', remediation: 'Upgrade jQuery to >= 3.5.0 (3.7.x preferred).', verify: 'Check jquery script URL/version in page source.' },
  { id: 'CVE-2018-6389', component: 'WordPress load-scripts.php DoS (< 4.9.4)', tech: /^wordpress$/i, requireVersion: true, cwe: 'CWE-400', cvss: 7.5, severity: 'high', match: (v) => versionLt(v, '4.9.4'), summary: 'WordPress load-scripts.php allows CPU/memory exhaustion DoS.', remediation: 'Upgrade WordPress to >= 4.9.4 and put a WAF in front.', verify: 'WordPress version in generator meta / readme.html.' },
  { id: 'CVE-2022-29455', component: 'Elementor XSS (<= 3.5.5)', tech: /elementor/i, requireVersion: true, cwe: 'CWE-79', cvss: 6.1, severity: 'medium', match: (v) => versionLt(v, '3.5.6'), summary: 'Reflected XSS in Elementor page builder.', remediation: 'Upgrade Elementor to >= 3.5.6.', verify: 'Elementor assets in page source.' },
  { id: 'CVE-2022-31144', component: 'Drupal core XSS (< 9.3.16)', tech: /^drupal$/i, requireVersion: true, cwe: 'CWE-79', cvss: 6.1, severity: 'medium', match: (v) => versionLt(v, '9.3.16'), summary: 'Cross-site scripting in Drupal core.', remediation: 'Upgrade Drupal core to >= 9.3.16 / 9.4.3.', verify: 'Drupal version in generator meta.' },
  { id: 'CVE-2025-29927', component: 'Next.js middleware authorization bypass (< 13.5.1 / < 14.2.25 / < 15.2.3)', tech: /^next(\.js)?$/i, requireVersion: true, cwe: 'CWE-288', cvss: 9.1, severity: 'critical', match: (v) => versionLt(v, '13.5.1') || (compareVersions(v, '14.0.0') >= 0 && versionLt(v, '14.2.25')) || (compareVersions(v, '15.0.0') >= 0 && versionLt(v, '15.2.3')), summary: 'Missing authorization in Next.js middleware when using the x-middleware-subrequest header.', remediation: 'Upgrade Next.js to >= 13.5.1 / 14.2.25 / 15.2.3.', verify: 'X-Powered-By or _next/static assets reveal Next.js version.' },
];

/** Front-end library minimum-safe-version table used to flag outdated scripts. */
export const OUTDATED_LIBS = [
  { name: 'jQuery', re: /jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '3.7.1', severity: 'medium', cwe: 'CWE-1104', advice: 'jQuery < 3.5.0 has known XSS (CVE-2020-11022/11023); upgrade to 3.7.1.' },
  { name: 'Bootstrap', re: /bootstrap[@/-]?(\d+\.\d+(?:\.\d+)?)/i, min: '5.3.3', severity: 'low', cwe: 'CWE-1104', advice: 'Older Bootstrap versions have XSS issues in tooltip/popover plugins (CVE-2024-6484 etc.).' },
  { name: 'Lodash', re: /lodash[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '4.17.21', severity: 'high', cwe: 'CWE-1321', advice: 'Lodash < 4.17.21 is vulnerable to command injection and prototype pollution (CVE-2021-23337).' },
  { name: 'AngularJS', re: /angular(?:\.min)?\.js[^"']*|angular@(\d+\.\d+(?:\.\d+)?)/i, min: '1.8.3', severity: 'high', cwe: 'CWE-79', advice: 'AngularJS is end-of-life and has unfixed XSS / template injection issues (CVE-2022-25869).' },
  { name: 'Vue.js', re: /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '3.4.0', severity: 'low', cwe: 'CWE-1104', advice: 'Older Vue 2/3 builds have known prototype-pollution / XSS issues.' },
  { name: 'React', re: /react(?:-dom)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.production)?(?:\.min)?\.js/i, min: '18.3.1', severity: 'low', cwe: 'CWE-1104', advice: 'Older React versions have XSS in server components / flight (CVE-2024-23897 family).' },
  { name: 'Moment.js', re: /moment[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, min: '2.29.4', severity: 'high', cwe: 'CWE-1333', advice: 'Moment.js < 2.29.4 has ReDoS (CVE-2022-24785).' },
  { name: 'DOMPurify', re: /dompurify[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '3.1.3', severity: 'high', cwe: 'CWE-79', advice: 'DOMPurify < 3.1.3 allows XSS via nesting-based mXSS (CVE-2024-45801).' },
  { name: 'Three.js', re: /three(?:\.min)?[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '0.160.0', severity: 'low', cwe: 'CWE-1104', advice: 'Keep Three.js up to date; older builds have shader/JSON loader issues.' },
  { name: 'Axios', re: /axios[.-]?(\d+\.\d+(?:\.\d+)?)/i, min: '1.6.0', severity: 'medium', cwe: 'CWE-918', advice: 'Axios < 1.6.0 has SSRF/CSRF issues (CVE-2023-45857).' },
];

/* ----------------------------- passive analyzer ----------------------------- */

const SENSITIVE_COOKIE_RE = /sess|sid|auth|token|jwt|login|user|admin|csrf|remember/i;

function decodeEntities(s) {
  return String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'");
}

/** Extract every <form> with its action/method/inputs. */
export function parseForms(html) {
  const out = [];
  const src = String(html || '');
  const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let m;
  while ((m = re.exec(src))) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    const get = (name) => { const r = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(attrs); return r ? decodeEntities(r[1] ?? r[2] ?? r[3] ?? '') : null; };
    const inputs = [];
    const ire = /<(input|textarea|select)\b([^>]*)>/gi;
    let im;
    while ((im = ire.exec(body))) {
      const ia = im[2] || '';
      const ig = (name) => { const r = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(ia); return r ? (r[1] ?? r[2] ?? r[3] ?? '') : null; };
      inputs.push({ tag: im[1].toLowerCase(), type: (ig('type') || 'text').toLowerCase(), name: ig('name'), id: ig('id'), autocomplete: ig('autocomplete'), placeholder: ig('placeholder') });
    }
    out.push({ action: get('action'), method: (get('method') || 'get').toLowerCase(), enctype: get('enctype'), id: get('id'), name: get('name'), hasPassword: inputs.some((i) => i.type === 'password'), inputs });
  }
  return out;
}

/** Extract inline event handlers, javascript: URIs and <script> blocks without integrity. */
export function analyzeInlineScripts(html, headers = {}) {
  const src = String(html || '');
  const csp = String(headers['content-security-policy'] || '');
  const inlineHandlers = [...src.matchAll(/\son[a-z]{3,20}\s*=\s*(?:"[^"]*"|'[^']*')/gi)].map((m) => m[0].trim());
  const jsUris = [...src.matchAll(/javascript\s*:/gi)].length;
  const inlineScripts = [...src.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', len: (m[2] || '').trim().length })).filter((s) => s.len > 0 && !/\bsrc\s*=/.test(s.attrs));
  const externalScripts = [...src.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi)].map((m) => ({ url: m[1], attrs: m[0], hasIntegrity: /\bintegrity\s*=/i.test(m[0]) }));
  const eventAttrs = [...src.matchAll(/\s(on(?:error|load|click|mouseover|focus|submit|input|change))\s*=/gi)].map((m) => m[1].toLowerCase());
  return {
    inlineHandlers: unique(inlineHandlers).slice(0, 30), inlineHandlerCount: inlineHandlers.length,
    jsUris, inlineScripts: inlineScripts.length, externalScripts,
    scriptsWithoutSRI: externalScripts.filter((s) => !s.hasIntegrity && /^https?:\/\//i.test(s.url)),
    eventAttrs: unique(eventAttrs),
    cspAllowsUnsafeInline: /unsafe-inline/i.test(csp), cspAllowsUnsafeEval: /unsafe-eval/i.test(csp), hasCsp: !!csp,
  };
}

/** Dangling-markup / mixed-content / leak checks that need no requests. */
export function analyzeMarkup(html, finalUrl = '') {
  const src = String(html || '');
  const out = { mixedContent: [], targetBlankNoopener: [], commentsWithSecrets: [], htmlComments: 0, externalLinks: 0, imageCount: 0, missingAlt: 0, sourceMaps: [], directoryListingHints: [], emailInComments: [] };
  let isHttps = false; try { isHttps = new URL(finalUrl).protocol === 'https:'; } catch { /* ignore */ }
  if (isHttps) {
    for (const m of src.matchAll(/(?:src|href|action)\s*=\s*["'](http:\/\/[^"']+)["']/gi)) {
      if (!/^http:\/\/(localhost|127\.0\.0\.1)/i.test(m[1])) out.mixedContent.push(m[1]);
    }
    for (const m of src.matchAll(/url\(\s*["']?(http:\/\/[^)"']+)/gi)) out.mixedContent.push(m[1]);
  }
  out.mixedContent = unique(out.mixedContent).slice(0, 20);
  for (const m of src.matchAll(/<a\b[^>]*target\s*=\s*["']_blank["'][^>]*>/gi)) {
    const tag = m[0];
    if (!/rel\s*=\s*["'][^"']*noopener/i.test(tag) && !/rel\s*=\s*["'][^"']*noreferrer/i.test(tag)) {
      const href = (/href\s*=\s*["']([^"']+)["']/i.exec(tag) || [])[1] || '';
      if (/^https?:\/\//i.test(href)) out.targetBlankNoopener.push(href);
    }
  }
  out.targetBlankNoopener = unique(out.targetBlankNoopener).slice(0, 20);
  for (const m of src.matchAll(/<!--([\s\S]*?)-->/g)) {
    out.htmlComments++;
    const body = m[1];
    if (/todo|fixme|hack|xxx|debug|password|passwd|pwd|secret|api[_-]?key|token|admin|backdoor|deprecated/i.test(body)) out.commentsWithSecrets.push(body.trim().replace(/\s+/g, ' ').slice(0, 160));
    const em = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.exec(body);
    if (em) out.emailInComments.push(em[0]);
  }
  out.commentsWithSecrets = unique(out.commentsWithSecrets).slice(0, 12);
  out.emailInComments = unique(out.emailInComments).slice(0, 8);
  out.sourceMaps = unique([...src.matchAll(/\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/g)].map((m) => m[1])).slice(0, 10);
  out.directoryListingHints = /Index of \/|Directory listing for/i.test(src) ? ['index-of page'] : [];
  for (const m of src.matchAll(/<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    if (/^https?:\/\//i.test(m[1])) out.externalLinks++;
  }
  const imgs = [...src.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  out.imageCount = imgs.length;
  out.missingAlt = imgs.filter((t) => !/\balt\s*=/i.test(t)).length;
  return out;
}

/** Hidden/sensitive endpoints exposed by robots.txt disallow rules and sitemap URLs. */
export function sensitivePathsFromRobots(robots) {
  if (!robots?.exists) return [];
  const paths = unique([...(robots.interesting || []), ...(robots.sensitiveExposed || []), ...(robots.disallow || []).map((d) => d.rule)].filter(Boolean));
  return paths.filter((p) => /admin|login|internal|private|secret|backup|staging|test|dev|config|\.git|\.env|api\/|graphql|debug|db|database|phpmyadmin|wp-admin|dashboard|portal|upload|\.sql|\.zip|\.bak/i.test(p)).slice(0, 30);
}

/** Analyze Set-Cookie headers for missing Secure / HttpOnly / SameSite and weak naming. */
export function analyzeCookies(headers = {}) {
  const raw = headers['set-cookie'];
  if (!raw) return [];
  const list = String(raw).split(/,(?=\s*[A-Za-z0-9_\-]+=)/);
  return list.map((c) => {
    const parts = c.split(';').map((p) => p.trim());
    const [nv, ...attrs] = parts;
    const name = (nv || '').split('=')[0] || '';
    const has = (re) => attrs.some((a) => re.test(a));
    const sameSite = (/samesite\s*=\s*([a-z]+)/i.exec(c) || [])[1] || null;
    return {
      name,
      secure: has(/^secure$/i), httpOnly: has(/^httponly$/i), sameSite,
      path: (/path\s*=\s*([^;]+)/i.exec(c) || [])[1] || null,
      domain: (/domain\s*=\s*([^;]+)/i.exec(c) || [])[1] || null,
      sensitive: SENSITIVE_COOKIE_RE.test(name),
      flagsOk: has(/^secure$/i) && has(/^httponly$/i) && !!sameSite,
    };
  });
}

/** Map technology names from detectTech() to their technology + version. */
export function techVersions(headers = {}, html = '', server = '') {
  const out = [];
  const push = (name, version, source) => { if (name && !out.some((t) => t.name.toLowerCase() === name.toLowerCase())) out.push({ name, version: version || null, source }); };
  const banner = String(headers.server || server || '');
  const srv = /([A-Za-z][A-Za-z0-9_.-]*)\/(\d+(?:\.\d+)*)/.exec(banner);
  if (srv) push(srv[1], srv[2], 'Server header');
  const xpb = String(headers['x-powered-by'] || '');
  const xp = /([A-Za-z][A-Za-z0-9_.-]*)\s*\/?\s*(\d+(?:\.\d+)*)?/.exec(xpb);
  if (xp) push(xp[1], xp[2] || null, 'X-Powered-By');
  if (/asp\.net/i.test(xpb)) push('ASP.NET', (/asp\.net\s*\/?\s*([\d.]+)/i.exec(xpb) || [])[1] || null, 'X-Powered-By');
  if (headers['x-aspnet-version']) push('ASP.NET', headers['x-aspnet-version'], 'X-AspNet-Version');
  const gen = (/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html || '') || [])[1];
  if (gen) { const g = /^([A-Za-z][A-Za-z0-9 ._-]*?)[\s\/]*(\d+(?:\.\d+)*)?$/.exec(stripHtml(gen).trim()); if (g) push(g[1].trim(), g[2] || null, 'meta generator'); }
  // common script libraries from page source
  for (const [name, re] of [
    ['jQuery', /jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i], ['Bootstrap', /bootstrap[@/-]?(\d+\.\d+(?:\.\d+)?)/i],
    ['React', /react(?:-dom)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.production)?(?:\.min)?\.js/i], ['Vue.js', /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i],
    ['AngularJS', /angular(?:\.min)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i], ['Next.js', /next[.-]?(\d+\.\d+(?:\.\d+)?)/i],
    ['Lodash', /lodash[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['Moment.js', /moment[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i],
    ['Axios', /axios[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['DOMPurify', /dompurify[.-]?(\d+\.\d+(?:\.\d+)?)/i], ['Three.js', /three(?:\.min)?[.-]?(\d+\.\d+(?:\.\d+)?)/i],
  ]) { const m = re.exec(html || ''); if (m) push(name, m[1], 'page source'); }
  return out;
}

/** Dependencies detected from inline package strings (e.g. unpkg.com/lenis@1.1.14). */
export function parsePackageRefs(html = '') {
  const out = [];
  for (const m of String(html).matchAll(/(?:unpkg\.com|cdn\.jsdelivr\.net\/npm|cdnjs\.cloudflare\.com\/ajax\/libs)\/([a-z0-9@._/-]+?)(?:@(\d+\.\d+(?:\.\d+)?))?\//gi)) {
    const raw = m[1]; const at = raw.lastIndexOf('@');
    const name = at > 0 ? raw.slice(0, at) : raw.split('/')[0];
    const version = m[2] || (at > 0 ? raw.slice(at + 1) : null);
    if (name && !out.some((p) => p.name === name && p.version === version)) out.push({ name, version, cdn: m[0].split('/')[0] });
  }
  return out.slice(0, 40);
}

/**
 * Main passive analyzer. `ctx` = { url, finalUrl, headers, html, tech, tls, robots, sitemap, cookies,
 * dns, security, ports, server, version }. Returns a normalised vulnerability list.
 */
export function assessWebVulnerabilities(ctx = {}) {
  const { headers = {}, html = '', tls = null, robots = null, dns = null, ports = null } = ctx;
  const finalUrl = ctx.finalUrl || ctx.url || '';
  let origin = ''; try { origin = new URL(finalUrl).origin; } catch { /* ignore */ }
  const out = [];
  const add = (v) => {
    const sev = String(v.severity || 'info').toLowerCase();
    out.push({
      id: v.id, title: v.title, severity: sev, score: v.score ?? (sev === 'critical' ? 9.5 : sev === 'high' ? 7.5 : sev === 'medium' ? 5.5 : sev === 'low' ? 3 : 0),
      cwe: v.cwe || null, owasp: v.owasp || null, cve: v.cve || null,
      confidence: v.confidence ?? 0.7, evidence: v.evidence || '', impact: v.impact || '', remediation: v.remediation || '', verify: v.verify || '',
      category: v.category || 'web', source: v.source || 'passive',
    });
  };
  const hasCsp = !!headers['content-security-policy'];
  const csp = String(headers['content-security-policy'] || '');
  const hsts = String(headers['strict-transport-security'] || '');
  const isHttps = /^https:/i.test(finalUrl);
  const techList = (ctx.tech || []).map((t) => (typeof t === 'string' ? t : t.name)).join(' | ');
  const techAll = [headers.server || '', headers['x-powered-by'] || '', ctx.version || '', techList, ctx.htmlTitle || ''].join(' ');

  /* ---- transport / headers ---- */
  if (isHttps && !hsts) add({ id: 'missing-hsts', title: 'Missing HTTP Strict-Transport-Security (HSTS)', severity: 'medium', cwe: 'CWE-319', owasp: 'A02:2021', evidence: 'No Strict-Transport-Security header on ' + finalUrl, impact: 'First-visit traffic and cookies can be downgraded to plain HTTP (SSL-stripping, session hijack on hostile networks).', remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload once every subdomain is HTTPS.', verify: 'curl -sI ' + origin + ' | findstr /I strict-transport' });
  else if (isHttps && hsts) {
    const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] || 0);
    if (age > 0 && age < 15552000) add({ id: 'short-hsts', title: `HSTS max-age is short (${age}s)`, severity: 'low', cwe: 'CWE-319', evidence: hsts, impact: 'Browsers forget the HTTPS-only rule quickly, widening the downgrade window.', remediation: 'Raise max-age to at least 15552000 (180 days); 31536000 (1 year) recommended.', verify: 'curl -sI ' + origin });
    if (!/includesubdomains/i.test(hsts)) add({ id: 'hsts-no-subdomains', title: 'HSTS does not cover subdomains', severity: 'low', cwe: 'CWE-319', evidence: hsts, impact: 'Subdomains remain reachable over plain HTTP even after the parent domain sets HSTS.', remediation: 'Add includeSubDomains (and preload after confirming all subdomains are HTTPS-only).', verify: 'curl -sI ' + origin });
  }
  if (!hasCsp) add({ id: 'missing-csp', title: 'Missing Content-Security-Policy', severity: 'medium', cwe: 'CWE-1021', owasp: 'A03:2021', evidence: 'No Content-Security-Policy response header', impact: 'No browser-enforced defence-in-depth against XSS and data exfiltration; any injected script runs with full origin privileges.', remediation: "Add a restrictive policy, e.g. Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.", verify: 'curl -sI ' + origin });
  else {
    if (/unsafe-inline/i.test(csp) && /script-src[^;]*'unsafe-inline'/i.test(csp)) add({ id: 'csp-unsafe-inline', title: "CSP allows 'unsafe-inline' scripts", severity: 'medium', cwe: 'CWE-1021', owasp: 'A03:2021', evidence: csp.slice(0, 220), impact: 'Inline script injection (XSS) is not blocked by the policy.', remediation: "Remove 'unsafe-inline' from script-src and use nonces or hashes instead.", verify: 'Inspect the Content-Security-Policy header.' });
    if (/'unsafe-eval'/i.test(csp)) add({ id: 'csp-unsafe-eval', title: "CSP allows 'unsafe-eval'", severity: 'low', cwe: 'CWE-95', evidence: csp.slice(0, 220), impact: 'eval()/Function() gadgets become usable in XSS payloads.', remediation: "Remove 'unsafe-eval' where possible.", verify: 'Inspect the Content-Security-Policy header.' });
    if (!/default-src|script-src/i.test(csp)) add({ id: 'csp-no-script-src', title: 'CSP lacks default-src / script-src', severity: 'low', cwe: 'CWE-1021', evidence: csp.slice(0, 220), impact: 'Without script-src or default-src the policy does not restrict script execution.', remediation: "Add default-src 'self' and a dedicated script-src.", verify: 'Inspect the Content-Security-Policy header.' });
    if (/object-src\s+'none'/i.test(csp) === false) add({ id: 'csp-object-src', title: 'CSP does not block object-src', severity: 'info', cwe: 'CWE-1021', evidence: csp.slice(0, 220), impact: 'Legacy plugin/object content can still be embedded.', remediation: "Add object-src 'none' to the policy.", verify: 'Inspect the Content-Security-Policy header.' });
  }
  const xfo = headers['x-frame-options'] || '';
  if (!xfo && !/frame-ancestors/i.test(csp)) add({ id: 'missing-xfo', title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)', severity: 'medium', cwe: 'CWE-1021', owasp: 'A05:2021', evidence: 'Neither X-Frame-Options nor CSP frame-ancestors is set', impact: 'The page can be framed invisibly inside an attacker page to trick users into clicks (clickjacking).', remediation: "Send X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.", verify: 'curl -sI ' + origin });
  else if (xfo && !/^(DENY|SAMEORIGIN)$/i.test(xfo.trim()) && !/frame-ancestors/i.test(csp)) add({ id: 'weak-xfo', title: `Unusual X-Frame-Options value: ${xfo}`, severity: 'low', cwe: 'CWE-1021', evidence: xfo, impact: 'Non-standard X-Frame-Options values are ignored by modern browsers.', remediation: 'Use X-Frame-Options: DENY or SAMEORIGIN.', verify: 'curl -sI ' + origin });
  if (!/nosniff/i.test(headers['x-content-type-options'] || '')) add({ id: 'missing-nosniff', title: 'Missing X-Content-Type-Options: nosniff', severity: 'low', cwe: 'CWE-79', owasp: 'A05:2021', evidence: 'No X-Content-Type-Options: nosniff header', impact: 'Browsers may MIME-sniff uploaded or user-controlled files into executable HTML/JS (content-type confusion XSS).', remediation: 'Send X-Content-Type-Options: nosniff on every response.', verify: 'curl -sI ' + origin });
  const rp = headers['referrer-policy'] || '';
  if (!rp) add({ id: 'missing-referrer-policy', title: 'Missing Referrer-Policy', severity: 'low', cwe: 'CWE-200', evidence: 'No Referrer-Policy header', impact: 'Full URLs (which may contain tokens or query parameters) leak to third parties via the Referer header.', remediation: 'Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).', verify: 'curl -sI ' + origin });
  else if (/^unsafe-url$/i.test(rp.trim())) add({ id: 'weak-referrer-policy', title: 'Referrer-Policy is unsafe-url', severity: 'medium', cwe: 'CWE-200', evidence: rp, impact: 'Full URL including path and query leaks cross-origin.', remediation: 'Use strict-origin-when-cross-origin.', verify: 'curl -sI ' + origin });
  if (!headers['permissions-policy'] && !headers['feature-policy']) add({ id: 'missing-permissions-policy', title: 'Missing Permissions-Policy', severity: 'low', cwe: 'CWE-1021', evidence: 'No Permissions-Policy header', impact: 'Embedded third-party frames may request camera, microphone, geolocation or payment access.', remediation: 'Send Permissions-Policy: camera=(), microphone=(), geolocation=().', verify: 'curl -sI ' + origin });
  if (!headers['cross-origin-opener-policy']) add({ id: 'missing-coop', title: 'Missing Cross-Origin-Opener-Policy', severity: 'low', cwe: 'CWE-1021', evidence: 'No Cross-Origin-Opener-Policy header', impact: 'Pages opened from this site share a browsing-context group with cross-origin openers (window reference / XS-Leak surface).', remediation: 'Send Cross-Origin-Opener-Policy: same-origin.', verify: 'curl -sI ' + origin });
  if (!headers['cross-origin-resource-policy'] && !headers['access-control-allow-origin']) add({ id: 'missing-corp', title: 'Missing Cross-Origin-Resource-Policy', severity: 'info', cwe: 'CWE-1021', evidence: 'No Cross-Origin-Resource-Policy header', impact: 'Other origins can embed this site\'s resources (image/script inclusion).', remediation: 'Send Cross-Origin-Resource-Policy: same-origin (or same-site) if the site does not serve third-party assets.', verify: 'curl -sI ' + origin });
  const acao = headers['access-control-allow-origin'];
  if (acao && acao.trim() === '*') {
    const creds = /true/i.test(headers['access-control-allow-credentials'] || '');
    add({ id: creds ? 'cors-wildcard-creds' : 'cors-wildcard', title: creds ? 'CORS wildcard with credentials' : 'Permissive CORS: Access-Control-Allow-Origin: *', severity: creds ? 'high' : 'medium', cwe: 'CWE-942', owasp: 'A05:2021', evidence: `Access-Control-Allow-Origin: ${acao}${creds ? ' + Access-Control-Allow-Credentials: true' : ''}`, impact: creds ? 'Any origin can read authenticated responses from this site — full account data theft via a malicious page.' : 'Any website can read unauthenticated responses from this origin via browser fetch/XHR.', remediation: 'Echo only allow-listed origins from a server-side allowlist; never combine * with credentials.', verify: 'curl -sI -H "Origin: https://evil.example" ' + origin });
  }
  if (!headers['cache-control'] && ctx.sensitivePage) add({ id: 'no-cache-control', title: 'No Cache-Control on a sensitive page', severity: 'low', cwe: 'CWE-524', evidence: 'No Cache-Control header', impact: 'Authenticated content may be stored in shared caches or browser history caches.', remediation: 'Send Cache-Control: no-store on authenticated responses.', verify: 'curl -sI ' + origin });

  /* ---- cookies ---- */
  const cookies = analyzeCookies(headers);
  const badCookies = cookies.filter((c) => !c.flagsOk);
  if (badCookies.length) {
    const missing = badCookies.map((c) => `${c.name}${c.sensitive ? ' (session-like)' : ''}: ${[!c.secure && 'Secure', !c.httpOnly && 'HttpOnly', !c.sameSite && 'SameSite'].filter(Boolean).join('/')}`).join('; ');
    const sev = badCookies.some((c) => c.sensitive && (!c.secure || !c.httpOnly)) ? 'medium' : 'low';
    add({ id: 'cookie-flags', title: `${badCookies.length} cookie(s) missing security flags`, severity: sev, cwe: 'CWE-614', owasp: 'A05:2021', evidence: missing, impact: 'Cookies without Secure can cross plain HTTP; without HttpOnly they are readable by injected JavaScript (XSS session theft); without SameSite they ride along cross-site requests (CSRF).', remediation: 'Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax; Path=/ on every session cookie.', verify: 'curl -sI ' + origin + ' and inspect Set-Cookie.' });
  }
  const domainCookies = cookies.filter((c) => c.domain && /^\.?(?!localhost)/i.test(c.domain) && c.sensitive);
  if (domainCookies.length) add({ id: 'cookie-wide-domain', title: 'Session cookie scoped to a broad domain', severity: 'low', cwe: 'CWE-1004', evidence: domainCookies.map((c) => `${c.name} → domain=${c.domain}`).join('; '), impact: 'Any subdomain (including forgotten or user-content subdomains) can set or overwrite the cookie (session fixation).', remediation: 'Omit the Domain attribute (host-only cookie) or use a dedicated cookie prefix (__Host-).', verify: 'Inspect Set-Cookie Domain attribute.' });

  /* ---- TLS ---- */
  if (isHttps && tls && tls.ok) {
    if (tls.selfSigned) add({ id: 'tls-self-signed', title: 'TLS certificate is self-signed', severity: 'high', cwe: 'CWE-295', evidence: `Issuer ${tls.issuer?.CN || '?'} = Subject ${tls.subject?.CN || '?'}`, impact: 'Clients cannot verify the server\'s identity — trivial man-in-the-middle and browser warnings that train users to click through.', remediation: 'Use a publicly trusted certificate (Let\'s Encrypt or a commercial CA).', verify: 'openssl s_client -connect host:443 -servername host' });
    if (tls.daysLeft != null && tls.daysLeft < 0) add({ id: 'tls-expired', title: 'TLS certificate has expired', severity: 'critical', cwe: 'CWE-295', evidence: `validTo ${tls.validTo} (${tls.daysLeft} days)`, impact: 'All HTTPS connections fail or show a full-page warning; encryption is effectively broken for users.', remediation: 'Renew the certificate immediately and automate renewal (ACME).', verify: 'openssl s_client -connect host:443 -servername host | openssl x509 -noout -dates' });
    else if (tls.daysLeft != null && tls.daysLeft < 14) add({ id: 'tls-expiring', title: `TLS certificate expires in ${tls.daysLeft} day(s)`, severity: 'medium', cwe: 'CWE-295', evidence: `validTo ${tls.validTo}`, impact: 'Imminent outage and browser security warnings if renewal fails.', remediation: 'Renew now and set up automated renewal with monitoring.', verify: 'openssl s_client -connect host:443 -servername host | openssl x509 -noout -enddate' });
    if (tls.protocol && /TLSv1(\.0|\.1)?$|SSLv3/i.test(tls.protocol)) add({ id: 'tls-old-protocol', title: `Obsolete TLS protocol negotiated: ${tls.protocol}`, severity: 'high', cwe: 'CWE-326', evidence: `Negotiated ${tls.protocol} with ${tls.cipher || '?'}`, impact: 'TLS 1.0/1.1 and SSLv3 are deprecated and broken (BEAST/POODLE/RC4); compliance (PCI-DSS) forbids them.', remediation: 'Disable TLS 1.0/1.1/SSLv3 and require TLS 1.2+ (1.3 preferred).', verify: 'openssl s_client -tls1_1 -connect host:443' });
    const weakCipher = /RC4|DES|3DES|MD5|NULL|EXPORT|CBC/i.exec(tls.cipher || '');
    if (weakCipher) add({ id: 'tls-weak-cipher', title: `Weak TLS cipher suite: ${tls.cipher}`, severity: /RC4|DES|MD5|NULL|EXPORT/i.test(weakCipher[0]) ? 'high' : 'low', cwe: 'CWE-327', evidence: `Negotiated cipher ${tls.cipher} over ${tls.protocol || '?'}`, impact: 'CBC-mode and legacy ciphers enable padding-oracle and downgrade attacks.', remediation: 'Restrict to AEAD suites (AES-GCM, ChaCha20-Poly1305) via TLS 1.2/1.3 cipher configuration.', verify: 'openssl s_client -connect host:443 -cipher ALL' });
    if (tls.san && tls.san.length && !tls.san.some((s) => s === tls.host || (s.startsWith('*.') && tls.host.endsWith(s.slice(1))))) add({ id: 'tls-hostname-mismatch', title: 'Certificate does not cover this hostname', severity: 'high', cwe: 'CWE-297', evidence: `SAN: ${tls.san.slice(0, 8).join(', ')} — host ${tls.host}`, impact: 'Clients will reject the certificate for this hostname (or worse, the site relies on a shared wildcard that also covers unrelated hosts).', remediation: 'Issue a certificate whose SAN includes this exact hostname (or a correct wildcard).', verify: 'openssl s_client -connect host:443 -servername host | openssl x509 -noout -text | findstr /I "DNS:"' });
    if (tls.validFrom && new Date(tls.validFrom).getTime() > Date.now()) add({ id: 'tls-not-yet-valid', title: 'TLS certificate is not valid yet', severity: 'high', cwe: 'CWE-295', evidence: `validFrom ${tls.validFrom}`, impact: 'Clock-skewed clients and many validators reject the certificate.', remediation: 'Check the server clock and re-issue the certificate.', verify: 'openssl s_client -connect host:443 -servername host | openssl x509 -noout -dates' });
    if (tls.protocol && /TLSv1\.2/.test(tls.protocol) && !/GCM|CHACHA/i.test(tls.cipher || '') && !weakCipher) add({ id: 'tls-cbc', title: 'TLS 1.2 negotiated a non-AEAD cipher', severity: 'info', cwe: 'CWE-327', evidence: tls.cipher, impact: 'CBC-mode suites are not constant-time; prefer AES-GCM/ChaCha20.', remediation: 'Enable TLS 1.3 or AEAD-only cipher lists.', verify: 'openssl s_client -connect host:443 -cipher ALL' });
  }

  /* ---- HTML / client-side ---- */
  const markup = analyzeMarkup(html, finalUrl);
  const inline = analyzeInlineScripts(html, headers);
  const forms = parseForms(html);
  if (!isHttps && /^http:/i.test(finalUrl)) add({ id: 'no-https', title: 'Site is served over plain HTTP', severity: 'high', cwe: 'CWE-319', owasp: 'A02:2021', evidence: finalUrl, impact: 'All traffic, credentials and cookies travel in cleartext and can be read or modified by anyone on the path.', remediation: 'Install a TLS certificate, redirect http→https (301) and enable HSTS.', verify: 'curl -sI ' + origin });
  if (markup.mixedContent.length) add({ id: 'mixed-content', title: `${markup.mixedContent.length} mixed-content resource(s) on an HTTPS page`, severity: 'medium', cwe: 'CWE-319', evidence: markup.mixedContent.slice(0, 6).join(', '), impact: 'Active mixed content is blocked by modern browsers (broken features); passive mixed content is readable/tamperable by a network attacker.', remediation: 'Load every script, stylesheet, image and form target over https:// (or protocol-relative https).', verify: 'Search page source for http:// resource URLs.' });
  if (markup.targetBlankNoopener.length) add({ id: 'target-blank-noopener', title: `${markup.targetBlankNoopener.length} external link(s) open with target="_blank" without rel="noopener"`, severity: 'low', cwe: 'CWE-1022', evidence: markup.targetBlankNoopener.slice(0, 5).join(', '), impact: 'The opened page receives a window.opener reference and can redirect the original tab (reverse tabnabbing / phishing).', remediation: 'Add rel="noopener noreferrer" to every target="_blank" link.', verify: 'Inspect <a target="_blank"> tags.' });
  if (inline.jsUris) add({ id: 'javascript-uris', title: `${inline.jsUris} javascript: URI(s) in the page`, severity: 'low', cwe: 'CWE-79', evidence: `${inline.jsUris} javascript: link(s)`, impact: 'javascript: links execute in the page origin and are a common XSS injection sink.', remediation: 'Replace javascript: links with buttons and event listeners.', verify: 'Search page source for "javascript:".' });
  if (inline.inlineHandlerCount >= 3 && (!hasCsp || inline.cspAllowsUnsafeInline)) add({ id: 'inline-event-handlers', title: `${inline.inlineHandlerCount} inline event handler(s) without a blocking CSP`, severity: 'low', cwe: 'CWE-79', evidence: inline.inlineHandlers.slice(0, 5).join(', ') || 'on* attributes', impact: 'Inline handlers are the easiest XSS injection sink and force any CSP to allow unsafe-inline.', remediation: 'Move handlers into external scripts and enforce a nonce/hash-based CSP.', verify: 'Search page source for on* attributes.' });
  if (inline.scriptsWithoutSRI.length) add({ id: 'scripts-no-sri', title: `${inline.scriptsWithoutSRI.length} third-party script(s) without Subresource Integrity`, severity: 'low', cwe: 'CWE-353', evidence: inline.scriptsWithoutSRI.slice(0, 5).map((s) => s.url).join(', '), impact: 'If the CDN or third-party host is compromised, it can inject arbitrary JavaScript into every visitor.', remediation: 'Add integrity="sha384-…" crossorigin="anonymous" to external scripts or self-host them.', verify: 'Inspect <script src> tags for the integrity attribute.' });
  if (markup.sourceMaps.length) add({ id: 'source-maps', title: `${markup.sourceMaps.length} source map reference(s) exposed in production`, severity: 'low', cwe: 'CWE-540', evidence: markup.sourceMaps.slice(0, 4).join(', '), impact: 'Source maps expose unminified application source code and comments (logic, endpoints, internal names).', remediation: 'Do not deploy .map files to production or restrict them to internal networks.', verify: 'Fetch the sourceMappingURL files and confirm they return 200.' });
  if (markup.commentsWithSecrets.length) add({ id: 'html-comments', title: `HTML comments contain suspicious content (${markup.commentsWithSecrets.length})`, severity: 'low', cwe: 'CWE-615', evidence: markup.commentsWithSecrets.slice(0, 4).join(' | '), impact: 'Developer comments can leak internal paths, credentials, TODOs about known bugs or debug flags.', remediation: 'Strip comments in the build step; never commit secrets to templates.', verify: 'View page source and search <!-- comments -->.' });
  if (markup.emailInComments.length) add({ id: 'emails-in-comments', title: 'Email address(es) hidden in HTML comments', severity: 'info', cwe: 'CWE-200', evidence: markup.emailInComments.join(', '), impact: 'Harvestable contact data not visible to normal visitors.', remediation: 'Remove or obfuscate.', verify: 'View page source.' });
  if (markup.directoryListingHints.length) add({ id: 'directory-listing', title: 'Directory listing appears enabled', severity: 'medium', cwe: 'CWE-548', evidence: 'Page contains "Index of /" / directory listing text', impact: 'Exposes files that were never meant to be browsed (backups, uploads, config).', remediation: 'Disable auto-indexing (Options -Indexes / autoindex off).', verify: 'Browse the directory URL.' });
  if (markup.missingAlt > 0 && markup.imageCount > 0) add({ id: 'img-alt', title: `${markup.missingAlt}/${markup.imageCount} image(s) without alt text`, severity: 'info', cwe: 'CWE-1059', evidence: 'Missing alt attributes', impact: 'Accessibility failure (WCAG 1.1.1); screen readers cannot describe the image.', remediation: 'Add meaningful alt text, or alt="" for decorative images.', verify: 'Inspect <img> tags.' });
  if (markup.htmlComments > 0 && !markup.commentsWithSecrets.length) { /* comments present but nothing sensitive — no finding */ }

  /* ---- forms ---- */
  const passwordForms = forms.filter((f) => f.hasPassword);
  if (passwordForms.length) {
    const insecure = passwordForms.filter((f) => /^http:/i.test(finalUrl) || (f.action && /^http:\/\//i.test(f.action)) || /action\s*=\s*["']http:\/\//i.test(html));
    if (insecure.length) add({ id: 'password-form-http', title: 'Password form submits over plain HTTP', severity: 'critical', cwe: 'CWE-319', evidence: `form action=${insecure[0].action || '(current page)'}`, impact: 'Credentials are sent in cleartext and can be captured or modified by a network attacker.', remediation: 'Serve the form and its action over HTTPS and redirect all HTTP to HTTPS.', verify: 'Inspect the <form> tag in page source.' });
    const noHttpsAction = passwordForms.filter((f) => f.action && /^http:\/\//i.test(f.action));
    if (noHttpsAction.length) add({ id: 'password-form-http-action', title: 'Login form posts to an http:// action', severity: 'high', cwe: 'CWE-319', evidence: noHttpsAction.map((f) => f.action).join(', '), impact: 'Even on an HTTPS page, posting to http:// leaks credentials in the clear.', remediation: 'Change the form action to an https:// URL.', verify: 'Inspect the <form> tag in page source.' });
    if (passwordForms.some((f) => !(f.method === 'post'))) add({ id: 'password-form-get', title: 'Login form uses GET', severity: 'medium', cwe: 'CWE-598', evidence: `method="${passwordForms.find((f) => f.method !== 'post').method}"`, impact: 'Credentials end up in the URL, browser history, server logs and Referer headers.', remediation: 'Use method="post" for all credential forms.', verify: 'Inspect the <form> tag in page source.' });
    const ac = passwordForms.flatMap((f) => f.inputs).filter((i) => i.type === 'password');
    if (ac.some((i) => i.autocomplete && /^on$/i.test(i.autocomplete))) add({ id: 'password-autocomplete-on', title: 'Password field explicitly enables autocomplete', severity: 'low', cwe: 'CWE-521', evidence: 'input[type=password][autocomplete=on]', impact: 'Not a direct attack, but prevents password-manager autofill policies and encourages weak reuse.', remediation: 'Use autocomplete="current-password" (or "new-password" for registration).', verify: 'Inspect the password input tag.' });
  }
  const loginForm = forms.find((f) => f.hasPassword && f.action && /^https?:\/\//i.test(f.action));
  if (loginForm) {
    let formHost = ''; try { formHost = new URL(loginForm.action).host; } catch { /* ignore */ }
    const pageHost = (() => { try { return new URL(finalUrl).host; } catch { return ''; } })();
    if (formHost && pageHost && formHost !== pageHost && !/login|auth|sso|account/i.test(loginForm.action)) add({ id: 'login-form-cross-origin', title: 'Login form posts credentials to a different origin', severity: 'medium', cwe: 'CWE-346', evidence: `form action=${loginForm.action} (page host ${pageHost})`, impact: 'If the destination host is not owned by the site operator, credentials are exfiltrated (phishing).', remediation: 'Post credentials only to the site\'s own HTTPS origin (or a documented SSO endpoint).', verify: 'Inspect the <form action>.' });
  }
  const csrfForms = forms.filter((f) => f.method === 'post' && f.inputs.some((i) => i.type === 'password'));
  const hasCsrfToken = forms.some((f) => f.inputs.some((i) => /csrf|xsrf|authenticity_token|_token/i.test(i.name || '')));
  if (csrfForms.length && !hasCsrfToken) add({ id: 'no-csrf-token', title: 'Login form has no visible CSRF token', severity: 'low', cwe: 'CWE-352', confidence: 0.5, evidence: 'No csrf/xsrf/_token hidden input found in forms', impact: 'If session cookies lack SameSite, an attacker site can log victims into the attacker\'s account (login CSRF) or perform actions as them.', remediation: 'Add a per-session CSRF token hidden input validated server-side, and set SameSite=Lax/Strict on cookies.', verify: 'Inspect all <form> hidden inputs and cookie SameSite flags.' });

  /* ---- technology versions + CVEs ---- */
  const versions = techVersions(headers, html, ctx.server);
  const banner = [headers.server || '', headers['x-powered-by'] || '', ctx.version || ''].join(' ');
  const bannerParts = [headers.server || '', headers['x-powered-by'] || '', ctx.version || ''].filter(Boolean);
  for (const rule of CVE_RULES) {
    let hit = false, version = null, basis = '';
    // 1. product name present in a banner, or in the detected tech list
    const bannerHit = rule.tech.test(banner) || versions.some((t) => rule.tech.test(t.name)) || rule.tech.test(techList);
    if (!bannerHit) continue;
    // 2. resolve a version: from the banner token itself, then from the structured version table
    const token = bannerParts.map((p) => (rule.tech.test(p) ? p : null)).find(Boolean) || (versions.find((t) => rule.tech.test(t.name)) ? `${versions.find((t) => rule.tech.test(t.name)).name} ${versions.find((t) => rule.tech.test(t.name)).version || ''}` : '');
    version = extractVersion(token) || versions.find((t) => rule.tech.test(t.name))?.version || null;
    if (rule.requireVersion && !version) continue;
    if (version && !rule.match(version)) continue;
    basis = token ? `Detected ${token.trim()}` : `Detected ${rule.component}`;
    add({ id: rule.id, title: `${rule.component}${version ? ' — detected ' + version : ''}`, severity: rule.severity, score: rule.cvss, cwe: rule.cwe, cve: rule.id.startsWith('CVE-') ? rule.id : null, confidence: version ? 0.85 : 0.4, category: 'component', source: basis, evidence: basis, impact: rule.summary, remediation: rule.remediation, verify: rule.verify });
  }
  for (const lib of OUTDATED_LIBS) {
    const m = lib.re.exec(html || '');
    if (!m) continue;
    const ver = m[1] || null;
    if (ver && !versionLt(ver, lib.min)) continue;
    if (out.some((v) => v.id === 'outdated-' + lib.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'))) continue;
    if (out.some((v) => v.category === 'component' && v.title.toLowerCase().includes(lib.name.toLowerCase()) && v.id.startsWith('CVE-'))) continue;
    add({ id: 'outdated-' + lib.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), title: `Outdated ${lib.name}${ver ? ' ' + ver : ''} detected (recommended ≥ ${lib.min})`, severity: lib.severity, cwe: lib.cwe, confidence: ver ? 0.85 : 0.5, category: 'component', evidence: `Page source references ${m[0].slice(0, 90)}`, impact: lib.advice, remediation: `Upgrade ${lib.name} to ${lib.min} or later.`, verify: 'Inspect the script URL/version in page source.' });
  }
  for (const pkg of parsePackageRefs(html)) {
    if (!pkg.version) continue;
    const rule = CVE_RULES.find((r) => new RegExp('^' + pkg.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i').test(r.tech.source));
    if (!rule || !rule.match(pkg.version)) continue;
    if (out.some((v) => v.id === rule.id)) continue;
    add({ id: rule.id + '-pkg', title: `${rule.component} — page loads ${pkg.name}@${pkg.version}`, severity: rule.severity, score: rule.cvss, cwe: rule.cwe, cve: rule.id.startsWith('CVE-') ? rule.id : null, confidence: 0.7, category: 'component', source: `CDN reference ${pkg.cdn}`, evidence: `${pkg.name}@${pkg.version} loaded from ${pkg.cdn}`, impact: rule.summary, remediation: rule.remediation, verify: rule.verify });
  }

  /* ---- exposed endpoints hinted by robots/sitemap/HTML ---- */
  if (robots?.exists) {
    const sens = sensitivePathsFromRobots(robots);
    const backups = sens.filter((p) => /\.(sql|zip|bak|tar|gz|7z|rar|old|swp|env|ini|conf|cfg|log|xml|json)$/i.test(p) || /\.git|\.env|backup|db|database|config/i.test(p));
    if (backups.length) add({ id: 'robots-sensitive', title: `robots.txt reveals ${backups.length} sensitive/backup path(s)`, severity: 'medium', cwe: 'CWE-538', owasp: 'A01:2021', evidence: backups.slice(0, 8).join(', '), impact: 'robots.txt is public; paths like /.git, /.env, /backup.zip or /admin are direct targets. If they exist, source code, credentials or databases leak.', remediation: 'Remove sensitive paths from robots.txt, deny them at the server/WAF and verify they return 404/403.', verify: `curl -s -o NUL -w "%{http_code}" ${origin}${backups[0]}` });
    else if (sens.length) add({ id: 'robots-interesting', title: `robots.txt discloses ${sens.length} interesting path(s)`, severity: 'low', cwe: 'CWE-538', evidence: sens.slice(0, 8).join(', '), impact: 'Attack surface map handed to anyone who reads robots.txt (admin panels, APIs, staging areas).', remediation: 'Do not list sensitive areas in robots.txt; use authentication/rate limits instead of obscurity.', verify: `curl -s -o NUL -w "%{http_code}" ${origin}${sens[0]}` });
    if ((robots.sitemaps || []).length) {
      const badSm = robots.sitemaps.filter((s) => !/^https:/i.test(s));
      if (badSm.length) add({ id: 'sitemap-http', title: 'Sitemap declared over http://', severity: 'info', cwe: 'CWE-319', evidence: badSm.join(', '), impact: 'Search engines may index the HTTP variant of the site.', remediation: 'Serve sitemap over https://.', verify: 'Read robots.txt Sitemap line.' });
    }
  }
  if (ctx.sitemap && Array.isArray(ctx.sitemap.sample)) {
    const adm = ctx.sitemap.sample.filter((u) => /admin|login|internal|private|staging|test|dev|dashboard|portal|backup|\.git/i.test(u));
    if (adm.length) add({ id: 'sitemap-sensitive', title: `Sitemap lists ${adm.length} sensitive-looking URL(s)`, severity: 'low', cwe: 'CWE-538', evidence: adm.slice(0, 6).join(', '), impact: 'Sitemaps are meant for crawlers but are public; they should not expose admin/staging endpoints.', remediation: 'Remove private endpoints from the public sitemap.', verify: 'Fetch the sitemap URLs.' });
  }

  /* ---- DNS / mail ---- */
  if (dns) {
    if (dns.dmarc && !dns.dmarc.raw && (dns.mx || []).length) add({ id: 'no-dmarc', title: 'No DMARC record', severity: 'medium', cwe: 'CWE-290', owasp: 'A07:2021', evidence: 'TXT _dmarc.<domain> returned no v=DMARC1 record', impact: 'Attackers can spoof mail from this domain (phishing, BEC) — receivers have no policy to quarantine or reject it.', remediation: 'Publish _dmarc.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com" (start with p=none to monitor, then enforce).', verify: 'nslookup -type=txt _dmarc.' + (dns.domain || 'example.com') });
    else if (dns.dmarc?.raw && dns.dmarc.policy === 'none') add({ id: 'dmarc-none', title: 'DMARC policy is p=none (monitor only)', severity: 'low', cwe: 'CWE-290', evidence: dns.dmarc.raw, impact: 'Spoofed mail is not quarantined or rejected.', remediation: 'Move to p=quarantine, then p=reject after reviewing reports.', verify: 'nslookup -type=txt _dmarc.' + (dns.domain || 'example.com') });
    if (dns.spf && !dns.spf.raw && (dns.mx || []).length) add({ id: 'no-spf', title: 'No SPF record', severity: 'medium', cwe: 'CWE-290', owasp: 'A07:2021', evidence: 'TXT <domain> returned no v=spf1 record', impact: 'Anyone can send mail claiming to be this domain; receivers cannot validate the sender.', remediation: 'Publish v=spf1 include:<your provider> -all and keep it under 10 DNS lookups.', verify: 'nslookup -type=txt ' + (dns.domain || 'example.com') });
    else if (dns.spf?.raw && !/\s-all\b/.test(dns.spf.raw)) add({ id: 'spf-soft', title: `SPF is permissive (${dns.spf.all || '~all'})`, severity: 'low', cwe: 'CWE-290', evidence: dns.spf.raw, impact: 'Spoofed mail is accepted or marked rather than rejected.', remediation: 'Finish the SPF record with -all after confirming all legitimate senders are listed.', verify: 'nslookup -type=txt ' + (dns.domain || 'example.com') });
    if (dns.dkim && !(dns.dkim.found || []).length && (dns.mx || []).length) add({ id: 'no-dkim', title: 'No DKIM key at common selectors', severity: 'low', cwe: 'CWE-290', evidence: 'Checked selectors: ' + (dns.dkim.selectorsChecked || 0), impact: 'Mail integrity is not cryptographically signed (or uses a custom selector not checked).', remediation: 'Configure DKIM signing and publish the public key at <selector>._domainkey.<domain>.', verify: 'nslookup -type=txt default._domainkey.' + (dns.domain || 'example.com') });
    if (dns.dnssec === false) add({ id: 'no-dnssec', title: 'DNSSEC not detected', severity: 'low', cwe: 'CWE-350', evidence: 'No AD flag on the DNS response', impact: 'DNS answers can be spoofed/cache-poisoned without detection.', remediation: 'Sign the zone (DS record at the registrar) if the registrar/TLD supports it.', verify: 'dig +dnssec <domain> NS' });
  }

  /* ---- exposed services (only if a port scan was explicitly requested) ---- */
  if (Array.isArray(ports) && ports.length) {
    if (isHttps && !hsts) add({ id: 'missing-hsts', title: 'Missing HTTP Strict-Transport-Security (HSTS)', severity: 'medium', cwe: 'CWE-319', owasp: 'A02:2021', evidence: 'No Strict-Transport-Security header on ' + finalUrl, impact: 'First-visit traffic and cookies can be downgraded to plain HTTP (SSL-stripping, session hijack on hostile networks).', remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload once every subdomain is HTTPS.', verify: 'curl -sI ' + origin });
    const open = ports.filter((p) => p.open);
    const risky = open.filter((p) => [21, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 27017].includes(p.port));
    if (risky.length) add({ id: 'risky-ports', title: `${risky.length} sensitive service port(s) reachable from the internet`, severity: 'high', cwe: 'CWE-668', owasp: 'A05:2021', evidence: risky.map((p) => `${p.port}/tcp`).join(', '), impact: 'Databases, RDP, VNC, SMB, Redis/Mongo/Elastic are high-value brute-force and RCE targets (ransomware entry points).', remediation: 'Close these ports to the internet, bind to localhost/VPC, require VPN/bastion, and enforce authentication.', verify: `Test from an external host: Test-NetConnection -ComputerName <ip> -Port ${risky[0].port}` });
    const infoPorts = open.filter((p) => [80, 443, 8080, 8443, 8000, 3000, 5000, 9000].includes(p.port));
    if (infoPorts.length > 1) add({ id: 'multi-web-ports', title: `${infoPorts.length} web ports reachable`, severity: 'info', cwe: 'CWE-668', evidence: infoPorts.map((p) => `${p.port}/tcp`).join(', '), impact: 'Alternate web ports may host admin consoles or stale versions without the protections of the main site.', remediation: 'Inventory every listener and retire unused ones.', verify: 'Browse each open web port.' });
  }

  return out;
}

/**
 * Turn vulnerability list into normalised case findings.
 * Each finding: { level, title, detail, vuln: {id, severity, score, cwe, owasp, cve, confidence, evidence, impact, remediation, verify} }
 */
export function vulnToFindings(vulns, source = 'web') {
  return (vulns || []).map((v) => {
    const sev = v.severity || 'info';
    const level = sev === 'critical' ? 'high' : sev === 'high' ? 'high' : sev === 'medium' ? 'medium' : sev === 'low' ? 'low' : 'info';
    const tags = [v.cve, v.cwe, v.owasp].filter(Boolean).join(' · ');
    const detail = [v.evidence, v.impact, v.remediation ? 'Fix: ' + v.remediation : '', v.verify ? 'Verify: ' + v.verify : ''].filter(Boolean).join(' — ');
    return {
      level, title: `[${sev.toUpperCase()}] ${v.title}${tags ? ' (' + tags + ')' : ''}`, detail,
      vuln: { id: v.id, severity: sev, score: v.score, cwe: v.cwe, owasp: v.owasp, cve: v.cve, confidence: v.confidence, evidence: v.evidence, impact: v.impact, remediation: v.remediation, verify: v.verify, category: v.category, source: v.source },
      source,
    };
  });
}

/** Severity counts + letter grade for a vulnerability list. */
export function vulnSummary(vulns) {
  const by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of vulns || []) { const s = String(v.severity || 'info').toLowerCase(); if (by[s] !== undefined) by[s]++; }
  const weighted = by.critical * 10 + by.high * 6 + by.medium * 3 + by.low * 1;
  const grade = by.critical ? 'F' : by.high ? 'E' : by.medium >= 2 ? 'D' : by.medium === 1 ? 'C' : by.low ? 'B' : 'A';
  return { total: (vulns || []).length, by, weighted, grade, riskScore: Math.min(100, weighted * 4) };
}

/**
 * Merge vulnerability lists from several modules into one de-duplicated list.
 * A vuln seen by two modules (e.g. missing CSP reported by domain and web) is kept once,
 * preferring the record with the higher confidence.
 */
export function mergeVulnerabilities(lists) {
  const map = new Map();
  for (const list of lists) {
    for (const v of list || []) {
      const key = v.id || v.title;
      const prev = map.get(key);
      if (!prev || (v.confidence || 0) > (prev.confidence || 0)) map.set(key, v);
    }
  }
  return [...map.values()].sort((a, b) => (sevRank(b.severity) - sevRank(a.severity)) || (b.score - a.score));
}

/** Compact one-line summary used in module `summary` strings. */
export function vulnBrief(vulns) {
  const s = vulnSummary(vulns);
  if (!s.total) return 'no passive vulnerabilities detected';
  const parts = Object.entries(s.by).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`);
  return `${s.total} vuln(s) ${parts.join(' / ')} · grade ${s.grade}`;
}
