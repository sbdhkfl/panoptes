import fs from 'node:fs';
import path from 'node:path';
import { sha256, isoNow, slug, unique } from './util.mjs';

/**
 * Case graph — the fusion layer. Every module contributes typed nodes, typed links
 * and evidence (SHA-256 of the raw source). Nodes referenced across modules merge
 * into one entity, which is what turns separate lookups into an investigation.
 */

export const NODE_TYPES = {
  case: { icon: '🗂', color: '#9fb3c8', label: 'Case' },
  handle: { icon: '👤', color: '#3ee8ff', label: 'Username' },
  account: { icon: '🌐', color: '#57f2a4', label: 'Account' },
  person: { icon: '🪪', color: '#b98bff', label: 'Identity' },
  email: { icon: '✉', color: '#ffb547', label: 'Email' },
  domain: { icon: '🏷', color: '#ff7ab6', label: 'Domain' },
  subdomain: { icon: '🔗', color: '#ff9ac9', label: 'Subdomain' },
  ip: { icon: '📡', color: '#6fa8ff', label: 'IP address' },
  asn: { icon: '🛰', color: '#6fa8ff', label: 'ASN' },
  org: { icon: '🏢', color: '#ffd166', label: 'Organisation' },
  cert: { icon: '🔐', color: '#57f2a4', label: 'Certificate' },
  location: { icon: '📍', color: '#ff5d6c', label: 'Location' },
  poi: { icon: '📌', color: '#ff9f5a', label: 'Nearby POI' },
  file: { icon: '📄', color: '#c7d6e4', label: 'File' },
  image: { icon: '🖼', color: '#c7d6e4', label: 'Image' },
  crypto: { icon: '₿', color: '#f7931a', label: 'Crypto address' },
  tracker: { icon: '📈', color: '#ff7ab6', label: 'Tracker' },
  tech: { icon: '⚙', color: '#9fb3c8', label: 'Technology' },
  service: { icon: '☁', color: '#3ee8ff', label: 'Web service' },
  port: { icon: '🚪', color: '#ffb547', label: 'Open port' },
  vuln: { icon: '⚠', color: '#ff5d6c', label: 'Vulnerability' },
  breach: { icon: '🔓', color: '#ff8a5c', label: 'Breach source' },
  note: { icon: '📝', color: '#9fb3c8', label: 'Note' },
};

const LOWERCASE_TYPES = new Set(['handle', 'account', 'person', 'email', 'domain', 'subdomain', 'ip', 'asn', 'org', 'cert', 'crypto', 'tracker', 'tech', 'service', 'port', 'vuln', 'location', 'poi']);

export function normValue(type, value) {
  let v = String(value ?? '').trim();
  if (type === 'handle') v = v.replace(/^@+/, '');
  if (type === 'domain' || type === 'subdomain' || type === 'email') v = v.replace(/\.$/, '');
  if (LOWERCASE_TYPES.has(type)) v = v.toLowerCase();
  return v;
}
export const nodeId = (type, value) => `${type}:${normValue(type, value)}`;

function isPlainObject(v) { return v && typeof v === 'object' && !Array.isArray(v); }
function mergeProps(oldP, newP) {
  const out = { ...oldP };
  for (const [k, v] of Object.entries(newP || {})) {
    if (v === undefined || v === null || v === '') continue;
    if (isPlainObject(v) && isPlainObject(out[k])) out[k] = mergeProps(out[k], v);
    else if (Array.isArray(v)) out[k] = unique([...(Array.isArray(out[k]) ? out[k] : out[k] != null ? [out[k]] : []), ...v]);
    else if (out[k] === undefined || out[k] === null || out[k] === '') out[k] = v;
    else if (out[k] !== v && typeof out[k] !== 'object' && typeof v !== 'object') out[k] = v; // newer info wins
  }
  return out;
}

export class Case {
  constructor({ id, title } = {}) {
    this.format = 'panoptes-case';
    this.version = 1;
    this.id = id || 'case';
    this.title = title || id || 'Untitled case';
    this.createdAt = isoNow();
    this.updatedAt = this.createdAt;
    this.nodes = new Map();
    this.links = [];
    this.evidence = [];
    this.findings = [];
    this.runs = [];
    this.pivots = [];
    this.tags = [];
  }

  addNode(type, value, props = {}, opts = {}) {
    if (value === undefined || value === null || value === '') return null;
    if (!NODE_TYPES[type]) type = 'note';
    const v = normValue(type, value);
    const id = `${type}:${v}`;
    let n = this.nodes.get(id);
    if (!n) {
      n = { id, type, value: v, label: opts.label || v, props: {}, sources: [], confidence: 0, firstSeen: isoNow() };
      this.nodes.set(id, n);
      this.updatedAt = isoNow();
    }
    if (opts.label && !n.labelExplicit) { n.label = opts.label; n.labelExplicit = true; }
    n.props = mergeProps(n.props, props);
    if (opts.source) n.sources = unique([...n.sources, opts.source]);
    n.confidence = Math.max(n.confidence, opts.confidence ?? 0.8);
    return id;
  }

  ref(x) {
    if (x == null) return null;
    if (typeof x === 'string') return x.includes(':') ? x : null;
    if (typeof x === 'object' && x.type && x.value !== undefined) return this.addNode(x.type, x.value, x.props || {}, { source: x.source, label: x.label, confidence: x.confidence });
    return null;
  }

  addLink(from, to, label, opts = {}) {
    const a = this.ref(from), b = this.ref(to);
    if (!a || !b || a === b) return null;
    const key = `${a}|${b}|${label}`;
    const revKey = `${b}|${a}|${label}`;
    let l = this.links.find((x) => x.key === key || x.key === revKey);
    if (!l) {
      l = { key, from: a, to: b, label, sources: [], confidence: opts.confidence ?? 0.8, evidence: [] };
      this.links.push(l);
    }
    if (opts.source) l.sources = unique([...l.sources, opts.source]);
    if (opts.evidence) l.evidence = unique([...l.evidence, opts.evidence]);
    l.confidence = Math.max(l.confidence, opts.confidence ?? 0.8);
    this.updatedAt = isoNow();
    return l;
  }

  addEvidence({ tool, url, body, note, fetchedAt, sha256: preHash, bytes: preBytes } = {}) {
    if (!tool) return null;
    const buf = body == null ? null : (Buffer.isBuffer(body) ? body : Buffer.from(String(body)));
    const hash = preHash || sha256(buf || Buffer.alloc(0));
    const bytes = preBytes != null ? preBytes : (buf ? buf.length : 0);
    const existing = this.evidence.find((e) => e.sha256 === hash && e.url === (url || null) && e.tool === tool);
    if (existing) return existing.id;
    const id = 'ev:' + hash.slice(0, 12) + '-' + (this.evidence.length + 1);
    this.evidence.push({ id, tool, url: url || null, note: note || '', sha256: hash, bytes, fetchedAt: fetchedAt || isoNow() });
    this.updatedAt = isoNow();
    return id;
  }

  addFinding(level, title, detail, opts = {}) {
    const f = { level: ['info', 'low', 'medium', 'high'].includes(level) ? level : 'info', title, detail, source: opts.source || null, evidence: opts.evidence || null };
    if (opts.vuln) f.vuln = opts.vuln;
    // vulnerability findings dedupe by vuln id so a domain+web run on the same target does not double-report
    const dup = this.findings.find((x) => (opts.vuln && x.vuln && x.vuln.id === opts.vuln.id) || (x.title === title && x.detail === detail));
    if (dup) {
      if (opts.vuln && dup.vuln && (opts.vuln.confidence || 0) > (dup.vuln.confidence || 0)) { dup.vuln = opts.vuln; dup.detail = detail; dup.level = f.level; }
      return dup;
    }
    this.findings.push(f);
    return f;
  }

  /** Link a node to the case's primary selector node. */
  linkQuery(to, label, opts = {}) {
    const q = this.queryId;
    if (!q) return this.addLink(to, to, label, opts);
    const from = opts.direction === 'in' ? this.ref(to) : q;
    const dest = opts.direction === 'in' ? q : this.ref(to);
    return this.addLink(from, dest, label, opts);
  }

  ingest(result) {
    const { module, selector, title, summary } = result;
    const started = Date.now();
    if (!this.nodes.size) {
      const qType = result.queryType || 'note';
      this.queryId = this.addNode(qType, selector, { query: true, selector, module }, { source: module, label: selector, confidence: 1 });
      this.addNode('case', this.id, { title: this.title }, { source: module });
      this.addLink({ type: 'case', value: this.id }, this.queryId, 'investigates', { source: module, confidence: 1 });
    }
    let added = 0;
    // evidence first so links can reference hashes
    const evMap = [];
    for (const ev of result.evidence || []) {
      const id = this.addEvidence({ ...ev, tool: ev.tool || module });
      evMap.push({ id, note: ev.note || '' });
    }
    for (const n of result.nodes || []) {
      const before = this.nodes.size;
      this.addNode(n.type, n.value, n.props || {}, { source: module, label: n.label, confidence: n.confidence });
      if (this.nodes.size > before) added++;
    }
    for (const l of result.links || []) {
      let from = l.from, to = l.to;
      if (from === '@query') from = this.queryId;
      if (to === '@query') to = this.queryId;
      this.addLink(this.ref(from), this.ref(to), l.label || 'related to', { source: module, confidence: l.confidence, evidence: l.evidence });
    }
    for (const f of result.findings || []) this.addFinding(f.level, f.title, f.detail, { source: module, evidence: f.evidence, vuln: f.vuln });
    for (const p of result.pivots || []) {
      if (!this.pivots.some((x) => x.cmd === p.cmd)) this.pivots.push({ ...p, source: module });
    }
    const run = { at: isoNow(), module, selector, title: title || module, summary: summary || '', ms: result.ms ?? (Date.now() - started), nodesAdded: added, evidence: evMap.length };
    this.runs.push(run);
    this.updatedAt = isoNow();
    return run;
  }

  stats() {
    const byType = {};
    for (const n of this.nodes.values()) byType[n.type] = (byType[n.type] || 0) + 1;
    const byLevel = {};
    for (const f of this.findings) byLevel[f.level] = (byLevel[f.level] || 0) + 1;
    const bySeverity = {};
    for (const f of this.findings) if (f.vuln) bySeverity[f.vuln.severity] = (bySeverity[f.vuln.severity] || 0) + 1;
    return { nodes: this.nodes.size, links: this.links.length, evidence: this.evidence.length, findings: this.findings.length, runs: this.runs.length, byType, byLevel, bySeverity, vulns: Object.values(bySeverity).reduce((a, b) => a + b, 0) };
  }

  /** Automatically suggest next investigative steps (pivots) from the graph. */
  suggestedPivots() {
    const out = [];
    const ran = new Set(this.runs.map((r) => `${r.module}:${r.selector.toLowerCase()}`));
    const add = (label, cmd, why) => { if (!out.some((p) => p.cmd === cmd) && !ran.has(cmd.replace(/^panoptes\s+/, '').replace(/^(\S+)\s+/, '$1:'))) out.push({ label, cmd, why, auto: true }); };
    for (const n of this.nodes.values()) {
      if (n.type === 'email') {
        const [local, dom] = n.value.split('@');
        add(`Run username scan for "${local}"`, `panoptes user ${local}`, 'Email local-parts are often reused as usernames across platforms');
        if (dom) add(`Enumerate domain ${dom}`, `panoptes domain ${dom}`, 'The email domain links to infrastructure, MX and certificates');
      }
      if (n.type === 'handle') {
        add(`Pivot handle ${n.value}`, `panoptes user ${n.value}`, 'Run the full cross-platform username scan');
      }
      if (n.type === 'domain') {
        add(`Website teardown of ${n.value}`, `panoptes web https://${n.value}`, 'Fingerprint the site, scrape entities and trackers');
        const ip = n.props?.a?.[0] || n.props?.ip;
        if (ip) add(`Inspect IP ${ip}`, `panoptes ip ${ip}`, 'Map hosting, ASN and geolocation');
      }
      if (n.type === 'subdomain') add(`Probe subdomain ${n.value}`, `panoptes web https://${n.value}`, 'Certificate-transparency subdomains often expose forgotten services');
      if (n.type === 'ip' && !this.runs.some((r) => r.module === 'ip')) add(`Inspect IP ${n.value}`, `panoptes ip ${n.value}`, 'RDAP network ownership, reverse DNS and geolocation');
      if (n.type === 'location' && n.props?.lat != null) add(`Nearby POIs around ${n.props.lat}, ${n.props.lon}`, `panoptes geo ${n.props.lat},${n.props.lon}`, 'Identify the exact spot from buildings, shops and landmarks');
    }
    return out.concat(this.pivots.filter((p) => !out.some((o) => o.cmd === p.cmd))).slice(0, 16);
  }

  toJSON() {
    return {
      format: this.format, version: this.version, id: this.id, title: this.title, createdAt: this.createdAt, updatedAt: this.updatedAt,
      queryId: this.queryId || null,
      nodes: [...this.nodes.values()], links: this.links, evidence: this.evidence, findings: this.findings, runs: this.runs,
      pivots: this.suggestedPivots(), tags: this.tags,
    };
  }

  static fromJSON(j) {
    const c = new Case({ id: j.id, title: j.title });
    c.createdAt = j.createdAt || c.createdAt; c.updatedAt = j.updatedAt || c.updatedAt;
    c.queryId = j.queryId || null;
    for (const n of j.nodes || []) c.nodes.set(n.id, { ...n, props: n.props || {}, sources: n.sources || [], confidence: n.confidence ?? 0.8 });
    c.links = (j.links || []).map((l) => ({ ...l }));
    c.evidence = j.evidence || []; c.findings = j.findings || []; c.runs = j.runs || []; c.tags = j.tags || [];
    c.pivots = j.pivots || [];
    return c;
  }

  save(dir) {
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `${slug(this.id)}.json`);
    fs.writeFileSync(file, JSON.stringify(this.toJSON(), null, 2));
    return file;
  }

  static load(file) {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (j.format !== 'panoptes-case') throw new Error('not a panoptes case file');
    return Case.fromJSON(j);
  }

  static findCase(dir, ref) {
    const direct = path.join(dir, `${slug(ref)}.json`);
    if (fs.existsSync(direct)) return direct;
    const matches = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.json') && f.toLowerCase().includes(String(ref).toLowerCase())) : [];
    if (matches.length === 1) return path.join(dir, matches[0]);
    if (fs.existsSync(ref) && ref.endsWith('.json')) return ref;
    return null;
  }
}
