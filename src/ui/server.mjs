import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { Case } from '../core/graph.mjs';
import { casesDir, slug, VERSION } from '../core/util.mjs';
import { renderReport } from '../report/html.mjs';
import { investigate, MODULES, autoModule } from '../modules/run.mjs';
import { vulnSummary } from '../core/vulns.mjs';
import { workbenchHtml } from './workbench.mjs';

function send(res, status, type, body, extra = {}) {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra });
  res.end(body);
}
function sendJson(res, status, obj) { send(res, status, 'application/json; charset=utf-8', JSON.stringify(obj)); }

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size > 256 * 1024) { reject(new Error('request body too large')); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function listCases(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json'))) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      if (j.format !== 'panoptes-case') continue;
      const bySev = {};
      for (const f of j.findings || []) if (f.vuln) bySev[f.vuln.severity] = (bySev[f.vuln.severity] || 0) + 1;
      out.push({ id: j.id, title: j.title, updatedAt: j.updatedAt, createdAt: j.createdAt, runs: (j.runs || []).length, stats: { nodes: (j.nodes || []).length, links: (j.links || []).length, evidence: (j.evidence || []).length, findings: (j.findings || []).length, vulns: Object.values(bySev).reduce((a, b) => a + b, 0), bySeverity: bySev } });
    } catch { /* skip broken case files */ }
  }
  return out.sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
}

/** Create the workbench HTTP server. If dir is given, cases live there (tests). */
export function createWorkbenchServer({ dir = casesDir(), defaultModule = null } = {}) {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const pathname = decodeURIComponent(url.pathname);
    try {
      if (req.method === 'GET' && pathname === '/') return send(res, 200, 'text/html; charset=utf-8', workbenchHtml());
      if (req.method === 'GET' && pathname === '/api/health') return sendJson(res, 200, { ok: true, name: 'panoptes', version: VERSION, modules: MODULES });
      if (req.method === 'GET' && pathname === '/api/cases') return sendJson(res, 200, { ok: true, cases: listCases(dir) });
      if (req.method === 'POST' && pathname === '/api/run') {
        let body;
        try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { ok: false, error: 'invalid JSON body' }); }
        const module = body.module || 'auto';
        let selector = body.selector;
        const options = body.options && typeof body.options === 'object' ? body.options : {};
        if (!MODULES.includes(module)) return sendJson(res, 400, { ok: false, error: `unknown module (${MODULES.join(', ')})` });
        if (module === 'meta') { if (!Array.isArray(options.files) || !options.files.length) return sendJson(res, 400, { ok: false, error: 'meta module requires options.files[]' }); selector = options.files[0]; for (const f of options.files) if (!path.isAbsolute(f)) return sendJson(res, 400, { ok: false, error: 'meta needs an absolute file path, e.g. C:\\\\Users\\\\you\\\\Pictures\\\\photo.jpg' }); }
        if (module === 'geo' && options.exif) { if (!path.isAbsolute(options.exif)) return sendJson(res, 400, { ok: false, error: 'exif option requires an absolute file path' }); selector = selector || options.exif; }
        if (typeof selector !== 'string' || selector.length > 2048) return sendJson(res, 400, { ok: false, error: 'selector is required' });
        if (!module || module === 'auto') { const auto = autoModule(selector, options); if (!auto) return sendJson(res, 400, { ok: false, error: 'could not auto-detect selector type — choose a module' }); }
        try {
          const out = await investigate({ module, selector, opts: options, caseName: body.caseName || null, dir, save: true });
          const vulns = out.result.data?.vulnSummary || (out.result.data?.vulns ? vulnSummary(out.result.data.vulns) : null);
          const vulnText = vulns && vulns.total ? `${vulns.total} vulnerability finding(s) — grade ${vulns.grade} (${Object.entries(vulns.by).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(' / ')})` : null;
          return sendJson(res, 200, { ok: true, case: out.case.id, module: out.module, summary: out.result.summary, title: out.case.title, elapsedMs: out.elapsedMs, reportUrl: `/case/${encodeURIComponent(out.case.id)}/report`, vulns: vulnText, vulnSummary: vulns || null });
        } catch (e) { return sendJson(res, 422, { ok: false, error: e.message || String(e) }); }
      }
      const repMatch = /^\/case\/([^/]+)\/report$/.exec(pathname);
      if (req.method === 'GET' && repMatch) {
        const id = repMatch[1];
        const file = path.join(dir, `${slug(id)}.json`);
        if (!fs.existsSync(file)) return send(res, 404, 'text/plain; charset=utf-8', 'case not found');
        const c = Case.load(file);
        return send(res, 200, 'text/html; charset=utf-8', renderReport(c.toJSON()));
      }
      const caseMatch = /^\/api\/case\/([^/]+)$/.exec(pathname);
      if (caseMatch) {
        const id = caseMatch[1];
        const file = path.join(dir, `${slug(id)}.json`);
        if (req.method === 'GET') {
          if (!fs.existsSync(file)) return sendJson(res, 404, { ok: false, error: 'case not found' });
          return send(res, 200, 'application/json; charset=utf-8', fs.readFileSync(file, 'utf8'));
        }
        if (req.method === 'DELETE') {
          if (!fs.existsSync(file)) return sendJson(res, 404, { ok: false, error: 'case not found' });
          fs.unlinkSync(file);
          const htmlFile = path.join(dir, `${slug(id)}.html`);
          if (fs.existsSync(htmlFile)) fs.unlinkSync(htmlFile);
          return sendJson(res, 200, { ok: true, deleted: id });
        }
      }
      return sendJson(res, 404, { ok: false, error: 'not found' });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message || String(e) });
    }
  });
  return server;
}

export async function startWorkbench({ port = 7777, dir = casesDir(), open = false, defaultModule = null } = {}) {
  const server = createWorkbenchServer({ dir, defaultModule });
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port + attempt, '127.0.0.1', () => { server.removeListener('error', reject); resolve(); }); });
      const actualPort = server.address().port;
      const url = `http://127.0.0.1:${actualPort}/`;
      if (open) {
        try {
          const { spawn } = await import('node:child_process');
          const cmd = process.platform === 'win32' ? 'cmd' : process.platform === 'darwin' ? 'open' : 'xdg-open';
          const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
          spawn(cmd, args, { stdio: 'ignore', detached: true }).unref();
        } catch { /* ignore */ }
      }
      return { server, port: actualPort, url };
    } catch (e) {
      if (e.code !== 'EADDRINUSE') throw e;
    }
  }
  throw new Error('could not find a free port for the workbench');
}
