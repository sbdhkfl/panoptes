import fs from 'node:fs';
import path from 'node:path';
import { Case } from '../core/graph.mjs';
import { casesDir, slug, detectType } from '../core/util.mjs';
import { renderReport } from '../report/html.mjs';
import { runUser } from './user.mjs';
import { runEmail } from './email.mjs';
import { runDomain } from './domain.mjs';
import { runIp, runAsn } from './ip.mjs';
import { runGeo } from './geo.mjs';
import { runMeta } from './meta.mjs';
import { runWeb } from './web.mjs';

export const MODULES = ['auto', 'user', 'email', 'domain', 'ip', 'asn', 'geo', 'meta', 'web'];

export function autoModule(selector, opts = {}) {
  const s = String(selector || '').trim();
  if (opts.exif || opts.at) return 'geo';
  if (/^AS\d+$/i.test(s)) return 'asn';
  const t = detectType(s);
  if (t) return t;
  return null;
}

export async function runModule(module, selector, opts = {}) {
  switch (module) {
    case 'user': return runUser(selector, opts);
    case 'email': return runEmail(selector, opts);
    case 'domain': return runDomain(selector, opts);
    case 'ip': return runIp(selector, opts);
    case 'asn': return runAsn(selector, opts);
    case 'geo': return runGeo(selector, opts);
    case 'meta': return runMeta(opts.files || selector, opts);
    case 'web': return runWeb(selector, opts);
    default: throw new Error(`unknown module "${module}" (choose from ${MODULES.filter((m) => m !== 'auto').join(', ')})`);
  }
}

/** Run a module, ingest its result into a case, save JSON + HTML report. */
export async function investigate({ module = 'auto', selector, opts = {}, caseName = null, dir = casesDir(), save = true, keep = false } = {}) {
  const mod = module === 'auto' ? autoModule(selector, opts) : module;
  if (!mod) throw new Error(`could not auto-detect the selector type of "${selector}" — pass a module explicitly (${MODULES.filter((m) => m !== 'auto').join(', ')})`);
  const baseName = mod === 'geo' && (opts.exif || opts.at) ? (opts.exif || opts.at) : selector;
  const firstPath = Array.isArray(baseName) ? baseName[0] : baseName;
  const idSource = (mod === 'meta' || (mod === 'geo' && opts.exif && !opts.at)) ? path.basename(String(firstPath || 'case')).replace(/\.[a-z0-9]{1,8}$/i, '') : baseName;
  const id = slug(caseName || (mod === 'geo' && opts.at && !opts.exif ? `place-${baseName}` : idSource));
  const jsonPath = path.join(dir, id + '.json');
  const htmlPath = path.join(dir, id + '.html');
  let c = null;
  if (keep && fs.existsSync(jsonPath)) { try { c = Case.load(jsonPath); } catch { c = null; } }
  const started = Date.now();
  const result = await runModule(mod, selector, opts);
  if (!c) c = new Case({ id, title: `${mod.toUpperCase()} · ${idSource}` });
  c.title = c.title || `${mod.toUpperCase()} · ${idSource}`;
  const run = c.ingest(result);
  let json = null, html = null;
  if (save) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(jsonPath, JSON.stringify(c.toJSON(), null, 2));
    fs.writeFileSync(htmlPath, renderReport(c.toJSON()));
    json = jsonPath; html = htmlPath;
  }
  return { case: c, result, module: mod, run, jsonPath: json, htmlPath: html, elapsedMs: Date.now() - started };
}

/** Load a case by id/filename and (re)render its report. */
export function writeReport(caseRef, dir = casesDir(), outFile = null) {
  const file = Case.findCase(dir, caseRef);
  if (!file) throw new Error(`case not found: ${caseRef}`);
  const c = Case.load(file);
  const html = renderReport(c.toJSON());
  const out = outFile || path.join(path.dirname(file), path.basename(file, '.json') + '.html');
  fs.writeFileSync(out, html);
  return { case: c, htmlPath: out };
}
