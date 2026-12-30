import fs from 'node:fs';
import path from 'node:path';
import { analyzeFile } from '../core/exif.mjs';
import { toDms } from '../core/geo.mjs';
import { fmtBytes, truncate } from '../core/util.mjs';

const FIELD_LABELS = {
  make: 'Camera make', model: 'Camera model', lensModel: 'Lens', lensMake: 'Lens make', software: 'Software', dateTimeOriginal: 'Captured at',
  dateTimeDigitized: 'Digitised at', modifyDate: 'Modified at', artist: 'Artist', copyright: 'Copyright', imageDescription: 'Description',
  userComment: 'Comment', exposureTimeText: 'Exposure', fNumberText: 'Aperture', iso: 'ISO', focalLengthText: 'Focal length', focalLength35: 'Focal length (35 mm)',
  flash: 'Flash', orientation: 'Orientation', dimensions: 'Dimensions', bodySerialNumber: 'Camera serial', lensSerialNumber: 'Lens serial',
  cameraOwnerName: 'Camera owner', imageUniqueId: 'Image unique ID', xResolution: 'X resolution', yResolution: 'Y resolution',
  title: 'Title', subject: 'Subject', author: 'Author', lastModifiedBy: 'Last modified by', company: 'Company', manager: 'Manager',
  created: 'Created', modified: 'Modified', revision: 'Revision', pages: 'Pages', words: 'Words', application: 'Application',
  appVersion: 'App version', template: 'Template', totalTime: 'Total editing time (min)', lastPrinted: 'Last printed', keywords: 'Keywords',
  category: 'Category', comments: 'Comments', contentStatus: 'Content status', language: 'Language', identifier: 'Identifier', pdfVersion: 'PDF version',
  creator: 'Creator tool', producer: 'Producer', creationDate: 'Created', pagesCount: 'Pages', hyperlinkBase: 'Hyperlink base', format: 'Format',
  editingDuration: 'Editing duration', generator: 'Generator', titleTag: 'Title', jpegComment: 'JPEG comment', pngAuthor: 'Author',
};

export function fieldLabel(k) {
  if (FIELD_LABELS[k]) return FIELD_LABELS[k];
  if (k.startsWith('png:')) return 'PNG ' + k.slice(4);
  if (k.startsWith('meta:')) return 'Meta ' + k.slice(5);
  return k.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase());
}

export async function runMeta(files, opts = {}) {
  const started = Date.now();
  const list = (Array.isArray(files) ? files : [files]).filter(Boolean);
  if (!list.length) throw new Error('no file specified');
  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  const analyzed = [];
  for (const f of list) {
    if (!fs.existsSync(f)) throw new Error(`file not found: ${f}`);
    const info = analyzeFile(f);
    analyzed.push(info);
    const isImg = ['jpeg', 'png', 'gif', 'webp', 'tiff', 'heic'].includes(info.kind);
    const ftype = isImg ? 'image' : 'file';
    const fval = path.basename(info.path);
    const fields = info.fields || {};
    const nodeProps = {
      path: info.path, kind: info.kind, magic: info.magic, bytes: info.size, sizeText: fmtBytes(info.size), sha256: info.sha256, md5: info.md5,
      fields, gps: info.gps, privacy: info.privacy,
    };
    nodes.push({ type: ftype, value: fval, label: fval, props: nodeProps, confidence: 1 });
    links.push({ from: '@query', to: { type: ftype, value: fval }, label: 'analysed file', confidence: 1 });
    evidence.push({ tool: 'meta', url: `file:${info.name}`, sha256: info.sha256, bytes: info.size, note: `SHA-256 recorded for ${info.name} (${info.size} bytes) — computed from the file bytes` });

    if (info.gps) {
      const locVal = `${Number(info.gps.lat).toFixed(6)},${Number(info.gps.lon).toFixed(6)}`;
      nodes.push({ type: 'location', value: locVal, label: locVal, props: { lat: info.gps.lat, lon: info.gps.lon, alt: info.gps.alt, dms: `${toDms(info.gps.lat, true)} ${toDms(info.gps.lon, false)}`, timestamp: info.gps.timestamp, timestampAssumedUTC: !!info.gps.timestamp, source: 'EXIF GPS' }, confidence: 0.98 });
      links.push({ from: { type: ftype, value: fval }, to: { type: 'location', value: locVal }, label: 'GPS coordinates', confidence: 0.98 });
      pivots.push({ label: `Geolocate ${locVal} (POIs, reverse geocode, shadow)`, cmd: `panoptes geo --exif "${info.path}"`, why: 'EXIF GPS + timestamp from this file' });
      findings.push({ level: 'high', title: `GPS location embedded in ${info.name}`, detail: `${info.gps.lat}, ${info.gps.lon}${info.gps.alt != null ? ` · altitude ${info.gps.alt} m` : ''}${info.gps.timestamp ? ` · GPS time ${info.gps.timestamp} UTC` : ''}${info.gps.direction != null ? ` · heading ${info.gps.direction}°` : ''} · WGS-84 map datum ${info.gps.mapDatum || 'assumed'}` });
    }
    const people = [];
    if (fields.artist || fields.xAuthor) people.push({ name: fields.artist || fields.xAuthor, role: 'creator / artist' });
    if (fields.author && !people.some((p) => p.name === fields.author)) people.push({ name: fields.author, role: 'document author' });
    if (fields.lastModifiedBy && !people.some((p) => p.name === fields.lastModifiedBy)) people.push({ name: fields.lastModifiedBy, role: 'last modified by' });
    if (fields.cameraOwnerName && !people.some((p) => p.name === fields.cameraOwnerName)) people.push({ name: fields.cameraOwnerName, role: 'camera owner' });
    for (const p of people) {
      nodes.push({ type: 'person', value: p.name, label: p.name, props: { role: p.role, file: fval }, confidence: 0.8 });
      links.push({ from: { type: ftype, value: fval }, to: { type: 'person', value: p.name }, label: p.role, confidence: 0.8 });
      findings.push({ level: 'medium', title: `Identity metadata in ${info.name}: ${p.name}`, detail: `${p.role}${p.role === 'last modified by' && fields.author && fields.author !== p.name ? ` (originating author: ${fields.author})` : ''} — names often map to usernames, email patterns and company accounts.` });
    }
    if (fields.company || fields.manager) {
      const orgName = fields.company || fields.manager;
      nodes.push({ type: 'org', value: orgName, props: { role: fields.company ? 'company' : 'manager', file: fval }, confidence: 0.8 });
      links.push({ from: { type: ftype, value: fval }, to: { type: 'org', value: orgName }, label: fields.company ? 'company' : 'manager', confidence: 0.8 });
      if (fields.company) findings.push({ level: 'medium', title: `Organisation metadata in ${info.name}: ${fields.company}`, detail: fields.manager ? `Manager: ${fields.manager}` : 'Company property in document metadata.' });
    }
    if (fields.hyperlinkBase || fields.template) findings.push({ level: 'low', title: `Internal paths in ${info.name}`, detail: [fields.hyperlinkBase && 'Hyperlink base: ' + fields.hyperlinkBase, fields.template && 'Template: ' + fields.template].filter(Boolean).join(' · ') });
    // privacy summary
    if (info.privacy.score > 0) {
      findings.push({ level: info.privacy.level === 'high' ? 'high' : info.privacy.level === 'medium' ? 'medium' : 'low', title: `Metadata privacy risk ${info.privacy.score}/100 (${info.privacy.level}) — ${info.name}`, detail: info.privacy.flags.map((f) => f.text).join(' · ') });
      if (info.privacy.score >= 25) findings.push({ level: 'info', title: `Strip metadata before sharing ${info.name}`, detail: `Tools: exiftool -all= "${info.name}" · mat2 "${info.name}" · or re-encode / "remove properties" in your editor.` });
    } else findings.push({ level: 'info', title: `No identifying metadata found in ${info.name}`, detail: `Kind ${info.kind} · SHA-256 ${info.sha256.slice(0, 24)}…` });

    const fv = Object.entries(fields).filter(([k, v]) => v != null && v !== '' && !k.startsWith('png:') || k.startsWith('png:')).slice(0, 30);
    if (fv.length) findings.push({ level: 'info', title: `${info.name}: ${fv.length} metadata field(s)`, detail: fv.slice(0, 10).map(([k, v]) => `${fieldLabel(k)}: ${truncate(typeof v === 'object' ? JSON.stringify(v) : v, 60)}`).join(' · ') });
  }

  // pivots
  for (const a of analyzed) {
    if (a.gps) pivots.push({ label: `Geolocate GPS from ${a.name}`, cmd: `panoptes geo --exif "${a.path}"`, why: 'Reverse geocode, nearby POIs and shadow analysis' });
    for (const p of [a.fields.artist, a.fields.author, a.fields.lastModifiedBy].filter(Boolean).slice(0, 1)) {
      const local = String(p).split(/[<\s(]/)[0].toLowerCase().replace(/[^a-z0-9._-]/g, '');
      if (local.length >= 3) pivots.push({ label: `Try username "${local}" from metadata name "${p}"`, cmd: `panoptes user ${local}`, why: 'Metadata names are often reused as handles or email local-parts' });
    }
  }

  const summary = analyzed.map((a) => `${a.name} (${a.kind}, ${fmtBytes(a.size)}, risk ${a.privacy.score})${a.gps ? ' GPS ' + a.gps.lat + ',' + a.gps.lon : ''}`).join(' · ');
  const first = analyzed[0];
  return {
    module: 'meta', selector: first.path, queryType: 'file', title: `Metadata forensics · ${analyzed.length === 1 ? first.name : analyzed.length + ' files'}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { files: analyzed.map((a) => ({ ...a, fields: a.fields })) },
    ms: Date.now() - started,
  };
}
