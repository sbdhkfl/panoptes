import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { sha256, md5 } from './util.mjs';

/**
 * Offline file-forensics engine: JPEG EXIF + GPS, PNG text chunks, PDF info/XMP,
 * OOXML (docx/xlsx/pptx) and ODF document properties, HTML metadata, hashes and a
 * privacy-risk score. Pure Node, no dependencies.
 */

const TAG_IFD0 = {
  0x0100: 'imageWidth', 0x0101: 'imageHeight', 0x010e: 'imageDescription', 0x010f: 'make', 0x0110: 'model', 0x0112: 'orientation',
  0x011a: 'xResolution', 0x011b: 'yResolution', 0x0128: 'resolutionUnit', 0x0131: 'software', 0x0132: 'modifyDate', 0x013b: 'artist',
  0x013c: 'hostComputer', 0x8298: 'copyright', 0x9c9b: 'xTitle', 0x9c9c: 'xComment', 0x9c9d: 'xAuthor', 0x9c9e: 'xKeywords',
};
const TAG_EXIF = {
  0x829a: 'exposureTime', 0x829d: 'fNumber', 0x8822: 'exposureProgram', 0x8827: 'iso', 0x9000: 'exifVersion',
  0x9003: 'dateTimeOriginal', 0x9004: 'dateTimeDigitized', 0x9201: 'shutterSpeed', 0x9202: 'aperture', 0x9204: 'exposureBias',
  0x9207: 'meteringMode', 0x9209: 'flash', 0x920a: 'focalLength', 0x9286: 'userComment', 0xa002: 'pixelXDimension', 0xa003: 'pixelYDimension',
  0xa405: 'focalLength35', 0xa420: 'imageUniqueId', 0xa430: 'cameraOwnerName', 0xa431: 'bodySerialNumber', 0xa433: 'lensMake',
  0xa434: 'lensModel', 0xa435: 'lensSerialNumber',
};
const TAG_GPS = {
  0x0000: 'gpsVersion', 0x0001: 'latRef', 0x0002: 'lat', 0x0003: 'lonRef', 0x0004: 'lon', 0x0005: 'altRef', 0x0006: 'alt',
  0x0007: 'timeStamp', 0x0008: 'satellites', 0x0009: 'status', 0x000a: 'measureMode', 0x000b: 'dop', 0x000c: 'speedRef',
  0x000d: 'speed', 0x000e: 'trackRef', 0x000f: 'track', 0x0010: 'imgDirectionRef', 0x0011: 'imgDirection', 0x0012: 'mapDatum',
  0x001d: 'dateStamp', 0x001e: 'destLatRef', 0x001f: 'destLat', 0x0020: 'destLonRef', 0x0021: 'destLon', 0x0022: 'destBearingRef',
  0x0023: 'destBearing', 0x001b: 'processingMethod', 0x001c: 'areaInformation',
};

/* ----------------------------- TIFF / EXIF ----------------------------- */

export function parseTiff(buf, base = 0) {
  if (buf.length < base + 8) return null;
  const order = buf.toString('latin1', base, base + 2);
  if (order !== 'II' && order !== 'MM') return null;
  const le = order === 'II';
  const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const i32 = (o) => (le ? buf.readInt32LE(o) : buf.readInt32BE(o));
  if (u16(base + 2) !== 42) return null;
  const sizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };
  const readValue = (type, n, entryOffset) => {
    const size = sizes[type];
    if (!size || n < 0 || n > 100000) return null;
    const total = size * n;
    let dataOff = entryOffset + 8;
    if (total > 4) {
      dataOff = base + u32(entryOffset + 8);
      if (dataOff < 0 || dataOff + total > buf.length) return null;
    }
    if (type === 2) {
      return buf.toString('latin1', dataOff, dataOff + n).replace(/\0[\s\S]*$/, '').trim();
    }
    if (type === 7) {
      return buf.subarray(dataOff, dataOff + total);
    }
    if (type === 1) {
      const vals = Array.from(buf.subarray(dataOff, dataOff + n));
      return n === 1 ? vals[0] : vals;
    }
    if (type === 3) {
      const vals = []; for (let i = 0; i < n; i++) vals.push(le ? buf.readUInt16LE(dataOff + i * 2) : buf.readUInt16BE(dataOff + i * 2));
      return n === 1 ? vals[0] : vals;
    }
    if (type === 4) {
      const vals = []; for (let i = 0; i < n; i++) vals.push(le ? buf.readUInt32LE(dataOff + i * 4) : buf.readUInt32BE(dataOff + i * 4));
      return n === 1 ? vals[0] : vals;
    }
    if (type === 9) {
      const vals = []; for (let i = 0; i < n; i++) vals.push(le ? buf.readInt32LE(dataOff + i * 4) : buf.readInt32BE(dataOff + i * 4));
      return n === 1 ? vals[0] : vals;
    }
    if (type === 5 || type === 10) {
      const vals = [];
      for (let i = 0; i < n; i++) {
        const o = dataOff + i * 8;
        const num = type === 5 ? (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o)) : (le ? buf.readInt32LE(o) : buf.readInt32BE(o));
        const den = type === 5 ? (le ? buf.readUInt32LE(o + 4) : buf.readUInt32BE(o + 4)) : (le ? buf.readInt32LE(o + 4) : buf.readInt32BE(o + 4));
        vals.push(den ? num / den : 0);
      }
      return n === 1 ? vals[0] : vals;
    }
    return null;
  };
  const readIfd = (off) => {
    const out = {};
    let count;
    try { count = u16(base + off); } catch { return out; }
    if (count > 2000) return out;
    for (let i = 0; i < count; i++) {
      const e = base + off + 2 + i * 12;
      if (e + 12 > buf.length) break;
      let tag, val;
      try { tag = u16(e); val = readValue(u16(e + 2), u32(e + 4), e); } catch { continue; }
      out[tag] = val;
    }
    return out;
  };
  const ifd0 = readIfd(u32(base + 4));
  const exif = ifd0[0x8769] ? readIfd(Number(ifd0[0x8769])) : {};
  const gps = ifd0[0x8825] ? readIfd(Number(ifd0[0x8825])) : {};
  return { le, ifd0, exif, gps };
}

const dms = (arr) => (Array.isArray(arr) && arr.length >= 3 ? arr[0] + arr[1] / 60 + arr[2] / 3600 : null);

function rationalToText(v, suffix = '') {
  if (v == null) return null;
  if (typeof v === 'number') return `${Number(v.toFixed(4))}${suffix}`;
  return String(v);
}

export function parseJpeg(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let off = 2;
  let tiff = null, comment = null, jfif = null;
  while (off + 4 <= buf.length) {
    if (buf[off] !== 0xff) { off++; continue; }
    let marker = buf[off + 1];
    while (marker === 0xff && off + 2 < buf.length) { off++; marker = buf[off + 1]; }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { off += 2; continue; }
    if (marker === 0xd9 || marker === 0xda) break; // EOI / SOS
    if (off + 4 > buf.length) break;
    const len = buf.readUInt16BE(off + 2);
    if (len < 2) break;
    const seg = buf.subarray(off + 4, off + 2 + len);
    if (marker === 0xe1 && seg.length > 6 && seg.toString('latin1', 0, 6) === 'Exif\0\0' && !tiff) {
      tiff = parseTiff(seg, 6);
    } else if (marker === 0xe0 && seg.length > 5 && seg.toString('latin1', 0, 5) === 'JFIF\0') {
      jfif = { version: `${seg[5]}.${String(seg[6]).padStart(2, '0')}`, units: seg[7], xDensity: seg.readUInt16BE(8), yDensity: seg.readUInt16BE(10) };
    } else if (marker === 0xfe && !comment) {
      comment = seg.toString('latin1').replace(/\0+$/, '');
    }
    off += 2 + len;
  }
  return { tiff, comment, jfif };
}

export function exifToRecord(tiff) {
  if (!tiff) return null;
  const { ifd0, exif, gps } = tiff;
  const fields = {};
  for (const [tag, name] of Object.entries(TAG_IFD0)) if (ifd0[tag] !== undefined) fields[name] = ifd0[tag];
  for (const [tag, name] of Object.entries(TAG_EXIF)) if (exif[tag] !== undefined) fields[name] = exif[tag];
  if (fields.userComment && Buffer.isBuffer(fields.userComment)) {
    const u = fields.userComment;
    const txt = u.toString('latin1').replace(/^(ASCII|UNICODE|JIS)\0+/i, '').replace(/\0+$/, '').trim();
    if (txt) fields.userComment = txt; else delete fields.userComment;
  }
  if (fields.exifVersion && Buffer.isBuffer(fields.exifVersion)) fields.exifVersion = fields.exifVersion.toString('latin1');
  if (fields.focalLength != null) fields.focalLengthText = rationalToText(fields.focalLength, ' mm');
  if (fields.fNumber != null) fields.fNumberText = 'f/' + Number(Number(fields.fNumber).toFixed(2));
  if (fields.exposureTime != null) {
    const e = Number(fields.exposureTime);
    fields.exposureTimeText = e > 0 ? (e < 0.5 ? `1/${Math.round(1 / e)} s` : `${Number(e.toFixed(2))} s`) : null;
  }
  if (fields.iso != null && !fields.iso) delete fields.iso;
  let gpsOut = null;
  if (gps && (gps[0x0002] || gps[0x0004])) {
    const lat0 = dms(gps[0x0002]), lon0 = dms(gps[0x0004]);
    if (lat0 != null && lon0 != null && Math.abs(lat0) <= 90 && Math.abs(lon0) <= 180) {
      const lat = /^S/i.test(gps[0x0001] || '') ? -lat0 : lat0;
      const lon = /^W/i.test(gps[0x0003] || '') ? -lon0 : lon0;
      let alt = gps[0x0006] != null ? Number(gps[0x0006]) : null;
      if (alt != null && Number(gps[0x0005]) === 1) alt = -alt;
      const time = gps[0x0007] && Array.isArray(gps[0x0007]) ? gps[0x0007].map((v) => Math.round(v)).map((v) => String(v).padStart(2, '0')).join(':') : null;
      const dateStamp = gps[0x001d] ? String(gps[0x001d]).replace(/^(\d{4}):(\d{2}):(\d{2})$/, '$1-$2-$3') : null;
      gpsOut = {
        lat: Number(lat.toFixed(6)), lon: Number(lon.toFixed(6)), alt: alt != null ? Number(alt.toFixed(1)) : null,
        timestamp: dateStamp && time ? `${dateStamp}T${time}Z` : null,
        direction: gps[0x0011] != null ? Number(gps[0x0011]) : null, mapDatum: gps[0x0012] || null,
        source: 'EXIF GPS',
      };
    }
  }
  return { fields, gps: gpsOut };
}

/* ----------------------------- PNG ----------------------------- */

export function parsePng(buf) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 33 || !buf.subarray(0, 8).equals(sig)) return null;
  const out = { fields: {}, gps: null };
  let off = 8;
  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('latin1', off + 4, off + 8);
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR' && len >= 13) {
      out.fields.imageWidth = data.readUInt32BE(0); out.fields.imageHeight = data.readUInt32BE(4);
      out.fields.bitDepth = data[8]; out.fields.colorType = data[9];
    } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = data.toString('latin1', 0, nul);
        let val;
        if (type === 'tEXt') val = data.toString('latin1', nul + 1);
        else if (type === 'zTXt') { try { val = zlib.inflateSync(data.subarray(nul + 2)).toString('utf8'); } catch { val = ''; } }
        else {
          const compFlag = data[nul + 1]; const rest = data.subarray(nul + 3);
          const langEnd = rest.indexOf(0); const t2 = rest.subarray(langEnd + 1); const transEnd = t2.indexOf(0); const textBuf = t2.subarray(transEnd + 1);
          try { val = (compFlag ? zlib.inflateSync(textBuf) : textBuf).toString('utf8'); } catch { val = ''; }
        }
        const keyL = key.toLowerCase();
        const mapped = { author: 'artist', description: 'imageDescription', title: 'imageDescription', software: 'software', creation_time: 'dateTimeOriginal', comment: 'userComment' }[keyL] || key;
        const safeVal = /^(raw profile type|xml:com\.adobe\.xmp)/i.test(key) ? `[${key}: ${val.length} chars]` : val.replace(/\0+/g, '').slice(0, 500);
        if (!out.fields[mapped]) out.fields[mapped] = safeVal;
        out.fields[`png:${key}`] = safeVal;
      }
    } else if (type === 'eXIf') {
      const t = parseTiff(data, 0);
      const rec = exifToRecord(t);
      if (rec) { Object.assign(out.fields, rec.fields); if (rec.gps) out.gps = rec.gps; }
    } else if (type === 'tIME' && len >= 7) {
      out.fields.modifyDate = `${data.readUInt16BE(0)}-${String(data[2]).padStart(2, '0')}-${String(data[3]).padStart(2, '0')}T${String(data[4]).padStart(2, '0')}:${String(data[5]).padStart(2, '0')}:${String(data[6]).padStart(2, '0')}Z`;
    } else if (type === 'IEND') break;
    off += 12 + len;
  }
  return out;
}

/* ----------------------------- PDF ----------------------------- */

function pdfString(txt, key) {
  const re = new RegExp(`/${key}\\s*\\(((?:\\\\.|[^\\\\()])*(?:\\((?:\\\\.|[^\\\\()])*\\)(?:\\\\.|[^\\\\()])*)*)\\)`);
  const m = re.exec(txt);
  if (!m) return null;
  return m[1].replace(/\\([nrtbf()\\])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', '(': '(', ')': ')', '\\': '\\' }[c])).replace(/\\(\d{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8))).trim() || null;
}
function pdfDate(s) {
  if (!s) return null;
  const m = /^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/.exec(s);
  if (!m) return s;
  return `${m[1]}-${m[2] || '01'}-${m[3] || '01'}T${m[4] || '00'}:${m[5] || '00'}:${m[6] || '00'}`;
}

export function parsePdf(buf) {
  const txt = buf.toString('latin1');
  if (!txt.startsWith('%PDF-')) return null;
  const fields = { pdfVersion: txt.slice(5, 8) };
  const map = { Author: 'author', Creator: 'creator', Producer: 'producer', Title: 'title', Subject: 'subject', Keywords: 'keywords' };
  for (const [k, name] of Object.entries(map)) {
    const v = pdfString(txt, k);
    if (v) fields[name] = v.slice(0, 300);
  }
  const cd = pdfString(txt, 'CreationDate'); if (cd) fields.creationDate = pdfDate(cd);
  const md = pdfString(txt, 'ModDate'); if (md) fields.modifyDate = pdfDate(md);
  // XMP metadata (often unescaped even when Info is stripped)
  const xmp = (tag) => { const m = new RegExp(`<${tag}>([^<]+)</${tag}>`).exec(txt); return m ? m[1].trim() : null; };
  const xTitle = /<dc:title>[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/.exec(txt);
  const xCreator = /<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/.exec(txt);
  const xTool = xmp('xmp:CreatorTool'); const xProducer = xmp('pdf:Producer'); const xCreate = xmp('xmp:CreateDate'); const xMod = xmp('xmp:ModifyDate');
  if (xTitle && !fields.title) fields.title = xTitle[1].trim();
  if (xCreator && !fields.author) fields.author = xCreator[1].trim();
  if (xTool && !fields.creator) fields.creator = xTool;
  if (xProducer && !fields.producer) fields.producer = xProducer;
  if (xCreate && !fields.creationDate) fields.creationDate = xCreate;
  if (xMod && !fields.modifyDate) fields.modifyDate = xMod;
  if (fields.author) fields.author = fields.author.replace(/[<>]/g, '').slice(0, 200);
  const pages = (txt.match(/\/Type\s*\/Page[^s]/g) || []).length;
  if (pages) fields.pages = pages;
  return { fields, gps: null };
}

/* ----------------------------- ZIP / OOXML / ODF ----------------------------- */

export function readZipEntries(buf) {
  // locate End Of Central Directory
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const entries = [];
  for (let i = 0; i < count && off + 46 <= buf.length; i++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) break;
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const uncompSize = buf.readUInt32LE(off + 24);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    entries.push({ name, method, compSize, uncompSize, localOff });
    off += 46 + nameLen + extraLen + commentLen;
  }
  const read = (name) => {
    const e = entries.find((x) => x.name === name);
    if (!e || e.localOff + 30 > buf.length) return null;
    if (buf.readUInt32LE(e.localOff) !== 0x04034b50) return null;
    const nl = buf.readUInt16LE(e.localOff + 26), el = buf.readUInt16LE(e.localOff + 28);
    const start = e.localOff + 30 + nl + el;
    const data = buf.subarray(start, start + e.compSize);
    try {
      if (e.method === 0) return data;
      if (e.method === 8) return zlib.inflateRawSync(data);
      return null;
    } catch { return null; }
  };
  return { names: entries.map((e) => e.name), read };
}

const xmlTag = (xml, tag) => {
  if (!xml) return null;
  const m = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`).exec(xml);
  if (!m) return null;
  const v = m[1].replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'").trim();
  return v || null;
};

export function parseOoxml(buf, ext) {
  const zip = readZipEntries(buf);
  if (!zip) return null;
  const core = zip.read('docProps/core.xml')?.toString('utf8') || '';
  const app = zip.read('docProps/app.xml')?.toString('utf8') || '';
  const custom = zip.read('docProps/custom.xml')?.toString('utf8') || '';
  const fields = { format: ext };
  const add = (k, v) => { if (v) fields[k] = v.slice(0, 300); };
  add('title', xmlTag(core, 'dc:title')); add('subject', xmlTag(core, 'dc:subject'));
  add('author', xmlTag(core, 'dc:creator')); add('lastModifiedBy', xmlTag(core, 'cp:lastModifiedBy'));
  add('keywords', xmlTag(core, 'cp:keywords')); add('category', xmlTag(core, 'cp:category'));
  add('comments', xmlTag(core, 'dc:description')); add('revision', xmlTag(core, 'cp:revision'));
  add('created', xmlTag(core, 'dcterms:created')); add('modified', xmlTag(core, 'dcterms:modified'));
  add('lastPrinted', xmlTag(core, 'cp:lastPrinted')); add('contentStatus', xmlTag(core, 'cp:contentStatus')); add('identifier', xmlTag(core, 'dc:identifier')); add('language', xmlTag(core, 'dc:language'));
  add('application', xmlTag(app, 'Application')); add('company', xmlTag(app, 'Company')); add('appVersion', xmlTag(app, 'AppVersion'));
  add('manager', xmlTag(app, 'Manager')); add('template', xmlTag(app, 'Template')); add('pages', xmlTag(app, 'Pages')); add('words', xmlTag(app, 'Words'));
  add('totalTime', xmlTag(app, 'TotalTime')); add('hyperlinkBase', xmlTag(app, 'HyperlinkBase'));
  // custom properties (name/value pairs)
  const props = [];
  const re = /<property[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/property>/g;
  let m;
  while ((m = re.exec(custom))) props.push([m[1], m[2].replace(/<[^>]+>/g, '').trim()]);
  if (props.length) fields.custom = Object.fromEntries(props);
  // authors embedded in tracked changes are deliberately not summarised here
  return { fields, gps: null };
}

export function parseOdf(buf, ext) {
  const zip = readZipEntries(buf);
  if (!zip) return null;
  const meta = zip.read('meta.xml')?.toString('utf8') || '';
  const fields = { format: ext };
  const add = (k, v) => { if (v) fields[k] = v.slice(0, 300); };
  add('title', xmlTag(meta, 'dc:title')); add('author', xmlTag(meta, 'meta:initial-creator')); add('lastModifiedBy', xmlTag(meta, 'dc:creator'));
  add('created', xmlTag(meta, 'meta:creation-date')); add('modified', xmlTag(meta, 'dc:date'));
  add('revision', xmlTag(meta, 'meta:editing-cycles')); add('editingDuration', xmlTag(meta, 'meta:editing-duration'));
  add('application', xmlTag(meta, 'meta:generator')); add('keywords', xmlTag(meta, 'meta:keyword'));
  add('language', xmlTag(meta, 'dc:language')); add('pages', xmlTag(meta, 'meta:document-statistic'));
  return { fields, gps: null };
}

/* ----------------------------- HTML ----------------------------- */

export function parseHtmlMeta(buf) {
  const html = buf.toString('utf8');
  const fields = {};
  const t = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html); if (t) fields.title = t[1].replace(/\s+/g, ' ').trim().slice(0, 200);
  const metas = html.match(/<meta\b[^>]*>/gi) || [];
  for (const mt of metas) {
    const name = (/\b(?:name|property)\s*=\s*["']([^"']+)["']/i.exec(mt) || [])[1];
    const content = (/\bcontent\s*=\s*["']([^"']*)["']/i.exec(mt) || [])[1];
    if (name && content) fields[`meta:${name.toLowerCase()}`] = content.slice(0, 300);
  }
  const g = /\bgenerator\s+content\s*=\s*"([^"]+)"/i.exec(html); if (g) fields.generator = g[1];
  // convenient aliases used by the reporter / meta module
  if (!fields.author && fields['meta:author']) fields.author = fields['meta:author'];
  if (!fields.description && fields['meta:description']) fields.description = fields['meta:description'];
  if (!fields.generator && fields['meta:generator']) fields.generator = fields['meta:generator'];
  if (!fields.keywords && fields['meta:keywords']) fields.keywords = fields['meta:keywords'];
  return { fields, gps: null };
}

/* ----------------------------- magic + main ----------------------------- */

export function detectMagic(buf, name = '') {
  const hex = buf.subarray(0, 12).toString('hex');
  const ext = path.extname(name).toLowerCase();
  if (hex.startsWith('ffd8ff')) return 'jpeg';
  if (hex.startsWith('89504e47')) return 'png';
  if (hex.startsWith('47494638')) return 'gif';
  if (hex.startsWith('25504446')) return 'pdf';
  if (hex.startsWith('504b0304') || hex.startsWith('504b0506')) return 'zip';
  if (hex.startsWith('52494646')) return 'riff';
  if (hex.startsWith('1f8b')) return 'gzip';
  if (hex.startsWith('49492a00') || hex.startsWith('4d4d002a')) return 'tiff';
  if (hex.startsWith('3c') || hex.startsWith('efbbbf3c')) return 'markup';
  if (/\.(heic|heif)$/.test(ext)) return 'heic';
  if (/\.(docx|xlsx|pptx|odt|ods|odp|epub|zip|jar)$/.test(ext)) return 'zip';
  return 'unknown';
}

export function analyzePrivacy(kind, fields, gps) {
  const flags = [];
  let score = 0;
  const has = (...keys) => keys.some((k) => fields[k] != null && fields[k] !== '');
  if (gps) { score += 40; flags.push({ level: 'high', text: `Exact GPS position embedded: ${gps.lat}, ${gps.lon}${gps.alt != null ? ` (${gps.alt} m)` : ''}` }); }
  if (has('bodySerialNumber', 'lensSerialNumber', 'cameraOwnerName', 'imageUniqueId')) { score += 14; flags.push({ level: 'medium', text: 'Device identifiers (serial numbers / owner name / unique image ID) can link photos to one camera or person' }); }
  if (has('make', 'model', 'lensModel')) { score += 4; flags.push({ level: 'low', text: 'Camera / lens model present' }); }
  if (has('artist', 'copyright', 'xAuthor')) { score += 12; flags.push({ level: 'medium', text: `Author / artist identity embedded${fields.artist ? `: ${fields.artist}` : ''}` }); }
  if (has('author') && kind !== 'jpeg' && kind !== 'png') { score += 12; flags.push({ level: 'medium', text: `Document author embedded${fields.author ? `: ${fields.author}` : ''}` }); }
  if (has('lastModifiedBy')) {
    const same = fields.lastModifiedBy && fields.author && fields.lastModifiedBy === fields.author;
    score += same ? 2 : 10;
    if (!same) flags.push({ level: 'medium', text: `Last modified by another identity: ${fields.lastModifiedBy}` });
  }
  if (has('company', 'manager')) { score += 6; flags.push({ level: 'medium', text: `Organisation metadata${fields.company ? ': ' + fields.company : ''}` }); }
  if (has('software', 'application', 'creator', 'producer', 'generator')) { score += 3; flags.push({ level: 'low', text: 'Software / generator fingerprint present' }); }
  if (has('dateTimeOriginal', 'dateTimeDigitized', 'modifyDate', 'created', 'modified', 'creationDate')) { score += 3; flags.push({ level: 'low', text: 'Creation / modification timestamps present' }); }
  if (has('title', 'subject', 'keywords', 'comments', 'imageDescription', 'xComment')) { score += 3; flags.push({ level: 'low', text: 'Title / subject / keywords can leak document context' }); }
  if (has('userComment', 'xComment')) { score += 3; flags.push({ level: 'low', text: 'Free-text comment present' }); }
  const rev = Number(fields.revision);
  if (Number.isFinite(rev) && rev >= 5) { score += 4; flags.push({ level: 'low', text: `Revision counter shows ${rev} edits (document history is visible to recipients)` }); }
  if (has('totalTime')) { score += 2; flags.push({ level: 'low', text: `Total editing time exposed${fields.totalTime ? `: ${fields.totalTime} min` : ''}` }); }
  if (has('hyperlinkBase', 'template')) { score += 2; flags.push({ level: 'low', text: 'Internal template / hyperlink base paths may reveal usernames or network shares' }); }
  score = Math.min(100, score);
  return { score, level: score >= 50 ? 'high' : score >= 25 ? 'medium' : score > 0 ? 'low' : 'none', flags };
}

export function analyzeFile(filePath) {
  const abs = path.resolve(filePath);
  const buf = fs.readFileSync(abs);
  const name = path.basename(abs);
  const ext = path.extname(name).toLowerCase();
  const magic = detectMagic(buf, name);
  let kind = magic, res = null;
  if (magic === 'jpeg') { const j = parseJpeg(buf); res = j ? exifToRecord(j.tiff) : null; kind = 'jpeg'; if (res && j.comment) res.fields.jpegComment = j.comment.slice(0, 300); if (j?.jfif && !res) res = { fields: { jfif: `${j.jfif.version} ${j.jfif.xDensity}×${j.jfif.yDensity}` }, gps: null }; }
  else if (magic === 'png') { res = parsePng(buf); kind = 'png'; }
  else if (magic === 'pdf') { res = parsePdf(buf); kind = 'pdf'; }
  else if (magic === 'zip' || /\.(docx|xlsx|pptx|odt|ods|odp)$/.test(ext)) {
    if (/\.docx$/.test(ext)) { res = parseOoxml(buf, 'docx'); kind = 'docx'; }
    else if (/\.xlsx$/.test(ext)) { res = parseOoxml(buf, 'xlsx'); kind = 'xlsx'; }
    else if (/\.pptx$/.test(ext)) { res = parseOoxml(buf, 'pptx'); kind = 'pptx'; }
    else if (/\.odt$/.test(ext)) { res = parseOdf(buf, 'odt'); kind = 'odt'; }
    else if (/\.ods$/.test(ext)) { res = parseOdf(buf, 'ods'); kind = 'ods'; }
    else if (/\.odp$/.test(ext)) { res = parseOdf(buf, 'odp'); kind = 'odp'; }
    else if (/\.(html?|xhtml)$/.test(ext)) { res = parseHtmlMeta(buf); kind = 'html'; }
    else { kind = 'zip'; res = { fields: { entries: readZipEntries(buf)?.names.length ?? 0 }, gps: null }; }
  }
  else if (magic === 'markup' || /\.(html?|xhtml|svg)$/.test(ext)) { res = parseHtmlMeta(buf); kind = /\.svg$/.test(ext) ? 'svg' : 'html'; }
  else if (magic === 'gif') {
    const w = buf.readUInt16LE(6), h = buf.readUInt16LE(8);
    res = { fields: { imageWidth: w, imageHeight: h, format: 'GIF' }, gps: null }; kind = 'gif';
  } else if (magic === 'riff' && buf.toString('latin1', 8, 12) === 'WEBP') {
    res = { fields: { format: 'WebP' }, gps: null }; kind = 'webp';
  } else if (kind === 'unknown' && /\.(txt|md|markdown|csv|tsv|json|log|xml|ya?ml|ini|cfg|conf|srt|vtt)$/.test(ext)) {
    const text = buf.toString('utf8');
    kind = 'text';
    res = { fields: { chars: text.length, lines: text ? text.split(/\r?\n/).length : 0, preview: text.slice(0, 160) }, gps: null };
  }
  const fields = res?.fields || {};
  const gps = res?.gps || null;
  // normalise a few fields for presentation
  if (fields.imageWidth && fields.imageHeight) fields.dimensions = `${fields.imageWidth} × ${fields.imageHeight}`;
  const privacy = analyzePrivacy(kind, fields, gps);
  return {
    path: abs, name, size: buf.length, bytes: buf.length, sha256: sha256(buf), md5: md5(buf), magic, kind,
    fields, gps, privacy,
    gpsText: gps ? `${gps.lat}, ${gps.lon}` : null,
  };
}
