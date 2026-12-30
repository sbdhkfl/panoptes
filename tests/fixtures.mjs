import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

/* ----------------------------- primitives ----------------------------- */

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function u16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; }
function u16be(n) { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; }
function u32be(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; }

/* ----------------------------- EXIF TIFF / JPEG ----------------------------- */

const T = { BYTE: 1, ASCII: 2, SHORT: 3, LONG: 4, RATIONAL: 5 };
const ascii = (tag, str) => ({ tag, type: T.ASCII, count: str.length + 1, data: Buffer.from(str + '\0', 'latin1') });
const short = (tag, n) => ({ tag, type: T.SHORT, count: 1, inline: n });
const long = (tag, n) => ({ tag, type: T.LONG, count: 1, inline: n });
const rational = (tag, pairs) => { const b = Buffer.alloc(8 * pairs.length); pairs.forEach(([n, d], i) => { b.writeUInt32LE(n, i * 8); b.writeUInt32LE(d, i * 8 + 4); }); return { tag, type: T.RATIONAL, count: pairs.length, data: b }; };

export function ddToRationals(dd) {
  const abs = Math.abs(dd);
  const deg = Math.floor(abs);
  const mf = (abs - deg) * 60;
  const min = Math.floor(mf);
  const sec = Math.round((mf - min) * 60 * 100);
  return [[deg, 1], [min, 1], [sec, 100]];
}

export function buildTiff({ ifd0 = [], exif = [], gps = [] } = {}) {
  const n0 = ifd0.length + 2; // ExifIFD + GPSIFD pointers
  const ifd0Size = 2 + 12 * n0 + 4;
  const exifOffset = 8 + ifd0Size;
  const exifSize = exif.length ? 2 + 12 * exif.length + 4 : 0;
  const gpsOffset = exifOffset + exifSize;
  const gpsSize = gps.length ? 2 + 12 * gps.length + 4 : 0;
  let cursor = gpsOffset + gpsSize;
  const chunks = [];
  const pad = (len) => (len % 2 ? 1 : 0);
  function table(entries) {
    const sorted = entries.slice().sort((a, b) => a.tag - b.tag);
    const buf = Buffer.alloc(2 + 12 * sorted.length + 4);
    buf.writeUInt16LE(sorted.length, 0);
    let o = 2;
    for (const e of sorted) {
      buf.writeUInt16LE(e.tag, o); buf.writeUInt16LE(e.type, o + 2); buf.writeUInt32LE(e.count, o + 4);
      if (e.data && e.data.length > 4) {
        buf.writeUInt32LE(cursor, o + 8);
        chunks.push({ off: cursor, data: e.data });
        cursor += e.data.length + pad(e.data.length);
      } else if (e.data) {
        e.data.copy(buf, o + 8);
      } else if (e.type === T.SHORT) buf.writeUInt16LE(e.inline, o + 8);
      else buf.writeUInt32LE(e.inline, o + 8);
      o += 12;
    }
    return buf;
  }
  const head = Buffer.alloc(8);
  head.write('II', 0, 'latin1'); head.writeUInt16LE(42, 2); head.writeUInt32LE(8, 4);
  const ifd0All = [...ifd0, { tag: 0x8769, type: T.LONG, count: 1, inline: exifOffset }];
  if (gps.length) ifd0All.push({ tag: 0x8825, type: T.LONG, count: 1, inline: gpsOffset });
  const parts = [head, table(ifd0All)];
  if (exif.length) parts.push(table(exif));
  if (gps.length) parts.push(table(gps));
  const dataArea = Buffer.alloc(cursor - (gpsOffset + gpsSize));
  for (const c of chunks) c.data.copy(dataArea, c.off - (gpsOffset + gpsSize));
  parts.push(dataArea);
  return Buffer.concat(parts);
}

export function buildExifJpeg({ lat = 48.8584, lon = 2.2945, alt = 35, heading = 90, date = '2025:06:21 14:00:00', make = 'PanoptesCam', model = 'PX-1', software = 'FixtureEditor 2.0' } = {}) {
  const ifd0 = [
    ascii(0x010F, make), ascii(0x0110, model), ascii(0x0131, software), ascii(0x0132, date),
  ];
  const exif = [
    rational(0x829A, [[1, 250]]), rational(0x829D, [[28, 10]]),
    ascii(0x9003, date), ascii(0x9004, date),
    long(0xA002, 4000), long(0xA003, 3000), short(0xA405, 35),
  ];
  const gps = [
    { tag: 0x0000, type: T.BYTE, count: 4, data: Buffer.from([2, 3, 0, 0]) },
    ascii(0x0001, lat >= 0 ? 'N' : 'S'),
    rational(0x0002, ddToRationals(lat)),
    ascii(0x0003, lon >= 0 ? 'E' : 'W'),
    rational(0x0004, ddToRationals(lon)),
    { tag: 0x0005, type: T.BYTE, count: 1, data: Buffer.from([alt < 0 ? 1 : 0]) },
    rational(0x0006, [[Math.round(Math.abs(alt) * 10), 10]]),
    rational(0x0007, [[14, 1], [0, 1], [0, 1]]),
    rational(0x0011, [[heading, 1]]),
    ascii(0x001D, date.slice(0, 10).replace(/-/g, ':')),
  ];
  const tiff = buildTiff({ ifd0, exif, gps });
  const app1Payload = Buffer.concat([Buffer.from('Exif\0\0', 'latin1'), tiff]);
  const app1 = Buffer.concat([Buffer.from([0xFF, 0xE1]), u16be(app1Payload.length + 2), app1Payload]);
  const soi = Buffer.from([0xFF, 0xD8]);
  // tiny valid 1x1 JPEG tail (includes its own APP0 + SOS + EOI)
  const tail = Buffer.from('/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AKp//2Q==', 'base64');
  return Buffer.concat([soi, app1, tail]);
}

/* ----------------------------- PNG ----------------------------- */

function pngChunk(type, data) {
  const len = u32be(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  return Buffer.concat([len, body, u32be(crc32(body))]);
}
export function buildPng({ width = 2, height = 2, texts = { Author: 'Ada Lovelace', Description: 'GPS 51.5074,-0.1278', Software: 'FixturePNG' } } = {}) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const chunks = [pngChunk('IHDR', ihdr)];
  for (const [k, v] of Object.entries(texts)) chunks.push(pngChunk('tEXt', Buffer.concat([Buffer.from(k, 'latin1'), Buffer.from([0]), Buffer.from(v, 'latin1')])));
  const time = Buffer.alloc(7); time.writeUInt16BE(2025, 0); time[2] = 6; time[3] = 21; time[4] = 14; time[5] = 0; time[6] = 0;
  chunks.push(pngChunk('tIME', time));
  // 1x1 RGB raw scanline (filter 0 + 3 bytes)
  const raw = Buffer.from([0, 255, 0, 0]);
  chunks.push(pngChunk('IDAT', zlib.deflateSync(raw)));
  chunks.push(pngChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat([sig, ...chunks]);
}

/* ----------------------------- PDF ----------------------------- */

export function buildPdf() {
  const content = `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
4 0 obj
<< /Title (Top Secret Report) /Author (Ada Lovelace) /Creator (FixtureWriter 3.1) /Producer (PanoptesTest \\(PDF\\)) /CreationDate (D:20250621140000Z) /ModDate (D:20250622090000Z) /Subject (OSINT test fixture) /Keywords (test, osint) >>
endobj
xref
0 5
trailer
<< /Size 5 /Root 1 0 R /Info 4 0 R >>
startxref
0
%%EOF
`;
  return Buffer.from(content, 'latin1');
}

/* ----------------------------- ZIP / OOXML / ODF ----------------------------- */

export function makeZip(files) {
  const locals = [], centrals = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name, 'utf8');
    const dataBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const crc = crc32(dataBuf);
    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10); local.writeUInt16LE(0x21, 12); local.writeUInt32LE(crc, 14); local.writeUInt32LE(dataBuf.length, 18); local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26); local.writeUInt16LE(0, 28); nameBuf.copy(local, 30);
    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0x0800, 8); central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12); central.writeUInt16LE(0x21, 14); central.writeUInt32LE(crc, 16); central.writeUInt32LE(dataBuf.length, 20); central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28); central.writeUInt16LE(0, 30); central.writeUInt16LE(0, 32); central.writeUInt16LE(0, 34); central.writeUInt16LE(0, 36); central.writeUInt32LE(0, 38); central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    locals.push(local, dataBuf); centrals.push(central);
    offset += local.length + dataBuf.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(0, 4); eocd.writeUInt16LE(0, 6); eocd.writeUInt16LE(files.length, 8); eocd.writeUInt16LE(files.length, 10); eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16); eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, cd, eocd]);
}

export function buildDocx() {
  const core = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>Q3 Acquisition Plan</dc:title><dc:creator>Ada Lovelace</dc:creator><cp:lastModifiedBy>Charles Babbage</cp:lastModifiedBy><cp:revision>7</cp:revision><dcterms:created xsi:type="dcterms:W3CDTF">2025-06-01T10:00:00Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2025-06-20T16:30:00Z</dcterms:modified></cp:coreProperties>`;
  const app = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Fixture Word 16.0</Application><Company>Analytical Engines Ltd</Company><Manager>Grace Hopper</Manager><Pages>12</Pages><Words>4321</Words><AppVersion>16.0000</AppVersion></Properties>`;
  const custom = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="ProjectCode"><vt:lpwstr xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">ORION-7</vt:lpwstr></property></Properties>`;
  return makeZip([
    { name: '[Content_Types].xml', data: '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: 'docProps/core.xml', data: core },
    { name: 'docProps/app.xml', data: app },
    { name: 'docProps/custom.xml', data: custom },
    { name: 'word/document.xml', data: '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>' },
  ]);
}

export function buildOdt() {
  const meta = `<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"><office:meta><dc:title>Field Notes</dc:title><meta:initial-creator>Ada Lovelace</meta:initial-creator><dc:creator>Charles Babbage</dc:creator><meta:creation-date>2025-05-01T08:00:00</meta:creation-date><dc:date>2025-05-02T09:00:00</dc:date><meta:generator>FixtureOffice 1.0</meta:generator></office:meta></office:document-meta>`;
  return makeZip([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text' },
    { name: 'meta.xml', data: meta },
  ]);
}

/* ----------------------------- HTML page ----------------------------- */

export function buildHtml({ baseUrl = 'https://example.test' } = {}) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture Labs — Engineered Widgets</title>
<meta name="description" content="Fixture Labs builds open-source telemetry widgets for field researchers.">
<meta name="generator" content="FixtureCMS 4.2">
<meta name="author" content="Ada Lovelace">
<meta property="og:title" content="Fixture Labs">
<meta property="og:image" content="${baseUrl}/og.png">
<link rel="canonical" href="${baseUrl}/">
<link rel="shortcut icon" href="/favicon.ico">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<script src="https://www.googletagmanager.com/gtag/js?id=G-ABC123XYZ"></script>
<script src="/static/app.js"></script>
<script>window.dataLayer=[]; gtag('config','G-ABC123XYZ'); fbq('init','123456789012345');</script>
</head>
<body class="wp-site-blocks">
<header><a href="${baseUrl}/about">About</a> <a href="https://github.com/fixturelabs">GitHub</a> <a href="https://github.com/fluidicon.png">icon</a></header>
<main>
<h1>Fixture Labs</h1>
<p>Contact: <a href="mailto:hello@example.test">hello@example.test</a> or press@example.test</p>
<p>Follow us: <a href="https://twitter.com/fixturelabs">Twitter</a> · <a href="https://www.linkedin.com/company/fixturelabs/">LinkedIn</a> · <a href="https://t.me/fixturelabs">Telegram</a></p>
<p>Donations (ETH): 0x52908400098527886E0F7030069857D2E4169EE7</p>
<p>Phone: <a href="tel:+14155550134">+1 415 555 0134</a></p>
<img src="https://www.google-analytics.com/collect?tid=UA-12345678-1">
<a href="https://partner.example.org/tools">partner</a>
</main>
</body>
</html>`;
}

/* ----------------------------- write fixture directory ----------------------------- */

export function writeFixtures(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const files = {
    photo: { name: 'photo.jpg', data: buildExifJpeg() },
    photoSouth: { name: 'south.jpg', data: buildExifJpeg({ lat: -33.8568, lon: 151.2153, alt: 12, heading: 200, date: '2025:12:21 02:00:00' }) },
    image: { name: 'image.png', data: buildPng() },
    doc: { name: 'report.pdf', data: buildPdf() },
    word: { name: 'plan.docx', data: buildDocx() },
    odt: { name: 'notes.odt', data: buildOdt() },
    page: { name: 'page.html', data: buildHtml() },
    text: { name: 'readme.txt', data: Buffer.from('just some plain text, nothing to see here') },
  };
  const out = {};
  for (const [key, f] of Object.entries(files)) {
    const p = path.join(dir, f.name);
    fs.writeFileSync(p, f.data);
    out[key] = p;
  }
  return out;
}

/* ----------------------------- mock HTTP server ----------------------------- */

import http from 'node:http';

export async function startMockServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    handler(req, res, requests.length);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return { server, port, url: `http://127.0.0.1:${port}`, requests, close: () => new Promise((resolve) => server.close(resolve)) };
}
