import { VERSION } from '../core/util.mjs';

/** Single-page local workbench UI (served by `panoptes ui`). */
export function workbenchHtml() {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PANOPTES · OSINT Workbench</title>
<style>
:root { --bg:#050a11; --panel:#0b141f; --line:#1c3043; --text:#d8e8f2; --muted:#7f9bb0; --cyan:#3ee8ff; --green:#57f2a4; --amber:#ffb547; --red:#ff5d6c; --mono: ui-monospace, Consolas, monospace; }
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; }
body { background: #050a11; color: var(--text); font-family: ui-sans-serif, system-ui, "Segoe UI", sans-serif; font-size: 13px; }
#app { display: grid; grid-template-columns: 330px minmax(0, 1fr); height: 100vh; }
aside { background: linear-gradient(180deg, #0a1420, #070f18); border-right: 1px solid var(--line); display: flex; flex-direction: column; min-height: 0; }
.brand { display: flex; align-items: center; gap: 10px; padding: 14px 16px 10px; }
.brand svg { width: 30px; height: 30px; }
.brand b { font-size: 16px; letter-spacing: .18em; }
.brand small { display: block; color: var(--muted); font-size: 9px; letter-spacing: .22em; }
.pad { padding: 0 14px; }
label { display: block; font-size: 10px; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); margin: 10px 0 4px; }
select, input, textarea { width: 100%; background: #060e18; border: 1px solid var(--line); border-radius: 9px; color: var(--text); padding: 8px 10px; font: inherit; }
select:focus, input:focus { outline: none; border-color: var(--cyan); }
#selector { font-family: var(--mono); font-size: 13px; }
.row { display: flex; gap: 8px; }
.row > * { flex: 1; min-width: 0; }
button.primary { width: 100%; margin-top: 12px; background: linear-gradient(90deg, rgba(62,232,255,.28), rgba(87,242,164,.22)); border: 1px solid rgba(62,232,255,.6); color: #fff; font-weight: 700; padding: 10px; border-radius: 10px; cursor: pointer; font-size: 13px; letter-spacing: .04em; }
button.primary:hover { background: linear-gradient(90deg, rgba(62,232,255,.4), rgba(87,242,164,.32)); }
button.primary:disabled { opacity: .5; cursor: wait; }
.examples { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
.examples button { font: inherit; font-size: 10.5px; color: var(--cyan); background: rgba(62,232,255,.07); border: 1px solid var(--line); border-radius: 999px; padding: 3px 8px; cursor: pointer; }
.examples button:hover { border-color: var(--cyan); }
#status { margin-top: 10px; font-family: var(--mono); font-size: 11px; color: var(--muted); white-space: pre-wrap; word-break: break-word; min-height: 18px; }
#status.err { color: #ffb3ba; } #status.ok { color: #b8ffd9; } #status.warn { color: #ffe0b0; }
.cases-wrap { flex: 1; min-height: 0; overflow: auto; margin-top: 12px; border-top: 1px solid var(--line); padding: 8px 10px 14px; }
.cases-head { display: flex; align-items: center; font-size: 10px; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; color: var(--muted); padding: 4px 4px 6px; }
.cases-head button { margin-left: auto; font: inherit; font-size: 10px; color: var(--cyan); background: transparent; border: 1px solid var(--line); border-radius: 6px; padding: 1px 6px; cursor: pointer; }
.case { display: flex; align-items: center; gap: 8px; padding: 7px 8px; border: 1px solid transparent; border-radius: 8px; cursor: pointer; }
.case:hover { background: rgba(62,232,255,.06); border-color: var(--line); }
.case.sel { background: rgba(62,232,255,.13); border-color: rgba(62,232,255,.45); }
.case .t { min-width: 0; flex: 1; }
.case .t b { display: block; font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.case .t span { color: var(--muted); font-size: 10px; font-family: var(--mono); }
.case .del { opacity: .45; border: 0; background: transparent; color: var(--red); cursor: pointer; font-size: 13px; padding: 2px 4px; }
.case .del:hover { opacity: 1; }
.note { font-size: 10px; line-height: 1.5; color: var(--muted); margin-top: 10px; border-top: 1px dashed var(--line); padding-top: 8px; }
main { position: relative; min-width: 0; }
#frame { width: 100%; height: 100%; border: 0; background: #050a11; }
#welcome { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px; text-align: center; padding: 30px; background: radial-gradient(700px 400px at 50% 40%, rgba(20,54,78,.45), rgba(5,10,17,1) 70%); }
#welcome h1 { margin: 0; font-size: 22px; letter-spacing: .14em; }
#welcome p { color: var(--muted); max-width: 560px; line-height: 1.6; margin: 4px 0; }
#welcome code { color: var(--cyan); font-family: var(--mono); font-size: 12px; }
#welcome .cards { display: grid; grid-template-columns: repeat(2, minmax(0, 220px)); gap: 8px; margin-top: 12px; }
#welcome .card { border: 1px solid var(--line); border-radius: 10px; padding: 10px; text-align: left; background: rgba(62,232,255,.04); }
#welcome .card b { display: block; margin-bottom: 3px; } #welcome .card span { color: var(--muted); font-size: 11px; line-height: 1.4; }
@media (max-width: 860px) { #app { grid-template-columns: 1fr; grid-template-rows: auto 70vh; } aside { border-right: 0; border-bottom: 1px solid var(--line); max-height: 46vh; } }
</style>
</head>
<body>
<div id="app">
  <aside>
    <div class="brand">
      <svg viewBox="0 0 64 64" fill="none" stroke="#3ee8ff" stroke-width="3"><path d="M4 32c8-13 18-20 28-20s20 7 28 20c-8 13-18 20-28 20S12 45 4 32z"/><circle cx="32" cy="32" r="9" fill="#3ee8ff" fill-opacity=".25"/><circle cx="32" cy="32" r="4" fill="#fff"/></svg>
      <div><b>PANOPTES</b><small>OSINT WORKBENCH · v${VERSION}</small></div>
    </div>
    <div class="pad">
      <label for="module">Module</label>
      <select id="module">
        <option value="auto">Auto-detect</option>
        <option value="user">Username scan (26 platforms + GitHub API)</option>
        <option value="email">Email recon (MX IPs, SPF/DMARC, 105+ site accounts, breaches)</option>
        <option value="domain">Domain recon (DNS, RDAP, CT, headers, vulns)</option>
        <option value="ip">IP intelligence (RDAP, ASN, geo, ports)</option>
        <option value="asn">ASN intelligence</option>
        <option value="web">Website teardown (tech, TLS, vulnerabilities)</option>
        <option value="geo">Geolocation (POIs, solar/shadow)</option>
        <option value="meta">File metadata forensics (local path)</option>
      </select>
      <label for="selector">Selector</label>
      <input id="selector" placeholder="e.g. torvalds · github.com · 8.8.8.8 · 48.8584,2.2945" autocomplete="off" spellcheck="false">
      <div class="row">
        <div><label for="near">Radius (geo, m)</label><input id="near" type="number" min="10" max="2000" placeholder="150"></div>
        <div><label for="ports">Ports (ip, optional)</label><input id="ports" placeholder="22,80,443"></div>
      </div>
      <div class="row">
        <div><label for="attime">Time UTC (geo, optional)</label><input id="attime" placeholder="2025-06-21T14:00:00Z"></div>
        <div><label for="exif">EXIF file (geo, optional)</label><input id="exif" placeholder="C:\path\to\photo.jpg"></div>
      </div>
      <button class="primary" id="run">▶ Run investigation</button>
      <div class="examples">
        <button data-ex="torvalds" data-mod="user">user torvalds</button>
        <button data-ex="sbdhkfl" data-mod="user">user sbdhkfl</button>
        <button data-ex="github.com" data-mod="domain">domain github.com</button>
        <button data-ex="8.8.8.8" data-mod="ip">ip 8.8.8.8</button>
        <button data-ex="48.8584,2.2945" data-mod="geo">geo Eiffel Tower</button>
        <button data-ex="https://example.com" data-mod="web">web example.com</button>
      </div>
      <div id="status">Ready. Passive collection only — nothing is sent to third parties except the public data sources each module queries.</div>
      <div class="note">⚖ Use only for lawful research on assets you own or are authorised to assess. Vulnerability checks are passive (headers, HTML, TLS, DNS, versions) — nothing is attacked or exploited; port scanning runs only when you list ports explicitly.</div>
    </div>
    <div class="cases-wrap">
      <div class="cases-head"><span>Cases</span><button id="refresh">⟳ refresh</button></div>
      <div id="cases"></div>
    </div>
  </aside>
  <main>
    <div id="welcome">
      <h1>PANOPTES</h1>
      <p>Fuse usernames, emails, domains, IPs, geolocation and file metadata into one <b>entity graph</b> with SHA-256 evidence hashes, automatic pivot suggestions and an interactive dossier.</p>
      <p>Pick a module (or leave <code>auto</code>), type a selector and press <b>Run</b>.</p>
      <div class="cards">
        <div class="card"><b>👤 Username → identity</b><span>26 platform checks, GitHub API profile, orgs, repos, linked social accounts.</span></div>
        <div class="card"><b>🏷 Domain → infrastructure</b><span>DNS, RDAP, 100+ certificate-transparency subdomains, headers grade, favicon hash, passive vulnerabilities.</span></div>
        <div class="card"><b>📡 IP → network</b><span>RDAP ownership, ASN, reverse DNS, city geolocation, optional TCP connect scan.</span></div>
        <div class="card"><b>📍 Geo → place</b><span>EXIF GPS → reverse geocode, OSM POIs, UTM, sun angle &amp; shadow direction.</span></div>
      </div>
    </div>
    <iframe id="frame" style="display:none" title="Case dossier"></iframe>
  </main>
</div>
<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var current = null, cases = [];
  function setStatus(text, cls) { var s = $('status'); s.textContent = text; s.className = cls || ''; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]; }); }
  async function api(path, opts) { var r = await fetch(path, opts); var j = null; try { j = await r.json(); } catch (e) {} if (!r.ok) throw new Error((j && (j.error || j.message)) || ('HTTP ' + r.status)); return j; }
  async function loadCases(keepSel) {
    try { cases = (await api('/api/cases')).cases || []; } catch (e) { cases = []; }
    renderCases();
  }
  function renderCases() {
    var box = $('cases'); box.innerHTML = '';
    if (!cases.length) { var d = document.createElement('div'); d.className = 'note'; d.textContent = 'No cases yet — run your first investigation.'; box.appendChild(d); return; }
    cases.forEach(function (c) {
      var row = document.createElement('div'); row.className = 'case' + (current === c.id ? ' sel' : '');
      row.innerHTML = '<div class="t"><b>' + esc(c.title || c.id) + '</b><span>' + (c.stats ? c.stats.nodes + ' entities · ' + c.stats.links + ' links · ' + c.stats.evidence + ' evidence · ' : '') + esc((c.updatedAt || '').slice(0, 16).replace('T', ' ')) + '</span></div><button class="del" title="Delete case">✕</button>';
      row.addEventListener('click', function (ev) { if (ev.target.classList.contains('del')) return; openCase(c.id); });
      row.querySelector('.del').addEventListener('click', async function (ev) { ev.stopPropagation(); if (!confirm('Delete case "' + (c.title || c.id) + '"?')) return; await api('/api/case/' + encodeURIComponent(c.id), { method: 'DELETE' }); if (current === c.id) { current = null; $('frame').style.display = 'none'; $('welcome').style.display = 'flex'; } loadCases(); });
      box.appendChild(row);
    });
  }
  function openCase(id) {
    current = id;
    $('welcome').style.display = 'none';
    var f = $('frame'); f.style.display = 'block'; f.src = '/case/' + encodeURIComponent(id) + '/report?t=' + Date.now();
    renderCases();
  }
  async function run() {
    var module = $('module').value, selector = $('selector').value.trim();
    var opts = {};
    if ($('near').value) opts.near = Number($('near').value);
    if ($('ports').value.trim()) opts.ports = $('ports').value.trim().split(',').map(function (x) { return Number(x.trim()); }).filter(Boolean);
    if ($('attime').value.trim()) opts.time = $('attime').value.trim();
    if ($('exif').value.trim()) opts.exif = $('exif').value.trim();
    if (module === 'meta') { opts.files = [selector]; }
    if (!selector && !opts.exif && !opts.at) { setStatus('Enter a selector first.', 'err'); return; }
    if (module === 'geo' && $('exif').value.trim() && !selector) selector = $('exif').value.trim();
    var btn = $('run'); btn.disabled = true; setStatus('⏳ running ' + module + ' on ' + selector + ' … please wait (some public APIs take 5–20 s)');
    try {
      var res = await api('/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ module: module, selector: selector, options: opts, authorized: true }) });
      var line = '✓ ' + (res.summary || (res.result && res.result.summary) || 'done');
      if (res.vulns) line += '\\n⚠ ' + res.vulns;
      setStatus(line, res.vulns ? 'warn' : 'ok');
      await loadCases(); openCase(res.case);
      if (!$('selector').value) $('selector').value = '';
    } catch (e) { setStatus('✖ ' + e.message, 'err'); }
    btn.disabled = false;
  }
  $('run').addEventListener('click', run);
  $('selector').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  $('refresh').addEventListener('click', function () { loadCases(); });
  document.querySelectorAll('.examples button').forEach(function (b) {
    b.addEventListener('click', function () { $('module').value = b.dataset.mod; $('selector').value = b.dataset.ex; $('selector').focus(); });
  });
  loadCases().then(function () { if (location.hash && location.hash.length > 1) openCase(decodeURIComponent(location.hash.slice(1))); });
})();
</script>
</body>
</html>`;
}
