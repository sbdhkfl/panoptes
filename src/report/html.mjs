import { NODE_TYPES } from '../core/graph.mjs';
import { VERSION, isoNow } from '../core/util.mjs';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeJson = (obj) => JSON.stringify(obj).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

/**
 * Self-contained dossier: embedded case JSON + CSS + JS (canvas force-directed
 * entity graph, node inspector, findings, evidence ledger, pivots, timeline).
 * No external requests — open it offline, attach it to a report, or print it.
 */
export function renderReport(caseJson, opts = {}) {
  const c = caseJson;
  const stats = computeStats(c);
  const payload = { ...c, meta: { types: NODE_TYPES, generatedAt: isoNow(), version: VERSION, standalone: opts.standalone !== false } };
  const title = c.title || c.id || 'case';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="PANOPTES ${esc(VERSION)}">
<title>PANOPTES dossier — ${esc(title)}</title>
<style>
:root { --bg:#050a11; --panel:#0b141f; --panel2:#0e1a28; --line:#1c3043; --text:#d8e8f2; --muted:#7f9bb0; --cyan:#3ee8ff; --green:#57f2a4; --amber:#ffb547; --red:#ff5d6c; --magenta:#ff7ab6; --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; --sans: ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif; }
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; }
body { background: radial-gradient(1200px 700px at 70% -10%, #0d2233 0%, var(--bg) 55%) fixed; color: var(--text); font-family: var(--sans); font-size: 13px; -webkit-font-smoothing: antialiased; }
a { color: var(--cyan); text-decoration: none; } a:hover { text-decoration: underline; }
#app { display: grid; grid-template-rows: auto 1fr; height: 100vh; min-height: 520px; }
header.top { display: flex; align-items: center; gap: 14px; padding: 10px 16px; border-bottom: 1px solid var(--line); background: linear-gradient(180deg, rgba(13,26,40,.95), rgba(6,12,20,.85)); backdrop-filter: blur(8px); flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 9px; font-weight: 800; letter-spacing: .18em; font-size: 15px; white-space: nowrap; }
.brand svg { width: 26px; height: 26px; filter: drop-shadow(0 0 6px rgba(62,232,255,.7)); }
.brand small { display:block; font-size: 8.5px; letter-spacing:.26em; color: var(--muted); font-weight: 600; margin-top: 1px; }
.case-title { min-width: 0; flex: 1 1 280px; }
.case-title h1 { margin: 0; font-size: 15px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.case-title .sub { color: var(--muted); font-family: var(--mono); font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.stats { display: flex; gap: 6px; flex-wrap: wrap; }
.stat { border: 1px solid var(--line); background: rgba(62,232,255,.05); border-radius: 8px; padding: 3px 9px; text-align: center; min-width: 54px; }
.stat b { display: block; font-family: var(--mono); font-size: 14px; line-height: 1.1; color: #fff; }
.stat span { font-size: 8.5px; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); }
.top-actions { display: flex; gap: 6px; }
button, .btn { font: inherit; color: var(--text); background: rgba(62,232,255,.08); border: 1px solid var(--line); border-radius: 8px; padding: 5px 10px; cursor: pointer; }
button:hover { border-color: rgba(62,232,255,.55); background: rgba(62,232,255,.14); }
button.active { border-color: var(--cyan); background: rgba(62,232,255,.22); color: #fff; }
main { display: grid; grid-template-columns: 272px minmax(0, 1fr) 372px; min-height: 0; }
aside { min-height: 0; overflow: auto; background: rgba(8,16,26,.86); }
aside.left { border-right: 1px solid var(--line); padding: 10px; }
aside.right { border-left: 1px solid var(--line); display: flex; flex-direction: column; overflow: hidden; }
.search { width: 100%; background: #060e18; border: 1px solid var(--line); border-radius: 8px; color: var(--text); padding: 7px 9px; font: inherit; margin-bottom: 8px; }
.search:focus { outline: none; border-color: var(--cyan); }
.filters { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 8px; }
.filters button { font-size: 10px; padding: 3px 7px; border-radius: 999px; }
.tree-group { margin-bottom: 10px; }
.tree-head { display: flex; align-items: center; gap: 6px; font-size: 10px; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); margin: 6px 2px 4px; }
.tree-head i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.tree-head em { margin-left: auto; font-style: normal; font-family: var(--mono); }
.tree-item { display: flex; align-items: center; gap: 7px; padding: 5px 7px; border-radius: 7px; cursor: pointer; border: 1px solid transparent; font-size: 12px; }
.tree-item:hover { background: rgba(62,232,255,.07); }
.tree-item.sel { background: rgba(62,232,255,.16); border-color: rgba(62,232,255,.5); }
.tree-item .ic { width: 18px; text-align: center; flex: none; }
.tree-item .val { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tree-item .dot { margin-left: auto; width: 7px; height: 7px; border-radius: 50%; flex: none; opacity: .85; }
#center { position: relative; min-width: 0; min-height: 0; background: radial-gradient(700px 420px at 50% 45%, rgba(20,54,78,.35), rgba(4,10,17,0) 70%); overflow: hidden; }
#graph { position: absolute; inset: 0; width: 100%; height: 100%; display: block; touch-action: none; cursor: grab; }
#graph.dragging { cursor: grabbing; }
.canvas-tools { position: absolute; left: 10px; top: 10px; display: flex; gap: 5px; z-index: 3; flex-wrap: wrap; }
.canvas-tools button { font-size: 11px; padding: 4px 8px; background: rgba(7,15,24,.85); }
.canvas-legend { position: absolute; left: 10px; bottom: 10px; display: flex; gap: 8px; flex-wrap: wrap; max-width: calc(100% - 20px); z-index: 3; pointer-events: none; }
.canvas-legend span { display: inline-flex; align-items: center; gap: 4px; font-size: 9.5px; color: var(--muted); background: rgba(6,12,20,.75); padding: 2px 6px; border-radius: 6px; border: 1px solid rgba(28,48,67,.7); }
.canvas-legend i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.canvas-hint { position: absolute; right: 10px; top: 10px; font-size: 10px; color: var(--muted); background: rgba(6,12,20,.75); border: 1px solid var(--line); border-radius: 8px; padding: 4px 8px; z-index: 3; max-width: 300px; }
#tooltip { position: absolute; display: none; z-index: 4; pointer-events: none; background: #08131f; border: 1px solid rgba(62,232,255,.5); border-radius: 8px; padding: 5px 8px; font-size: 11px; max-width: 280px; box-shadow: 0 8px 24px rgba(0,0,0,.5); }
#tooltip b { display: block; font-size: 11.5px; color: #fff; }
#tooltip span { color: var(--muted); }
.right-tabs { display: flex; gap: 2px; padding: 8px 8px 0; border-bottom: 1px solid var(--line); overflow-x: auto; flex: none; }
.right-tabs button { border-radius: 8px 8px 0 0; border-bottom-color: transparent; background: transparent; font-size: 11px; padding: 6px 9px; white-space: nowrap; color: var(--muted); }
.right-tabs button.active { background: rgba(62,232,255,.12); border-color: rgba(62,232,255,.5); border-bottom-color: transparent; color: #fff; }
.right-body { padding: 12px; overflow: auto; min-height: 0; flex: 1; }
.node-head { display: flex; gap: 10px; align-items: flex-start; margin-bottom: 10px; }
.node-ic { width: 42px; height: 42px; border-radius: 12px; display: grid; place-items: center; font-size: 20px; border: 1px solid var(--line); flex: none; }
.node-head .t { font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: var(--muted); }
.node-head .v { font-size: 15px; font-weight: 700; word-break: break-all; color: #fff; line-height: 1.25; }
.chips { display: flex; flex-wrap: wrap; gap: 4px; margin: 6px 0; }
.chip { font-size: 10px; border-radius: 999px; padding: 2px 8px; border: 1px solid var(--line); background: rgba(62,232,255,.06); color: var(--text); }
.chip.green { border-color: rgba(87,242,164,.45); background: rgba(87,242,164,.1); color: #b8ffd9; }
.chip.amber { border-color: rgba(255,181,71,.45); background: rgba(255,181,71,.1); color: #ffe0b0; }
.chip.red { border-color: rgba(255,93,108,.5); background: rgba(255,93,108,.12); color: #ffc2c8; }
.chip.magenta { border-color: rgba(255,122,182,.45); background: rgba(255,122,182,.1); color: #ffd0e6; }
.conf { height: 4px; border-radius: 4px; background: #12212f; margin: 6px 0 10px; overflow: hidden; }
.conf i { display: block; height: 100%; background: linear-gradient(90deg, var(--cyan), var(--green)); }
.kv { display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 6px; padding: 4px 0; border-bottom: 1px dashed rgba(28,48,67,.7); font-size: 12px; }
.kv b { color: var(--muted); font-weight: 600; font-size: 10.5px; letter-spacing: .04em; text-transform: uppercase; padding-top: 1px; }
.kv span { word-break: break-word; }
.kv code, .mono { font-family: var(--mono); font-size: 11.5px; }
details { margin: 5px 0; border: 1px solid var(--line); border-radius: 8px; background: rgba(62,232,255,.03); }
details summary { cursor: pointer; padding: 5px 8px; font-size: 11px; color: var(--cyan); }
details pre { margin: 0; padding: 8px; overflow: auto; max-height: 260px; font-family: var(--mono); font-size: 10.5px; color: #b7d3e4; border-top: 1px solid var(--line); white-space: pre-wrap; word-break: break-word; }
.sec-label { font-size: 10px; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; color: var(--muted); margin: 14px 0 6px; display: flex; align-items: center; gap: 6px; }
.sec-label:after { content: ""; flex: 1; height: 1px; background: var(--line); }
.link-row { display: flex; align-items: center; gap: 6px; padding: 5px 7px; border-radius: 7px; border: 1px solid var(--line); background: rgba(62,232,255,.03); margin-bottom: 4px; cursor: pointer; font-size: 11.5px; }
.link-row:hover { border-color: rgba(62,232,255,.5); }
.link-row .lab { color: var(--muted); font-size: 10px; flex: none; }
.link-row .other { margin-left: auto; font-family: var(--mono); font-size: 10.5px; color: var(--cyan); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 55%; }
.finding { border: 1px solid var(--line); border-left: 3px solid var(--cyan); border-radius: 8px; padding: 8px 10px; margin-bottom: 7px; background: rgba(62,232,255,.035); }
.finding.high { border-left-color: var(--red); background: rgba(255,93,108,.06); }
.finding.medium { border-left-color: var(--amber); background: rgba(255,181,71,.055); }
.finding.low { border-left-color: var(--cyan); }
.finding .ft { display: flex; align-items: center; gap: 6px; font-weight: 700; font-size: 12px; margin-bottom: 3px; }
.finding .fd { color: #a9c4d6; font-size: 11.5px; line-height: 1.5; word-break: break-word; }
.finding .src { font-family: var(--mono); font-size: 9.5px; color: var(--muted); margin-top: 4px; }
.vuln { border: 1px solid var(--line); border-left: 3px solid var(--cyan); border-radius: 8px; padding: 8px 10px; margin-bottom: 7px; background: rgba(62,232,255,.035); }
.vuln.critical { border-left-color: #ff3b4e; background: rgba(255,59,78,.09); }
.vuln.high { border-left-color: var(--red); background: rgba(255,93,108,.07); }
.vuln.medium { border-left-color: var(--amber); background: rgba(255,181,71,.06); }
.vuln.low { border-left-color: var(--cyan); }
.vuln .vt { display: flex; align-items: center; gap: 6px; font-weight: 700; font-size: 12px; margin-bottom: 4px; flex-wrap: wrap; }
.vuln .vmeta { display: flex; gap: 4px; flex-wrap: wrap; margin: 3px 0 5px; }
.vuln .vtag { font-family: var(--mono); font-size: 9.5px; border: 1px solid var(--line); border-radius: 999px; padding: 1px 7px; color: var(--text); background: rgba(62,232,255,.05); }
.vuln .vtag.cve { color: #ffc2c8; border-color: rgba(255,93,108,.5); }
.vuln .vtag.cwe { color: #ffe0b0; border-color: rgba(255,181,71,.45); }
.vuln .vtag.owasp { color: #ffd0e6; border-color: rgba(255,122,182,.45); }
.vuln .vline { font-size: 11.5px; line-height: 1.5; color: #a9c4d6; margin-top: 3px; word-break: break-word; }
.vuln .vline b { color: var(--muted); font-weight: 700; font-size: 9.5px; letter-spacing: .08em; text-transform: uppercase; margin-right: 4px; }
.vuln .vline.fix b { color: var(--green); }
.vuln .vline.verify b { color: var(--cyan); }
.sev { font-size: 9px; letter-spacing: .1em; text-transform: uppercase; padding: 1px 6px; border-radius: 999px; border: 1px solid var(--line); font-weight: 700; }
.sev.critical { color: #fff; background: #b3121f; border-color: #ff3b4e; }
.sev.high { color: #ffc2c8; border-color: rgba(255,93,108,.55); background: rgba(255,93,108,.14); }
.sev.medium { color: #ffe0b0; border-color: rgba(255,181,71,.55); background: rgba(255,181,71,.1); }
.sev.low, .sev.info { color: var(--cyan); }
.vuln-summary { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px; }
.lvl { font-size: 9px; letter-spacing: .1em; text-transform: uppercase; padding: 1px 6px; border-radius: 999px; border: 1px solid var(--line); }
.lvl.high { color: #ffc2c8; border-color: rgba(255,93,108,.55); background: rgba(255,93,108,.12); }
.lvl.medium { color: #ffe0b0; border-color: rgba(255,181,71,.55); background: rgba(255,181,71,.1); }
.lvl.low, .lvl.info { color: var(--cyan); }
.pivot { border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; margin-bottom: 7px; background: rgba(87,242,164,.035); }
.pivot .pl { font-weight: 700; font-size: 12px; margin-bottom: 3px; }
.pivot .why { color: var(--muted); font-size: 11px; margin-bottom: 6px; }
.pivot .cmd { display: flex; align-items: center; gap: 6px; }
.pivot code { flex: 1; font-family: var(--mono); font-size: 11px; background: #050d16; border: 1px solid var(--line); border-radius: 6px; padding: 4px 7px; overflow-x: auto; white-space: nowrap; color: var(--green); }
.pivot button, .copy-btn { font-size: 10px; padding: 3px 8px; }
.ev-table { width: 100%; border-collapse: collapse; font-size: 10.5px; }
.ev-table th { text-align: left; color: var(--muted); font-weight: 600; font-size: 9px; letter-spacing: .08em; text-transform: uppercase; padding: 4px 5px; border-bottom: 1px solid var(--line); }
.ev-table td { padding: 5px; border-bottom: 1px dashed rgba(28,48,67,.7); vertical-align: top; word-break: break-word; }
.ev-table .hash { font-family: var(--mono); color: var(--green); font-size: 9.5px; }
.empty { color: var(--muted); font-size: 12px; padding: 18px 8px; text-align: center; line-height: 1.6; }
.run { display: grid; grid-template-columns: 64px 1fr; gap: 8px; padding: 7px 0; border-bottom: 1px dashed rgba(28,48,67,.7); font-size: 11.5px; }
.run .m { font-family: var(--mono); font-size: 10px; color: var(--cyan); text-transform: uppercase; }
.run .sum { color: #b9d3e4; line-height: 1.45; word-break: break-word; }
.run .meta { color: var(--muted); font-size: 10px; margin-top: 2px; }
.toast { position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%); background: #0b1a28; border: 1px solid rgba(62,232,255,.5); border-radius: 999px; padding: 6px 14px; font-size: 11.5px; z-index: 20; opacity: 0; transition: opacity .25s; pointer-events: none; }
.toast.on { opacity: 1; }
@media (max-width: 1120px) {
  main { grid-template-columns: 220px minmax(0, 1fr) 310px; }
}
@media (max-width: 860px) {
  #app { height: auto; min-height: 100vh; }
  main { grid-template-columns: 1fr; }
  aside.left { max-height: 220px; border-right: 0; border-bottom: 1px solid var(--line); }
  #center { height: 58vh; border-bottom: 1px solid var(--line); }
  aside.right { max-height: none; overflow: visible; border-left: 0; }
  .right-body { overflow: visible; }
}
@media print {
  header.top { position: static; } #center { display: none; } aside.left { display: none; } main { display: block; } aside.right { border: 0; overflow: visible; } .right-tabs, .canvas-tools, .canvas-hint, .canvas-legend, .top-actions { display: none; } .right-body { overflow: visible; }
}
</style>
</head>
<body>
<div id="app">
  <header class="top">
    <div class="brand">
      <svg viewBox="0 0 64 64" fill="none" stroke="#3ee8ff" stroke-width="3"><path d="M4 32c8-13 18-20 28-20s20 7 28 20c-8 13-18 20-28 20S12 45 4 32z"/><circle cx="32" cy="32" r="9" fill="#3ee8ff" fill-opacity=".25"/><circle cx="32" cy="32" r="4" fill="#fff"/></svg>
      <div>PANOPTES<small>CASE FILE · OSINT GRAPH</small></div>
    </div>
    <div class="case-title"><h1>${esc(title)}</h1><div class="sub">case ${esc(c.id)} · generated ${esc(payload.meta.generatedAt.replace('T', ' ').slice(0, 19))} UTC · PANOPTES v${esc(VERSION)}</div></div>
    <div class="stats">
      <div class="stat"><b>${stats.nodes}</b><span>entities</span></div>
      <div class="stat"><b>${stats.links}</b><span>links</span></div>
      <div class="stat"><b>${stats.evidence}</b><span>evidence</span></div>
      <div class="stat"><b>${stats.findings}</b><span>findings</span></div>
      <div class="stat"><b>${stats.runs}</b><span>modules</span></div>
    </div>
    <div class="top-actions">
      <button id="btn-json" title="Download raw case JSON">⬇ JSON</button>
      <button id="btn-print" title="Print / save as PDF">🖨 Print</button>
    </div>
  </header>
  <main>
    <aside class="left">
      <input id="search" class="search" placeholder="Filter entities…  ( / )" autocomplete="off">
      <div class="filters" id="filters"></div>
      <div id="tree"></div>
    </aside>
    <section id="center">
      <canvas id="graph"></canvas>
      <div class="canvas-tools">
        <button id="btn-fit" title="Fit graph to screen">⤢ Fit</button>
        <button id="btn-labels" class="active" title="Toggle labels">🏷 Labels</button>
        <button id="btn-reheat" title="Re-run layout">♻ Layout</button>
        <button id="btn-clear" title="Clear selection">✕ Clear</button>
      </div>
      <div class="canvas-hint">drag = pan · wheel = zoom · click a node = inspect<br>double-click = fit</div>
      <div class="canvas-legend" id="legend"></div>
      <div id="tooltip"></div>
    </section>
    <aside class="right">
      <div class="right-tabs" id="rtabs"></div>
      <div class="right-body" id="rbody"></div>
    </aside>
  </main>
</div>
<div class="toast" id="toast"></div>
<script id="case-data" type="application/json">${safeJson(payload)}</script>
<script>
(function () {
  'use strict';
  var DATA = JSON.parse(document.getElementById('case-data').textContent);
  var TYPES = DATA.meta.types;
  var nodes = (DATA.nodes || []).map(function (n) { return Object.assign({}, n); });
  var links = (DATA.links || []).map(function (l) { return Object.assign({}, l); });
  var byId = {}; nodes.forEach(function (n) { byId[n.id] = n; });
  var sel = null, hover = null, tab = 'node', filter = null, query = '', showLabels = true, heat = 1;

  /* ---------------- DOM helpers ---------------- */
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = String(text); return e; }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function toast(msg) { var t = $('toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toast._t); toast._t = setTimeout(function () { t.classList.remove('on'); }, 1400); }
  function copy(text) { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(function () { toast('Copied'); }, function () { fallbackCopy(text); }); } else fallbackCopy(text); }
  function fallbackCopy(text) { var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); toast('Copied'); } catch (e) {} document.body.removeChild(ta); }
  function colorOf(type) { return (TYPES[type] || TYPES.note).color; }
  function iconOf(type) { return (TYPES[type] || TYPES.note).icon; }
  function labelOf(type) { return (TYPES[type] || TYPES.note).label; }

  /* ---------------- degree + radius ---------------- */
  var deg = {}; links.forEach(function (l) { deg[l.from] = (deg[l.from] || 0) + 1; deg[l.to] = (deg[l.to] || 0) + 1; });
  nodes.forEach(function (n, i) { n.r = n.id === DATA.queryId ? 17 : 8 + Math.min(10, (deg[n.id] || 0) * 1.5); n.deg = deg[n.id] || 0; n._i = i; });
  function seedRand(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return function () { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; return ((h >>> 0) % 10000) / 10000; }; }
  function initPositions() {
    var rnd = seedRand(DATA.id + ':' + nodes.length);
    nodes.forEach(function (n, i) {
      if (n.id === DATA.queryId) { n.x = 0; n.y = 0; n.vx = 0; n.vy = 0; return; }
      var a = (i / nodes.length) * Math.PI * 2 + rnd() * 0.6;
      var r = 120 + (n.type === 'account' ? 90 : 150) + rnd() * 120;
      n.x = Math.cos(a) * r; n.y = Math.sin(a) * r; n.vx = 0; n.vy = 0;
    });
  }
  initPositions();

  /* ---------------- simulation ---------------- */
  function simStep() {
    var n = nodes.length, i, j, a, b, l;
    for (i = 0; i < n; i++) { a = nodes[i]; a.vx -= a.x * 0.0022; a.vy -= a.y * 0.0022; }
    for (i = 0; i < n; i++) {
      a = nodes[i];
      for (j = i + 1; j < n; j++) {
        b = nodes[j];
        var dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
        if (d2 > 160000) continue;
        if (d2 < 1) { dx = (j - i) * 0.05; dy = 0.05; d2 = dx * dx + dy * dy; }
        var d = Math.sqrt(d2);
        var f = 1900 / d2; if (f > 9) f = 9;
        a.vx -= (dx / d) * f; a.vy -= (dy / d) * f; b.vx += (dx / d) * f; b.vy += (dy / d) * f;
        var minD = a.r + b.r + 22;
        if (d < minD) { var push = (minD - d) / d * 0.35; a.vx -= dx * push; a.vy -= dy * push; b.vx += dx * push; b.vy += dy * push; }
      }
    }
    for (i = 0; i < links.length; i++) {
      l = links[i]; a = byId[l.from]; b = byId[l.to]; if (!a || !b) continue;
      var lx = b.x - a.x, ly = b.y - a.y, ld = Math.sqrt(lx * lx + ly * ly) || 1;
      var target = 108 + a.r + b.r + (a.id === DATA.queryId || b.id === DATA.queryId ? 20 : 0);
      var force = (ld - target) * 0.011;
      a.vx += (lx / ld) * force; a.vy += (ly / ld) * force; b.vx -= (lx / ld) * force; b.vy -= (ly / ld) * force;
    }
    var energy = 0;
    for (i = 0; i < n; i++) { a = nodes[i]; a.vx *= 0.82; a.vy *= 0.82; a.x += a.vx; a.y += a.vy; energy += Math.abs(a.vx) + Math.abs(a.vy); }
    return energy;
  }

  /* ---------------- canvas ---------------- */
  var cv = $('graph'), ctx = cv.getContext('2d');
  var view = { zoom: 1, x: 0, y: 0 }, W = 0, H = 0, dpr = 1, needFit = true, simEnergy = 1, steps = 0;
  function resize() {
    var box = cv.parentElement.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = Math.max(50, box.width); H = Math.max(50, box.height);
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    if (needFit) fit();
  }
  function fit() {
    if (!nodes.length) return;
    var minX = 1e9, maxX = -1e9, minY = 1e9, maxY = -1e9;
    nodes.forEach(function (n) { if (n.x < minX) minX = n.x; if (n.x > maxX) maxX = n.x; if (n.y < minY) minY = n.y; if (n.y > maxY) maxY = n.y; });
    var bw = Math.max(1, maxX - minX), bh = Math.max(1, maxY - minY);
    view.zoom = Math.min(2.2, Math.max(0.12, Math.min((W - 80) / bw, (H - 80) / bh)));
    view.x = -(minX + maxX) / 2; view.y = -(minY + maxY) / 2;
    needFit = false;
  }
  function toWorld(sx, sy) { return { x: (sx - W / 2) / view.zoom - view.x, y: (sy - H / 2) / view.zoom - view.y }; }
  function toScreen(x, y) { return { x: (x + view.x) * view.zoom + W / 2, y: (y + view.y) * view.zoom + H / 2 }; }
  function visible(n) {
    if (filter && n.type !== filter) return false;
    if (!query) return true;
    if (n.id === sel) return true;
    return (n.label + ' ' + n.value + ' ' + n.type).toLowerCase().indexOf(query) >= 0;
  }
  function neighborsOf(id) { var s = {}; s[id] = 1; links.forEach(function (l) { if (l.from === id) s[l.to] = 1; if (l.to === id) s[l.from] = 1; }); return s; }

  var running = true, lastT = 0;
  function frame(t) {
    if (!lastT) lastT = t;
    var dt = Math.min(50, t - lastT); lastT = t;
    if (heat > 0.002 && running) {
      var e = simStep(); steps++;
      simEnergy = e;
      if (e < 0.4 * Math.max(1, nodes.length / 25) && steps > 90) heat *= 0.94;
      if (steps > 900) heat = 0;
      if (steps === 40 || steps === 160 || steps === 420) fit();
    }
    draw();
    requestAnimationFrame(frame);
  }
  function draw() {
    if (!W || !H) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    // dotted grid
    ctx.fillStyle = 'rgba(62,232,255,0.05)';
    var gs = 34 * view.zoom; if (gs > 10) { for (var gx = ((W / 2 + view.x * view.zoom) % gs + gs) % gs; gx < W; gx += gs) for (var gy = ((H / 2 + view.y * view.zoom) % gs + gs) % gs; gy < H; gy += gs) ctx.fillRect(gx, gy, 1.2, 1.2); }
    var nb = sel ? neighborsOf(sel) : null;
    ctx.lineCap = 'round';
    links.forEach(function (l) {
      var a = byId[l.from], b = byId[l.to]; if (!a || !b) return;
      if (!visible(a) || !visible(b)) return;
      var sa = toScreen(a.x, a.y), sb = toScreen(b.x, b.y);
      var hl = sel && (l.from === sel || l.to === sel);
      ctx.beginPath(); ctx.moveTo(sa.x, sa.y); ctx.lineTo(sb.x, sb.y);
      if (hl) { ctx.strokeStyle = 'rgba(62,232,255,0.85)'; ctx.lineWidth = 1.8; }
      else if (sel) { ctx.strokeStyle = 'rgba(80,120,150,0.10)'; ctx.lineWidth = 1; }
      else { ctx.strokeStyle = 'rgba(105,160,190,' + (0.16 + (l.confidence || 0.8) * 0.22) + ')'; ctx.lineWidth = 1; }
      ctx.stroke();
    });
    nodes.forEach(function (n) {
      if (!visible(n)) return;
      var p = toScreen(n.x, n.y), r = Math.max(3, n.r * view.zoom);
      if (p.x < -40 || p.y < -40 || p.x > W + 40 || p.y > H + 40) return;
      var dim = sel && !nb[n.id];
      ctx.globalAlpha = dim ? 0.22 : 1;
      var col = colorOf(n.type);
      if (sel === n.id) { ctx.beginPath(); ctx.arc(p.x, p.y, r + 6, 0, 6.2832); ctx.strokeStyle = '#fff'; ctx.lineWidth = 2; ctx.stroke(); }
      if (hover === n.id) { ctx.beginPath(); ctx.arc(p.x, p.y, r + 4, 0, 6.2832); ctx.strokeStyle = col; ctx.lineWidth = 1.5; ctx.stroke(); }
      var grad = ctx.createRadialGradient(p.x - r * 0.3, p.y - r * 0.3, r * 0.15, p.x, p.y, r);
      grad.addColorStop(0, '#ffffff'); grad.addColorStop(0.25, col); grad.addColorStop(1, col);
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 6.2832); ctx.fillStyle = grad; ctx.shadowColor = col; ctx.shadowBlur = sel === n.id ? 22 : 9; ctx.fill(); ctx.shadowBlur = 0;
      ctx.lineWidth = 1.2; ctx.strokeStyle = 'rgba(5,12,20,0.8)'; ctx.stroke();
      if (r >= 9) { ctx.font = Math.round(Math.min(15, r * 1.05)) + 'px "Segoe UI Emoji", sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; ctx.fillStyle = '#061018'; ctx.fillText(iconOf(n.type), p.x, p.y + 1); }
      if (showLabels && (sel === n.id || hover === n.id || n.id === DATA.queryId || (!dim && (view.zoom > 0.5 || n.deg >= 2) && (n.type !== 'poi' || view.zoom > 0.9)))) {
        var txt = n.label.length > 34 ? n.label.slice(0, 32) + '…' : n.label;
        ctx.font = (sel === n.id || n.id === DATA.queryId ? '700 ' : '') + Math.max(9.5, 11) + 'px ui-monospace, Consolas, monospace';
        ctx.textAlign = 'center'; ctx.textBaseline = 'top';
        ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(4,10,17,0.9)'; ctx.strokeText(txt, p.x, p.y + r + 3);
        ctx.fillStyle = sel === n.id ? '#ffffff' : 'rgba(205,228,242,0.92)'; ctx.fillText(txt, p.x, p.y + r + 3);
      }
      ctx.globalAlpha = 1;
    });
    if (!nodes.length) { ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.fillStyle = '#7f9bb0'; ctx.font = '13px system-ui'; ctx.textAlign = 'center'; ctx.fillText('No entities yet — run a module to populate the graph.', W / 2, H / 2); }
  }

  /* ---------------- interaction ---------------- */
  var drag = null;
  function hit(sx, sy) {
    var best = null, bestD = 1e9;
    for (var i = nodes.length - 1; i >= 0; i--) {
      var n = nodes[i]; if (!visible(n)) continue;
      var p = toScreen(n.x, n.y), r = Math.max(7, n.r * view.zoom) + 5;
      var d = Math.hypot(p.x - sx, p.y - sy);
      if (d <= r && d < bestD) { best = n; bestD = d; }
    }
    return best;
  }
  cv.addEventListener('pointerdown', function (e) { cv.setPointerCapture(e.pointerId); drag = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }; cv.classList.add('dragging'); });
  cv.addEventListener('pointermove', function (e) {
    var rect = cv.getBoundingClientRect(), sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    if (drag) {
      var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      if (drag.moved) { view.x = drag.vx + dx / view.zoom; view.y = drag.vy + dy / view.zoom; draw(); }
      return;
    }
    var h = hit(sx, sy), tip = $('tooltip');
    hover = h ? h.id : null;
    if (h) { tip.style.display = 'block'; tip.style.left = Math.min(W - 290, sx + 14) + 'px'; tip.style.top = Math.max(4, sy - 12) + 'px'; tip.innerHTML = ''; tip.appendChild(el('b', '', h.label)); tip.appendChild(el('span', '', labelOf(h.type) + (h.deg ? ' · ' + h.deg + ' link' + (h.deg === 1 ? '' : 's') : ''))); cv.style.cursor = 'pointer'; }
    else { tip.style.display = 'none'; cv.style.cursor = ''; }
  });
  function endDrag(e) {
    if (!drag) return; cv.classList.remove('dragging');
    var rect = cv.getBoundingClientRect(), sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    if (!drag.moved) { var h = hit(sx, sy); select(h ? h.id : null); }
    drag = null;
  }
  cv.addEventListener('pointerup', endDrag); cv.addEventListener('pointercancel', function () { drag = null; cv.classList.remove('dragging'); });
  cv.addEventListener('wheel', function (e) { e.preventDefault(); var rect = cv.getBoundingClientRect(), sx = e.clientX - rect.left, sy = e.clientY - rect.top; var before = toWorld(sx, sy); var k = Math.exp(-e.deltaY * 0.0014); view.zoom = Math.min(6, Math.max(0.06, view.zoom * k)); var after = toWorld(sx, sy); view.x += after.x - before.x; view.y += after.y - before.y; draw(); }, { passive: false });
  cv.addEventListener('dblclick', function () { fit(); draw(); });
  $('btn-fit').addEventListener('click', function () { fit(); draw(); });
  $('btn-clear').addEventListener('click', function () { select(null); });
  $('btn-labels').addEventListener('click', function () { showLabels = !showLabels; this.classList.toggle('active', showLabels); draw(); });
  $('btn-reheat').addEventListener('click', function () { heat = 1; steps = 0; simEnergy = 1; });
  $('btn-json').addEventListener('click', function () {
    var clone = Object.assign({}, DATA); delete clone.meta;
    var blob = new Blob([JSON.stringify(clone, null, 2)], { type: 'application/json' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = (DATA.id || 'case') + '.json'; document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  });
  $('btn-print').addEventListener('click', function () { window.print(); });
  window.addEventListener('keydown', function (e) {
    if (e.key === '/' && document.activeElement !== $('search')) { e.preventDefault(); $('search').focus(); }
    if (e.key === 'Escape') { if (document.activeElement === $('search')) { $('search').value = ''; query = ''; renderTree(); draw(); $('search').blur(); } else select(null); }
  });

  /* ---------------- left panel ---------------- */
  $('search').addEventListener('input', function () { query = this.value.trim().toLowerCase(); renderTree(); draw(); });
  function renderFilters() {
    var box = $('filters'); clear(box);
    var counts = {}; nodes.forEach(function (n) { counts[n.type] = (counts[n.type] || 0) + 1; });
    var order = Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a]; });
    order.slice(0, 12).forEach(function (t) {
      var b = el('button', filter === t ? 'active' : '', iconOf(t) + ' ' + counts[t]); b.title = labelOf(t); b.addEventListener('click', function () { filter = filter === t ? null : t; renderFilters(); renderTree(); draw(); }); box.appendChild(b);
    });
  }
  function renderTree() {
    var box = $('tree'); clear(box);
    var groups = {};
    nodes.forEach(function (n) { if (!visible(n)) return; (groups[n.type] = groups[n.type] || []).push(n); });
    var types = Object.keys(groups).sort(function (a, b) { return groups[b].length - groups[a].length; });
    if (!types.length) { box.appendChild(el('div', 'empty', 'No entities match.')); return; }
    types.forEach(function (t) {
      var g = el('div', 'tree-group'); var h = el('div', 'tree-head');
      var i = el('i'); i.style.background = colorOf(t); h.appendChild(i); h.appendChild(document.createTextNode(labelOf(t))); h.appendChild(el('em', '', groups[t].length)); g.appendChild(h);
      groups[t].sort(function (a, b) { return b.deg - a.deg; }).forEach(function (n) {
        var it = el('div', 'tree-item' + (sel === n.id ? ' sel' : ''));
        it.appendChild(el('span', 'ic', iconOf(n.type))); it.appendChild(el('span', 'val', n.label));
        var d = el('span', 'dot'); d.style.background = colorOf(n.type); it.appendChild(d);
        it.title = n.label; it.addEventListener('click', function () { select(n.id, true); });
        g.appendChild(it);
      });
      box.appendChild(g);
    });
  }
  function renderLegend() {
    var box = $('legend'); clear(box);
    var seen = {}; nodes.forEach(function (n) { if (seen[n.type]) return; seen[n.type] = 1; var s = el('span'); var i = el('i'); i.style.background = colorOf(n.type); s.appendChild(i); s.appendChild(document.createTextNode(labelOf(n.type))); box.appendChild(s); });
  }

  /* ---------------- right panel ---------------- */
  function renderTabs() {
    var box = $('rtabs'); clear(box);
    var vulnCount = (DATA.findings || []).filter(function (f) { return f.vuln; }).length;
    var tabs = [['node', 'Node'], ['vulns', 'Vulns (' + vulnCount + ')'], ['findings', 'Findings (' + (DATA.findings || []).length + ')'], ['evidence', 'Evidence (' + (DATA.evidence || []).length + ')'], ['pivots', 'Pivots (' + (DATA.pivots || []).length + ')'], ['runs', 'Timeline (' + (DATA.runs || []).length + ')']];
    tabs.forEach(function (t) { var b = el('button', tab === t[0] ? 'active' : '', t[1]); b.addEventListener('click', function () { tab = t[0]; renderTabs(); renderBody(); }); box.appendChild(b); });
  }
  function vulnEl(f) {
    var v = f.vuln, sev = v.severity || 'info';
    var d = el('div', 'vuln ' + sev);
    var t = el('div', 'vt'); t.appendChild(el('span', 'sev ' + sev, sev)); t.appendChild(el('span', '', v.title)); d.appendChild(t);
    var meta = el('div', 'vmeta');
    if (v.cve) meta.appendChild(el('span', 'vtag cve', v.cve));
    if (v.cwe) meta.appendChild(el('span', 'vtag cwe', v.cwe));
    if (v.owasp) meta.appendChild(el('span', 'vtag owasp', v.owasp));
    if (v.score) meta.appendChild(el('span', 'vtag', 'CVSS≈' + v.score));
    if (v.confidence != null) meta.appendChild(el('span', 'vtag', 'confidence ' + Math.round(v.confidence * 100) + '%'));
    if (v.category) meta.appendChild(el('span', 'vtag', v.category));
    if (meta.childNodes.length) d.appendChild(meta);
    if (v.evidence) { var e = el('div', 'vline'); e.appendChild(el('b', '', 'Evidence')); e.appendChild(document.createTextNode(v.evidence)); d.appendChild(e); }
    if (v.impact) { var im = el('div', 'vline'); im.appendChild(el('b', '', 'Impact')); im.appendChild(document.createTextNode(v.impact)); d.appendChild(im); }
    if (v.remediation) { var r = el('div', 'vline fix'); r.appendChild(el('b', '', 'Fix')); r.appendChild(document.createTextNode(v.remediation)); d.appendChild(r); }
    if (v.verify) { var ve = el('div', 'vline verify'); ve.appendChild(el('b', '', 'Verify')); ve.appendChild(document.createTextNode(v.verify)); d.appendChild(ve); }
    if (v.source) d.appendChild(el('div', 'src', 'source: ' + v.source));
    return d;
  }
  function renderVulns() {
    var body = $('rbody'); clear(body);
    var vs = (DATA.findings || []).filter(function (f) { return f.vuln; }).map(function (f) { return f.vuln; });
    if (!vs.length) { body.appendChild(el('div', 'empty', 'No vulnerability findings in this case yet. Run the web or domain module on a website to populate this tab.')); return; }
    var by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    vs.forEach(function (v) { var s = (v.severity || 'info').toLowerCase(); if (by[s] !== undefined) by[s]++; });
    var chips = el('div', 'vuln-summary');
    ['critical', 'high', 'medium', 'low', 'info'].forEach(function (s) { if (by[s]) chips.appendChild(el('span', 'sev ' + s, by[s] + ' ' + s)); });
    body.appendChild(chips);
    body.appendChild(el('div', 'fd', 'Passive assessment derived from headers, HTML, TLS, DNS and detected component versions — no exploit traffic was sent. ' + vs.length + ' finding(s).'));
    var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    vs.slice().sort(function (a, b) { return (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || (b.score || 0) - (a.score || 0); }).forEach(function (v) { body.appendChild(vulnEl({ vuln: v })); });
  }
  function propValue(v) {
    if (v === null || v === undefined || v === '') return null;
    if (typeof v === 'boolean') return v ? 'yes' : 'no';
    if (Array.isArray(v)) { if (!v.length) return null; if (v.every(function (x) { return typeof x !== 'object' || x === null; })) return v.slice(0, 30).join(', ') + (v.length > 30 ? ' … (+' + (v.length - 30) + ')' : ''); return v; }
    if (typeof v === 'object') return Object.keys(v).length ? v : null;
    return String(v);
  }
  function renderProps(props, container) {
    var entries = Object.entries(props || {}).filter(function (e) { return e[1] !== null && e[1] !== undefined && e[1] !== ''; });
    var prim = entries.filter(function (e) { return propValue(e[1]) !== null && (typeof e[1] !== 'object' || Array.isArray(e[1])) && !(Array.isArray(e[1]) && e[1].some(function (x) { return typeof x === 'object' && x !== null; })) && !(typeof e[1] === 'object' && !Array.isArray(e[1])); });
    var complex = entries.filter(function (e) { return prim.indexOf(e) < 0; });
    prim.forEach(function (e) {
      var v = propValue(e[1]); if (v === null || v === '') return;
      var row = el('div', 'kv'); row.appendChild(el('b', '', e[0].replace(/([A-Z])/g, ' $1').replace(/^./, function (c) { return c.toUpperCase(); }))); row.appendChild(el('span', '', v)); container.appendChild(row);
    });
    complex.forEach(function (e) {
      var det = el('details'); det.appendChild(el('summary', '', e[0].replace(/([A-Z])/g, ' $1').replace(/^./, function (c) { return c.toUpperCase(); }) + (Array.isArray(e[1]) ? ' · ' + e[1].length : '')));
      det.appendChild(el('pre', '', JSON.stringify(e[1], null, 2))); container.appendChild(det);
    });
  }
  function renderNode() {
    var body = $('rbody'); clear(body);
    if (!sel || !byId[sel]) {
      body.appendChild(el('div', 'empty', 'Select an entity in the graph or the list to inspect it. Click a node to see its properties, connections and sources.'));
      var about = el('div', 'sec-label', 'Case summary'); body.appendChild(about);
      var sum = el('div', 'finding info'); sum.appendChild(el('div', 'ft', DATA.title || DATA.id)); sum.appendChild(el('div', 'fd', (DATA.runs || []).map(function (r) { return r.summary; }).filter(Boolean).slice(-3).join(' · ') || 'No runs recorded.')); body.appendChild(sum);
      var stats = el('div', 'chips');
      Object.keys((DATA.meta && DATA.meta.types) || {}).forEach(function (t) { var c = nodes.filter(function (n) { return n.type === t; }).length; if (c) { var ch = el('span', 'chip', iconOf(t) + ' ' + labelOf(t) + ' · ' + c); stats.appendChild(ch); } });
      body.appendChild(stats);
      if ((DATA.findings || []).length) { body.appendChild(el('div', 'sec-label', 'Top findings')); DATA.findings.slice(0, 3).forEach(function (f) { body.appendChild(findingEl(f)); }); }
      if ((DATA.pivots || []).length) { body.appendChild(el('div', 'sec-label', 'Suggested next pivots')); DATA.pivots.slice(0, 4).forEach(function (p) { body.appendChild(pivotEl(p)); }); }
      return;
    }
    var n = byId[sel], meta = TYPES[n.type] || TYPES.note;
    var head = el('div', 'node-head'); var ic = el('div', 'node-ic', iconOf(n.type)); ic.style.color = meta.color; ic.style.background = meta.color + '1c'; ic.style.borderColor = meta.color + '66'; head.appendChild(ic);
    var t = el('div'); t.appendChild(el('div', 't', meta.label)); t.appendChild(el('div', 'v', n.label)); head.appendChild(t); body.appendChild(head);
    var chips = el('div', 'chips'); chips.appendChild(el('span', 'chip', n.type)); chips.appendChild(el('span', 'chip green', 'confidence ' + Math.round((n.confidence || 0.8) * 100) + '%')); if (n.sources && n.sources.length) chips.appendChild(el('span', 'chip magenta', n.sources.join(' · '))); body.appendChild(chips);
    var conf = el('div', 'conf'); var bar = el('i'); bar.style.width = Math.round((n.confidence || 0.8) * 100) + '%'; conf.appendChild(bar); body.appendChild(conf);
    body.appendChild(el('div', 'sec-label', 'Properties'));
    renderProps(n.props, body);
    var conns = links.filter(function (l) { return l.from === sel || l.to === sel; });
    body.appendChild(el('div', 'sec-label', 'Connections (' + conns.length + ')'));
    if (!conns.length) body.appendChild(el('div', 'empty', 'No connections yet.'));
    conns.forEach(function (l) {
      var otherId = l.from === sel ? l.to : l.from, o = byId[otherId]; if (!o) return;
      var row = el('div', 'link-row'); row.appendChild(el('span', '', iconOf(o.type))); row.appendChild(el('span', '', l.label)); row.appendChild(el('span', 'other', o.label));
      row.addEventListener('click', function () { select(otherId, true); }); body.appendChild(row);
    });
    if ((n.sources || []).length) { body.appendChild(el('div', 'sec-label', 'Sources')); n.sources.forEach(function (s) { body.appendChild(el('div', 'chips')); body.lastChild.appendChild(el('span', 'chip', s)); }); }
  }
  function findingEl(f) {
    if (f.vuln) { var d = vulnEl(f); return d; }
    var d = el('div', 'finding ' + (f.level || 'info')); var t = el('div', 'ft'); t.appendChild(el('span', 'lvl ' + (f.level || 'info'), f.level || 'info')); t.appendChild(el('span', '', f.title)); d.appendChild(t);
    if (f.detail) d.appendChild(el('div', 'fd', f.detail));
    if (f.source) d.appendChild(el('div', 'src', 'source: ' + f.source + (f.evidence ? ' · ' + f.evidence : '')));
    return d;
  }
  function pivotEl(p) {
    var d = el('div', 'pivot'); d.appendChild(el('div', 'pl', (p.auto ? '↪ ' : '◆ ') + p.label)); if (p.why) d.appendChild(el('div', 'why', p.why));
    var row = el('div', 'cmd'); row.appendChild(el('code', '', p.cmd)); var b = el('button', '', 'Copy'); b.addEventListener('click', function () { copy(p.cmd); }); row.appendChild(b); d.appendChild(row);
    if (/^https?:/.test(p.cmd)) { var open = el('a', '', ' open ↗'); open.href = p.cmd; open.target = '_blank'; open.rel = 'noopener'; row.appendChild(open); }
    return d;
  }
  function renderFindings() {
    var body = $('rbody'); clear(body);
    var fs = DATA.findings || []; if (!fs.length) { body.appendChild(el('div', 'empty', 'No findings recorded yet.')); return; }
    var groups = { high: [], medium: [], low: [], info: [] }; fs.forEach(function (f) { (groups[f.level] || groups.info).push(f); });
    var chips = el('div', 'chips'); ['high', 'medium', 'low', 'info'].forEach(function (l) { if (groups[l].length) { var c = el('span', 'chip ' + (l === 'high' ? 'red' : l === 'medium' ? 'amber' : ''), l + ' · ' + groups[l].length); chips.appendChild(c); } }); body.appendChild(chips);
    ['high', 'medium', 'low', 'info'].forEach(function (l) { groups[l].forEach(function (f) { body.appendChild(findingEl(f)); }); });
  }
  function renderEvidence() {
    var body = $('rbody'); clear(body);
    var evs = DATA.evidence || []; if (!evs.length) { body.appendChild(el('div', 'empty', 'No evidence recorded yet.')); return; }
    body.appendChild(el('div', 'fd', 'Every captured source is hashed with SHA-256 at collection time for chain-of-custody. ' + evs.length + ' item(s), ' + evs.reduce(function (a, e) { return a + (e.bytes || 0); }, 0) + ' bytes.'));
    var table = el('table', 'ev-table'); var thead = el('thead'); var hr = el('tr'); ['tool', 'source', 'sha-256', 'bytes'].forEach(function (h) { hr.appendChild(el('th', '', h)); }); thead.appendChild(hr); table.appendChild(thead);
    var tb = el('tbody');
    evs.forEach(function (e) {
      var tr = el('tr'); tr.appendChild(el('td', '', e.tool));
      var src = el('td'); if (e.url && /^https?:/.test(e.url)) { var a = el('a', '', e.url.replace(/^https?:[\\/]{2}/, '').slice(0, 46)); a.href = e.url; a.target = '_blank'; a.rel = 'noopener'; a.title = e.url; src.appendChild(a); } else { src.textContent = (e.url || '—').slice(0, 46); } if (e.note) { src.appendChild(el('div', 'fd', e.note)); } tr.appendChild(src);
      var h = el('td'); var hc = el('span', 'hash', String(e.sha256 || '').slice(0, 12) + '…'); hc.title = e.sha256 || ''; h.appendChild(hc); tr.appendChild(h);
      tr.appendChild(el('td', '', e.bytes != null ? String(e.bytes) : '—'));
      tb.appendChild(tr);
    });
    table.appendChild(tb); body.appendChild(table);
  }
  function renderPivots() {
    var body = $('rbody'); clear(body);
    var ps = DATA.pivots || []; if (!ps.length) { body.appendChild(el('div', 'empty', 'No pivots suggested.')); return; }
    body.appendChild(el('div', 'fd', 'Pivots are the next investigative moves derived from the graph. CLI commands can be copied and run in a terminal; URLs open in the browser.'));
    ps.forEach(function (p) { body.appendChild(pivotEl(p)); });
  }
  function renderRuns() {
    var body = $('rbody'); clear(body);
    var rs = (DATA.runs || []).slice().reverse(); if (!rs.length) { body.appendChild(el('div', 'empty', 'No modules have been run yet.')); return; }
    rs.forEach(function (r) {
      var d = el('div', 'run'); d.appendChild(el('div', 'm', r.module)); var c = el('div'); c.appendChild(el('div', 'sum', r.summary || r.title || '')); c.appendChild(el('div', 'meta', (r.at || '').replace('T', ' ').slice(0, 19) + ' UTC · ' + (r.ms || 0) + ' ms · ' + (r.nodesAdded || 0) + ' new entities · ' + (r.evidence || 0) + ' evidence')); d.appendChild(c); body.appendChild(d);
    });
  }
  function renderBody() {
    if (tab === 'node') renderNode(); else if (tab === 'vulns') renderVulns(); else if (tab === 'findings') renderFindings(); else if (tab === 'evidence') renderEvidence(); else if (tab === 'pivots') renderPivots(); else renderRuns();
  }
  function select(id, fromTree) {
    sel = id || null;
    if (sel) { tab = 'node'; }
    renderTabs(); renderBody(); renderTree();
    if (fromTree && sel && byId[sel]) { var n = byId[sel]; if (n.x || n.y) { /* keep current view, just center on node gently */ } }
    draw();
  }

  window.addEventListener('resize', resize);
  renderFilters(); renderTree(); renderLegend(); renderTabs(); renderBody(); resize();
  requestAnimationFrame(frame);
  // expose a tiny API for automated checks
  window.__panoptes = { data: DATA, select: function (id) { select(id, true); }, fit: function () { fit(); draw(); }, sim: function () { heat = 1; steps = 0; }, isRunning: function () { return running; }, setTab: function (t) { tab = t; renderTabs(); renderBody(); }, vulns: function () { return (DATA.findings || []).filter(function (f) { return f.vuln; }).map(function (f) { return f.vuln; }); } };
})();
</script>
</body>
</html>`;
}

function computeStats(c) {
  return {
    nodes: (c.nodes || []).length, links: (c.links || []).length, evidence: (c.evidence || []).length,
    findings: (c.findings || []).length, runs: (c.runs || []).length,
  };
}
