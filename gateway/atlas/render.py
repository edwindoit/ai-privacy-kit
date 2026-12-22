"""Self-contained static HTML renderer for the ai-privacy-kit Architecture Atlas.

Generates a single offline HTML document with inline CSS, inline vanilla JS,
an embedded JSON snapshot, strict Content-Security-Policy, dark/light themes,
and XSS-safe DOM rendering (no ``innerHTML``, no external URLs or CDNs).
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

ATLAS_CSS = r"""
/* ai-privacy-kit Architecture & Component Atlas.
 * Dark is the default; [data-theme="light"] overrides. */
:root {
  --bg: #0d1016;
  --bg-2: #121722;
  --panel: #161c28;
  --panel-2: #1b2231;
  --line: #263044;
  --line-2: #354461;
  --text: #e6eaf2;
  --text-2: #a9b3c6;
  --muted: #7d889e;
  --accent: #7aa2ff;
  --accent-2: #a78bfa;
  --ok: #4ade80;
  --warn: #fbbf24;
  --bad: #f87171;
  --off: #64748b;

  /* Privacy layer & tier tones */
  --tier0: #2dd4bf;
  --tier1: #4ade80;
  --tier2: #38bdf8;
  --layer3: #fbbf24;
  --tier3: #a78bfa;
  --ops: #f472b6;

  --shadow: 0 12px 32px rgba(0, 0, 0, .38);
  --radius: 10px;
  --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  color-scheme: dark;
}

:root[data-theme="light"] {
  --bg: #f6f7fb;
  --bg-2: #eef1f7;
  --panel: #ffffff;
  --panel-2: #f7f8fc;
  --line: #dfe4ee;
  --line-2: #c6cfe0;
  --text: #141a26;
  --text-2: #445066;
  --muted: #68738a;
  --accent: #3b6cf6;
  --accent-2: #7c3aed;
  --ok: #16a34a;
  --warn: #b45309;
  --bad: #dc2626;
  --off: #94a3b8;

  --tier0: #0d9488;
  --tier1: #16a34a;
  --tier2: #0284c7;
  --layer3: #b45309;
  --tier3: #7c3aed;
  --ops: #be185d;

  --shadow: 0 12px 32px rgba(20, 26, 38, .12);
  color-scheme: light;
}

* { box-sizing: border-box; }
html, body { margin: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font: 14px/1.5 var(--sans);
  -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}
h1, h2, h3, h4 { margin: 0; font-weight: 650; letter-spacing: -.01em; }
p { margin: 0; }
button, input, select { font: inherit; color: inherit; }
.mono { font-family: var(--mono); font-size: 12.2px; }
.muted { color: var(--muted); }
.eyebrow {
  text-transform: uppercase; letter-spacing: .08em;
  font-size: 10.8px; color: var(--muted); font-weight: 650;
}
.hidden { display: none !important; }

/* Top bar */
.topbar {
  position: sticky; top: 0; z-index: 25;
  display: flex; align-items: center; justify-content: space-between;
  gap: 14px; flex-wrap: wrap;
  padding: 12px 24px;
  background: color-mix(in srgb, var(--bg) 90%, transparent);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--line);
}
.brand { display: flex; align-items: center; gap: 12px; }
.brand h1 { font-size: 16px; }
.brand-sub { font-size: 12px; color: var(--muted); }
.brand-mark {
  width: 30px; height: 30px; border-radius: 9px; flex-shrink: 0;
  background: conic-gradient(from 200deg, var(--tier0), var(--tier1), var(--tier2), var(--layer3), var(--tier3), var(--tier0));
  box-shadow: inset 0 0 0 6px var(--bg);
}
.top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
#search {
  width: 290px; max-width: 100%;
  padding: 7px 11px; border-radius: 8px;
  background: var(--panel); color: var(--text);
  border: 1px solid var(--line); outline: none;
}
#search:focus { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 22%, transparent); }

.btn {
  padding: 6px 12px; border-radius: 8px; cursor: pointer;
  background: var(--panel); border: 1px solid var(--line); color: var(--text);
  white-space: nowrap; transition: border-color .14s, background .14s;
}
.btn:hover { border-color: var(--line-2); background: var(--panel-2); }
.btn:disabled { opacity: .45; cursor: default; }
.btn-icon { width: 34px; padding: 6px 0; text-align: center; }
.btn-small { padding: 3px 9px; font-size: 12px; border-radius: 6px; }
.btn-accent {
  background: color-mix(in srgb, var(--accent) 18%, var(--panel));
  border-color: color-mix(in srgb, var(--accent) 55%, var(--line));
  color: var(--accent);
}
.btn-accent:hover {
  background: color-mix(in srgb, var(--accent) 26%, var(--panel));
}

/* Pills & Tags */
.pill {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--line); background: var(--panel); white-space: nowrap;
}
.pill::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.pill-ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); }
.pill-warn { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); }
.pill-bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 40%, var(--line)); }
.pill-muted { color: var(--muted); }
.pill-accent { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 40%, var(--line)); }
.pill-tier0 { color: var(--tier0); border-color: color-mix(in srgb, var(--tier0) 40%, var(--line)); }
.pill-tier1 { color: var(--tier1); border-color: color-mix(in srgb, var(--tier1) 40%, var(--line)); }
.pill-tier2 { color: var(--tier2); border-color: color-mix(in srgb, var(--tier2) 40%, var(--line)); }
.pill-layer3 { color: var(--layer3); border-color: color-mix(in srgb, var(--layer3) 40%, var(--line)); }
.pill-tier3 { color: var(--tier3); border-color: color-mix(in srgb, var(--tier3) 40%, var(--line)); }
.pill-ops { color: var(--ops); border-color: color-mix(in srgb, var(--ops) 40%, var(--line)); }

.tag {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 1px 7px; border-radius: 6px; font-size: 11px;
  background: var(--panel-2); border: 1px solid var(--line); color: var(--text-2);
  font-family: var(--mono); white-space: nowrap;
}

/* Tabs */
.tabs {
  display: flex; gap: 4px; padding: 0 24px; overflow-x: auto;
  border-bottom: 1px solid var(--line); background: var(--bg);
}
.tab {
  padding: 11px 15px; background: none; border: none; cursor: pointer;
  color: var(--muted); font-weight: 560; border-bottom: 2px solid transparent;
  white-space: nowrap; transition: color .14s;
}
.tab:hover { color: var(--text); }
.tab[aria-selected="true"] { color: var(--text); border-bottom-color: var(--accent); }

/* Layout */
.view { padding: 20px 24px 64px; max-width: 1540px; margin: 0 auto; }
.section { margin-bottom: 26px; }
.section-head {
  display: flex; align-items: baseline; justify-content: space-between;
  gap: 12px; margin-bottom: 12px; flex-wrap: wrap;
}
.section-head h2 { font-size: 15.5px; }
.section-head .sub { color: var(--muted); font-size: 12.5px; }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); }
.panel-pad { padding: 14px 16px; }
.grid { display: grid; gap: 12px; }
.grid-kpi { grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); }
.grid-cards { grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); }
.grid-flows { grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); }
.grid-2 { grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); }
.grid-3 { grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }

/* KPI strip */
.kpi { padding: 12px 15px; }
.kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .07em; font-weight: 600; }
.kpi-value { font-size: 23px; font-weight: 680; letter-spacing: -.02em; margin: 3px 0 1px; font-variant-numeric: tabular-nums; }
.kpi-sub { font-size: 11.8px; color: var(--text-2); }
.kpi-ok .kpi-value { color: var(--ok); }
.kpi-warn .kpi-value { color: var(--warn); }
.kpi-accent .kpi-value { color: var(--accent); }

/* Filters & chips */
.toolbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 10px; flex-wrap: wrap; margin-bottom: 14px;
}
.chips { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.chip {
  padding: 4px 10px; border-radius: 999px; font-size: 12px; cursor: pointer;
  border: 1px solid var(--line); background: var(--panel); color: var(--text-2);
  transition: background .12s, border-color .12s, color .12s;
}
.chip:hover { border-color: var(--line-2); color: var(--text); }
.chip[aria-pressed="true"] { background: var(--accent); border-color: var(--accent); color: #fff; }
.chip .count { font-family: var(--mono); font-size: 10.8px; opacity: .82; margin-left: 4px; }
.toggle-label {
  display: inline-flex; align-items: center; gap: 6px; font-size: 12.2px;
  color: var(--text-2); cursor: pointer; user-select: none;
  padding: 4px 10px; border-radius: 8px; background: var(--panel); border: 1px solid var(--line);
}
.toggle-label input { accent-color: var(--accent); }

/* Layered Map */
.map-layout { display: grid; grid-template-columns: minmax(0, 1fr) 390px; gap: 16px; align-items: start; }
.diagram { position: relative; padding: 10px 14px; }
.diagram svg.edges {
  position: absolute; inset: 0; width: 100%; height: 100%;
  pointer-events: none; overflow: visible; z-index: 2;
}
.edges path {
  fill: none; stroke: var(--line-2); stroke-width: 1.25; opacity: .48;
  transition: opacity .15s, stroke .15s, stroke-width .15s;
}
.edges path.planned-edge { stroke-dasharray: 4 4; opacity: .35; }
.edges path.hot-out { stroke: var(--accent); stroke-width: 2.2; opacity: 1; }
.edges path.hot-in { stroke: var(--ok); stroke-width: 2.2; opacity: 1; }
.edges path.dim { opacity: .07; }
.edges marker path { fill: var(--line-2); stroke: none; }
.edges marker.hot-out path { fill: var(--accent); }
.edges marker.hot-in path { fill: var(--ok); }

.layer-band {
  position: relative; display: grid; grid-template-columns: 205px minmax(0, 1fr);
  gap: 14px; padding: 14px 4px; border-top: 1px dashed var(--line);
}
.layer-band:first-of-type { border-top: none; }
.layer-meta {
  border-left: 3px solid var(--tone, var(--accent));
  padding-left: 11px;
  display: flex; flex-direction: column; gap: 4px;
}
.layer-meta .layer-short { font-size: 11px; text-transform: uppercase; letter-spacing: .07em; font-weight: 700; color: var(--tone, var(--accent)); }
.layer-meta h3 { font-size: 13px; line-height: 1.3; }
.layer-meta .layer-posture { font-size: 11.2px; font-family: var(--mono); color: var(--muted); }
.layer-nodes { display: flex; flex-wrap: wrap; gap: 10px; position: relative; z-index: 3; align-content: flex-start; }

.node-card {
  position: relative; text-align: left; cursor: pointer;
  min-width: 175px; max-width: 235px; flex: 1 1 185px;
  padding: 9px 11px 10px 13px;
  border-radius: 9px; background: var(--panel-2); border: 1px solid var(--line);
  display: flex; flex-direction: column; gap: 4px;
  transition: opacity .15s, border-color .15s, transform .15s, box-shadow .15s;
}
.node-card::before {
  content: ""; position: absolute; left: 0; top: 8px; bottom: 8px;
  width: 3px; border-radius: 0 3px 3px 0; background: var(--tone, var(--accent));
}
.node-card.status-planned {
  border-style: dashed;
  background: color-mix(in srgb, var(--panel) 84%, var(--bg));
}
.node-card:hover { border-color: var(--line-2); transform: translateY(-1px); }
.node-card.selected {
  border-style: solid; border-color: var(--accent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 26%, transparent);
}
.node-card.linked-out { border-color: color-mix(in srgb, var(--accent) 65%, var(--line)); }
.node-card.linked-in { border-color: color-mix(in srgb, var(--ok) 65%, var(--line)); }
.node-card.dim { opacity: .24; }
.node-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.node-status {
  font-size: 10px; font-family: var(--mono); font-weight: 700; text-transform: uppercase;
  padding: 1px 6px; border-radius: 4px;
}
.node-status.live { color: var(--ok); background: color-mix(in srgb, var(--ok) 14%, transparent); }
.node-status.planned { color: var(--accent-2); background: color-mix(in srgb, var(--accent-2) 14%, transparent); }
.node-loc { font-size: 10.5px; font-family: var(--mono); color: var(--muted); }
.node-title { font-weight: 630; font-size: 12.8px; line-height: 1.25; color: var(--text); }
.node-path { font-size: 11px; font-family: var(--mono); color: var(--muted); word-break: break-all; }
.node-boundary { font-size: 10.6px; color: var(--text-2); margin-top: 2px; }

.tone-tier0 { --tone: var(--tier0); }
.tone-tier1 { --tone: var(--tier1); }
.tone-tier2 { --tone: var(--tier2); }
.tone-layer3 { --tone: var(--layer3); }
.tone-tier3 { --tone: var(--tier3); }
.tone-ops { --tone: var(--ops); }

.legend-bar {
  display: flex; gap: 14px; flex-wrap: wrap; align-items: center;
  margin-top: 12px; font-size: 11.8px; color: var(--text-2);
}
.legend-bar span { display: inline-flex; align-items: center; gap: 6px; }
.legend-dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
.legend-line { width: 18px; height: 0; border-top: 2px solid var(--accent); display: inline-block; }
.legend-line.in { border-top-color: var(--ok); }
.legend-line.planned { border-top-style: dashed; border-top-color: var(--muted); }

/* Inspector Panel */
.inspector {
  position: sticky; top: 82px; max-height: 760px;
  overflow-y: auto; display: flex; flex-direction: column; gap: 10px;
}
.inspector h3 { font-size: 16px; line-height: 1.3; }
.inspector .summary { color: var(--text-2); font-size: 13px; }
.inspector .doc-quote {
  padding: 8px 10px; border-radius: 7px; font-size: 12px;
  background: var(--bg-2); border: 1px solid var(--line); color: var(--text-2);
}
.inspector h4 {
  font-size: 10.8px; text-transform: uppercase; letter-spacing: .08em;
  color: var(--muted); margin: 8px 0 4px;
}
.inspector ul { margin: 0; padding-left: 18px; font-size: 12.8px; color: var(--text-2); }
.inspector li { margin: 2px 0; }
.inspector ul.guarantees li::marker { content: "✓  "; color: var(--ok); font-weight: 700; }
.inspector ul.caveats li::marker { content: "!  "; color: var(--warn); font-weight: 700; }
.inspector .pill-row { display: flex; flex-wrap: wrap; gap: 6px; }
.sym-list { display: flex; flex-direction: column; gap: 5px; }
.sym-item {
  padding: 5px 8px; border-radius: 6px; background: var(--bg-2);
  border: 1px solid var(--line); font-size: 12px;
}
.sym-item .sym-name { font-family: var(--mono); color: var(--text); font-weight: 600; }
.sym-item .sym-kind { font-family: var(--mono); font-size: 10.5px; color: var(--accent); margin-right: 6px; }
.sym-item .sym-doc { color: var(--muted); font-size: 11.5px; margin-top: 2px; }

/* Data-Flow Tracer */
.flow-card {
  text-align: left; cursor: pointer; padding: 13px 15px;
  display: flex; flex-direction: column; gap: 6px;
  transition: border-color .14s, transform .14s, box-shadow .14s;
}
.flow-card:hover { border-color: var(--line-2); transform: translateY(-1px); }
.flow-card.active {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent);
}
.flow-card h3 { font-size: 14px; }
.flow-card .flow-egress { font-size: 12px; color: var(--text-2); }
.flow-card .flow-meta { display: flex; gap: 6px; flex-wrap: wrap; margin-top: auto; padding-top: 4px; }

.tier-strip {
  display: grid; grid-template-columns: repeat(5, minmax(140px, 1fr));
  gap: 8px; margin-bottom: 14px; overflow-x: auto;
}
.tier-pill-box {
  padding: 9px 10px; border-radius: 8px; background: var(--panel);
  border: 1px solid var(--line); border-top: 3px solid var(--tone, var(--accent));
  opacity: .42; transition: opacity .15s, transform .15s, box-shadow .15s;
}
.tier-pill-box.active-layer { opacity: .92; }
.tier-pill-box.current-layer {
  opacity: 1; border-color: var(--tone, var(--accent));
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--tone, var(--accent)) 28%, transparent);
}
.tier-pill-box .tp-short { font-size: 10.8px; font-weight: 700; color: var(--tone, var(--accent)); text-transform: uppercase; letter-spacing: .06em; }
.tier-pill-box .tp-posture { font-size: 11px; color: var(--text-2); margin-top: 2px; }

.hop-card {
  padding: 13px 15px; border-radius: 10px; background: var(--panel);
  border: 1px solid var(--line); border-left: 4px solid var(--tone, var(--accent));
  display: flex; flex-direction: column; gap: 10px; cursor: pointer;
  transition: border-color .14s, opacity .14s;
}
.hop-card.current-hop {
  border-color: var(--accent); border-left-color: var(--tone, var(--accent));
  background: var(--panel-2);
}
.hop-card.dim-hop { opacity: .48; }
.hop-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.hop-title { display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
.hop-num {
  width: 24px; height: 24px; border-radius: 50%; display: inline-flex;
  align-items: center; justify-content: center; font-size: 12px; font-weight: 700;
  background: color-mix(in srgb, var(--tone, var(--accent)) 20%, var(--bg));
  color: var(--tone, var(--accent)); border: 1px solid var(--tone, var(--accent));
}
.hop-cols { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.hop-box {
  padding: 9px 11px; border-radius: 8px; background: var(--bg-2);
  border: 1px solid var(--line); font-size: 12.5px; color: var(--text-2);
}
.hop-box h5 {
  margin: 0 0 4px; font-size: 10.6px; text-transform: uppercase;
  letter-spacing: .07em; font-weight: 700;
}
.hop-box.local h5 { color: var(--ok); }
.hop-box.egress h5 { color: var(--accent); }
.hop-box.egress.zero h5 { color: var(--tier0); }
.hop-box.guard h5 { color: var(--warn); }

/* Tables */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.8px; }
th, td { text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--line); vertical-align: top; }
th {
  font-size: 10.8px; text-transform: uppercase; letter-spacing: .07em;
  color: var(--muted); font-weight: 650; background: var(--panel-2);
  white-space: nowrap;
}
th.sortable { cursor: pointer; user-select: none; }
th.sortable:hover { color: var(--text); }
tr:last-child td { border-bottom: none; }
tbody tr.clickable { cursor: pointer; }
tbody tr.clickable:hover td { background: color-mix(in srgb, var(--panel-2) 72%, transparent); }

/* Threat badges */
.risk-badge {
  display: inline-block; padding: 2px 7px; border-radius: 5px;
  font-size: 11px; font-weight: 650; white-space: nowrap;
  border: 1px solid var(--line);
}
.risk-eliminated { color: var(--ok); background: color-mix(in srgb, var(--ok) 14%, transparent); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); }
.risk-mitigated { color: var(--tier0); background: color-mix(in srgb, var(--tier0) 14%, transparent); border-color: color-mix(in srgb, var(--tier0) 40%, var(--line)); }
.risk-reduced { color: var(--tier2); background: color-mix(in srgb, var(--tier2) 14%, transparent); border-color: color-mix(in srgb, var(--tier2) 40%, var(--line)); }
.risk-partial { color: var(--warn); background: color-mix(in srgb, var(--warn) 14%, transparent); border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); }
.risk-vulnerable { color: var(--bad); background: color-mix(in srgb, var(--bad) 15%, transparent); border-color: color-mix(in srgb, var(--bad) 45%, var(--line)); }
.risk-na, .risk-out_of_scope { color: var(--muted); background: var(--panel-2); }
.cell-note { font-size: 11.2px; color: var(--muted); margin-top: 3px; line-height: 1.35; }

/* Tier comparison cards */
.tier-card {
  padding: 14px 16px; display: flex; flex-direction: column; gap: 7px;
  border-top: 3px solid var(--tone, var(--accent));
}
.tier-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.tier-card dl {
  margin: 4px 0 0; display: grid; grid-template-columns: 92px 1fr;
  gap: 4px 10px; font-size: 12.4px;
}
.tier-card dt { color: var(--muted); font-weight: 600; }
.tier-card dd { margin: 0; color: var(--text-2); }

/* Slide-over Drawer */
.backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, .48); z-index: 40; }
.drawer {
  position: fixed; top: 0; right: 0; bottom: 0; z-index: 50;
  width: min(560px, 100vw); display: flex; flex-direction: column;
  background: var(--bg-2); border-left: 1px solid var(--line); box-shadow: var(--shadow);
  transform: translateX(104%); transition: transform .2s ease;
}
.drawer.open { transform: none; }
.drawer-head {
  display: flex; justify-content: space-between; align-items: flex-start;
  gap: 12px; padding: 16px 18px 12px; border-bottom: 1px solid var(--line);
}
.drawer-body { flex: 1; overflow-y: auto; padding: 14px 18px 36px; display: flex; flex-direction: column; gap: 10px; }

@media (max-width: 1120px) {
  .map-layout { grid-template-columns: 1fr; }
  .inspector { position: static; max-height: none; }
  .hop-cols { grid-template-columns: 1fr; }
}
@media (max-width: 760px) {
  .topbar { padding: 10px 14px; }
  .tabs { padding: 0 8px; }
  .view { padding: 14px 14px 50px; }
  #search { width: 100%; }
  .layer-band { grid-template-columns: 1fr; }
  .diagram svg.edges { display: none; }
  .tier-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
"""

ATLAS_JS = r"""
/* ai-privacy-kit Architecture & Component Atlas — client.
 * Security rule: every dynamic string goes into the DOM via textContent or
 * safe element attributes. Zero innerHTML, outerHTML, insertAdjacentHTML,
 * document.write, eval, or network fetches. */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const TABS = ["map", "flows", "catalog", "threats"];

  const dataNode = document.getElementById("atlas-data");
  const DATA = JSON.parse((dataNode && dataNode.textContent) || "{}");
  const BY_ID = Object.fromEntries((DATA.components || []).map((c) => [c.id, c]));
  const LAYER_BY_ID = Object.fromEntries((DATA.layers || []).map((l) => [l.id, l]));
  const BOUNDARY_META = DATA.boundaries || {};

  const state = {
    tab: "map",
    query: "",
    statusFilter: "all",       // all | live | planned
    layerFilter: "all",        // all | layer.id
    boundaryFilter: "all",
    showArrows: true,
    expandSubpackages: false,
    selectedId: "pipeline.py",
    flowId: (DATA.flows && DATA.flows[0] && DATA.flows[0].id) || "",
    flowStep: 0,               // 0 = all hops, 1..N = focused step
    catalogSort: "layer",
    catalogAsc: true,
    edgeFilter: "live",        // live | all
    threatFilter: "all",       // all | partial | out_of_scope
    drawerId: null,
  };

  if (!BY_ID[state.selectedId] && DATA.components && DATA.components.length) {
    state.selectedId = DATA.components[0].id;
  }

  // ---------------------------------------------------------------- DOM utils

  function el(tag, opts, ...children) {
    const node = document.createElement(tag);
    if (opts) {
      for (const [k, v] of Object.entries(opts)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k === "title") node.title = String(v);
        else if (k === "checked") node.checked = Boolean(v);
        else if (k === "disabled") node.disabled = Boolean(v);
        else if (k === "on") {
          for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
        } else if (k === "dataset") {
          for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = String(dv);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function svg(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function matchesQuery(...fields) {
    const q = state.query.trim().toLowerCase();
    if (!q) return true;
    return fields.some((f) => {
      if (f === null || f === undefined) return false;
      const text = Array.isArray(f) ? f.join(" ") : String(f);
      return text.toLowerCase().includes(q);
    });
  }

  function compSearchableText(c) {
    return [
      c.id, c.rel_path, c.name, c.layer, c.subpackage, c.status,
      c.privacy_boundary, c.summary,
      (c.classes || []).map((x) => x.name).join(" "),
      (c.functions || []).map((x) => x.name).join(" "),
      (c.planned_symbols || []).join(" "),
    ];
  }

  function boundaryPill(boundary) {
    const meta = BOUNDARY_META[boundary] || { short: boundary, tone: "muted" };
    return el("span", {
      class: "pill pill-" + (meta.tone || "muted"),
      text: meta.short || boundary,
      title: meta.detail || boundary,
    });
  }

  function statusPill(status) {
    const cls = status === "live" ? "pill-ok" : "pill-accent";
    return el("span", { class: "pill " + cls, text: status });
  }

  function section(title, sub, ...body) {
    return el("section", { class: "section" },
      el("div", { class: "section-head" },
        el("h2", { text: title }),
        sub ? el("span", { class: "sub", text: sub }) : null),
      body);
  }

  function chipGroup(options, current, onPick) {
    return el("div", { class: "chips", role: "group" },
      options.map(([val, label, count]) =>
        el("button", {
          class: "chip", type: "button",
          "aria-pressed": val === current ? "true" : "false",
          on: { click: () => onPick(val) },
        }, label, count !== undefined ? el("span", { class: "count", text: count }) : null)));
  }

  function kpi(label, value, sub, tone) {
    return el("div", { class: "panel kpi" + (tone ? " kpi-" + tone : "") },
      el("div", { class: "kpi-label", text: label }),
      el("div", { class: "kpi-value", text: value }),
      sub ? el("div", { class: "kpi-sub", text: sub }) : null);
  }

  function flowsUsingComponent(compId) {
    return (DATA.flows || []).filter((f) => (f.steps || []).some((s) => s.component === compId));
  }

  // ---------------------------------------------------------------- Inspector content

  function buildInspectorContent(compId, inDrawer) {
    const c = BY_ID[compId];
    if (!c) {
      return [
        el("p", { class: "eyebrow", text: "Component Inspector" }),
        el("h3", { text: "Select a module" }),
        el("p", { class: "summary", text: "Click any live module card to inspect its privacy boundary, AST-extracted symbols, incoming/outgoing dependencies, guarantees, and caveats." }),
      ];
    }

    const layer = LAYER_BY_ID[c.layer] || { short: c.layer, title: c.layer };
    const boundaryInfo = BOUNDARY_META[c.privacy_boundary] || {};
    const imports = (c.imports || []).filter((id) => Boolean(BY_ID[id]));
    const importedBy = (c.imported_by || []).filter((id) => Boolean(BY_ID[id]));
    const relatedFlows = flowsUsingComponent(c.id);

    const subpkgMembers = (c.rel_path && c.rel_path.endsWith("/__init__.py") && c.subpackage)
      ? (DATA.components || []).filter((x) => x.subpackage === c.subpackage && x.id !== c.id)
      : [];

    const nodes = [
      el("div", { class: "pill-row" },
        statusPill(c.status),
        boundaryPill(c.privacy_boundary),
        el("span", { class: "tag", text: layer.short }),
        c.loc > 0 ? el("span", { class: "tag", text: c.loc + " LOC" }) : null,
      ),
      el("h3", { text: c.name }),
      el("p", { class: "mono muted", text: c.rel_path ? "gateway/" + c.rel_path : "Conceptual module" }),
      el("p", { class: "summary", text: c.summary }),
    ];

    if (boundaryInfo.detail) {
      nodes.push(el("div", { class: "doc-quote" },
        el("strong", { text: "Privacy boundary: " }),
        boundaryInfo.detail));
    }

    if (c.inputs && c.inputs.length) {
      nodes.push(el("h4", { text: "Inputs" }), el("ul", null, c.inputs.map((x) => el("li", { text: x }))));
    }
    if (c.outputs && c.outputs.length) {
      nodes.push(el("h4", { text: "Outputs" }), el("ul", null, c.outputs.map((x) => el("li", { text: x }))));
    }
    if (c.guarantees && c.guarantees.length) {
      nodes.push(el("h4", { text: "Privacy & Reliability Guarantees" }),
        el("ul", { class: "guarantees" }, c.guarantees.map((x) => el("li", { text: x }))));
    }
    if (c.caveats && c.caveats.length) {
      nodes.push(el("h4", { text: "Honest Caveats" }),
        el("ul", { class: "caveats" }, c.caveats.map((x) => el("li", { text: x }))));
    }

    // Live AST Classes & Functions or Planned Symbols
    if (c.status === "live" && ((c.classes && c.classes.length) || (c.functions && c.functions.length))) {
      const symItems = [];
      for (const cls of (c.classes || [])) {
        symItems.push(el("div", { class: "sym-item" },
          el("div", null,
            el("span", { class: "sym-kind", text: "class" }),
            el("span", { class: "sym-name", text: cls.name + (cls.bases && cls.bases.length ? "(" + cls.bases.join(", ") + ")" : "") })),
          cls.methods && cls.methods.length ? el("div", { class: "sym-doc mono", text: "methods: " + cls.methods.join(", ") }) : null));
      }
      for (const fn of (c.functions || [])) {
        symItems.push(el("div", { class: "sym-item" },
          el("div", null,
            el("span", { class: "sym-kind", text: fn.is_async ? "async def" : "def" }),
            el("span", { class: "sym-name", text: fn.name + "()" }))));
      }
      nodes.push(el("h4", { text: "Live Public Symbols (" + ((c.classes || []).length + (c.functions || []).length) + ")" }),
        el("div", { class: "sym-list" }, symItems));
    } else if (c.planned_symbols && c.planned_symbols.length) {
      nodes.push(el("h4", { text: "Planned Contracts / Symbols" }),
        el("div", { class: "pill-row" }, c.planned_symbols.map((s) => el("span", { class: "tag", text: s }))));
    }

    const jumpTo = (targetId) => {
      if (inDrawer) {
        openDrawer(targetId);
      } else {
        selectComponent(targetId);
      }
    };

    if (subpkgMembers.length) {
      nodes.push(el("h4", { text: "Subpackage Modules (" + subpkgMembers.length + ")" }),
        el("div", { class: "pill-row" }, subpkgMembers.map((m) =>
          el("button", {
            class: "btn btn-small mono", type: "button",
            text: m.rel_path.split("/").pop() + " (" + m.loc + ")",
            on: { click: () => jumpTo(m.id) },
          }))));
    }

    if (imports.length) {
      nodes.push(el("h4", { text: (c.status === "live" ? "Imports (" : "Depends on (") + imports.length + ")" }),
        el("div", { class: "pill-row" }, imports.map((id) =>
          el("button", {
            class: "btn btn-small mono", type: "button",
            text: "→ " + id,
            on: { click: () => jumpTo(id) },
          }))));
    }

    if (importedBy.length) {
      nodes.push(el("h4", { text: "Imported By (" + importedBy.length + ")" }),
        el("div", { class: "pill-row" }, importedBy.map((id) =>
          el("button", {
            class: "btn btn-small mono", type: "button",
            text: "← " + id,
            on: { click: () => jumpTo(id) },
          }))));
    }

    if (relatedFlows.length) {
      nodes.push(el("h4", { text: "Active In Data Flows" }),
        el("div", { class: "pill-row" }, relatedFlows.map((f) => {
          const hop = (f.steps || []).find((s) => s.component === c.id);
          return el("button", {
            class: "btn btn-small btn-accent", type: "button",
            text: f.title + (hop ? " · Step " + hop.step : ""),
            on: {
              click: () => {
                closeDrawer();
                state.flowId = f.id;
                state.flowStep = hop ? hop.step : 0;
                state.tab = "flows";
                render();
              },
            },
          });
        })));
    }

    if (inDrawer) {
      nodes.push(el("div", { style: "margin-top:8px;" },
        el("button", {
          class: "btn btn-small btn-accent", type: "button", text: "Highlight on Layered Map",
          on: {
            click: () => {
              closeDrawer();
              if (!c.map_primary) state.expandSubpackages = true;
              state.selectedId = c.id;
              state.tab = "map";
              render();
            },
          },
        })));
    }

    return nodes;
  }

  function selectComponent(id) {
    state.selectedId = state.selectedId === id ? null : id;
    if (state.selectedId && BY_ID[state.selectedId] && !BY_ID[state.selectedId].map_primary) {
      state.expandSubpackages = true;
    }
    render();
  }

  // ---------------------------------------------------------------- View 1: Layered Map

  function visibleMapComponents() {
    return (DATA.components || []).filter((c) => {
      if (!state.expandSubpackages && !c.map_primary) return false;
      if (state.statusFilter !== "all" && c.status !== state.statusFilter) return false;
      if (state.layerFilter !== "all" && c.layer !== state.layerFilter) return false;
      if (state.boundaryFilter !== "all" && c.privacy_boundary !== state.boundaryFilter) return false;
      return true;
    });
  }

  function renderMapView() {
    const s = DATA.stats || {};
    const wrap = el("div");

    // KPI strip
    const kpiGrid = el("div", { class: "grid grid-kpi section" },
      kpi("Live Modules", String(s.live_modules || 0), (s.total_live_loc || 0).toLocaleString() + " LOC via AST", "ok"),
      kpi("Active Products", "3", "Connector · Ops · Vault Airlock + Local Engine", "accent"),
      kpi("Public Symbols", String((s.total_live_classes || 0) + (s.total_live_functions || 0)),
        (s.total_live_classes || 0) + " classes · " + (s.total_live_functions || 0) + " functions"),
      kpi("Dependency Edges", String(s.live_edge_count || 0), "Live static AST imports"),
      kpi("Data-Flow Walkthroughs", String(s.flow_count || 0), "3 Products + Schema SQL + Proxy"),
      kpi("Catalog Coverage",
        s.coverage_ok ? "100%" : ((DATA.parse_errors || []).length ? "ERROR" : "DRIFT"),
        s.coverage_ok
          ? "All live modules cataloged"
          : [(DATA.uncovered_modules || []).length ? (DATA.uncovered_modules || []).length + " uncovered" : "",
             (DATA.parse_errors || []).length ? (DATA.parse_errors || []).length + " parse error(s)" : ""].filter(Boolean).join(" · "),
        s.coverage_ok ? "ok" : "warn"));
    wrap.appendChild(kpiGrid);

    const allComps = DATA.components || [];
    const liveCount = allComps.filter((c) => c.status === "live").length;
    const plannedCount = allComps.filter((c) => c.status === "planned").length;

    const primaryFilterChips = plannedCount > 0
      ? chipGroup([
          ["all", "All", allComps.length],
          ["live", "Live on disk", liveCount],
          ["planned", "Planned", plannedCount],
        ], state.statusFilter, (v) => { state.statusFilter = v; render(); })
      : chipGroup(
          [["all", "All groups", allComps.length]].concat(
            (DATA.layers || []).map((l) => [
              l.id,
              l.short,
              allComps.filter((c) => c.layer === l.id).length,
            ])
          ),
          state.layerFilter,
          (v) => { state.layerFilter = v; render(); }
        );

    const boundaryOptions = [["all", "All boundaries"]];
    for (const [bKey, bMeta] of Object.entries(BOUNDARY_META)) {
      boundaryOptions.push([bKey, bMeta.short || bKey]);
    }
    const boundaryChips = chipGroup(boundaryOptions, state.boundaryFilter, (v) => {
      state.boundaryFilter = v;
      render();
    });

    const toggles = el("div", { class: "chips" },
      el("label", { class: "toggle-label" },
        el("input", {
          type: "checkbox", checked: state.showArrows,
          on: { change: (e) => { state.showArrows = e.target.checked; render(); } },
        }),
        "Dependency arrows"),
      el("label", { class: "toggle-label" },
        el("input", {
          type: "checkbox", checked: state.expandSubpackages,
          on: { change: (e) => { state.expandSubpackages = e.target.checked; render(); } },
        }),
        "Expand subpackages"));

    wrap.appendChild(el("div", { class: "toolbar" }, primaryFilterChips, toggles));
    wrap.appendChild(el("div", { class: "toolbar" }, boundaryChips));

    const visible = visibleMapComponents();
    const sel = state.selectedId ? BY_ID[state.selectedId] : null;
    const outSet = new Set(sel ? (sel.imports || []) : []);
    const inSet = new Set(sel ? (sel.imported_by || []) : []);

    const diagram = el("div", { class: "panel diagram", id: "atlas-diagram" });
    if (state.showArrows) {
      diagram.appendChild(svg("svg", { class: "edges", "aria-hidden": "true" }));
    }

    const visibleLayers = state.layerFilter === "all"
      ? (DATA.layers || [])
      : (DATA.layers || []).filter((l) => l.id === state.layerFilter);

    for (const layer of visibleLayers) {
      const layerNodes = visible.filter((c) => c.layer === layer.id);
      const band = el("div", { class: "layer-band tone-" + layer.tone },
        el("div", { class: "layer-meta" },
          el("span", { class: "layer-short", text: layer.short }),
          el("h3", { text: layer.title.replace(/^[^:]+:\s*/, "") }),
          el("span", { class: "layer-posture", text: layer.posture })),
        el("div", { class: "layer-nodes" },
          layerNodes.length
            ? layerNodes.map((c) => buildNodeCard(c, layer.tone, sel, outSet, inSet))
            : el("span", { class: "muted", style: "font-size:12px;padding:6px 0;", text: "No modules match active filter in this group." })));
      diagram.appendChild(band);
    }

    const legendItems = [
      el("span", null, el("i", { class: "legend-line" }), "Selected imports (outgoing)"),
      el("span", null, el("i", { class: "legend-line in" }), "Imported by (incoming)"),
    ];
    if (plannedCount > 0) {
      legendItems.push(
        el("span", null, el("i", { class: "legend-line planned" }), "Planned dependency"),
        el("span", null, el("i", { class: "legend-dot", style: "border:1px dashed var(--accent-2);" }), "Dashed border = planned module")
      );
    }
    const legend = el("div", { class: "legend-bar" }, legendItems);

    const inspector = el("aside", { class: "panel panel-pad inspector", id: "map-inspector", "aria-label": "Component Inspector" },
      buildInspectorContent(state.selectedId, false));

    wrap.appendChild(section(
      "3 Products + Shared Local Engine Architecture Map",
      "Click any module to highlight live AST dependency arrows and inspect privacy boundaries.",
      el("div", { class: "map-layout" },
        el("div", null, diagram, legend),
        inspector)));

    return wrap;
  }

  function buildNodeCard(c, tone, sel, outSet, inSet) {
    let cls = "node-card tone-" + tone + " status-" + c.status;
    if (sel) {
      if (sel.id === c.id) cls += " selected";
      else if (outSet.has(c.id)) cls += " linked-out";
      else if (inSet.has(c.id)) cls += " linked-in";
      else cls += " dim";
    }
    if (!matchesQuery(...compSearchableText(c))) cls += " dim";

    let locLabel = c.status === "live" ? c.loc + " LOC" : "plan";
    if (!state.expandSubpackages && c.rel_path && c.rel_path.endsWith("/__init__.py") && c.subpackage && DATA.subpackages && DATA.subpackages[c.subpackage]) {
      const sp = DATA.subpackages[c.subpackage];
      locLabel = sp.modules + " files · " + sp.loc + " LOC";
    }
    const bShort = (BOUNDARY_META[c.privacy_boundary] && BOUNDARY_META[c.privacy_boundary].short) || c.privacy_boundary;

    return el("button", {
      class: cls, type: "button",
      dataset: { nodeId: c.id },
      on: { click: () => selectComponent(c.id) },
    },
      el("div", { class: "node-top" },
        el("span", { class: "node-status " + c.status, text: c.status }),
        el("span", { class: "node-loc", text: locLabel })),
      el("span", { class: "node-title", text: c.name }),
      el("span", { class: "node-path", text: c.rel_path || c.id }),
      el("span", { class: "node-boundary", text: "Boundary: " + bShort }));
  }

  function drawMapEdges() {
    const diagram = document.getElementById("atlas-diagram");
    if (!diagram || !state.showArrows) return;
    const svgEl = diagram.querySelector("svg.edges");
    if (!svgEl) return;
    clear(svgEl);

    const box = diagram.getBoundingClientRect();
    if (box.width < 10 || box.height < 10) return;

    const defs = svg("defs");
    for (const [id, cls] of [["arr-base", ""], ["arr-out", "hot-out"], ["arr-in", "hot-in"]]) {
      const m = svg("marker", {
        id, viewBox: "0 0 10 10", refX: 8.5, refY: 5,
        markerWidth: 6.5, markerHeight: 6.5, orient: "auto-start-reverse", class: cls,
      });
      m.appendChild(svg("path", { d: "M0,1 L9,5 L0,9 z" }));
      defs.appendChild(m);
    }
    svgEl.appendChild(defs);

    const pos = {};
    for (const card of diagram.querySelectorAll(".node-card")) {
      const r = card.getBoundingClientRect();
      pos[card.dataset.nodeId] = {
        x: r.left - box.left, y: r.top - box.top, w: r.width, h: r.height,
      };
    }

    const sel = state.selectedId;
    const bgGroup = svg("g");
    const fgGroup = svg("g");

    for (const edge of (DATA.edges || [])) {
      const a = pos[edge.from];
      const b = pos[edge.to];
      if (!a || !b) continue;

      const isOut = sel && edge.from === sel;
      const isIn = sel && edge.to === sel;
      const isHot = isOut || isIn;

      let d;
      if (Math.abs((a.y + a.h / 2) - (b.y + b.h / 2)) < 20) {
        const leftToRight = a.x < b.x;
        const x1 = leftToRight ? a.x + a.w : a.x;
        const x2 = leftToRight ? b.x : b.x + b.w;
        const y1 = a.y + a.h / 2;
        const y2 = b.y + b.h / 2;
        const arc = isHot ? 26 : 18;
        d = `M${x1},${y1} C${x1 + (leftToRight ? 24 : -24)},${y1 - arc} ${x2 + (leftToRight ? -24 : 24)},${y2 - arc} ${x2},${y2}`;
      } else {
        const down = a.y < b.y;
        const x1 = a.x + a.w / 2;
        const y1 = down ? a.y + a.h : a.y;
        const x2 = b.x + b.w / 2;
        const y2 = down ? b.y : b.y + b.h;
        const k = Math.max(24, Math.abs(y2 - y1) * 0.42);
        d = `M${x1},${y1} C${x1},${y1 + (down ? k : -k)} ${x2},${y2 + (down ? -k : k)} ${x2},${y2}`;
      }

      let cls = edge.kind === "planned" ? "planned-edge" : "";
      let marker = "url(#arr-base)";
      if (isOut) { cls = (cls ? cls + " " : "") + "hot-out"; marker = "url(#arr-out)"; }
      else if (isIn) { cls = (cls ? cls + " " : "") + "hot-in"; marker = "url(#arr-in)"; }
      else if (sel) { cls = (cls ? cls + " " : "") + "dim"; }

      const path = svg("path", { d, class: cls, "marker-end": marker });
      (isHot ? fgGroup : bgGroup).appendChild(path);
    }

    svgEl.appendChild(bgGroup);
    svgEl.appendChild(fgGroup);
  }

  // ---------------------------------------------------------------- View 2: Data-Flow Tracer

  function renderFlowsView() {
    const flows = DATA.flows || [];
    const active = flows.find((f) => f.id === state.flowId) || flows[0];
    const wrap = el("div");

    wrap.appendChild(section(
      "Choose a Scenario Walkthrough",
      "Inspect exact tier activation, what stays local, and what leaves the machine at every hop.",
      el("div", { class: "grid grid-flows" }, flows.map((f) => {
        const isSel = active && f.id === active.id;
        return el("button", {
          class: "panel flow-card" + (isSel ? " active" : ""),
          type: "button",
          on: { click: () => { state.flowId = f.id; state.flowStep = 0; render(); } },
        },
          el("div", { class: "pill-row" },
            statusPill(f.status),
            el("span", { class: "tag", text: f.badge })),
          el("h3", { text: f.title }),
          el("p", { class: "flow-egress", text: f.egress_summary }),
          el("div", { class: "flow-meta" },
            el("span", { class: "tag", text: f.typical_latency }),
            el("span", { class: "tag", text: f.typical_cost })));
      }))));

    if (!active) return wrap;

    const steps = active.steps || [];
    const activeLayers = new Set(steps.map((s) => s.layer));
    const currentStepObj = state.flowStep > 0 ? steps.find((s) => s.step === state.flowStep) : null;

    // Tier Activation Strip
    const strip = el("div", { class: "tier-strip" }, (DATA.layers || []).map((l) => {
      let cls = "tier-pill-box tone-" + l.tone;
      if (currentStepObj && currentStepObj.layer === l.id) cls += " current-layer";
      else if (activeLayers.has(l.id)) cls += " active-layer";
      const hopNums = steps.filter((s) => s.layer === l.id).map((s) => "#" + s.step).join(" ");
      return el("div", { class: cls },
        el("div", { class: "tp-short", text: l.short }),
        el("div", { class: "tp-posture", text: hopNums ? "Active: " + hopNums : "Inactive" }));
    }));

    // Playback controls
    const stepChips = chipGroup(
      [[0, "All hops (" + steps.length + ")"]].concat(steps.map((s) => [s.step, "Step " + s.step])),
      state.flowStep,
      (v) => { state.flowStep = v; render(); });

    const navBtns = el("div", { class: "chips" },
      el("button", {
        class: "btn btn-small", type: "button", text: "← Prev",
        disabled: state.flowStep <= 1,
        on: { click: () => { state.flowStep = Math.max(1, state.flowStep - 1); render(); } },
      }),
      el("button", {
        class: "btn btn-small btn-accent", type: "button",
        text: state.flowStep === 0 ? "Start Step-by-Step →" : (state.flowStep < steps.length ? "Next Step →" : "Show All Hops"),
        on: {
          click: () => {
            if (state.flowStep === 0) state.flowStep = 1;
            else if (state.flowStep < steps.length) state.flowStep += 1;
            else state.flowStep = 0;
            render();
          },
        },
      }));

    const summaryPanel = el("div", { class: "panel panel-pad", style: "margin-bottom:14px;" },
      el("div", { class: "pill-row", style: "margin-bottom:6px;" },
        statusPill(active.status),
        el("span", { class: "tag", text: active.tier_summary }),
        el("span", { class: "tag", text: "Latency: " + active.typical_latency }),
        el("span", { class: "tag", text: "Cost: " + active.typical_cost })),
      el("p", { class: "muted", style: "font-size:13px;", text: active.description }));

    const hopList = el("div", { class: "grid" }, steps.map((hop) => {
      const layer = LAYER_BY_ID[hop.layer] || { tone: "tier0", short: hop.layer };
      const isCurrent = state.flowStep === hop.step;
      const isDim = state.flowStep > 0 && !isCurrent;
      const zeroEgress = hop.leaves_machine.toLowerCase().startsWith("0 bytes");
      const comp = BY_ID[hop.component];

      return el("div", {
        class: "hop-card tone-" + layer.tone + (isCurrent ? " current-hop" : "") + (isDim ? " dim-hop" : ""),
        on: { click: () => { state.flowStep = state.flowStep === hop.step ? 0 : hop.step; render(); } },
      },
        el("div", { class: "hop-head" },
          el("div", { class: "hop-title" },
            el("span", { class: "hop-num", text: hop.step }),
            el("strong", { text: hop.title }),
            el("span", { class: "tag", text: layer.short }),
            el("span", { class: "tag", text: hop.location })),
          comp ? el("button", {
            class: "btn btn-small mono", type: "button",
            text: "Inspect " + (comp.rel_path || comp.id),
            on: { click: (e) => { e.stopPropagation(); openDrawer(comp.id); } },
          }) : null),
        el("div", { class: "hop-cols" },
          el("div", { class: "hop-box local" },
            el("h5", { text: "What Stays Local" }),
            el("p", { text: hop.stays_local })),
          el("div", { class: "hop-box egress" + (zeroEgress ? " zero" : "") },
            el("h5", { text: zeroEgress ? "Leaves Machine: 0 Bytes" : "What Leaves This Machine" }),
            el("p", { text: hop.leaves_machine })),
          el("div", { class: "hop-box guard" },
            el("h5", { text: "Fail-Closed Guardrail" }),
            el("p", { text: hop.guardrail }))));
    }));

    wrap.appendChild(section(
      active.title + " — Hop-by-Hop Privacy Trace",
      "Click any step to focus its tier, or click Inspect to open module details.",
      summaryPanel,
      strip,
      el("div", { class: "toolbar" }, stepChips, navBtns),
      hopList));

    return wrap;
  }

  // ---------------------------------------------------------------- View 3: Module Catalog & Dependency Matrix

  function renderCatalogView() {
    const wrap = el("div");
    const layerOrder = Object.fromEntries((DATA.layers || []).map((l, idx) => [l.id, idx]));

    let rows = (DATA.components || []).filter((c) => {
      if (state.statusFilter !== "all" && c.status !== state.statusFilter) return false;
      return matchesQuery(...compSearchableText(c));
    });

    const dir = state.catalogAsc ? 1 : -1;
    rows = rows.slice().sort((a, b) => {
      switch (state.catalogSort) {
        case "name": return a.name.localeCompare(b.name) * dir;
        case "status": return a.status.localeCompare(b.status) * dir;
        case "loc": return ((a.loc || 0) - (b.loc || 0)) * dir;
        case "symbols": {
          const sa = (a.classes || []).length + (a.functions || []).length + (a.planned_symbols || []).length;
          const sb = (b.classes || []).length + (b.functions || []).length + (b.planned_symbols || []).length;
          return (sa - sb) * dir;
        }
        case "deps": return ((a.imports || []).length - (b.imports || []).length) * dir;
        default: {
          const la = layerOrder[a.layer] ?? 99;
          const lb = layerOrder[b.layer] ?? 99;
          return la !== lb ? (la - lb) * dir : a.id.localeCompare(b.id) * dir;
        }
      }
    });

    const sortHeader = (key, label) => {
      const arrow = state.catalogSort === key ? (state.catalogAsc ? " ▲" : " ▼") : "";
      return el("th", {
        class: "sortable", text: label + arrow,
        on: {
          click: () => {
            if (state.catalogSort === key) state.catalogAsc = !state.catalogAsc;
            else { state.catalogSort = key; state.catalogAsc = true; }
            render();
          },
        },
      });
    };

    const statusChips = chipGroup([
      ["all", "All", (DATA.components || []).length],
      ["live", "Live", (DATA.components || []).filter((c) => c.status === "live").length],
      ["planned", "Planned", (DATA.components || []).filter((c) => c.status === "planned").length],
    ], state.statusFilter, (v) => { state.statusFilter = v; render(); });

    const table = el("div", { class: "panel table-wrap" },
      el("table", null,
        el("thead", null, el("tr", null,
          sortHeader("name", "Module / Path"),
          sortHeader("layer", "Product / Group"),
          sortHeader("status", "Status"),
          el("th", { text: "Privacy Boundary" }),
          sortHeader("loc", "LOC"),
          sortHeader("symbols", "Key Public Symbols"),
          sortHeader("deps", "Deps (Out / In)"))),
        el("tbody", null, rows.map((c) => {
          const layer = LAYER_BY_ID[c.layer] || { short: c.layer };
          const symNames = c.status === "live"
            ? (c.classes || []).map((x) => x.name).concat((c.functions || []).map((x) => x.name))
            : (c.planned_symbols || []);
          const shownSyms = symNames.slice(0, 4);
          return el("tr", { class: "clickable", on: { click: () => openDrawer(c.id) } },
            el("td", null,
              el("strong", { text: c.name }),
              el("div", { class: "mono muted", text: c.rel_path || c.id }),
              el("div", { class: "muted", style: "font-size:12px;margin-top:2px;", text: c.summary })),
            el("td", null, el("span", { class: "tag", text: layer.short })),
            el("td", null, statusPill(c.status)),
            el("td", null, boundaryPill(c.privacy_boundary)),
            el("td", { class: "mono", text: c.loc > 0 ? String(c.loc) : "—" }),
            el("td", null,
              el("div", { class: "pill-row" },
                shownSyms.map((s) => el("span", { class: "tag", text: s })),
                symNames.length > 4 ? el("span", { class: "muted mono", text: "+" + (symNames.length - 4) }) : null)),
            el("td", { class: "mono", text: (c.imports || []).length + " out · " + (c.imported_by || []).length + " in" }));
        }))));

    wrap.appendChild(section(
      "Module Catalog (" + rows.length + " shown)",
      "Live AST-extracted inventory of every module under gateway/. Click any row to open the Inspector.",
      el("div", { class: "toolbar" }, statusChips),
      table));

    // Dependency Matrix / Edge Explorer
    const allEdges = DATA.edges || [];
    const edges = allEdges.filter((e) => {
      if (state.edgeFilter === "live" && e.kind !== "live") return false;
      return matchesQuery(e.from, e.to, e.kind);
    });

    const edgeChips = chipGroup([
      ["live", "Live AST Imports", allEdges.filter((e) => e.kind === "live").length],
      ["all", "All Edges", allEdges.length],
    ], state.edgeFilter, (v) => { state.edgeFilter = v; render(); });

    const edgeTable = el("div", { class: "panel table-wrap" },
      el("table", null,
        el("thead", null, el("tr", null,
          el("th", { text: "Source Module" }),
          el("th", { text: "Imports / Depends On" }),
          el("th", { text: "Group Flow" }),
          el("th", { text: "Kind" }))),
        el("tbody", null, edges.map((e) => {
          const src = BY_ID[e.from];
          const dst = BY_ID[e.to];
          const lSrc = src && LAYER_BY_ID[src.layer] ? LAYER_BY_ID[src.layer].short : "—";
          const lDst = dst && LAYER_BY_ID[dst.layer] ? LAYER_BY_ID[dst.layer].short : "—";
          return el("tr", { class: "clickable", on: { click: () => openDrawer(e.from) } },
            el("td", { class: "mono", text: e.from }),
            el("td", { class: "mono", text: "→ " + e.to }),
            el("td", { text: lSrc + " → " + lDst }),
            el("td", null, statusPill(e.kind)));
        }))));

    wrap.appendChild(section(
      "Intra-Package Dependency Matrix (" + edges.length + " edges)",
      "Extracted statically via Python ast.parse without executing code. Package imports maintain a strict acyclic DAG.",
      el("div", { class: "toolbar" }, edgeChips),
      edgeTable));

    return wrap;
  }

  // ---------------------------------------------------------------- View 4: Threat Model & Tier Comparison

  function renderThreatsView() {
    const wrap = el("div");
    const tiers = DATA.tier_comparison || [];
    const toneMap = {
      tier0_schema_exec: "tier0", tier1_local: "tier1", tier3a_airlock: "tier3",
    };

    wrap.appendChild(section(
      "Active Privacy Tiers (Tier 0 Schema SQL · Tier 1 Local Engine · Tier 3A Airlock)",
      "Match each workflow to the lowest-exposure active tier that meets the quality bar.",
      el("div", { class: "grid grid-cards" }, tiers.map((t) => {
        const tone = toneMap[t.id] || "tier0";
        const pillCls = t.status === "live" ? "pill-ok" : (t.status === "partial" ? "pill-tier0" : "pill-accent");
        return el("div", { class: "panel tier-card tone-" + tone },
          el("div", { class: "tier-card-head" },
            el("span", { class: "tag", text: t.tier }),
            el("span", { class: "pill " + pillCls, text: t.status_label })),
          el("h3", { text: t.name }),
          el("dl", null,
            el("dt", { text: "Trust Model" }), el("dd", { text: t.trust_model }),
            el("dt", { text: "Latency" }), el("dd", { class: "mono", text: t.latency }),
            el("dt", { text: "Cost / Call" }), el("dd", { class: "mono", text: t.cost }),
            el("dt", { text: "Intelligence" }), el("dd", { text: t.intelligence }),
            el("dt", { text: "Best Fit" }), el("dd", { text: t.best_fit }),
            el("dt", { text: "Guardrails" }), el("dd", { text: t.guardrails }),
            el("dt", { text: "Caveats" }), el("dd", { text: t.caveats })));
      }))));

    // Threat matrix
    const matrix = (DATA.threat_matrix || []).filter((row) => {
      if (!matchesQuery(row.threat, row.example, row.mitigation)) return false;
      if (state.threatFilter === "all") return true;
      return Object.values(row.cells || {}).some((cell) => cell.level === state.threatFilter);
    });

    const threatChips = chipGroup([
      ["all", "All threats", (DATA.threat_matrix || []).length],
      ["partial", "Has Partial / Caveat"],
      ["out_of_scope", "Out of Scope (Host OS)"],
    ], state.threatFilter, (v) => { state.threatFilter = v; render(); });

    const table = el("div", { class: "panel table-wrap" },
      el("table", null,
        el("thead", null, el("tr", null,
          el("th", { text: "Threat / Failure Mode" }),
          tiers.map((t) => el("th", { text: t.tier })),
          el("th", { text: "Mitigation" }))),
        el("tbody", null, matrix.map((row) =>
          el("tr", null,
            el("td", null,
              el("strong", { text: row.threat }),
              el("div", { class: "cell-note", text: row.example })),
            tiers.map((t) => {
              const cell = (row.cells && row.cells[t.id]) || { level: "na", label: "—", note: "" };
              return el("td", null,
                el("span", { class: "risk-badge risk-" + cell.level, text: cell.label }),
                cell.note ? el("div", { class: "cell-note", text: cell.note }) : null);
            }),
            el("td", { style: "font-size:12.2px;color:var(--text-2);min-width:210px;", text: row.mitigation }))))));

    wrap.appendChild(section(
      "Honest Threat Model Matrix",
      "No privacy layer is magic. This table states what each tier stops and where it still fails.",
      el("div", { class: "toolbar" }, threatChips),
      table));

    return wrap;
  }

  // ---------------------------------------------------------------- Drawer

  function openDrawer(compId) {
    state.drawerId = compId;
    const comp = BY_ID[compId];
    if (!comp) return;
    document.getElementById("drawer-eyebrow").textContent = (LAYER_BY_ID[comp.layer] || {}).short || comp.layer;
    document.getElementById("drawer-title").textContent = comp.name;
    document.getElementById("drawer-path").textContent = comp.rel_path ? "gateway/" + comp.rel_path : comp.id;
    const body = document.getElementById("drawer-body");
    clear(body);
    append(body, buildInspectorContent(compId, true));
    document.getElementById("backdrop").hidden = false;
    const drawer = document.getElementById("drawer");
    drawer.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    state.drawerId = null;
    document.getElementById("backdrop").hidden = true;
    const drawer = document.getElementById("drawer");
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
  }

  // ---------------------------------------------------------------- Root Render & Wiring

  function render() {
    const s = DATA.stats || {};
    const pill = document.getElementById("status-pill");
    if (pill) {
      pill.className = "pill " + (s.coverage_ok ? "pill-ok" : "pill-warn");
      const plannedPart = (s.planned_modules || 0) > 0 ? (" · " + s.planned_modules + " planned") : "";
      pill.textContent = (s.live_modules || 0) + " live" + plannedPart + " · " + (s.total_live_loc || 0).toLocaleString() + " LOC";
      pill.title = "Generated " + (DATA.generated_at || "");
    }
    for (const btn of document.querySelectorAll(".tab")) {
      btn.setAttribute("aria-selected", btn.dataset.tab === state.tab ? "true" : "false");
    }
    const view = document.getElementById("view");
    clear(view);
    const fn = {
      map: renderMapView,
      flows: renderFlowsView,
      catalog: renderCatalogView,
      threats: renderThreatsView,
    }[state.tab] || renderMapView;
    view.appendChild(fn());

    if (state.tab === "map" && state.showArrows) {
      requestAnimationFrame(drawMapEdges);
    }
  }

  // Tab clicks
  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => {
      if (TABS.includes(btn.dataset.tab)) {
        state.tab = btn.dataset.tab;
        render();
      }
    });
  }

  // Search box
  const searchEl = document.getElementById("search");
  if (searchEl) {
    searchEl.addEventListener("input", (e) => {
      state.query = e.target.value || "";
      render();
    });
  }

  // Theme toggle
  const themeBtn = document.getElementById("theme");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      if (state.tab === "map" && state.showArrows) requestAnimationFrame(drawMapEdges);
    });
  }

  // Drawer close & keyboard shortcuts
  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  document.getElementById("backdrop").addEventListener("click", closeDrawer);
  window.addEventListener("resize", () => {
    if (state.tab === "map" && state.showArrows) requestAnimationFrame(drawMapEdges);
  });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (state.drawerId) closeDrawer();
      else if (state.selectedId && state.tab === "map") { state.selectedId = null; render(); }
    } else if (e.key === "/" && document.activeElement !== searchEl && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      if (searchEl) searchEl.focus();
    }
  });

  render();
})();
"""


def script_sha256_source(script_body: str) -> str:
    """Return a CSP ``'sha256-...'`` source expression for ``script_body``."""
    digest = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
    return f"'sha256-{digest}'"


def build_csp_policy(script_body: str = ATLAS_JS) -> str:
    """Build strict CSP using an exact SHA-256 hash for the inline script (no ``'unsafe-inline'``)."""
    return (
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        f"script-src {script_sha256_source(script_body)}; "
        "img-src data:; "
        "base-uri 'none'; "
        "form-action 'none'"
    )


CSP_POLICY = build_csp_policy(ATLAS_JS)


def _safe_json_for_script_tag(payload: dict[str, Any]) -> str:
    """Serialize JSON safely for embedding inside an HTML ``<script>`` block."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html(snapshot: dict[str, Any]) -> str:
    """Render one completely self-contained HTML Architecture & Component Atlas."""
    if "</style" in ATLAS_CSS.lower():
        raise ValueError("ATLAS_CSS must not contain a closing </style tag")
    if "</script" in ATLAS_JS.lower():
        raise ValueError("ATLAS_JS must not contain a closing </script tag")

    embedded_json = _safe_json_for_script_tag(snapshot)
    csp_policy = build_csp_policy(ATLAS_JS)

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="{csp_policy}">
<title>ai-privacy-kit — Architecture &amp; Component Atlas</title>
<style>
{ATLAS_CSS}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="brand-mark" aria-hidden="true"></span>
    <div>
      <h1>ai-privacy-kit Atlas</h1>
      <p class="brand-sub">Interactive Architecture, Privacy Boundaries &amp; Live AST Map · self-contained</p>
    </div>
  </div>
  <div class="top-actions">
    <span id="status-pill" class="pill pill-muted">loading…</span>
    <input id="search" type="search" placeholder="Search modules, symbols, threats (/)" aria-label="Search atlas" autocomplete="off">
    <button id="theme" class="btn btn-icon" type="button" title="Switch dark/light theme" aria-label="Switch theme">◐</button>
  </div>
</header>
<nav class="tabs" role="tablist" aria-label="Atlas Views">
  <button class="tab" role="tab" data-tab="map" aria-selected="true" type="button">Layered Map</button>
  <button class="tab" role="tab" data-tab="flows" aria-selected="false" type="button">Data-Flow Tracer</button>
  <button class="tab" role="tab" data-tab="catalog" aria-selected="false" type="button">Module Catalog &amp; Matrix</button>
  <button class="tab" role="tab" data-tab="threats" aria-selected="false" type="button">Threat Model &amp; Tiers</button>
</nav>
<main id="view" class="view" aria-live="polite"></main>
<div id="backdrop" class="backdrop" hidden></div>
<aside id="drawer" class="drawer" aria-hidden="true" aria-label="Module Inspector Drawer">
  <div class="drawer-head">
    <div>
      <p id="drawer-eyebrow" class="eyebrow"></p>
      <h2 id="drawer-title"></h2>
      <p id="drawer-path" class="mono muted"></p>
    </div>
    <button id="drawer-close" class="btn btn-icon" type="button" aria-label="Close inspector">×</button>
  </div>
  <div id="drawer-body" class="drawer-body"></div>
</aside>
<script id="atlas-data" type="application/json">{embedded_json}</script>
<script>{ATLAS_JS}</script>
</body>
</html>
"""
