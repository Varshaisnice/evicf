/* EviCF static site: a replay-only rebuild of the Streamlit demo (app/) that Vercel can serve as plain files.

   Data: data/app.json (built by scripts/build_web.py from app/content/*.yaml, results/site_data.json, the replay index and docs)
   and cases/<file>.json (copies of results/replay_final). No pipeline code runs here and no API is called.
   Each screen below names the Streamlit file it mirrors. All text comes from the YAML content, never typed in here. */
"use strict";

const SYSTEM_ORDER = ["evicf", "baseline_single", "baseline_conf", "evicf_nocf"];
const LLM_SYSTEMS = ["evicf", "baseline_single", "baseline_conf"];
const LADDER = ["rule:j1", "rule:j2", "rule:j3", "rule:j4", "rule:j5", "rule:j5_abstain"];
const PORT_RULE = "rule:shortcut::c. dst port, mostly-malicious";
const REPLAY_PAUSE_MS = { call_started: 450, call_finished: 250, default: 300 };
const FIELDS = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"];
const NUMERIC_FIELDS = ["src_port", "dst_port", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"];
const BLUR_MARKERS = ["well-known", "ephemeral", "unknown-host", "unknown-time"];
const NAV = [["overview", "Overview"], ["pipeline", ""], ["case_explorer", ""], ["twins", ""], ["results", ""], ["shortcut_audit", ""], ["facts_limits", ""]];

// chart colours per theme (app/theme/tokens.py)
const CHART = {
  dark: { primary: "#9966FF", secondary: "#16A86F", neutral: "#8E87A8", grid: "#241E3D", ink: "#ECE8FA", muted: "#9A93B8", surface: "#110E1C" },
  light: { primary: "#7B2FE0", secondary: "#04785A", neutral: "#6B6585", grid: "#E6E1F2", ink: "#16121F", muted: "#5E5775", surface: "#FFFFFF" },
};

const S = {
  data: null, theme: "dark", large: false, caseCache: new Map(), byKey: new Map(), session: emptySession(),
  ce: null, twin: { index: 0, reveal: false }, pipelineStage: null,
  res: { tab: "real", realMetric: "accuracy", synMetric: "accuracy", synCtx: false, synLevel: 0, selSlice: "real_all", twinLevel: null },
  audit: { stratum: true }, playToken: 0,
};

// ---- small helpers (app/components/ui.py) ---------------------------------------------------------------------------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
}
const C = () => S.data.content;
const ui = () => C().ui;
const T = () => C().ui.case_explorer;

/** Python-style "{name}", "{name:.2f}", "{name:,}" placeholders. Unknown names are left as they are. */
function fmt(tpl, vals) {
  return String(tpl).replace(/\{(\w+)(?::([^}]*))?\}/g, (m, key, spec) => {
    if (!(key in vals)) return m;
    const v = vals[key];
    if (spec && typeof v === "number") {
      const dec = /\.(\d+)f/.exec(spec);
      const opts = dec ? { minimumFractionDigits: +dec[1], maximumFractionDigits: +dec[1] } : {};
      return spec.includes(",") ? v.toLocaleString("en-US", opts) : dec ? v.toFixed(+dec[1]) : String(v);
    }
    return v === null || v === undefined ? "" : String(v);
  });
}
const fill = (line) => fmt(line, S.data.facts);

function rich(line) {
  const glossary = C().glossary;
  const re = /\[\[([^\]|]+)(?:\|([^\]]+))?\]\]/g;
  let out = "", last = 0, m;
  while ((m = re.exec(line))) {
    out += esc(line.slice(last, m.index));
    const term = m[1], shown = m[2] || m[1], meaning = glossary[term];
    out += meaning ? `<abbr class="term" title="${esc(meaning)}">${esc(shown)}</abbr>` : esc(shown);
    last = re.lastIndex;
  }
  return out + esc(line.slice(last));
}

const header = (title, intro) => `<h1>${esc(title)}</h1><p class="intro">${rich(intro)}</p>`;
const note = (line) => `<p class="note">${rich(line)}</p>`;
const levelLabel = (x) => `${Math.round(x * 100)}%`;
const systemLabel = (s) => ui().systems[s] || s;
function ruleLabel(name) {
  const short = name.replace("rule:shortcut::", "").replace("rule:", "");
  return ui().rule_names[short] || short;
}
const shortEvent = (id) => (id ? String(id).split("-").pop() : "");
function verdictTag(v) {
  if (!v) return "";
  const icon = (C().verdicts[v] || {}).icon || "";
  return `<span class="vtag ${esc(v)}">${esc(icon)} ${esc(v)}</span>`;
}
const f2 = (v) => (v === null || v === undefined ? "" : Number(v).toFixed(2));
const n0 = (v) => Number(v || 0).toLocaleString("en-US");

function partialLabel() {
  const c = S.data.site.completeness;
  return Number(c.summary.done || 0) < Number(c.total_jobs || 0) ? `<span class="partial">${esc(ui().labels.partial)}</span>` : "";
}
function posthocLabel(extra) {
  const l = ui().labels;
  return `<div class="claim"><span class="chip warn wrap">${esc(l.posthoc)}</span>${extra ? ` <span class="chip bad wrap">${esc(extra)}</span>` : ""}</div>`;
}
function sourceBadge(meta) {
  if (meta.backend === "mock") return `<span class="chip bad wrap">${esc(ui().labels.mock_badge)}</span>`;
  return `<span class="chip accent wrap">${esc(String(meta.mode || "").toUpperCase())} · ${esc(meta.backend)} · ${esc(meta.model)} · ${esc(meta.run_date)}</span>`;
}

/** A segmented single-choice control. `id` names it for the change handler. */
function seg(id, label, options, current, labelOf = (x) => x) {
  const btns = options.map((o) => `<button type="button" data-seg="${esc(id)}" data-val="${esc(JSON.stringify(o))}" class="${JSON.stringify(o) === JSON.stringify(current) ? "on" : ""}" aria-pressed="${JSON.stringify(o) === JSON.stringify(current)}">${esc(labelOf(o))}</button>`).join("");
  return `<div class="ctl"><span class="lbl">${esc(label)}</span><div class="seg" role="group" aria-label="${esc(label)}">${btns}</div></div>`;
}
function selectBox(id, label, options, current, labelOf = (x) => x) {
  const opts = options.map((o) => `<option value="${esc(JSON.stringify(o))}" ${JSON.stringify(o) === JSON.stringify(current) ? "selected" : ""}>${esc(labelOf(o))}</option>`).join("");
  return `<div class="ctl"><label for="sel-${esc(id)}">${esc(label)}</label><select id="sel-${esc(id)}" data-sel="${esc(id)}">${opts}</select></div>`;
}
const toggle = (id, label, on) => `<label class="switch"><input type="checkbox" data-tog="${esc(id)}" ${on ? "checked" : ""}> ${esc(label)}</label>`;

/** Wire seg / select / toggle controls inside `root` to one handler: handler(id, value). */
function wire(root, handler) {
  $$("[data-seg]", root).forEach((b) => b.addEventListener("click", () => handler(b.dataset.seg, JSON.parse(b.dataset.val))));
  $$("[data-sel]", root).forEach((s) => s.addEventListener("change", () => handler(s.dataset.sel, JSON.parse(s.value))));
  $$("[data-tog]", root).forEach((t) => t.addEventListener("change", () => handler(t.dataset.tog, t.checked)));
}

/** A themed HTML table (app/components/table.py). `cols` is the column order, rows are objects. */
const NUMERIC_RE = /^[\s\d.,\-–+%\[\]n=$]*\d[\s\d.,\-–+%\[\]n=$]*$/;
function htmlTable(cols, rows) {
  if (!rows || !rows.length) return "";
  const isNum = (v) => typeof v === "number" || NUMERIC_RE.test(String(v));
  const numeric = new Set(cols.filter((c) => rows.every((r) => r[c] === "" || r[c] === null || r[c] === undefined || isNum(r[c]))));
  const head = cols.map((c) => `<th>${esc(c)}</th>`).join("");
  const body = rows.map((r) => `<tr>${cols.map((c, i) => `<td class="${numeric.has(c) ? "num" : i === 0 ? "first" : ""}">${esc(r[c] ?? "")}</td>`).join("")}</tr>`).join("");
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}
const find = (rows, where) => (rows || []).filter((r) => Object.entries(where).every(([k, v]) => r[k] === v));

// ---- data ------------------------------------------------------------------------------------------------------------
const key = (sid, system, ip, level, withheld) => `${sid}|${system}|${ip}|${level}|${withheld ? 1 : 0}`;
const fileFor = (c) => S.byKey.get(key(c.scenario_id, c.system, c.ip, c.level, c.withheld));

async function loadCase(file) {
  if (!S.caseCache.has(file)) {
    S.caseCache.set(file, fetch(`cases/${encodeURIComponent(file)}`).then((r) => {
      if (!r.ok) throw new Error(`could not load ${file}`);
      return r.json();
    }));
  }
  return S.caseCache.get(file);
}
function caseOptions(source) {
  const seen = new Map();
  for (const e of S.data.index) if (e.set === source && !seen.has(e.scenario_id)) seen.set(e.scenario_id, e.case_label);
  return [...seen.entries()].sort((a, b) => +a[0].split("-")[1] - +b[0].split("-")[1]);
}
const llmRows = () => (S.data.site.llm || []).filter((r) => r.source === "measured" && r.backend !== "mock");
const ruleRows = () => S.data.site.rules || [];

function emptySession() {
  return { runs: 0, calls: 0, in_tokens: 0, out_tokens: 0, cache_hits: 0, cost_total: 0, new_spend: 0 };
}

// ---- case file (app/components/events_table.py) -----------------------------------------------------------------------
function conflictValues(notes) {
  const out = {};
  for (const n of notes || []) {
    const m = /sensor-B reports (\w+)=(.*)$/.exec(n);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}
/** ok | missing | blurred | conflict, the same rule as src/evicf/cells.py. */
function cellState(field, value, notes) {
  if (value === null || value === undefined) return "missing";
  if (field === "timestamp") {
    const ok = typeof value === "string" && (/^([+-])(\d{2,}):(\d{2}):(\d{2})$/.test(value) || /^\d{4}-\d{2}-\d{2}/.test(value));
    return ok ? "ok" : "blurred";
  }
  if (typeof value === "string") {
    if (NUMERIC_FIELDS.includes(field)) return "blurred";
    if (value.startsWith("~") || BLUR_MARKERS.some((m) => value.includes(m)) || /^\d{1,3}\.\d{1,3}\.\d{1,3}\.x$/.test(value)) return "blurred";
  }
  if (field in conflictValues(notes)) return "conflict";
  return "ok";
}
function overlays(evidence) {
  const out = new Map();
  for (const e of evidence || []) {
    if (!e.found) continue;
    const k = e.kind === "field" ? `${e.event_id}|${e.name}` : `context|${e.name}`;
    out.set(k, [e.returned_value, e.round]);
  }
  return out;
}
function cellHtml(event, field, over, t) {
  const k = `${event.event_id}|${field}`;
  if (over.has(k)) {
    const [value, round] = over.get(k);
    return `<span class="c-ret" title="${esc(fmt(t.returned_title, { round }))}">✓ ${esc(value)}</span>`;
  }
  const value = event[field], notes = event.notes;
  const state = cellState(field, value, notes);
  if (state === "missing") return `<span class="c-miss">${esc(t.legend_missing)}</span>`;
  if (state === "blurred") return `<span class="c-blur" title="${esc(t.legend_blurred)}">${esc(value)}</span>`;
  if (state === "conflict") {
    const label = esc(fmt(t.conflict_second, { value: conflictValues(notes)[field] || "" }));
    return `<span class="c-conf" title="${label}">⚠ ${esc(value)}<small>${label}</small></span>`;
  }
  return esc(value);
}
function eventsHtml(view, minimalIds = [], evidence = []) {
  const t = T(), h = t.headers, over = overlays(evidence), minimal = new Set(minimalIds);
  const head = ["event", "src", "dst", "proto", "packets", "bytes"].map((k) => `<th>${esc(h[k])}</th>`).join("");
  const rows = (view.events || []).map((e) => {
    const c = (f) => cellHtml(e, f, over, t);
    const extra = (e.notes || []).filter((n) => !Object.keys(conflictValues([n])).length).map((n) => `<span class="sub evnote">${esc(n)}</span>`).join("");
    return `<tr class="${minimal.has(e.event_id) ? "min" : ""}"><td><span class="id">${esc(shortEvent(e.event_id))}</span><span class="sub">${c("timestamp")}</span>${extra}</td>`
      + `<td>${c("src_ip")}<span class="sub">${c("src_port")}</span></td><td>${c("dst_ip")}<span class="sub">${c("dst_port")}</span></td>`
      + `<td>${c("protocol")}<span class="sub">${c("duration_us")}</span></td><td>${c("fwd_pkts")}<span class="sub">${c("bwd_pkts")}</span></td>`
      + `<td>${c("fwd_bytes")}<span class="sub">${c("bwd_bytes")}</span></td></tr>`;
  }).join("");
  return `<div class="ev-wrap"><table class="ev cells"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
}
function legendHtml(view) {
  const t = T(), n = { ok: 0, missing: 0, blurred: 0, conflict: 0 };
  for (const e of view.events || []) for (const f of FIELDS) n[cellState(f, e[f], e.notes)] += 1;
  const items = [`<span class="c-miss">${esc(t.legend_missing)}</span>`, `<span class="c-blur">${esc(t.legend_blurred)}</span>`,
    `<span class="c-conf">⚠ ${esc(t.legend_conflict)}</span>`, `<span class="c-ret">✓ ${esc(t.legend_returned)}</span>`];
  return `<div class="legend">${items.join("")}</div><p class="note">${esc(fmt(t.sufficiency, n))}</p>`;
}
const pretty = (v) => JSON.stringify(v, null, 1);
function contextHtml(context, evidence = [], changedKey = null) {
  const t = T(), over = overlays(evidence), types = context.record_types_available || [], rows = [];
  for (const [k, value] of Object.entries(context)) {
    if (k === "record_types_available") continue;
    const css = k === changedKey ? " changed" : "";
    if (Array.isArray(value) && !value.length) rows.push(`<div class="row${css}"><b>${esc(k)}</b>: []  ${esc(t.empty_list)}</div>`);
    else if (value && typeof value === "object") rows.push(`<details class="${css.trim()}"><summary>${esc(k)}</summary><pre>${esc(pretty(value))}</pre></details>`);
    else rows.push(`<div class="row${css}"><b>${esc(k)}</b>: ${esc(value)}</div>`);
  }
  for (const k of types) {
    if (k in context) continue;
    if (over.has(`context|${k}`)) {
      const [value, round] = over.get(`context|${k}`);
      rows.push(`<details open><summary><span class="c-ret">✓ ${esc(k)}</span>: ${esc(fmt(t.returned_key, { round }))}</summary><pre>${esc(pretty(value))}</pre></details>`);
    } else rows.push(`<div class="row"><b>${esc(k)}</b>: ${esc(t.unknown_key)}</div>`);
  }
  if (!types.length && rows.length <= 1) rows.push(`<div class="row">${esc(t.no_records)}</div>`);
  return `<div class="ctx">${rows.join("")}</div>`;
}

// ---- trace (app/components/trace_panel.py) ----------------------------------------------------------------------------
function prettyReply(reply) {
  try { return JSON.stringify(JSON.parse(reply), null, 2); } catch { return reply || ""; }
}
function callRow(ev, passNo) {
  const t = T(), name0 = ui().agents[ev.agent] || ev.agent;
  const name = ev.agent === "analyst" ? `${name0} (${fmt(t.pass_label, { n: passNo })})` : name0;
  const badge = ev.cache_hit ? `<span class="chip warn">CACHE</span>` : `<span class="chip live">LIVE</span>`;
  const extras = [];
  if (ev.reasoning_tokens) extras.push(`reasoning tokens: ${n0(ev.reasoning_tokens)}`);
  if (ev.repairs) extras.push(`JSON repairs: ${ev.repairs}`);
  return `<details class="tr call"><summary><b>${esc(name)}</b> · ${Number(ev.latency_s || 0).toFixed(1)} s · ${n0(ev.in_tokens)} in / ${n0(ev.out_tokens)} out · ${badge} · $${Number(ev.cost_usd_total || 0).toFixed(4)} est.</summary>`
    + `<div class="body">${extras.length ? `<div class="cap">${esc(extras.join(" · "))}</div>` : ""}<b>Prompt</b><pre class="code">${esc(ev.prompt || "")}</pre>`
    + `<b>JSON reply</b><pre class="code">${esc(prettyReply(ev.response || ""))}</pre></div></details>`;
}
function noteRow(ev) {
  const t = T();
  switch (ev.type) {
    case "verifier_result": {
      if (ev.ok) return `<div class="tr ok">✓ Verifier: 0 unsupported claims</div>`;
      const bad = (ev.unsupported_claims || []);
      return `<div class="tr bad">✗ Verifier: ${bad.length} unsupported claim(s)<br>${bad.map(esc).join("<br>")}</div>`;
    }
    case "evidence_requested": {
      const what = ev.kind === "field" ? fmt(t.ev_field, { name: ev.name, event: shortEvent(ev.event_id) }) : fmt(t.ev_context, { name: ev.name });
      return `<div class="tr ask">Evidence request, round ${esc(ev.round)}: ${esc(what)} (found: ${esc(ev.found ? t.ev_found : t.ev_not_found)})</div>`;
    }
    case "revision":
      return `<div class="tr step">Revision ${esc(ev.round)}: ${verdictTag(ev.verdict_before)} → ${verdictTag(ev.verdict_after)}<br>${esc(ev.reason)}</div>`;
    case "final":
      return `<div class="tr gate">Decision → ${verdictTag(ev.verdict)}</div>`;
    default:
      return "";
  }
}
function traceHtml(trace) {
  let passes = 0, out = "";
  for (const ev of trace) {
    if (ev.type === "call_finished") { passes += ev.agent === "analyst" ? 1 : 0; out += callRow(ev, passes); }
    else out += noteRow(ev);
  }
  return out;
}

// ---- verdict column (app/components/verdict_card.py) ------------------------------------------------------------------
const pendingHtml = (msg) => `<div class="verdict PENDING">${esc(msg)}</div>`;
function verdictHtml(result) {
  const v = result.final.verdict, info = C().verdicts[v];
  return `<div>${sourceBadge(result.meta)}</div><div class="verdict ${esc(v)}">${esc(info.icon)} ${esc(v)}<small>${esc(info.wording)}</small></div>`;
}
function outcome(r, t) {
  if (r.final.verdict === "ABSTAIN") return t.abstained;
  return r.correct ? t.right : t.wrong;
}
function stillNeeded(result) {
  const trace = result.trace || [];
  for (let i = trace.length - 1; i >= 0; i--) {
    const ev = trace[i];
    if (ev.type === "call_finished" && ev.agent === "analyst") {
      try {
        const gaps = (JSON.parse(ev.response || "{}").gaps) || [];
        return gaps.filter((g) => g && typeof g === "object" && (g.blocking ?? true) && g.name);
      } catch { return []; }
    }
  }
  return [];
}
function detailsHtml(result, others, revealed) {
  const t = T(), final = result.final;
  let html = `<div class="box"><h4>${esc(t.rationale_title)}</h4>${esc(final.rationale)}`;
  if (final.analyst_verdict && final.analyst_verdict !== final.verdict) html += `<br>${fmt(t.analyst_said, { analyst: verdictTag(final.analyst_verdict), final: verdictTag(final.verdict) })}`;
  if (final.confidence !== null && final.confidence !== undefined) html += `<br>${esc(fmt(t.confidence, { value: final.confidence }))}`;
  html += "</div>";
  if (final.verdict === "ABSTAIN") {
    const gaps = stillNeeded(result), asked = (result.trace || []).filter((e) => e.type === "evidence_requested");
    if (!gaps.length && !asked.length) html += `<div class="box highlight"><h4>${esc(t.asks_title)}</h4>${esc(t.no_ask)}</div>`;
    else {
      const g = gaps[0];
      const line = g ? `${g.name}${g.event_id ? ` (${shortEvent(g.event_id)})` : ""}${g.why ? `: ${g.why}` : ""}` : t.none;
      html += `<div class="box highlight"><h4>${esc(t.asks_title)}</h4>${esc(line)}`
        + (asked.length ? `<h4 style="margin-top:.35rem">${esc(t.asked_title)}</h4>${asked.map((e) => esc(e.name)).join(", ")}` : "") + "</div>";
    }
  }
  const shown = { ...others, [result.system]: result };
  const rows = Object.entries(shown).filter(([s]) => !(s === "evicf_nocf" && result.system !== s)).map(([s, r]) => {
    const flag = (r.final.unsupported_claims || []).length ? ` <span class="note">${esc(t.unsupported_tag)}</span>` : "";
    const check = revealed ? ` <span class="note">${esc(outcome(r, t))}</span>` : "";
    const name = s === result.system ? `<b>${esc(systemLabel(s))}</b>` : esc(systemLabel(s));
    return `<tr><td>${name}</td><td>${verdictTag(r.final.verdict)}${flag}${check}</td></tr>`;
  }).join("");
  html += `<div class="box"><h4>${esc(t.compare_title)}</h4><table class="cmp">${rows}</table><span class="note">${esc(t.compare_note)}</span></div>`;
  const ids = final.minimal_evidence_event_ids || [];
  const stab = final.stability || {}, tested = stab.perturbations_tested || 0;
  const stability = tested ? fmt(t.stability_value, { flips: stab.flips || 0, tested }) : t.stability_none;
  html += `<div class="box"><h4>${esc(t.evidence_title)}</h4>${ids.map((i) => esc(shortEvent(i))).join(", ") || esc(t.evidence_none)}`
    + `<h4 style="margin-top:.35rem">${esc(t.stability_title)}</h4>${esc(stability)}</div>`;
  return html;
}

// ---- detail tabs (app/components/panels.py, counterfactual_table.py, usage_meter.py) ---------------------------------
const evidenceEvents = (r) => (r.trace || []).filter((e) => e.type === "evidence_requested");
const whatAsked = (e, t) => (e.kind === "field" ? fmt(t.ev_field, { name: e.name, event: shortEvent(e.event_id) }) : fmt(t.ev_context, { name: e.name }));
const info = (msg) => `<div class="banner info">${esc(msg)}</div>`;

function tabCounterfactuals(r) {
  const t = T(), rows = r.final.counterfactuals || [], c = t.cf_cols;
  let html = `<span class="chip warn wrap">${esc(t.cf_label)}</span>${note(t.cf_note)}`;
  if (!rows.length) return html + info(t.cf_none);
  html += `<div class="ev-wrap"><table class="ev"><thead><tr><th>${esc(c.factor)}</th><th>${esc(c.changed_to)}</th><th>${esc(c.verdict)}</th><th>${esc(c.flipped)}</th></tr></thead><tbody>`
    + rows.map((x) => `<tr><td>${esc(x.factor)}</td><td>${esc(x.changed_to)}</td><td>${verdictTag(x.verdict)}</td><td>${esc(x.flipped ? t.cf_yes : t.cf_no)}</td></tr>`).join("")
    + "</tbody></table></div>";
  const stab = r.final.stability || {};
  return html + note(fmt(t.cf_stability, { variants: rows.length, flips: rows.filter((x) => x.flipped).length, tested: stab.perturbations_tested || 0, pflips: stab.flips || 0 }));
}
function tabEvidence(r) {
  const t = T(), rows = evidenceEvents(r), c = t.ev_cols;
  if (!rows.length) return info(t.ev_none);
  return `<div class="ev-wrap"><table class="ev"><thead><tr><th>${esc(c.round)}</th><th>${esc(c.what)}</th><th>${esc(c.found)}</th><th>${esc(c.value)}</th></tr></thead><tbody>`
    + rows.map((e) => `<tr><td>${esc(e.round)}</td><td>${esc(whatAsked(e, t))}</td><td>${esc(e.found ? t.ev_found : t.ev_not_found)}</td><td><pre>${esc(JSON.stringify(e.returned_value ?? null, null, 1))}</pre></td></tr>`).join("")
    + "</tbody></table></div>";
}
function tabTimeline(r) {
  const t = T(), final = r.final, history = final.revision_history || [];
  let html = history.length ? "" : info(t.tl_none);
  const asked = {};
  for (const e of evidenceEvents(r)) (asked[e.round] = asked[e.round] || []).push(e);
  for (const h of history) {
    const req = asked[h.round] || [];
    const line = req.length ? fmt(t.tl_request, { what: req.map((e) => whatAsked(e, t)).join("; ") }) : t.tl_nothing;
    html += `<div class="tr step"><b>${esc(fmt(t.tl_round, { round: h.round }))}</b><br>${esc(line)}<br>${fmt(t.tl_verdicts, { before: verdictTag(h.verdict_before), after: verdictTag(h.verdict_after) })}<br><span class="note">${esc(h.reason)}</span></div>`;
  }
  return html + `<div class="tr gate">${fmt(t.tl_final, { verdict: verdictTag(final.verdict), passes: esc(final.rounds) })}</div>`;
}
function tabVerifier(r) {
  const t = T(), final = r.final, claims = final.unsupported_claims || [], made = final.claims_made || 0;
  let html = claims.length
    ? `<div class="tr bad"><b>✗ ${esc(fmt(t.ver_fail, { bad: claims.length, n: made }))}</b><br>${claims.map(esc).join("<br>")}</div>`
    : `<div class="tr ok"><b>✓ ${esc(fmt(t.ver_pass, { n: made }))}</b></div>`;
  html += note(t.ver_note);
  const reasons = final.gate_reasons || [];
  if (reasons.length) html += `<div class="box"><h4>${esc(t.gate_title)}</h4>${reasons.map(esc).join("<br>")}</div>`;
  return html;
}
function tabUsage(r) {
  const t = T(), u = r.usage, s = S.session;
  const m = (k, v) => `<div class="metric box"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`;
  const meta = S.data.site.meta || {};
  return `<div class="cols two"><div><h4 class="sub">${esc(t.use_case)}</h4><div class="metrics">`
    + m(t.use_calls, n0(u.calls)) + m(t.use_tokens, `${n0(u.in_tokens)} / ${n0(u.out_tokens)}`) + m(t.use_cache, n0(u.cache_hits))
    + m(t.use_cost, `$${u.cost_usd_total.toFixed(4)}`) + m(t.use_cost_run, `$${u.cost_usd.toFixed(4)}`) + m(t.use_time, u.latency_s.toFixed(1))
    + `</div></div><div><h4 class="sub">${esc(t.use_session)}</h4><div class="metrics">`
    + m(t.use_runs, n0(s.runs)) + m(t.use_calls, n0(s.calls)) + m(t.use_cache, n0(s.cache_hits))
    + m(t.use_tokens, `${n0(s.in_tokens)} / ${n0(s.out_tokens)}`) + m(t.use_cost, `$${s.cost_total.toFixed(4)}`) + m(t.use_new_spend, `$${s.new_spend.toFixed(4)}`)
    + `</div></div></div>` + (r.meta.mode === "replay" ? note(t.use_note_replay) : "")
    + note(`${ui().labels.estimated}. ${meta.cost_note || ui().labels.cost_placeholder}`);
}
function tabReveal(r, others) {
  const t = T(), u = ui(), ce = S.ce;
  let html = toggle("ce_reveal", t.reveal_toggle, ce.reveal);
  if (!ce.reveal) return html + note(t.reveal_hidden);
  const g = r.ground_truth;
  const rows = [[t.reveal_truth, esc(g.label)], [t.reveal_expected, verdictTag(g.expected_decision)]];
  if (g.family) rows.push([t.reveal_family, esc(g.family)]);
  if (g.template) rows.push([t.reveal_template, esc(u.templates[g.template] || g.template)]);
  if (g.twin_id) rows.push([t.reveal_twin, esc(g.twin_id)]);
  if (g.differs_in) rows.push([t.reveal_differs, esc(u.factors[g.differs_in] || g.differs_in)]);
  if ((g.decisive_context_keys || []).length) rows.push([t.reveal_decisive, esc(g.decisive_context_keys.join(", "))]);
  rows.push([t.reveal_cells, esc((g.corrupted_cells || []).length)]);
  const shown = { ...others, [r.system]: r };
  html += `<div class="cols two" style="margin-top:.5rem"><div class="box"><table class="cmp">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join("")}</table></div>`
    + `<div class="box"><h4>${esc(t.reveal_systems)}</h4><table class="cmp">${Object.entries(shown).map(([s, x]) => `<tr><td>${esc(systemLabel(s))}</td><td>${verdictTag(x.final.verdict)} ${esc(outcome(x, t))}</td></tr>`).join("")}</table></div></div>`;
  const takeaway = ce.demo ? (S.data.demo[ce.demo] || {}).takeaway : null;
  if (takeaway) html += `<div class="box highlight"><h4>${esc(t.takeaway)}</h4>${esc(takeaway)}</div>`;
  return html;
}
function tabRepro(r) {
  const t = T(), c = t.repro_cols, meta = r.meta, cond = r.condition, site = S.data.site.meta || {};
  const manifest = r.scenario_id.startsWith("syn-") ? site.synthetic_manifest_sha256 : site.real_manifest_sha256;
  const rows = [[c.seed, meta.seed], [c.model, meta.model], [c.backend, meta.backend], [c.mode, meta.mode], [c.date, meta.run_date], [c.schema, r.schema_version || 1], [c.manifest, manifest]];
  for (const [agent, digest] of Object.entries(cond.prompt_hashes || {})) rows.push([`${c.prompts}: ${agent}`, digest]);
  return `<div class="box"><table class="cmp">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td><code>${esc(v)}</code></td></tr>`).join("")}</table></div>`
    + `<div class="btn-row"><button class="btn" id="ce-download">${esc(t.export_label)}</button></div>` + note(t.export_note);
}
function downloadReport(r, revealed) {
  const leave = new Set(["schema_ok", "cache_miss", ...(revealed ? [] : ["ground_truth", "correct"])]);
  const out = Object.fromEntries(Object.entries(r).filter(([k]) => !leave.has(k)));
  const blob = new Blob([JSON.stringify(out, null, 1)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${r.scenario_id}__${r.system}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---- screen: Overview (app/views/overview.py) --------------------------------------------------------------------------
function viewOverview(main) {
  const c = C().overview, meta = S.data.site.meta || {}, verdicts = C().verdicts;
  const cards = Object.entries(verdicts).map(([v, i]) => `<div><div class="verdict ${esc(v)}">${esc(i.icon)} ${esc(v)}<small>${esc(i.wording)}</small><small style="color:var(--muted);margin-top:.25rem">${esc(i.meaning)}</small></div></div>`).join("");
  const steps = c.flow.map((s, i) => {
    const css = { ai: "ai", code: "code" }[s.kind] || "";
    const inner = `${esc(s.name)}<small>${rich(s.sub)}</small>`;
    const box = s.stage ? `<a class="st ${css}" href="#/pipeline?stage=${esc(s.stage)}">${inner}</a>` : `<div class="st ${css}">${inner}</div>`;
    return (i ? `<span class="ar">→</span>` : "") + box;
  }).join("");
  const claim = S.data.site.claim_test || {}, slices = ui().results.claim_slices;
  main.innerHTML = header(meta.project_title || "EviCF", c.intro) + partialLabel()
    + `<h3 style="color:var(--ink)">${esc(c.problem)}</h3>`
    + `<h2>${esc(c.verdicts_title)}</h2><div class="cards">${cards}</div>`
    + `<h2>${esc(c.how_title)}</h2><div class="flow">${steps}</div><p class="note">${esc(c.how_note)}</p>`
    + `<h2>${esc(c.status_title)}</h2><p>${rich(fill(c.status_sentence))}</p>`
    + `<div class="claim">${Object.entries(claim).map(([k, v]) => `<span class="chip warn">${esc(slices[k] || k)}: ${esc(v.verdict)}</span>`).join("")}</div>`
    + `<ul>${c.findings.map((l) => `<li>${rich(l)}</li>`).join("")}</ul>`
    + `<div class="btn-row"><a class="btn primary" href="#/case_explorer" style="text-decoration:none">${esc(c.cta)}</a><a class="btn" href="#/results" style="text-decoration:none">${esc(c.cta_results)}</a></div>`;
}

// ---- screen: Pipeline explorer (app/views/pipeline.py) -----------------------------------------------------------------
function viewPipeline(main, params) {
  const c = C().pipeline, stages = c.stages, keys = Object.keys(stages);
  if (params.get("stage") && stages[params.get("stage")]) S.pipelineStage = params.get("stage");
  const cur = S.pipelineStage && stages[S.pipelineStage] ? S.pipelineStage : keys[0];
  const s = stages[cur], labels = c.labels, kind = s.kind === "ai" ? c.kind_ai : c.kind_code;
  const noteText = s.note || ((S.data.site.meta || {})[s.note_from_data] || "");
  main.innerHTML = header(ui().nav.pipeline, c.intro)
    + `<div class="stage-row">${keys.map((k) => `<button class="btn ${k === cur ? "on" : ""}" data-stage="${esc(k)}" title="${esc(stages[k].kind === "ai" ? c.kind_ai : c.kind_code)}">${esc(stages[k].name)}</button>`).join("")}</div>`
    + `<h2>${esc(s.name)}</h2><span class="chip ${s.kind === "ai" ? "accent" : ""}">${esc(kind)}</span>`
    + `<div class="cols two" style="margin-top:.6rem"><div><div class="box"><h4>${esc(labels.does)}</h4>${esc(s.does)}</div><div class="box"><h4>${esc(labels.analogy)}</h4>${esc(s.analogy)}</div></div>`
    + `<div><div class="box"><h4>${esc(labels.gets)}</h4>${esc(s.gets)}</div><div class="box"><h4>${esc(labels.gives)}</h4>${esc(s.gives)}</div><div class="box highlight"><h4>${esc(labels.note)}</h4>${esc(noteText)}</div></div></div>`
    + (s.rules ? `<p><b>${esc(s.rules_title)}</b></p><ul>${s.rules.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : "");
  $$("[data-stage]", main).forEach((b) => b.addEventListener("click", () => { S.pipelineStage = b.dataset.stage; history.replaceState(null, "", "#/pipeline"); route(); }));
}

// ---- screen: Case Explorer (app/views/case_explorer.py) ----------------------------------------------------------------
function ceDefaults() {
  if (S.ce) return;
  const letters = Object.keys(S.data.demo);
  S.ce = { demo: letters[0] || null, source: "synthetic", caseId: null, level: 0, ip: "anon", withheld: false, system: "evicf", result: null, others: {}, reveal: false, tab: "counterfactuals", playing: false };
  loadDemo();
}
function loadDemo() {
  const ce = S.ce, d = S.data.demo[ce.demo];
  if (!d) return;
  Object.assign(ce, { source: d.scenario_id.startsWith("syn-") ? "synthetic" : "real", caseId: d.scenario_id, system: d.system, ip: d.ip_mode, level: d.level, withheld: d.withheld });
}
const ceCond = () => ({ scenario_id: S.ce.caseId, system: S.ce.system, ip: S.ce.ip, level: S.ce.level, withheld: S.ce.withheld });
function ceClearResult() {
  S.playToken += 1;
  Object.assign(S.ce, { result: null, others: {}, reveal: false, playing: false });
}

async function previewView(cond) {
  for (const system of [cond.system, ...SYSTEM_ORDER]) {
    const f = fileFor({ ...cond, system });
    if (f) return (await loadCase(f)).view;
  }
  return null;
}
async function compareOthers(cond) {
  const out = {};
  for (const system of SYSTEM_ORDER) {
    const f = fileFor({ ...cond, system });
    if (f) out[system] = await loadCase(f);
  }
  return out;
}
function recordSession(r) {
  const s = S.session, u = r.usage;
  s.runs += 1; s.calls += u.calls; s.in_tokens += u.in_tokens; s.out_tokens += u.out_tokens; s.cache_hits += u.cache_hits; s.cost_total += u.cost_usd_total;
  if (r.meta.mode === "live") s.new_spend += u.cost_usd;
}

async function viewCase(main) {
  const u = ui(), t = T(), ce = (ceDefaults(), S.ce);
  if (ce.playing) { S.playToken += 1; ce.playing = false; }  // a replay that was playing when the viewer left this screen
  if (!S.data.index.length) { main.innerHTML = header(t.title, t.intro) + `<div class="banner err">${esc(u.errors.no_index)}</div>`; return; }
  const demos = S.data.demo;
  const labels = Object.fromEntries([...caseOptions("real"), ...caseOptions("synthetic")]);
  const options = caseOptions(ce.source), ids = options.map(([id]) => id);
  if (!ids.includes(ce.caseId)) ce.caseId = ids[0];
  if (!S.data.levels.includes(ce.level)) ce.level = S.data.levels[0];
  if (ce.source === "real") ce.withheld = false;
  const cond = ceCond(), file = fileFor(cond), missing = !file;

  main.innerHTML = header(t.title, t.intro) + partialLabel()
    + `<div class="controls">`
    + selectBox("ce_demo", t.demo_label, [null, ...Object.keys(demos)], ce.demo, (x) => (x === null ? t.demo_none : fmt(t.demo_option, { letter: x, label: labels[demos[x].scenario_id] || "" })))
    + seg("ce_source", t.source_label, ["real", "synthetic"], ce.source, (x) => u.source_labels[x])
    + selectBox("ce_case", t.case_label, ids, ce.caseId, (x) => Object.fromEntries(options)[x])
    + `</div><div class="controls">`
    + seg("ce_mode", t.mode_label, ["Replay"], "Replay", (x) => u.modes[x])
    + seg("ce_level", t.level_label, S.data.levels, ce.level, levelLabel)
    + seg("ce_ip", t.ip_label, ["anon", "raw"], ce.ip, (x) => t.ip_options[x])
    + (ce.source === "synthetic" ? `<div class="ctl"><span class="lbl">&nbsp;</span>${toggle("ce_withheld", t.withheld_label, ce.withheld)}</div>` : "")
    + selectBox("ce_system", t.system_label, SYSTEM_ORDER, ce.system, systemLabel)
    + `</div><div class="btn-row"><button class="btn primary" id="ce-play" ${missing || ce.playing ? "disabled" : ""}>${esc(t.run_replay)}</button>`
    + `<button class="btn" id="ce-now" ${missing || ce.playing ? "disabled" : ""}>${esc(t.run_now)}</button></div>`
    + (missing ? `<div class="banner warn">${esc(u.errors.replay_not_found.replace(/,? or try Live\.?/, "."))}</div>` : "")
    + `<div class="cols explorer">`
    + `<section><p class="panel-title">${esc(t.col_case)}</p><div id="ce-case"><p class="loading">…</p></div></section>`
    + `<section><p class="panel-title">${esc(t.col_trace)}</p><div id="ce-trace"></div><div id="ce-trace-note"></div></section>`
    + `<section><p class="panel-title">${esc(t.col_verdict)}</p><div id="ce-verdict"></div><div id="ce-detail"></div></section>`
    + `</div><div id="ce-tabs"></div>`;

  wire(main, (id, v) => {
    const map = { ce_source: "source", ce_case: "caseId", ce_level: "level", ce_ip: "ip", ce_withheld: "withheld", ce_system: "system" };
    if (id === "ce_demo") { ce.demo = v; loadDemo(); ceClearResult(); return route(); }
    if (id === "ce_reveal") { ce.reveal = v; return drawResult(); }
    if (map[id]) { ce[map[id]] = v; ce.demo = null; ceClearResult(); return route(); }
  });
  $("#ce-play").addEventListener("click", () => run(true));
  $("#ce-now").addEventListener("click", () => run(false));

  const view = ce.result ? ce.result.view : await previewView(cond);
  if (!view) $("#ce-case").innerHTML = `<div class="banner warn">${esc(u.errors.no_view)}</div>`;
  else drawCase(view, ce.result);
  drawResult();
}

function drawCase(view, result, evidenceOverride) {
  const box = $("#ce-case");
  if (!box) return;
  const evidence = evidenceOverride || (result ? evidenceEvents(result) : []);
  const minimal = result ? result.final.minimal_evidence_event_ids || [] : [];
  box.innerHTML = eventsHtml(view, minimal, evidence) + legendHtml(view) + `<p class="panel-title" style="margin-top:.6rem">${esc(T().context_title)}</p>` + contextHtml(view.context || {}, evidence);
}

function drawResult() {
  const t = T(), ce = S.ce, r = ce.result;
  const trace = $("#ce-trace"), verdict = $("#ce-verdict"), detail = $("#ce-detail"), tabs = $("#ce-tabs"), tnote = $("#ce-trace-note");
  if (!trace) return;
  if (ce.playing) return;
  if (r) {
    trace.innerHTML = traceHtml(r.trace || []);
    verdict.innerHTML = verdictHtml(r);
    detail.innerHTML = detailsHtml(r, ce.others, ce.reveal);
    tnote.innerHTML = note(t.replay_trace_note);
  } else {
    trace.innerHTML = `<p class="note">${esc(t.trace_empty)}</p>`;
    verdict.innerHTML = pendingHtml(t.verdict_pending);
    detail.innerHTML = "";
    tnote.innerHTML = "";
  }
  const names = t.tabs, order = ["counterfactuals", "evidence", "timeline", "verifier", "usage", "reveal", "repro"];
  let body = note(t.tab_empty);
  if (r) {
    body = { counterfactuals: () => tabCounterfactuals(r), evidence: () => tabEvidence(r), timeline: () => tabTimeline(r), verifier: () => tabVerifier(r),
      usage: () => tabUsage(r), reveal: () => tabReveal(r, ce.others), repro: () => tabRepro(r) }[ce.tab]();
  }
  tabs.innerHTML = `<div class="tabs" role="tablist">${order.map((k) => `<button role="tab" aria-selected="${k === ce.tab}" class="${k === ce.tab ? "on" : ""}" data-tab="${k}">${esc(names[k])}</button>`).join("")}</div><div id="ce-tab-body">${body}</div>`;
  $$("[data-tab]", tabs).forEach((b) => b.addEventListener("click", () => { ce.tab = b.dataset.tab; drawResult(); }));
  wire($("#ce-tab-body"), (id, v) => { if (id === "ce_reveal") { ce.reveal = v; drawResult(); } });
  const dl = $("#ce-download");
  if (dl) dl.addEventListener("click", () => downloadReport(r, ce.reveal));
}

async function run(animate) {
  const ce = S.ce, t = T(), cond = ceCond(), file = fileFor(cond);
  if (!file) return;
  ceClearResult();
  const token = S.playToken;
  let result, others;
  try {
    [result, others] = await Promise.all([loadCase(file), compareOthers(cond)]);
  } catch {
    $("#ce-verdict").innerHTML = `<div class="banner err">${esc(ui().errors.unexpected)}</div>`;
    return;
  }
  if (token !== S.playToken) return;
  delete others[cond.system];
  if (animate) {
    ce.playing = true;
    $("#ce-play").disabled = $("#ce-now").disabled = true;
    const trace = $("#ce-trace");
    trace.innerHTML = "";
    $("#ce-verdict").innerHTML = pendingHtml(t.verdict_running);
    $("#ce-detail").innerHTML = "";
    const seen = [];
    let passes = 0, pending = null;
    for (const ev of result.trace || []) {
      if (token !== S.playToken) return;
      if (!document.body.contains(trace)) { ce.playing = false; return; }
      seen.push(ev);
      if (ev.type === "case_started") { trace.innerHTML = ""; passes = 0; }
      else if (ev.type === "call_started") {
        pending = document.createElement("div");
        pending.className = "tr wait";
        pending.textContent = `⏳ ${fmt(t.waiting, { agent: ui().agents[ev.agent] || ev.agent })}`;
        trace.appendChild(pending);
      } else if (ev.type === "call_finished") {
        passes += ev.agent === "analyst" ? 1 : 0;
        const row = document.createElement("div");
        row.innerHTML = callRow(ev, passes);
        if (pending) { pending.replaceWith(row.firstChild); pending = null; } else trace.appendChild(row.firstChild);
      } else {
        const html = noteRow(ev);
        if (html) trace.insertAdjacentHTML("beforeend", html);
        if (ev.type === "evidence_requested") drawCase(result.view, null, seen.filter((e) => e.type === "evidence_requested"));
      }
      await new Promise((res) => setTimeout(res, REPLAY_PAUSE_MS[ev.type] ?? REPLAY_PAUSE_MS.default));
    }
    if (token !== S.playToken) return;
    ce.playing = false;
  }
  ce.result = result;
  ce.others = others;
  recordSession(result);
  if (!$("#ce-play")) return;  // the viewer left the screen; the result shows when they come back
  $("#ce-play").disabled = $("#ce-now").disabled = false;
  drawCase(result.view, result);
  drawResult();
}

// ---- screen: Twin pairs (app/views/twins.py) ---------------------------------------------------------------------------
async function viewTwins(main) {
  const u = ui(), t = u.twins, pairs = S.data.twins, st = S.twin;
  if (!pairs.length) { main.innerHTML = header(t.title, t.intro) + `<div class="banner warn">${esc(t.no_pairs)}</div>`; return; }
  main.innerHTML = header(t.title, t.intro) + partialLabel() + `<p class="loading">…</p>`;
  const [a, b] = await Promise.all(pairs[st.index].files.map(loadCase));
  const strip = (v) => JSON.stringify(v.events.map(({ event_id, ...rest }) => rest));
  const same = strip(a.view) === strip(b.view);
  const ca = a.view.context, cb = b.view.context;
  const changed = [...new Set([...Object.keys(ca), ...Object.keys(cb)])].sort().find((k) => JSON.stringify(ca[k]) !== JSON.stringify(cb[k])) || null;
  const side = (r, title, k) => {
    let html = `<p><b>${esc(title)}</b></p>` + eventsHtml(r.view) + contextHtml(r.view.context, [], st.reveal ? changed : null);
    if (st.reveal) {
      const g = r.ground_truth;
      html += `<div class="box highlight" style="margin-top:.45rem">${esc(fmt(t.truth_line, { label: String(g.label).charAt(0).toUpperCase() + String(g.label).slice(1) }))} ${verdictTag(g.expected_decision)}</div>`;
      const rows = ["evicf", "baseline_single"].map((s) => {
        const e = S.data.index.find((x) => x.scenario_id === r.scenario_id && x.system === s && x.ip_mode === "anon" && x.corruption_level === 0 && !x.context_withheld);
        return e ? `<tr><td>${esc(systemLabel(s))}</td><td>${verdictTag(e.verdict)}</td></tr>` : "";
      }).join("");
      html += `<div class="box"><h4>${esc(t.systems_title)}</h4><table class="cmp">${rows}</table></div>`;
    }
    return html + `<div class="btn-row"><button class="btn" data-open="${esc(r.scenario_id)}">${esc(t.open)}</button></div>`;
  };
  let why = "";
  if (st.reveal) {
    const factor = a.ground_truth.differs_in;
    why = `<div class="box highlight"><h4>${esc(t.why_title)}</h4><b>${esc(u.factors[factor] || factor)}.</b> ${esc(u.factor_why[factor] || "")}<br>${esc(fmt(t.differs_key, { key: changed }))}</div>`;
  }
  main.innerHTML = header(t.title, t.intro) + partialLabel()
    + `<div class="controls">${selectBox("twin_pick", t.pick, pairs.map((_, i) => i), st.index, (i) => fmt(t.option, { n: i + 1 }))}</div>`
    + note(`${t.note} ${same ? t.same_events : t.diff_events}`)
    + toggle("twin_reveal", t.reveal, st.reveal) + (st.reveal ? "" : note(t.hint)) + why
    + `<div class="cols two" style="margin-top:.6rem"><div>${side(a, t.left)}</div><div>${side(b, t.right)}</div></div>`;
  wire(main, (id, v) => {
    if (id === "twin_pick") { st.index = v; st.reveal = false; }
    if (id === "twin_reveal") st.reveal = v;
    route();
  });
  $$("[data-open]", main).forEach((btn) => btn.addEventListener("click", () => {
    ceDefaults();
    Object.assign(S.ce, { demo: null, source: "synthetic", caseId: btn.dataset.open, system: "evicf", ip: "anon", level: 0, withheld: false });
    ceClearResult();
    location.hash = "#/case_explorer";
  }));
}

// ---- charts (Vega-Lite; the same grammar the Streamlit app's Altair charts compile to) ---------------------------------
const pendingCharts = [];
function chartSlot(spec) {
  pendingCharts.push(spec);
  return `<div class="chart" id="chart-${pendingCharts.length - 1}"></div>`;
}
function flushCharts() {
  const specs = pendingCharts.splice(0);
  specs.forEach((spec, i) => {
    const el = document.getElementById(`chart-${i}`);
    if (!el) return;
    if (!window.vegaEmbed) { el.innerHTML = `<p class="note">Chart library could not be loaded; the table below has the same numbers.</p>`; return; }
    window.vegaEmbed(el, spec, { actions: false, renderer: "svg" }).catch(() => { el.innerHTML = ""; });
  });
}

/** Lines against corruption (app/views/results.py _chart). */
function lineSpec(series, metric, yTitle, short) {
  const tok = CHART[S.theme];
  const marker = { primary: "circle", secondary: "square", a: "triangle-up", b: "diamond" };
  const color = { primary: tok.primary, secondary: tok.secondary, a: tok.neutral, b: tok.neutral };
  const dashes = { primary: [1, 0], secondary: [1, 0], a: [6, 3], b: [2, 3] };
  const nudges = { primary: -0.9, secondary: 0.9, a: -0.3, b: 0.3 };
  const tags = { primary: series[0][0], secondary: short };
  const rows = [], levels = new Set();
  for (const [label, role, data] of series) {
    const last = data.length ? Math.max(...data.map((r) => r.corruption)) : null;
    for (const r of data) {
      const pct = Math.round(r.corruption * 100);
      levels.add(pct);
      const hasCi = metric === "accuracy" && r.ci_low !== null && r.ci_low !== undefined;
      rows.push({ series: label, x: pct + nudges[role], level: `${pct}%`, value: r[metric], lo: hasCi ? r.ci_low : null, hi: hasCi ? r.ci_high : null, n: r.n, tag: r.corruption === last ? tags[role] || "" : "" });
    }
  }
  if (!rows.length) return null;
  const names = series.map((s) => s[0]), ticks = [...levels].sort((a, b) => a - b);
  const role = Object.fromEntries(series.map(([l, r]) => [l, r]));
  const x = { field: "x", type: "quantitative", title: "Log corruption", scale: { domain: [ticks[0] - 4, ticks[ticks.length - 1] + 16] }, axis: { values: ticks, labelExpr: "datum.value + '%'", grid: false } };
  const y = { field: "value", type: "quantitative", title: yTitle, scale: { domain: [0, 1] }, axis: { gridColor: tok.grid, tickCount: 5 } };
  const hues = { domain: names, range: names.map((n) => color[role[n]]) };
  const colour = { field: "series", type: "nominal", scale: hues, legend: { title: null, orient: "bottom", columns: 2, labelLimit: 240, symbolStrokeWidth: 2 } };
  const tips = [{ field: "series", type: "nominal", title: "System" }, { field: "level", type: "nominal", title: "Corruption" }, { field: "value", type: "quantitative", title: yTitle, format: ".2f" }];
  if (metric === "accuracy") tips.push({ field: "lo", type: "quantitative", title: "95% low", format: ".2f" }, { field: "hi", type: "quantitative", title: "95% high", format: ".2f" });
  tips.push({ field: "n", type: "quantitative", title: "n" });
  const fade = { condition: { param: "pick", value: 1 }, value: 0.18 };
  const layers = [{ mark: { type: "line", strokeWidth: 2 }, params: [{ name: "pick", select: { type: "point", fields: ["series"] }, bind: "legend" }],
    encoding: { x, y, color: colour, strokeDash: { field: "series", type: "nominal", scale: { domain: names, range: names.map((n) => dashes[role[n]]) }, legend: null }, opacity: fade } }];
  if (metric === "accuracy") layers.push({ mark: { type: "rule", strokeWidth: 1.2 }, encoding: { x, y: { field: "lo", type: "quantitative" }, y2: { field: "hi" }, color: { field: "series", type: "nominal", scale: hues, legend: null }, opacity: { condition: { param: "pick", value: 0.65 }, value: 0.1 } } });
  layers.push({ mark: { type: "point", size: 80, filled: true, stroke: tok.surface, strokeWidth: 1 },
    encoding: { x, y, color: colour, shape: { field: "series", type: "nominal", scale: { domain: names, range: names.map((n) => marker[role[n]]) }, legend: null }, tooltip: tips, opacity: fade } });
  layers.push({ transform: [{ filter: "datum.tag != ''" }], mark: { type: "text", align: "left", dx: 14, fontSize: 12, color: tok.ink }, encoding: { x, y, text: { field: "tag" }, opacity: fade } });
  return { $schema: "https://vega.github.io/schema/vega-lite/v5.json", data: { values: rows }, layer: layers, width: "container", height: 300, background: "transparent",
    config: { view: { strokeWidth: 0 }, axis: { labelColor: tok.muted, titleColor: tok.muted, domainColor: tok.grid, tickColor: tok.grid, labelFontSize: 12, titleFontSize: 12 }, legend: { labelFontSize: 12, labelColor: tok.ink } } };
}

// ---- screen: Results (app/views/results.py) ----------------------------------------------------------------------------
function cell(row, metric) {
  if (!row || row[metric] === null || row[metric] === undefined) return "";
  if (metric === "accuracy" && row.ci_low !== null && row.ci_low !== undefined) return `${row[metric].toFixed(2)} [${row.ci_low.toFixed(2)}, ${row.ci_high.toFixed(2)}]`;
  return row[metric].toFixed(2);
}
function pickSeries(subset, set, withheld, secondRule, secondLabel) {
  const llm = find(llmRows(), { set, subset, ip_mode: "anon", context_withheld: withheld });
  const rules = find(ruleRows(), { set, subset, ip_mode: "anon", context_withheld: withheld, system: secondRule });
  return [[systemLabel("evicf"), "primary", find(llm, { system: "evicf" })], [secondLabel, "secondary", rules],
    [systemLabel("baseline_single"), "a", find(llm, { system: "baseline_single" })], [systemLabel("baseline_conf"), "b", find(llm, { system: "baseline_conf" })]];
}
function seriesTable(series, metric) {
  const r = ui().results;
  const levels = [...new Set(series.flatMap((s) => s[2].map((x) => x.corruption)))].sort((a, b) => a - b);
  const cols = [r.table_system, ...levels.map(levelLabel), r.table_n];
  const rows = series.map(([label, , data]) => {
    const e = { [r.table_system]: label };
    for (const l of levels) e[levelLabel(l)] = cell(data.find((x) => x.corruption === l), metric);
    e[r.table_n] = data.length ? data[0].n : "";
    return e;
  });
  return htmlTable(cols, rows);
}
function caption(series, metric, split) {
  const r = ui().results, first = series.find((s) => s[2].length);
  return fmt(metric === "accuracy" ? r.chart_caption : r.no_interval, { split, n: first ? first[2][0].n : 0 });
}
const metricPicker = (id, current) => seg(id, ui().results.metric_label, Object.keys(ui().results.metrics), current, (k) => ui().results.metrics[k]);

function resultsReal() {
  const r = ui().results, u = ui(), split = u.labels.split_week1, metric = S.res.realMetric;
  const llm = find(llmRows(), { set: "real", subset: "week1", ip_mode: "anon", context_withheld: false });
  const rule = find(ruleRows(), { set: "real", subset: "week1", ip_mode: "anon", system: PORT_RULE });
  const above = rule.length > 0 && rule.every((p) => {
    const same = llm.filter((x) => x.corruption === p.corruption).map((x) => x.accuracy);
    return p.accuracy > (same.length ? Math.max(...same) : 1.0);
  });
  let html = `<div class="box highlight">${esc(fmt(above ? r.port_above : r.port_not_above, { n: rule.length ? rule[0].n : 0 }))}</div>`;
  html += `<div class="controls">${metricPicker("res_real_metric", metric)}</div><div class="cols two">`;
  const tables = [];
  for (const [subset, title] of [["week1", r.with_stratum], ["week1_no_attacker_stratum", r.without_stratum]]) {
    const series = pickSeries(subset, "real", false, PORT_RULE, r.port_rule);
    tables.push([title, series]);
    const spec = lineSpec(series, metric, r.axis[metric], r.port_short);
    html += `<div><p><b>${esc(title)}</b></p>${spec ? chartSlot(spec) : ""}${note(caption(series, metric, split))}</div>`;
  }
  html += "</div>";
  for (const [title, series] of tables) html += `<p><b>${esc(title)}</b></p>` + seriesTable(series, metric);
  html += note(fmt(r.table_note, { split }));
  const rows = find(ruleRows(), { set: "real", subset: "week1", ip_mode: "anon" });
  const names = [...new Set(rows.map((x) => x.system))];
  html += `<details class="exp"><summary>${esc(r.all_rules)}</summary><div class="body">${seriesTable(names.map((n) => [ruleLabel(n), "a", find(rows, { system: n })]), metric)}</div></details>`;
  return html;
}
function breakdown(block, column, labels, level, withheld) {
  const r = ui().results;
  const rows = find(S.data.site[block] || [], { set: "synthetic", subset: "week1", ip_mode: "anon", corruption: level, context_withheld: withheld }).filter((x) => x.source !== "mock" && x.backend !== "mock");
  const systems = [...LLM_SYSTEMS, "rule:j5_abstain"];
  const colName = (s) => (LLM_SYSTEMS.includes(s) ? systemLabel(s) : r.j5_abstain);
  const cols = ["", ...systems.map(colName)];
  const out = [...new Set(rows.map((x) => x[column]))].sort().map((k) => {
    const e = { "": labels[k] || k };
    for (const s of systems) {
      const f = rows.find((x) => x.system === s && x[column] === k);
      e[colName(s)] = f ? `${cell(f, "accuracy")} n=${f.n}` : "";
    }
    return e;
  });
  return htmlTable(cols, out);
}
function requestTable(withheld) {
  const r = ui().results, c = r.request_cols;
  const order = { evicf: 0, evicf_nocf: 1, "rule:j5_abstain": 2, "rule:j5_abstain_strict": 3 };
  const rows = find(S.data.site.request_correctness || [], { set: "synthetic", subset: "week1", ip_mode: "anon", context_withheld: withheld })
    .sort((a, b) => ((order[a.system] ?? 9) - (order[b.system] ?? 9)) || a.corruption - b.corruption);
  const cols = [c.system, c.level, c.needing, c.recall, c.precision, c.mean];
  return htmlTable(cols, rows.map((x) => {
    const q = x.request_correctness;
    return { [c.system]: x.system.startsWith("rule:") ? ruleLabel(x.system) : systemLabel(x.system), [c.level]: levelLabel(x.corruption), [c.needing]: q.cases_needing_a_request,
      [c.recall]: f2(q.recall), [c.precision]: f2(q.precision), [c.mean]: f2(q.mean_requests) };
  }));
}
function resultsSynthetic() {
  const r = ui().results, u = ui(), split = u.labels.split_week1, st = S.res, withheld = st.synCtx, metric = st.synMetric;
  if (!S.data.levels.includes(st.synLevel)) st.synLevel = S.data.levels[0];
  const series = pickSeries("week1", "synthetic", withheld, "rule:j5_abstain", r.j5_abstain);
  const spec = lineSpec(series, metric, r.axis[metric], r.j5_short);
  const rows = find(ruleRows(), { set: "synthetic", subset: "week1", ip_mode: "anon", context_withheld: withheld });
  const req = requestTable(withheld);
  return `<div class="box highlight">${esc(r.syn_warning)}</div>`
    + `<div class="controls">${seg("res_syn_ctx", r.context_label, [false, true], withheld, (x) => (x ? r.context_withheld : r.context_full))}${metricPicker("res_syn_metric", metric)}</div>`
    + (spec ? chartSlot(spec) : "") + note(caption(series, metric, split)) + note(r.syn_system_note) + seriesTable(series, metric)
    + `<p><b>${esc(r.ladder_title)}</b></p>` + seriesTable(LADDER.map((n) => [ruleLabel(n), "a", find(rows, { system: n })]), metric)
    + `<div class="controls">${seg("res_syn_level", r.level_label, S.data.levels, st.synLevel, levelLabel)}</div>`
    + `<p><b>${esc(r.factor_title)}</b></p>` + breakdown("per_factor", "differs_in", u.factors, st.synLevel, withheld)
    + `<p><b>${esc(r.template_title)}</b></p>` + breakdown("per_template", "template", u.templates, st.synLevel, withheld)
    + note(fmt(r.breakdown_note, { split }))
    + `<p><b>${esc(r.request_title)}</b></p>` + (req ? req + note(split) : note(r.request_none));
}
function resultsUsage() {
  const r = ui().results, u = ui(), c = r.usage_cols, meta = S.data.site.meta || {};
  const rows = find(llmRows(), { subset: "week1", ip_mode: "anon", context_withheld: false });
  const cols = [c.system, c.level, c.n, c.calls, c.tokens_in, c.tokens_out, c.cost];
  let html = `<p><b>${esc(r.usage_title)}</b></p>`;
  for (const [set, label] of Object.entries(u.source_labels)) {
    html += `<p><i>${esc(label)}</i></p>` + htmlTable(cols, rows.filter((x) => x.set === set).map((x) => ({ [c.system]: systemLabel(x.system), [c.level]: levelLabel(x.corruption), [c.n]: x.n,
      [c.calls]: f2(x.mean_calls), [c.tokens_in]: Math.round(x.mean_in_tokens), [c.tokens_out]: Math.round(x.mean_out_tokens), [c.cost]: x.mean_cost_usd_total.toFixed(4) })));
  }
  return html + note(`${u.labels.split_week1}. ${u.labels.estimated}. ${meta.cost_note || ""}`);
}
function resultsPosthoc() {
  const r = ui().results, u = ui(), site = S.data.site, st = S.res;
  let html = note(r.posthoc_intro);
  // selective prediction
  const sel = site.posthoc_selective || {}, sc = r.sel_cols;
  html += `<p><b>${esc(r.sel_title)}</b></p>` + posthocLabel() + `<div class="controls">${seg("res_sel_slice", r.sel_slice, Object.keys(r.sel_slices), st.selSlice, (k) => r.sel_slices[k])}</div>`
    + htmlTable([sc.system, sc.level, sc.n, sc.answered, sc.coverage, sc.acc_answered, sc.acc_main], find(sel.cells || [], { slice: st.selSlice }).filter((x) => LLM_SYSTEMS.includes(x.system)).map((x) => ({
      [sc.system]: systemLabel(x.system), [sc.level]: levelLabel(x.corruption), [sc.n]: x.n, [sc.answered]: x.n_answered, [sc.coverage]: f2(x.coverage.value),
      [sc.acc_answered]: f2(x.accuracy_answered.value), [sc.acc_main]: f2(x.accuracy_main.value) }))) + note(sel.note || "");
  // twin counterfactuals
  const twin = site.posthoc_twin_cf || {}, levels = twin.levels || {}, tc = r.twin_cols, keys = Object.keys(levels);
  if (!keys.includes(st.twinLevel)) st.twinLevel = keys[0];
  const names = Object.fromEntries(keys.map((k) => [k, `${levels[k].context_withheld ? r.context_withheld : r.context_full}, ${levelLabel(levels[k].corruption)}`]));
  html += `<p><b>${esc(r.twin_title)}</b></p>` + posthocLabel() + `<div class="controls">${selectBox("res_twin_level", r.twin_level, keys, st.twinLevel, (k) => names[k])}</div>`;
  if (st.twinLevel) html += htmlTable([tc.name, tc.value, tc.n, tc.interval], levels[st.twinLevel].metrics.map((m) => ({ [tc.name]: m.name, [tc.value]: f2(m.value), [tc.n]: m.n,
    [tc.interval]: m.ci_low !== null && m.ci_low !== undefined ? `[${m.ci_low.toFixed(2)}, ${m.ci_high.toFixed(2)}]` : "" })));
  // abstention justification
  const ab = site.posthoc_abstention || {}, ac = r.abst_cols;
  html += `<p><b>${esc(r.abst_title)}</b></p>` + posthocLabel()
    + htmlTable([ac.slice, ac.system, ac.level, ac.n, ac.abstentions, ac.justified, ac.unjustified], (ab.justification || []).filter((x) => LLM_SYSTEMS.includes(x.system)).map((x) => ({
      [ac.slice]: r.sel_slices[x.slice] || x.slice, [ac.system]: systemLabel(x.system), [ac.level]: levelLabel(x.corruption), [ac.n]: x.n, [ac.abstentions]: x.abstentions, [ac.justified]: x.justified, [ac.unjustified]: x.unjustified })))
    + note(ab.justification_rule || "");
  // gate diagnostic
  const gate = site.posthoc_gate || {}, gc = r.gate_cols;
  html += `<p><b>${esc(r.gate_title)}</b></p>` + posthocLabel(u.labels.gate_diagnostic)
    + htmlTable([gc.slice, gc.level, gc.n, gc.analyst, gc.gate], (gate.cells || []).filter((x) => x.system === "evicf").map((x) => ({
      [gc.slice]: r.sel_slices[x.slice] || x.slice, [gc.level]: levelLabel(x.corruption), [gc.n]: x.n, [gc.analyst]: x.abstentions_where_the_analyst_itself_said_abstain, [gc.gate]: x.abstentions_added_by_the_gate })))
    + note(gate.limits || "");
  return html;
}
function viewResults(main) {
  const u = ui(), r = u.results, site = S.data.site, st = S.res;
  const claim = site.claim_test || {}, comp = site.completeness, s = comp.summary || {};
  const failed = ["failed_infra", "failed_format", "failed_safety"].reduce((a, k) => a + Number(s[k] || 0), 0);
  const mock = (site.llm || []).some((x) => x.source === "mock" || x.backend === "mock");
  const body = { real: resultsReal, synthetic: resultsSynthetic, usage: resultsUsage, posthoc: resultsPosthoc }[st.tab]();
  main.innerHTML = header(r.title, r.intro) + partialLabel()
    + (mock ? `<span class="chip bad wrap">${esc(u.labels.mock_badge)}</span>` : "")
    + `<p><b>${esc(r.claim_title)}</b></p><div class="claim">${Object.entries(claim).map(([k, v]) => `<span class="chip warn">${esc(r.claim_slices[k] || k)}: ${esc(v.verdict)}</span>`).join("")}</div>`
    + note(r.claim_sentence) + note(fmt(r.complete, { done: n0(s.done), total: n0(comp.total_jobs), failed }))
    + `<div class="tabs" role="tablist">${["real", "synthetic", "usage", "posthoc"].map((k) => `<button role="tab" aria-selected="${k === st.tab}" class="${k === st.tab ? "on" : ""}" data-rtab="${k}">${esc(r.tabs[k])}</button>`).join("")}</div>`
    + body;
  $$("[data-rtab]", main).forEach((b) => b.addEventListener("click", () => { st.tab = b.dataset.rtab; route(); }));
  wire(main, (id, v) => {
    const map = { res_real_metric: "realMetric", res_syn_metric: "synMetric", res_syn_ctx: "synCtx", res_syn_level: "synLevel", res_sel_slice: "selSlice", res_twin_level: "twinLevel" };
    if (map[id]) { st[map[id]] = v; route(); }
  });
  flushCharts();
}

// ---- screen: Shortcut audit (app/views/shortcut_audit.py) --------------------------------------------------------------
function viewAudit(main) {
  const u = ui(), a = u.audit, audit = S.data.site.shortcut_audit || {}, c = a.cols, choice = S.audit.stratum;
  const chosen = (audit.real || []).filter((r) => r.attacker_stratum === choice);
  const names = [...new Set(chosen.map((r) => r.rule))];
  const f3 = (v) => (v === null || v === undefined || Number.isNaN(v) ? "" : v.toFixed(3));
  const realRows = names.map((name) => {
    const byIp = Object.fromEntries(chosen.filter((r) => r.rule === name).map((r) => [r.ip_mode, r]));
    return { [c.rule]: ruleLabel(name), [c.raw]: f3((byIp.raw || {}).f1), [c.anon]: f3((byIp.anon || {}).f1), [c.n]: (byIp.anon || byIp.raw || {}).n };
  });
  // the synthetic ladder: context rules, with the event-only rules folded into one row
  const syn = (audit.synthetic || []).filter((r) => r.fit_on === "synth_dev" && r.ip_mode === "anon" && r.subset === "test");
  const ctxRule = (name) => ["h.", "i.", "j1", "j2", "j3", "j4", "j5"].includes(name.slice(0, 2));
  const events = syn.filter((r) => !ctxRule(r.rule)), ladder = syn.filter((r) => ctxRule(r.rule));
  const chance = events.length ? events[0].accuracy : 0, n = syn.length ? syn[0].n : 0;
  const table = [];
  if (events.length) {
    const lo = Math.min(...events.map((r) => r.accuracy)), hi = Math.max(...events.map((r) => r.accuracy));
    table.push({ rule: fmt(a.syn_event_rules, { count: events.length }), accuracy: lo === hi ? hi : (lo + hi) / 2 });
  }
  for (const r of ladder) table.push({ rule: ruleLabel(r.rule), accuracy: r.accuracy });
  const tok = CHART[S.theme], order = table.map((r) => r.rule);
  const spec = table.length ? {
    $schema: "https://vega.github.io/schema/vega-lite/v5.json", width: "container", height: Math.max(200, 30 * table.length), background: "transparent",
    layer: [
      { data: { values: table }, params: [{ name: "hover", select: { type: "point", on: "pointerover", fields: ["rule"] } }],
        mark: { type: "bar", cornerRadiusEnd: 4, size: 16 },
        encoding: { x: { field: "accuracy", type: "quantitative", title: a.chart_x, scale: { domain: [0, 1] } }, y: { field: "rule", type: "nominal", sort: order, title: null, axis: { labelLimit: 340 } },
          color: { condition: { param: "hover", empty: false, value: tok.secondary }, value: tok.primary },
          tooltip: [{ field: "rule", type: "nominal", title: a.syn_cols.rule }, { field: "accuracy", type: "quantitative", title: a.syn_cols.accuracy, format: ".3f" }] } },
      { data: { values: table }, mark: { type: "text", align: "left", dx: 4, color: tok.ink },
        encoding: { x: { field: "accuracy", type: "quantitative" }, y: { field: "rule", type: "nominal", sort: order }, text: { field: "accuracy", type: "quantitative", format: ".3f" } } },
      { data: { values: [{ x: chance }] }, mark: { type: "rule", color: tok.muted, strokeDash: [4, 3] }, encoding: { x: { field: "x", type: "quantitative" } } },
    ],
    config: { view: { strokeWidth: 0 }, axis: { labelColor: tok.muted, titleColor: tok.muted, gridColor: tok.grid, domainColor: tok.grid } },
  } : null;
  main.innerHTML = header(a.title, a.intro) + partialLabel() + `<div class="box highlight">${a.why}</div>`
    + `<h2>${esc(a.real_title)}</h2><div class="controls">${seg("audit_stratum", a.stratum_label, [true, false], choice, (x) => (x ? a.stratum_with : a.stratum_without))}</div>`
    + htmlTable([c.rule, c.raw, c.anon, c.n], realRows) + note(fmt(a.real_note, { split: u.labels.split_test }))
    + `<h2>${esc(a.syn_title)}</h2>` + (spec ? chartSlot(spec) + note(fmt(a.syn_note, { split: u.labels.split_test, n, chance: chance.toFixed(3) })) + note(a.syn_explain) : "");
  wire(main, (id, v) => { if (id === "audit_stratum") { S.audit.stratum = v; route(); } });
  flushCharts();
}

// ---- screen: Facts and limits (app/views/facts_limits.py) --------------------------------------------------------------
function viewFacts(main) {
  const c = C().limits, u = ui(), meta = S.data.site.meta || {};
  const left = c.sections.map((s) => `<h2>${esc(s.title)}</h2><ul>${s.items.map((i) => `<li>${rich(fill(i))}</li>`).join("")}</ul>`).join("");
  const limits = S.data.limitations.filter(([topic]) => !c.skip_topics.includes(topic)).map(([topic, line]) => `<div class="box"><h4>${esc(topic)}</h4>${esc(line.replace(/`/g, ""))}</div>`).join("");
  main.innerHTML = header(u.nav.facts_limits, c.intro) + partialLabel()
    + `<div class="cols two"><div>${left}</div><div><h2>${esc(c.limits_title)}</h2>${limits}${note(c.replay_note)}<h2>${esc(c.extra_title)}</h2><ul>${c.extra.map((i) => `<li>${rich(i)}</li>`).join("")}</ul></div></div>`
    + `<h2>${esc(c.cost_title)}</h2><div class="box">${esc(meta.cost_note || u.labels.cost_placeholder)}</div>`
    + `<h2>${esc(c.references_title)}</h2>${note(c.references_note)}`
    + S.data.references.map(([ref, use]) => `<div class="box"><span class="chip warn">${esc(c.references_status)}</span> ${esc(ref)}<br><span class="note">${esc(use)}</span></div>`).join("");
}

// ---- shell: navigation, theme, footer (app/main.py) --------------------------------------------------------------------
const VIEWS = { overview: viewOverview, pipeline: viewPipeline, case_explorer: viewCase, twins: viewTwins, results: viewResults, shortcut_audit: viewAudit, facts_limits: viewFacts };

function shell() {
  const u = ui();
  $("#nav").innerHTML = NAV.map(([k]) => `<a href="#/${k}" data-nav="${k}">${esc(u.nav[k])}</a>`).join("");
  $("#side-controls").innerHTML = toggle("dark_mode", u.dark_mode, S.theme === "dark") + toggle("large_text", u.large_text, S.large)
    + `<details><summary>${esc(u.glossary_title)}</summary>${Object.entries(C().glossary).map(([k, v]) => `<p><b>${esc(k)}</b>: ${esc(v)}</p>`).join("")}</details>`;
  wire($("#side-controls"), (id, v) => {
    if (id === "dark_mode") { S.theme = v ? "dark" : "light"; applyTheme(); route(); }
    if (id === "large_text") { S.large = v; document.body.classList.toggle("large", v); store("evicf-large", v ? "1" : "0"); }
  });
  $("#footer").innerHTML = `<span class="chip accent">Mode: ${esc(u.modes.Replay)}</span><span class="chip">${esc(u.footer)}</span>`;
  const menu = $("#menu-btn");
  menu.addEventListener("click", () => { const open = $("#sidebar").classList.toggle("open"); menu.setAttribute("aria-expanded", String(open)); });
}
function store(k, v) { try { localStorage.setItem(k, v); } catch { /* storage can be blocked; the page works without it */ } }
function read(k) { try { return localStorage.getItem(k); } catch { return null; } }
function applyTheme() {
  document.documentElement.dataset.theme = S.theme;
  store("evicf-theme", S.theme);
}

async function route() {
  const [path, query] = (location.hash.replace(/^#\/?/, "") || "overview").split("?");
  const name = VIEWS[path] ? path : "overview";
  $$("[data-nav]").forEach((a) => a.classList.toggle("on", a.dataset.nav === name));
  $("#sidebar").classList.remove("open");
  const main = $("#main");
  pendingCharts.length = 0;
  try {
    await VIEWS[name](main, new URLSearchParams(query || ""));
  } catch (err) {
    console.error(err);
    main.insertAdjacentHTML("beforeend", `<div class="banner err">${esc(ui().errors.unexpected)}</div>`);
  }
  document.title = `${ui().nav[name]} · EviCF demo`;
}

async function start() {
  S.theme = read("evicf-theme") === "light" ? "light" : "dark";
  S.large = read("evicf-large") === "1";
  applyTheme();
  document.body.classList.toggle("large", S.large);
  try {
    const res = await fetch("data/app.json");
    if (!res.ok) throw new Error(String(res.status));
    S.data = await res.json();
  } catch {
    $("#main").innerHTML = `<div class="banner err">The site data (data/app.json) could not be loaded. Run python scripts/build_web.py and redeploy.</div>`;
    return;
  }
  for (const e of S.data.index) S.byKey.set(key(e.scenario_id, e.system, e.ip_mode, e.corruption_level, e.context_withheld), e.file);
  shell();
  window.addEventListener("hashchange", route);
  route();
}
start();
