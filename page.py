"""run.py --html: the alerts as one page to open in a browser, filter and print.

One file with nothing loaded from anywhere: its own style and script are allowed by their sha256 in the page's
Content-Security-Policy and nothing else is. Event values are written by whoever made the calls, so they go into the
page only as JSON data (every <, > and & escaped) that the script puts on the page as text, never as HTML.

Alerts the same in everything but their time and eventID share one card, which lists each one; the lines run.py
prints stay one per alert.

Python 3.12 standard library only. It writes the one file it's given, readable by you alone (0600: the page holds
your account's events), and nothing else.
"""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent


def yml_value(text, key):
    """One top-level key of an exported .yml, as the export writes it: plain, 'single-quoted' (never with a ' inside)
    or a JSON string."""
    match = re.search(rf"^{key}: (.*)$", text, re.M)
    if not match:
        return None
    value = match.group(1)
    if value.startswith('"'):
        return json.loads(value)
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    return value


def rules_meta(rules, folder=HERE / "detections"):
    """Each rule's name and what to check, from its .yml."""
    meta = {}
    for rule in rules:
        path = pathlib.Path(folder) / f"{rule.ID}.yml"
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        meta[rule.ID] = {"name": yml_value(text, "name") or rule.ID, "check": yml_value(text, "check") or ""}
    return meta


def version(root=HERE):
    path = pathlib.Path(root) / "EXPORTED_FROM"
    first = path.read_text(encoding="utf-8").splitlines()[0] if path.is_file() else ""
    return first.split(" ", 1)[1] if first.startswith("library ") else ""


def _count(n, one, many):
    return f"{n:,} {one if n == 1 else many}"


def shown(source, here=None):
    """A path as the page says it: relative when it's inside the current folder (a printed page shouldn't carry the
    home folder's name), else as given."""
    path = pathlib.Path(source)
    if path.is_absolute():
        try:
            inside = path.resolve().relative_to(pathlib.Path(here or pathlib.Path.cwd()).resolve())
        except ValueError:
            return source
        return inside.as_posix() + ("/" if path.is_dir() and source.endswith("/") else "")
    return source


def source_said(sources, files, here=None):
    """Where the events came from: one path (a folder with its file count), standard input, or how many."""
    if len(sources) == 1:
        source = sources[0]
        if source == "-":
            return "standard input"
        said = shown(source, here)
        return f"{said} ({_count(files[source], 'file', 'files')})" if pathlib.Path(source).is_dir() else said
    return f"{len(sources)} sources ({_count(sum(files.get(s, 0) for s in sources), 'file', 'files')})"


def only_samples(sources, root=HERE):
    """True when every file read is in this repository's samples/ folder."""
    samples = (pathlib.Path(root) / "samples").resolve()
    return bool(sources) and all(s != "-" and samples in [pathlib.Path(s).resolve(), *pathlib.Path(s).resolve().parents]
                                 for s in sources)


def _sha256(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"


def data_json(data):
    """The page's data, safe inside <script type="application/json">: no <, > or & as themselves."""
    text = json.dumps(data, ensure_ascii=True, sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render(data):
    style = re.search(r"<style>(.*?)</style>", TEMPLATE, re.S).group(1)
    script = re.search(r"<script>(.*?)</script>", TEMPLATE, re.S).group(1)
    csp = (f"default-src 'none'; style-src {_sha256(style)}; script-src {_sha256(script)}; "
           "base-uri 'none'; form-action 'none'")
    return TEMPLATE.replace("__CSP__", csp, 1).replace("__DATA__", data_json(data), 1)


EACH = ("time", "eventID")                                   # what may differ between alerts on one card


def cards(alerts):
    """Alerts the same in everything but their time and eventID, as one card each: {"alert": the alert without those
    two, "each": every alert's time and eventID, latest first}. Cards come latest first. Nothing is dropped: each
    printed line is one entry of one card."""
    grouped = {}
    for alert in alerts:
        same = {key: value for key, value in alert.items() if key not in EACH}
        grouped.setdefault(json.dumps(same, sort_keys=True), (same, []))[1].append({key: alert[key] for key in EACH if key in alert})
    found = []
    for key, (same, each) in grouped.items():
        each.sort(key=lambda e: (e.get("time") or "", e.get("eventID") or ""), reverse=True)
        found.append({"alert": same, "each": each, "_key": key})
    found.sort(key=lambda c: (c["each"][0].get("time") or "", c["_key"]), reverse=True)
    for card in found:
        del card["_key"]
    return found


def write(path, alerts, rules, sources, files, events, only=(), now=None, allowed=None):
    made = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {"version": version(), "made": made, "rules": len(rules), "only": list(only), "source": source_said(sources, files),
            "samples": only_samples(sources), "events": events, "cards": cards(alerts), "rules_meta": rules_meta(rules),
            "allowed": allowed}
    text = render(data)
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):                            # not on Windows before Python 3.13
            os.fchmod(handle, 0o600)                         # a page already there keeps no wider mode
        page_file = os.fdopen(handle, "w", encoding="utf-8")
    except BaseException:
        os.close(handle)
        raise
    with page_file:
        page_file.write(text)
    return data


TEMPLATE = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="__CSP__">
<title>Open detections: results</title>
<style>
:root {
  color-scheme: dark;
  --ground: #0b0e11; --raised: #12171c; --line: #232a31; --line-strong: #5f6972; --hatch: #2b333b;
  --ink: #ece8dc; --ink-muted: #9aa3a8; --ink-faint: #8e969c; --focus: #e8c95a;
  --refused: #d39a52;
  --sev-critical: #e5776a; --sev-high: #d39a52; --sev-medium: #9aa3a8; --sev-low: #7d858b;
  --mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  --sans: "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
}
/* a report turns light when the computer is set to light, and for print (brand.md "Light pages"): the light column
   of the severity table, and no yellow on a light page */
@media (prefers-color-scheme: light) {
  :root {
    color-scheme: light;
    --ground: #ffffff; --raised: #f6f4ee; --line: #e2ded4; --line-strong: #8a857b; --hatch: #d8d4ca;
    --ink: #1b1e21; --ink-muted: #5d6267; --ink-faint: #6b665b; --focus: #1b1e21;
    --refused: #9a5a12;
    --sev-critical: #b4412f; --sev-high: #9a5a12; --sev-medium: #5d6267; --sev-low: #6b665b;
  }
}
@media print {
  :root {
    color-scheme: light;
    --ground: #ffffff; --raised: #ffffff; --line: #d8d4ca; --line-strong: #8a857b; --hatch: #d8d4ca;
    --ink: #1b1e21; --ink-muted: #5d6267; --ink-faint: #6b665b; --refused: #9a5a12;
    --sev-critical: #b4412f; --sev-high: #9a5a12; --sev-medium: #5d6267; --sev-low: #6b665b;
  }
  .filters, .more, .reset, .all { display: none !important; }
  details > *:not(summary) { display: block; }
  .card { break-inside: avoid; }
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 15px/24px var(--sans); }
h1, h2, p, dl, dd, dt, ul { margin: 0; padding: 0; }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
.in { max-width: 1040px; margin: 0 auto; padding: 0 24px; }
@media (max-width: 640px) { .in { padding: 0 16px; } }
.label { font: 500 10.5px/16px var(--mono); letter-spacing: 0.14em; text-transform: uppercase; color: var(--ink-faint); }
.mono { font-family: var(--mono); font-size: 13px; line-height: 20px; }
.muted { color: var(--ink-muted); }

header { border-bottom: 1px solid var(--line); padding: 28px 0 20px; }
h1 { font: 500 28px/36px var(--sans); margin-top: 6px; }
.summary { margin-top: 6px; color: var(--ink-muted); }
.note { margin-top: 16px; padding: 12px 14px; background: var(--raised); border: 1px solid var(--line); border-radius: 6px; }
.note p { margin-top: 2px; }

.filters { padding: 16px 0; border-bottom: 1px solid var(--line); display: flex; flex-wrap: wrap; gap: 12px 20px; align-items: center; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; width: 100%; }
.chip { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 6px 12px; border: 1px solid var(--line-strong);
  border-radius: 18px; background: none; color: var(--ink); font: 14px/20px var(--sans); cursor: pointer; }
.chip[aria-pressed="false"] { border-color: var(--line); color: var(--ink-faint); }
.chip[aria-pressed="false"] .sev-lv i.f { background: var(--hatch); }
.chip .n { font-family: var(--mono); font-size: 13px; color: var(--ink-muted); }
.field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.field select, .field input { min-height: 36px; padding: 6px 10px; border: 1px solid var(--line-strong); border-radius: 6px;
  background: var(--ground); color: var(--ink); font: 14px/20px var(--sans); max-width: 100%; }
.field select { width: 300px; }
.field input { width: 280px; }
@media (max-width: 640px) { .field, .field input, .field select { width: 100%; } }
.showing { width: 100%; color: var(--ink-muted); font-size: 14px; }
.linkbtn { background: none; border: 0; padding: 0; color: var(--ink); text-decoration: underline; font: inherit; cursor: pointer; }

.sev-lv { display: inline-flex; align-items: flex-end; gap: 2px; height: 11px; flex: none; }
.sev-lv i { width: 3px; background: var(--hatch); }
.sev-lv i:nth-child(1) { height: 4px; } .sev-lv i:nth-child(2) { height: 6px; } .sev-lv i:nth-child(3) { height: 9px; } .sev-lv i:nth-child(4) { height: 11px; }
.sev-lv i.f { background: var(--sev); }
.s-critical { --sev: var(--sev-critical); } .s-high { --sev: var(--sev-high); }
.s-medium { --sev: var(--sev-medium); } .s-low { --sev: var(--sev-low); }

section.group { padding-top: 28px; }
h2 { display: flex; align-items: center; gap: 10px; font: 500 18px/26px var(--sans); }
h2 .n { font-family: var(--mono); font-size: 14px; color: var(--ink-muted); font-weight: 400; }
.cards { margin-top: 12px; display: flex; flex-direction: column; gap: 10px; list-style: none; }

.card { position: relative; background: var(--raised); border: 1px solid var(--line); border-radius: 6px; padding: 14px 16px 12px 20px; overflow-wrap: anywhere; }
.card::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; border-radius: 6px 0 0 6px; background: var(--sev); }
.top { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; }
.top .lvl { display: inline-flex; align-items: center; gap: 6px; font: 500 10.5px/16px var(--mono); letter-spacing: 0.14em; text-transform: uppercase; color: var(--sev); }
.top .det { color: var(--ink-muted); font-size: 14px; }
.top .when { margin-left: auto; font: 13px/20px var(--mono); color: var(--ink-faint); }
.top .times { color: var(--ink-muted); }
.top .at { white-space: nowrap; }                       /* at 320 the line breaks after the "·", never inside the time */
@media (max-width: 480px) { .top .when { margin-left: 0; width: 100%; } }
.title { margin-top: 4px; font: 500 16px/24px var(--sans); }
.facts { margin-top: 10px; display: grid; grid-template-columns: minmax(0, 2.2fr) minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1.2fr); gap: 8px 16px; }
@media (max-width: 720px) { .facts { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); } .facts .who { grid-column: 1 / -1; } }
.facts dd { font: 13px/20px var(--mono); }
.facts .refused { color: var(--refused); }
details { margin-top: 10px; border-top: 1px solid var(--line); padding-top: 8px; }
summary { cursor: pointer; color: var(--ink-muted); font-size: 14px; width: max-content; }
summary:hover { color: var(--ink); }
.more-facts { margin-top: 8px; display: grid; grid-template-columns: 9.5em minmax(0, 1fr); gap: 6px 16px; }
@media (max-width: 480px) { .more-facts { grid-template-columns: minmax(0, 1fr); gap: 0; } .more-facts dd { margin-bottom: 8px; } }
.more-facts dt { color: var(--ink-faint); font-size: 14px; }
.more-facts dd { font-size: 14px; }
.more-facts dd.mono { font-size: 13px; }
.each { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 2px 16px; }
@media (max-width: 480px) { .each { grid-template-columns: minmax(0, 1fr); gap: 0; } .each .id { margin-bottom: 6px; } }
.each .btn { margin-top: 8px; grid-column: 1 / -1; justify-self: start; }
.print-only { display: none; }
@media print { .print-only { display: block; } }

.btn { min-height: 36px; padding: 8px 14px; border: 1px solid var(--line-strong); border-radius: 6px; background: none; color: var(--ink);
  font: 500 12px/18px var(--mono); letter-spacing: 0.12em; text-transform: uppercase; cursor: pointer; }
.more { margin-top: 12px; }
.empty { padding: 40px 0; max-width: 620px; }
.empty p + p { margin-top: 8px; }
footer { margin-top: 40px; padding: 20px 0 32px; border-top: 1px solid var(--line); color: var(--ink-muted); font-size: 14px; line-height: 21px; }
footer p + p { margin-top: 6px; }
</style>
</head>
<body>
<header><div class="in">
  <p class="label" id="kicker"></p>
  <h1 id="h1"></h1>
  <p class="summary" id="summary"></p>
  <div class="note" id="note" hidden>
    <p class="label">Sample events</p>
    <p>These are the repository's sample events. Account ids, addresses, names and keys are AWS's documentation examples, not anyone's real ones.</p>
  </div>
</div></header>
<main class="in">
  <div class="filters" id="filters" hidden>
    <div class="chips" id="chips" role="group" aria-label="Severity"></div>
    <label class="field"><span class="label">Detection</span><select id="det"></select></label>
    <label class="field"><span class="label">Outcome</span><select id="out">
      <option value="">Any outcome</option><option value="ok">Went through</option><option value="no">Refused or failed</option></select></label>
    <label class="field"><span class="label">Find</span><input id="q" type="search" placeholder="Who, address, account or title" autocomplete="off"></label>
    <p class="showing" id="showing" aria-live="polite" hidden></p>
  </div>
  <div id="groups"></div>
  <div class="empty" id="empty" hidden></div>
</main>
<footer><div class="in" id="foot"></div></footer>
<script type="application/json" id="data">__DATA__</script>
<script>
(function () {
  "use strict";
  var D = JSON.parse(document.getElementById("data").textContent);
  var LV = ["critical", "high", "medium", "low"], BARS = { critical: 4, high: 3, medium: 2, low: 1 };
  var NAME = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  var PAGE = 50;
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function count(n, one, many) { return n.toLocaleString("en-US") + " " + (n === 1 ? one : many); }
  function glyph(level) { var s = el("span", "sev-lv"); s.setAttribute("aria-hidden", "true");
    for (var i = 1; i <= 4; i++) s.appendChild(el("i", i <= BARS[level] ? "f" : "")); return s; }
  var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function when(iso) { var d = new Date(iso); if (isNaN(d)) return iso;
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getUTCDate() + " " + MON[d.getUTCMonth()] + " " + d.getUTCFullYear() + ", " + p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + " UTC"; }
  // WHO: the ARN's resource part (user/…, assumed-role/…/…); the full ARN is in the details
  function who(a) { var w = a.who || ""; var m = /^arn:aws[\w-]*:[^:]*:[^:]*:[^:]*:(.+)$/.exec(w); return m ? m[1] : (w || "Not in the event"); }
  function outcome(a) {
    if (!a.error) return { text: "Went through", cls: "" };
    if (/^BLOCKED attempt: /.test(a.title)) return { text: "Refused: " + a.error, cls: "refused" };
    return { text: "Failed: " + a.error, cls: "" };
  }
  function detName(id) { return (D.rules_meta[id] && D.rules_meta[id].name) || id; }

  // C: the cards, latest first; each holds every alert the same in all but time and eventID (page.py cards())
  var C = D.cards, A = C.map(function (c) { return c.alert; });
  function size(c) { return c.each.length; }
  function sum(cs) { return cs.reduce(function (t, c) { return t + size(c); }, 0); }
  var n = sum(C);
  $("kicker").textContent = "Open detections " + D.version;
  document.title = (n ? count(n, "alert", "alerts") : D.events ? "No alerts" : "No events read") + " · Open detections";
  var only = D.only && D.only.length ? " (only " + D.only.join(", ") + ")" : "";
  if (!D.events) {
    $("h1").textContent = "No events read";
    $("summary").textContent = "run.py found no CloudTrail events in " + D.source + ".";
    var e = $("empty"); e.hidden = false;
    e.appendChild(el("p", "", "It reads CloudTrail's .json.gz files as S3 delivers them, a CloudTrail log file with its Records list, or one event per line. Check the path, and that the files hold events."));
  } else {
    $("h1").textContent = n ? count(n, "alert", "alerts") : "No alerts";
    $("summary").textContent = count(D.rules, "rule", "rules") + only + " read " + count(D.events, "event", "events") + " from " + D.source + "." +
      (C.length < n ? " Repeats share a card, so the " + count(n, "alert", "alerts") + " fill " + count(C.length, "card", "cards") + "." : "") +
      (D.allowed && D.allowed.count ? " " + count(D.allowed.count, "alert", "alerts") + " allowed by " + D.allowed.file + " " + (D.allowed.count === 1 ? "is" : "are") + " left out." : "");
    if (!n) { var e2 = $("empty"); e2.hidden = false;
      e2.appendChild(el("p", "", "None of the events matched a rule."));
      e2.appendChild(el("p", "muted", "If you expected an alert, check that your trail records the events that rule reads: its .yml says what it needs, and some need data events, which no trail records by default.")); }
  }
  $("note").hidden = !D.samples;

  var foot = $("foot");
  foot.appendChild(el("p", "", "Made by run.py from open-detections " + D.version + ", " + when(D.made) + "."));
  if (!n) return;
  foot.firstChild.textContent += " Alerts that differ only in time and event id share a card, which lists each one. run.py's lines stay one per alert.";
  foot.appendChild(el("p", "", "A rule alone doesn't learn what's usual or know your allowlists: the README's “What a rule alone doesn't do” says more."));

  // filters
  var on = { critical: true, high: true, medium: true, low: true }, shown = {};
  $("filters").hidden = false;
  LV.forEach(function (l) {
    var k = sum(C.filter(function (c) { return c.alert.severity === l; })); if (!k) return;
    var b = el("button", "chip s-" + l); b.type = "button"; b.setAttribute("aria-pressed", "true");
    b.appendChild(glyph(l)); b.appendChild(el("span", "", NAME[l])); b.appendChild(el("span", "n", String(k)));
    b.addEventListener("click", function () { on[l] = !on[l]; b.setAttribute("aria-pressed", String(on[l])); draw(); });
    $("chips").appendChild(b);
  });
  if ($("chips").children.length < 2) $("chips").hidden = true;     // one level: a lone chip could only hide everything
  var per = {}; C.forEach(function (c) { per[c.alert.detection] = (per[c.alert.detection] || 0) + size(c); });
  var sel = $("det"); sel.appendChild(new Option("All detections", ""));
  Object.keys(per).sort(function (x, y) { return detName(x).localeCompare(detName(y)); })
    .forEach(function (id) { sel.appendChild(new Option(detName(id) + " (" + per[id] + ")", id)); });
  if (Object.keys(per).length < 2) sel.parentNode.hidden = true;
  if (!A.some(function (a) { return a.error; })) $("out").parentNode.hidden = true;
  ["det", "out"].forEach(function (id) { $(id).addEventListener("change", draw); });
  $("q").addEventListener("input", draw);

  function card(c) {
    var a = c.alert, k = size(c), last = c.each[0];
    var li = el("li", "card s-" + a.severity);
    var top = el("div", "top"), lvl = el("span", "lvl");
    lvl.appendChild(glyph(a.severity)); lvl.appendChild(el("span", "", NAME[a.severity] || a.severity));
    top.appendChild(lvl); top.appendChild(el("span", "det", detName(a.detection)));
    var w = el("span", "when"), at = el("span", "at", k > 1 ? "latest " : null);
    if (k > 1) w.appendChild(el("span", "times", count(k, "time", "times") + " · "));
    var t = el("time", "", when(last.time)); t.dateTime = last.time || ""; at.appendChild(t); w.appendChild(at); top.appendChild(w);
    li.appendChild(top); li.appendChild(el("p", "title", a.title));
    var o = outcome(a), f = el("dl", "facts");
    [["Who", who(a), ""], ["From", a.from || "Not in the event", ""], ["Account", a.account || "Not in the event", ""], ["Outcome", o.text, o.cls]]
      .forEach(function (r, i) { var d = el("div", i === 0 ? "who" : ""); d.appendChild(el("dt", "label", r[0])); d.appendChild(el("dd", r[2], r[1])); f.appendChild(d); });
    li.appendChild(f);
    var det = el("details"); det.appendChild(el("summary", "", "Details"));
    var m = el("dl", "more-facts"), chk = D.rules_meta[a.detection] && D.rules_meta[a.detection].check;
    [["What to check", chk, ""], ["Detection", a.detection, "mono"], ["Call", a.call, "mono"], ["Region", a.region, "mono"],
     ["Resource", a.resource, "mono"], ["Who, in full", a.who, "mono"], ["Error", a.error, "mono"]]
      .concat(k > 1 ? [] : [["Time", last.time, "mono"], ["Event id", last.eventID, "mono"]])
      .forEach(function (r) { if (!r[1]) return; m.appendChild(el("dt", "", r[0])); m.appendChild(el("dd", r[2], r[1])); });
    if (k > 1) { var dd = el("dd", "mono"); m.appendChild(el("dt", "", "Each time")); m.appendChild(dd); each(dd, c.each, EACH); }
    det.appendChild(m); li.appendChild(det);
    return li;
  }
  // each time and event id, latest first: the first EACH, then a button for the rest; print says how many it left out
  var EACH = 20;
  function each(dd, list, lim) {
    dd.textContent = ""; var g = el("div", "each");
    list.slice(0, lim).forEach(function (e) { g.appendChild(el("span", "", e.time || "")); g.appendChild(el("span", "id", e.eventID || "")); });
    if (list.length > lim) {
      var b = el("button", "btn all", "Show all " + list.length); b.type = "button";
      b.addEventListener("click", function () { each(dd, list, list.length); }); g.appendChild(b);
      dd.appendChild(g); dd.appendChild(el("p", "print-only", "and " + (list.length - lim) + " more, in run.py's lines."));
    } else dd.appendChild(g);
  }
  function hit(c) {
    var a = c.alert; if (!on[a.severity]) return false;
    var d = $("det").value, o = $("out").value, q = $("q").value.trim().toLowerCase();
    if (d && a.detection !== d) return false;
    if (o === "ok" && a.error) return false; if (o === "no" && !a.error) return false;
    if (q && [a.who, a.from, a.account, a.title, a.resource].concat(c.each.map(function (e) { return e.eventID; }))
      .join(" ").toLowerCase().indexOf(q) < 0) return false;
    return true;
  }
  function reset() { LV.forEach(function (l) { on[l] = true; }); $("det").value = ""; $("out").value = ""; $("q").value = "";
    Array.prototype.forEach.call(document.querySelectorAll(".chip"), function (b) { b.setAttribute("aria-pressed", "true"); }); draw(); }
  function draw() {
    var g = $("groups"); g.textContent = ""; var total = 0;
    LV.forEach(function (l) {
      var rows = C.filter(function (c) { return c.alert.severity === l && hit(c); }); if (!rows.length) return; total += sum(rows);
      var s = el("section", "group s-" + l), h = el("h2"); h.appendChild(glyph(l)); h.appendChild(el("span", "", NAME[l]));
      h.appendChild(el("span", "n", String(sum(rows)))); s.appendChild(h);
      var ul = el("ul", "cards"), lim = shown[l] || PAGE;
      rows.slice(0, lim).forEach(function (c) { ul.appendChild(card(c)); }); s.appendChild(ul);
      if (rows.length > lim) { var b = el("button", "btn more", "Show " + Math.min(PAGE, rows.length - lim) + " more");
        b.type = "button"; b.addEventListener("click", function () { shown[l] = lim + PAGE; draw(); }); s.appendChild(b); }
      g.appendChild(s);
    });
    var sh = $("showing"), filtered = total !== n || $("q").value || $("det").value || $("out").value;
    sh.hidden = !filtered; sh.textContent = "";
    if (filtered) { sh.appendChild(document.createTextNode(total ? "Showing " + total + " of " + n + ". " : "No alert matches these filters. "));
      var r = el("button", "linkbtn reset", "Show all " + n); r.type = "button"; r.addEventListener("click", reset); sh.appendChild(r); }
  }
  draw();
  window.addEventListener("beforeprint", function () {
    Array.prototype.forEach.call(document.querySelectorAll("details"), function (d) { d.open = true; }); });
})();
</script>
</body>
</html>
'''
