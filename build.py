#!/usr/bin/env python3
"""Build the evil database outputs from data/.

    python3 build.py

Writes into output/:
  evil-database.csv   - the machine-readable database (one behaviour per row)
  evil-database.md    - the human-readable, shareable reference
  evil-database.html  - the same reference as a searchable single page

Standard library only.
"""

import csv
import html
import json
import os
import re
from collections import Counter

import data
from data import FIELDS

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium"}


def write_csv(rows):
    path = os.path.join(OUT, "evil-database.csv")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, quoting=csv.QUOTE_ALL)
        w.writeheader()
        for row in rows:
            w.writerow({k: row[k] for k in FIELDS})
    return path


def write_markdown(rows):
    path = os.path.join(OUT, "evil-database.md")
    by_tactic = {}
    for row in rows:
        by_tactic.setdefault(row["tactic"], []).append(row)

    sev_counts = Counter(r["severity"] for r in rows)
    lines = []
    lines.append("# The Evil Database")
    lines.append("")
    lines.append("A behaviour-first reference for Windows detection engineering: what the "
                 "behaviour is, why it is malicious, what to look for, and what normal looks "
                 "like so the rule can be tuned rather than muted.")
    lines.append("")
    lines.append(f"**{len(rows)} behaviours** across {len(by_tactic)} ATT&CK tactics - "
                 f"{sev_counts['critical']} critical, {sev_counts['high']} high, "
                 f"{sev_counts['medium']} medium.")
    lines.append("")
    lines.append("Severity is the weight to give the behaviour on its own, before context:")
    lines.append("")
    lines.append("| Severity | Meaning |")
    lines.append("|---|---|")
    lines.append("| Critical | Rarely or never benign. Alert directly and investigate. |")
    lines.append("| High | Strongly suspicious. Alert with tuning, or escalate when paired with anything else. |")
    lines.append("| Medium | Meaningful only in context. Use for scoring and correlation, not standalone alerts. |")
    lines.append("")
    lines.append("## Contents")
    lines.append("")
    for tactic, group in by_tactic.items():
        anchor = re.sub(r"[^a-z0-9]+", "-", tactic.lower()).strip("-")
        lines.append(f"- [{tactic}](#{anchor}) - {len(group)} behaviours")
    lines.append("")

    for tactic, group in by_tactic.items():
        lines.append(f"## {tactic}")
        lines.append("")
        for row in sorted(group, key=lambda r: SEV_ORDER[r["severity"]]):
            lines.append(f"### {row['id']} - {row['behaviour']}")
            lines.append("")
            lines.append(f"`{SEV_LABEL[row['severity']]}` | "
                         f"{row['technique_id']} {row['technique_name']} | "
                         f"{row['platform']}")
            lines.append("")
            lines.append(f"**What makes it malicious.** {row['malicious_because']}")
            lines.append("")
            lines.append(f"**What to look for.** {row['look_for']}")
            lines.append("")
            lines.append(f"**What normal looks like.** {row['normal_looks_like']}")
            lines.append("")
            lines.append(f"**Where to look.** {row['data_source']}")
            lines.append("")
            if row["detection_hint"]:
                lines.append(f"**Detection logic.** `{row['detection_hint']}`")
                lines.append("")
            if row["false_positives"]:
                lines.append(f"**False positives.** {row['false_positives']}")
                lines.append("")

    path_md = path
    with open(path_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines).rstrip() + "\n")
    return path_md


def esc(s):
    return html.escape(s, quote=True)


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def write_html(rows):
    path = os.path.join(OUT, "evil-database.html")
    by_tactic = {}
    for row in rows:
        by_tactic.setdefault(row["tactic"], []).append(row)
    sev_counts = Counter(r["severity"] for r in rows)

    cards = []
    for tactic, group in by_tactic.items():
        tid = slug(tactic)
        cards.append(f'<section class="tactic" id="{tid}">')
        cards.append(f'<h2>{esc(tactic)}<span class="count">{len(group)} behaviours</span></h2>')
        for row in sorted(group, key=lambda r: SEV_ORDER[r["severity"]]):
            blob = " ".join([row["behaviour"], row["malicious_because"], row["look_for"],
                             row["normal_looks_like"], row["data_source"], row["tactic"],
                             row["technique_id"], row["technique_name"], row["id"],
                             row["detection_hint"], row["false_positives"]]).lower()
            cards.append(f'<article class="row" data-sev="{row["severity"]}" data-blob="{esc(blob)}">')
            cards.append('<header>')
            cards.append(f'<h3>{esc(row["behaviour"])}</h3>')
            cards.append(f'<span class="sev sev-{row["severity"]}">{SEV_LABEL[row["severity"]]}</span>')
            cards.append(f'<span class="meta">{esc(row["id"])} &middot; {esc(row["technique_id"])} '
                         f'{esc(row["technique_name"])} &middot; {esc(row["platform"])}</span>')
            cards.append('</header>')
            cards.append('<dl>')
            cards.append(f'<dt>Why malicious</dt><dd>{esc(row["malicious_because"])}</dd>')
            cards.append(f'<dt>Look for</dt><dd>{esc(row["look_for"])}</dd>')
            cards.append(f'<dt>Normal looks like</dt><dd>{esc(row["normal_looks_like"])}</dd>')
            cards.append(f'<dt>Where to look</dt><dd>{esc(row["data_source"])}</dd>')
            if row["detection_hint"]:
                cards.append('<dt>Detection logic</dt>'
                             f'<dd class="wide"><code>{esc(row["detection_hint"])}</code></dd>')
            if row["false_positives"]:
                cards.append(f'<dt>False positives</dt><dd>{esc(row["false_positives"])}</dd>')
            cards.append('</dl>')
            cards.append('</article>')
        cards.append('</section>')

    nav = "".join(
        f'<a href="#{slug(t)}">{esc(t)} <b>{len(g)}</b></a>'
        for t, g in by_tactic.items()
    )

    doc = HTML_TEMPLATE
    for token, value in [
        ("__TOTAL__", str(len(rows))),
        ("__TACTICS__", str(len(by_tactic))),
        ("__CRITICAL__", str(sev_counts["critical"])),
        ("__HIGH__", str(sev_counts["high"])),
        ("__MEDIUM__", str(sev_counts["medium"])),
        ("__NAV__", nav),
        ("__CARDS__", "\n".join(cards)),
    ]:
        doc = doc.replace(token, value)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return path


HTML_TEMPLATE = r"""<title>The Evil Database</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans+Condensed:wght@500;600;700&family=Source+Serif+4:ital,opsz,wght@0,8..60,400;0,8..60,600;1,8..60,400&display=swap">
<style>
/* --- tokens: light is the base, both dark states redefine only these ------- */
:root {
  --ground:    #e9edf1;
  --surface:   #fbfcfd;
  --surface-2: #f1f4f7;
  --line:      #ccd6de;
  --line-soft: #dfe6ec;
  --ink:       #10171d;
  --ink-2:     #3d4b57;
  --ink-3:     #6b7b88;
  --accent:    #0d6b6d;
  --accent-2:  #0a5254;
  --crit:      #9d2721;   --crit-bg: #f7e3e1;
  --high:      #8a5406;   --high-bg: #f8ecd8;
  --med:       #3f5566;   --med-bg:  #e5ebf0;
  --shadow:    0 1px 2px rgba(16, 23, 29, .05);

  --sans: "IBM Plex Sans Condensed", "Helvetica Neue", Arial, sans-serif;
  --serif: "Source Serif 4", Georgia, "Times New Roman", serif;
  --mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --ground:    #0e1317;
    --surface:   #161d23;
    --surface-2: #1b242b;
    --line:      #2b373f;
    --line-soft: #222c33;
    --ink:       #e4ebf0;
    --ink-2:     #adbcc7;
    --ink-3:     #788b98;
    --accent:    #4bb8b6;
    --accent-2:  #6fd2cf;
    --crit:      #ea8b83;   --crit-bg: #35201e;
    --high:      #d9a556;   --high-bg: #322715;
    --med:       #97afc0;   --med-bg:  #1e272e;
    --shadow:    0 1px 2px rgba(0, 0, 0, .3);
  }
}
:root[data-theme="dark"] {
  --ground:    #0e1317;
  --surface:   #161d23;
  --surface-2: #1b242b;
  --line:      #2b373f;
  --line-soft: #222c33;
  --ink:       #e4ebf0;
  --ink-2:     #adbcc7;
  --ink-3:     #788b98;
  --accent:    #4bb8b6;
  --accent-2:  #6fd2cf;
  --crit:      #ea8b83;   --crit-bg: #35201e;
  --high:      #d9a556;   --high-bg: #322715;
  --med:       #97afc0;   --med-bg:  #1e272e;
  --shadow:    0 1px 2px rgba(0, 0, 0, .3);
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  * { transition: none !important; }
}
body {
  margin: 0;
  background: var(--ground);
  color: var(--ink);
  font-family: var(--serif);
  font-size: 16.5px;
  line-height: 1.62;
  -webkit-font-smoothing: antialiased;
}
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }

.wrap { max-width: 66rem; margin: 0 auto; padding: 3.5rem 1.25rem 6rem; }

/* --- masthead -------------------------------------------------------------- */
.top { border-bottom: 2px solid var(--ink); padding-bottom: 1.5rem; margin-bottom: 1.75rem; }
.eyebrow {
  font-family: var(--sans); font-size: .75rem; font-weight: 600;
  text-transform: uppercase; letter-spacing: .14em; color: var(--accent);
  margin: 0 0 .55rem;
}
h1 {
  font-family: var(--sans); font-weight: 700;
  font-size: clamp(2.1rem, 6vw, 3.4rem); line-height: 1.02;
  letter-spacing: -.015em; text-wrap: balance; margin: 0 0 .8rem;
}
.lede { color: var(--ink-2); max-width: 40rem; margin: 0; font-size: 1.0625rem; }

.stats {
  display: flex; flex-wrap: wrap; gap: 0;
  border: 1px solid var(--line); border-radius: 3px;
  background: var(--surface); box-shadow: var(--shadow);
  margin-bottom: 1.5rem; overflow: hidden;
}
.stats div {
  flex: 1 1 7rem; padding: .7rem .9rem;
  border-right: 1px solid var(--line-soft);
}
.stats div:last-child { border-right: 0; }
.stats b {
  display: block; font-family: var(--sans); font-weight: 700;
  font-size: 1.5rem; line-height: 1.1; font-variant-numeric: tabular-nums;
}
.stats span {
  font-family: var(--sans); font-size: .7rem; font-weight: 600;
  text-transform: uppercase; letter-spacing: .1em; color: var(--ink-3);
}
.stats .s-crit b { color: var(--crit); }
.stats .s-high b { color: var(--high); }
.stats .s-med  b { color: var(--med); }

/* --- controls -------------------------------------------------------------- */
.controls {
  position: sticky; top: 0; z-index: 10;
  background: var(--ground);
  padding: .85rem 0 .8rem;
  border-bottom: 1px solid var(--line);
  margin-bottom: 1.25rem;
}
#q {
  width: 100%; padding: .68rem .85rem;
  font-family: var(--mono); font-size: .875rem; color: var(--ink);
  background: var(--surface); border: 1px solid var(--line); border-radius: 3px;
}
#q::placeholder { color: var(--ink-3); }
.filters { display: flex; flex-wrap: wrap; gap: .4rem; align-items: center; margin-top: .65rem; }
.filters button {
  font-family: var(--sans); font-size: .75rem; font-weight: 600;
  text-transform: uppercase; letter-spacing: .07em;
  padding: .3rem .75rem; cursor: pointer;
  background: var(--surface); color: var(--ink-3);
  border: 1px solid var(--line); border-radius: 3px;
  transition: color .12s, border-color .12s, background .12s;
}
.filters button:hover { color: var(--ink); border-color: var(--ink-3); }
.filters button[aria-pressed="true"] {
  background: var(--ink); color: var(--ground); border-color: var(--ink);
}
.hits {
  font-family: var(--mono); font-size: .75rem; color: var(--ink-3);
  margin-left: auto; font-variant-numeric: tabular-nums;
}

/* --- tactic index ---------------------------------------------------------- */
nav.toc {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(11rem, 1fr));
  gap: 1px; background: var(--line-soft);
  border: 1px solid var(--line-soft); border-radius: 3px;
  margin-bottom: 2.75rem; overflow: hidden;
}
nav.toc a {
  display: flex; justify-content: space-between; align-items: baseline; gap: .5rem;
  font-family: var(--sans); font-size: .8125rem; font-weight: 600;
  text-decoration: none; color: var(--ink-2);
  background: var(--surface); padding: .55rem .75rem;
  transition: background .12s, color .12s;
}
nav.toc a b {
  font-family: var(--mono); font-weight: 400; font-size: .75rem;
  color: var(--ink-3); font-variant-numeric: tabular-nums;
}
nav.toc a:hover { background: var(--surface-2); color: var(--accent); }

/* --- sections -------------------------------------------------------------- */
.tactic { margin-bottom: 3.25rem; scroll-margin-top: 7.5rem; }
.tactic h2 {
  display: flex; align-items: baseline; gap: .75rem;
  font-family: var(--sans); font-weight: 700; font-size: 1.35rem;
  letter-spacing: -.01em; margin: 0 0 1rem;
  padding-bottom: .5rem; border-bottom: 1px solid var(--ink-3);
}
.tactic h2 .count {
  margin-left: auto; font-family: var(--mono); font-weight: 400;
  font-size: .8125rem; color: var(--ink-3); font-variant-numeric: tabular-nums;
}

/* --- entries: severity is encoded in the rail, not just the chip ----------- */
.row {
  background: var(--surface);
  border: 1px solid var(--line-soft);
  border-left: 3px solid var(--med);
  border-radius: 3px;
  padding: 1rem 1.15rem 1.05rem;
  margin-bottom: .6rem;
  box-shadow: var(--shadow);
}
.row[data-sev="critical"] { border-left-color: var(--crit); }
.row[data-sev="high"]     { border-left-color: var(--high); }
.row[data-sev="medium"]   { border-left-color: var(--med); }

.row header {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: .4rem .7rem;
  margin-bottom: .8rem;
}
.row h3 {
  font-family: var(--sans); font-weight: 600; font-size: 1.125rem;
  line-height: 1.3; letter-spacing: -.005em; text-wrap: balance;
  margin: 0; flex: 1 1 18rem;
}
.sev {
  font-family: var(--sans); font-size: .6875rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: .1em;
  padding: .16rem .45rem; border-radius: 2px; white-space: nowrap;
}
.sev-critical { color: var(--crit); background: var(--crit-bg); }
.sev-high     { color: var(--high); background: var(--high-bg); }
.sev-medium   { color: var(--med);  background: var(--med-bg); }
.meta {
  font-family: var(--mono); font-size: .7rem; color: var(--ink-3);
  flex: 0 0 auto; width: 100%;
}

dl { margin: 0; display: grid; grid-template-columns: 9.5rem minmax(0, 1fr); gap: .4rem 1.5rem; }
dt {
  font-family: var(--sans); font-size: .7rem; font-weight: 600;
  text-transform: uppercase; letter-spacing: .07em;
  color: var(--ink-3); padding-top: .28rem;
}
dd { margin: 0; color: var(--ink-2); max-width: 62ch; }
dd.wide { max-width: none; }
dd code {
  font-family: var(--mono); font-size: .78rem; line-height: 1.55;
  background: var(--surface-2); color: var(--ink);
  border: 1px solid var(--line-soft); border-radius: 3px;
  padding: .3rem .5rem; display: block;
  overflow-x: auto; white-space: pre-wrap; word-break: break-word;
}
@media (max-width: 48rem) {
  dl { grid-template-columns: 1fr; gap: .1rem; }
  dt { padding-top: .65rem; }
  .stats div { flex: 1 1 45%; }
}

.empty {
  display: none; font-family: var(--sans); color: var(--ink-3);
  padding: 3rem 0; text-align: center;
}
footer {
  margin-top: 4rem; padding-top: 1.5rem; border-top: 1px solid var(--line);
  font-size: .9375rem; color: var(--ink-3); max-width: 46rem;
}
footer b { font-family: var(--sans); color: var(--ink-2); }
</style>

<div class="wrap">
<header class="top">
  <p class="eyebrow">Windows &middot; detection engineering reference</p>
  <h1>The Evil Database</h1>
  <p class="lede">Known-malicious behaviours, each with the reason it is malicious, the telemetry
  that carries it, and what normal looks like &mdash; so a rule can be tuned against reality
  rather than muted the first time it fires.</p>
</header>

<div class="stats">
  <div><b>__TOTAL__</b><span>Behaviours</span></div>
  <div><b>__TACTICS__</b><span>ATT&amp;CK tactics</span></div>
  <div class="s-crit"><b>__CRITICAL__</b><span>Critical</span></div>
  <div class="s-high"><b>__HIGH__</b><span>High</span></div>
  <div class="s-med"><b>__MEDIUM__</b><span>Medium</span></div>
</div>

<div class="controls">
  <input id="q" type="search" autocomplete="off" aria-label="Search the database"
         placeholder="Search behaviours, techniques, event IDs, command lines...">
  <div class="filters" role="group" aria-label="Filter by severity">
    <button data-sev="all" aria-pressed="true">All</button>
    <button data-sev="critical" aria-pressed="false">Critical</button>
    <button data-sev="high" aria-pressed="false">High</button>
    <button data-sev="medium" aria-pressed="false">Medium</button>
    <span class="hits" id="hits">__TOTAL__ shown</span>
  </div>
</div>

<nav class="toc">__NAV__</nav>

__CARDS__

<p class="empty" id="empty">Nothing matches that search.</p>

<footer>
  <b>Reading the severities.</b> Severity is the weight to give a behaviour on its own, before
  any context is added. <b>Critical</b> is rarely or never benign &mdash; alert directly.
  <b>High</b> is strongly suspicious and worth an alert once tuned, or an escalation when it
  appears alongside anything else. <b>Medium</b> is a scoring and correlation input rather than
  a standalone alert. Where a behaviour has a common benign twin, the false-positive note names it.
</footer>
</div>

<script>
(function () {
  var q = document.getElementById('q');
  var hits = document.getElementById('hits');
  var empty = document.getElementById('empty');
  var rows = Array.prototype.slice.call(document.querySelectorAll('.row'));
  var sections = Array.prototype.slice.call(document.querySelectorAll('.tactic'));
  var buttons = Array.prototype.slice.call(document.querySelectorAll('.filters button'));
  var sev = 'all';

  function apply() {
    var term = q.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (row) {
      var ok = (sev === 'all' || row.dataset.sev === sev) &&
               (!term || row.dataset.blob.indexOf(term) !== -1);
      row.hidden = !ok;
      if (ok) shown++;
    });
    sections.forEach(function (s) {
      s.hidden = !s.querySelector('.row:not([hidden])');
    });
    hits.textContent = shown + ' shown';
    empty.style.display = shown ? 'none' : 'block';
  }

  q.addEventListener('input', apply);
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      sev = btn.dataset.sev;
      buttons.forEach(function (b) { b.setAttribute('aria-pressed', String(b === btn)); });
      apply();
    });
  });
})();
</script>
"""


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = data.load()
    paths = [write_csv(rows), write_markdown(rows), write_html(rows)]
    counts = Counter(r["tactic"] for r in rows)
    print(f"{len(rows)} behaviours")
    for tactic, n in counts.items():
        print(f"  {n:>3}  {tactic}")
    for p in paths:
        print("wrote", os.path.relpath(p, HERE))


if __name__ == "__main__":
    main()
