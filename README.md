# evil-database

A behaviour-first reference of known-malicious activity on Windows, built for
detection engineering and analyst triage.

Every entry answers four questions in plain English:

1. **What is the behaviour?**
2. **What makes it malicious?**
3. **What do I look for, and in which log source?**
4. **What does normal look like?** — so the rule gets tuned rather than muted.

Each entry is mapped to a MITRE ATT&CK tactic and technique, carries a severity,
and names its common benign twin.

**224 behaviours across 12 ATT&CK tactics** — 67 critical, 116 high, 41 medium.

## Outputs

| File | What it is |
|---|---|
| `output/evil-database.csv` | The database. One behaviour per row, 13 columns, fully quoted. |
| `output/evil-database.html` | Searchable single-page reference for sharing with the team. |
| `output/evil-database.md` | The same reference in Markdown, for wikis and repos. |
| `output/logtriage-cmdline-rules.json` | Regex rules extracted for `log-baseline-triage`. |

All four are generated. Do not hand-edit them.

## CSV columns

| Column | Meaning |
|---|---|
| `id` | Stable identifier, `EVD-<TACTIC>-<NNN>`. Safe to reference from rules and tickets. |
| `behaviour` | The behaviour in one line. |
| `platform` | `Windows` today; the column exists so Linux/macOS/cloud can be added later. |
| `severity` | `critical`, `high` or `medium` — see below. |
| `tactic` | MITRE ATT&CK tactic. |
| `technique_id` | Technique or sub-technique ID, e.g. `T1003.001`. |
| `technique_name` | Technique name. |
| `malicious_because` | Why this is malicious rather than merely unusual. |
| `look_for` | The concrete observables — process names, event IDs, registry paths, flags. |
| `normal_looks_like` | The benign baseline, so the rule can be tuned. |
| `data_source` | Where the telemetry lives (Sysmon event IDs, Security event IDs, proxy, EDR). |
| `detection_hint` | Detection logic. Some are regexes; some are correlation or threshold logic in shorthand. |
| `false_positives` | The known benign twin and how to separate it. |

### Severity

Severity is the weight to give the behaviour **on its own, before context**:

- **critical** — rarely or never benign. Alert directly and investigate.
- **high** — strongly suspicious. Alert once tuned, or escalate when paired with anything else.
- **medium** — meaningful in context. Use for scoring and correlation, not standalone alerts.

## Building

```
python3 build.py
```

Standard library only, no dependencies. The source of truth is `data/` — one
module per ATT&CK tactic, each exporting a `BEHAVIOURS` list built with the `b()`
helper in `data/_schema.py`. `build.py` loads them in kill-chain order, checks
for duplicate IDs, and writes all three reference outputs.

To add a behaviour: append a `b(...)` entry to the right tactic module and
rebuild. To add a tactic: add the module and list it in `data/__init__.py`.

## Feeding log-baseline-triage

```
python3 tools/to_logtriage_pack.py
python3 tools/to_logtriage_pack.py --merge ../log-baseline-triage/packs/known-bad.json
```

`log-baseline-triage` reads exactly two pack files (`packs/known-bad.json` and
`packs/windows-expected.json`), so the converter produces rules in that pack's
`cmdline_rules` shape and can merge them in directly, skipping IDs that are
already present and bumping the pack version.

Only rows whose `detection_hint` is a genuine, compilable regex are converted —
**80 of 224**. The other 144 describe correlation, lineage or threshold logic
(“this parent with that child”, “more than N distinct destinations in 10
minutes”) that the command-line matcher cannot express, and emitting them would
silently do nothing. Run with `--list-skipped` to see them.

Severity maps conservatively: `critical` → `red`, `high` and `medium` → `amber`.

**Extension point.** Many of the skipped rows are parent/child lineage rules, and
`windows-expected.json` already supports a `genealogy_rules` array with
`parent_regex` / `child_regex`. Converting those is the obvious next step.

## Sources

Written from public detection-engineering knowledge: MITRE ATT&CK and CAR,
LOLBAS, SANS *Hunt Evil*, Applied Incident Response, Microsoft Learn, Sigma,
Elastic detection-rules, Red Canary's Threat Detection Report, Splunk Security
Research and The DFIR Report. The prose is original; the behaviours are not
secret, and are not drawn from any client engagement.

## Scope

Defensive. This is a detection and triage reference — it describes what to watch
for and how to tell it apart from normal activity. It is not tooling, and it
contains no working offensive code.
