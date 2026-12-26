# Contributing

Corrections and new behaviours are welcome. The bar is deliberately practical:
an entry earns its place if an analyst who has never seen the behaviour before
could triage it from the row alone.

## Adding a behaviour

Behaviours live in `data/`, one module per ATT&CK tactic. Never edit anything in
`output/` — those files are generated.

1. Pick the tactic module the behaviour primarily belongs to.
2. Append a `b(...)` entry. IDs are sequential within the tactic and never reused.
3. Run `python3 build.py` and commit the regenerated `output/` files with your change.

```python
b("EVD-EXE-027", "Short name for the behaviour", "high", "T1059.001", "Technique Name",
  "Why this is malicious rather than merely unusual.",
  "The concrete observables: process names, event IDs, registry paths, command-line flags.",
  "What the benign version of this looks like, so the rule can be tuned.",
  "Where the telemetry lives, for example: Sysmon 1, Security 4688, proxy logs",
  "detection logic, a regex where the behaviour is expressible as a string match",
  "The known benign twin and how to separate it from the real thing."),
```

## What makes a good entry

- **Behaviour, not indicator.** File hashes and IP addresses age out in days. "Office spawns a script host" does not.
- **Say what normal looks like.** An entry without a baseline produces a rule that gets muted the first week. This field is the point of the project.
- **Name the false positive.** If you cannot name the benign twin, the entry is not finished.
- **Plain English.** Write it the way you would explain it to an analyst on shift, not the way a vendor datasheet would.
- **One behaviour per row.** If it needs "and also", it is two entries.

## Severity

Severity is the weight the behaviour carries **on its own, before context**.

| Severity | Test |
|---|---|
| `critical` | Rarely or never benign. You would wake someone up for it. |
| `high` | Strongly suspicious. Worth an alert once tuned, or an escalation when paired with anything else. |
| `medium` | Only meaningful in context. A scoring and correlation input. |

If you are unsure between two levels, choose the lower one. An over-rated entry
costs a team more than an under-rated one.

## Detection logic

The `detection_hint` field accepts either a regex or shorthand correlation logic.
Regexes are converted automatically into command-line rules by
`tools/to_logtriage_pack.py`, once `data/rule_examples.py` holds at least one
line the rule must catch and one normal line it must leave alone. The build stops
if a rule misses a known-bad line, fires on a normal one, or has no examples.
Write the pattern itself, never a description such as "cmdline matches (...)" or
"registry set ...": that compiles, but it can never match a log. Correlation logic is skipped by design, because
emitting it as a string match would produce a rule that never fires.

Write a regex when the behaviour is a command-line string match. Write shorthand
when it is lineage, a threshold or a correlation, and be explicit about the
window ("over 10 min", "within 5 minutes").

## Sources

Entries are written from public knowledge: MITRE ATT&CK and CAR, LOLBAS, Sigma,
Elastic detection-rules, vendor research and published incident reports. Do not
submit anything drawn from a client engagement, an NDA-covered assessment, or
non-public telemetry.

## Scope

This is a defensive reference. It describes what to watch for and how to tell it
apart from normal activity. Pull requests adding working offensive tooling,
payloads or evasion code will be closed.
