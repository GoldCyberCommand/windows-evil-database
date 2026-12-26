# Windows Evil Database

![The Evil Database](assets/social-preview.png)

[![build](https://github.com/GoldCyberCommand/windows-evil-database/actions/workflows/build.yml/badge.svg)](https://github.com/GoldCyberCommand/windows-evil-database/actions/workflows/build.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![behaviours](https://img.shields.io/badge/behaviours-314-8a2b2b)](output/evil-database.csv)
[![ATT&CK](https://img.shields.io/badge/ATT%26CK-12%20tactics-0d6b6d)](https://attack.mitre.org/)

**314 known-malicious behaviours on Windows (224 as seen in event logs, plus 90 as seen in memory, the registry and the file system), each with the thing most detection
libraries leave out: what normal looks like.**

Indicator feeds age out in days. Rule repositories tell you what to alert on but
not how to tell it apart from the software your estate actually runs. So rules
fire, analysts drown, and six months later the rule is muted and nobody
remembers why.

Every entry here answers four questions:

1. What is the behaviour?
2. What makes it malicious rather than merely unusual?
3. What do I look for, and in which log source?
4. **What does normal look like?**

That fourth question is the point of the project.

## Get it

| File | What it is |
|---|---|
| [`output/evil-database.csv`](output/evil-database.csv) | The database. One behaviour per row, 14 columns, fully quoted. |
| [`output/evil-database.md`](output/evil-database.md) | The same content as a readable reference for wikis and runbooks. |
| [`output/evil-database.html`](output/evil-database.html) | Single-page searchable version. Download and open it, no server needed. |
| [`output/logtriage-cmdline-rules.json`](output/logtriage-cmdline-rules.json) | The regex-expressible subset as machine-readable rules. |
| [`sentinel/`](sentinel/) | 52 Microsoft Sentinel KQL queries, deployable against Defender XDR or Sysmon. |

```bash
git clone https://github.com/GoldCyberCommand/windows-evil-database.git
```

No dependencies. Everything is generated with the Python standard library.

## An entry

> **LSASS process memory accessed by a non-security tool** — `critical` — T1003.001
>
> **Why malicious.** LSASS holds the credential material for every logged-on session. Any read handle to it from something that is not the OS or an approved agent is credential theft in progress.
>
> **Look for.** Sysmon 10 with TargetImage `lsass.exe` and GrantedAccess values such as `0x1010`, `0x1410`, `0x1438`, `0x143a` or `0x1fffff`, from a source that is not the EDR agent, WerFault or a Windows component.
>
> **Normal looks like.** Only the OS, Windows Error Reporting during a crash, and your endpoint agent open handles to LSASS.
>
> **False positives.** EDR, backup and some monitoring agents. Allow-list by full path and signer, never by filename alone.

## Coverage

| Tactic | Entries | | Tactic | Entries |
|---|---:|---|---|---:|
| Initial Access | 14 | | Discovery | 16 |
| Execution | 26 | | Lateral Movement | 18 |
| Persistence | 30 | | Collection | 10 |
| Privilege Escalation | 16 | | Command and Control | 14 |
| Defense Evasion | 32 | | Exfiltration | 10 |
| Credential Access | 24 | | Impact | 14 |

67 critical, 116 high, 41 medium.

## Columns

| Column | Meaning |
|---|---|
| `id` | Stable identifier, `EVD-<TACTIC>-<NNN>`. Safe to reference from rules and tickets. |
| `behaviour` | The behaviour in one line. |
| `platform` | `Windows` today. The column exists so other platforms can be added without a schema change. |
| `severity` | `critical`, `high` or `medium`. |
| `tactic` | MITRE ATT&CK tactic. |
| `technique_id` | Technique or sub-technique ID, for example `T1003.001`. |
| `technique_name` | Technique name. |
| `malicious_because` | Why this is malicious rather than merely unusual. |
| `look_for` | The concrete observables. Process names, event IDs, registry paths, flags. |
| `normal_looks_like` | The benign baseline, so the rule can be tuned. |
| `data_source` | Where the telemetry lives. Sysmon and Security event IDs, proxy, EDR. |
| `detection_hint` | Detection logic. A regex where the behaviour is a string match, shorthand where it is correlation. |
| `false_positives` | The known benign twin and how to separate it. |

### Severity

Severity is the weight to give a behaviour **on its own, before context**.

- **critical** — rarely or never benign. Alert directly and investigate.
- **high** — strongly suspicious. Alert once tuned, or escalate when paired with anything else.
- **medium** — meaningful in context. A scoring and correlation input, not a standalone alert.

## Using it

**As a triage aid.** Pivot the CSV on `tactic` or `severity` and keep it next to
the console. When something odd appears, the `normal_looks_like` and
`false_positives` columns settle most questions without a second analyst.

**As a detection backlog.** Filter to `critical` and check your coverage against
the 67 entries. Anything unmatched is a gap with the reasoning already written.

**As rule content.** `detection_hint` gives you the logic. Convert to Sigma,
SPL, KQL or EQL from there.

**As a coverage map.** `technique_id` joins straight to ATT&CK Navigator layers
and to whatever your SIEM already claims to cover.

## Building

```bash
python3 build.py
```

The source of truth is `data/`, one module per ATT&CK tactic, each exporting a
`BEHAVIOURS` list built with the `b()` helper in `data/_schema.py`. `build.py`
loads them in kill-chain order, rejects duplicate IDs, and writes every output.
Never edit `output/` by hand.

The repository social card is generated too:

```bash
python3 tools/make_social_card.py
```

## Machine-readable rules

```bash
python3 tools/to_logtriage_pack.py
python3 tools/to_logtriage_pack.py --merge path/to/known-bad.json   # add new ids only
python3 tools/to_logtriage_pack.py --sync path/to/known-bad.json    # also update and retire evd-* rules
```

Emits the regex-expressible entries as JSON rules carrying id, name, category,
severity, ATT&CK technique, regex and rationale. `--merge` appends them into any
pack file with a `cmdline_rules` array, skipping IDs that are already present.

**Only 80 of the 224 entries convert.** The other 144 describe lineage,
correlation or threshold logic — "this parent with that child", "more than 25
distinct destinations in five minutes" — that a command-line matcher cannot
express. They are skipped deliberately rather than emitted as rules that would
never fire. `--list-skipped` shows them.

Severity maps conservatively: `critical` to `red`, `high` and `medium` to `amber`.

## Microsoft Sentinel

[`sentinel/`](sentinel/) ships 52 KQL queries covering 31 of the 67 critical
behaviours, with four normalisation functions that merge Defender XDR,
`SecurityEvent` and Sysmon into one schema. A query written once runs whether
the tenant has Defender for Endpoint, plain Sysmon, or both, and a `Source`
column tells you which table actually matched.

```
sentinel/functions/   deploy these first, as saved functions
sentinel/queries/     one file per behaviour, with its own tuning notes
sentinel/INDEX.md     coverage by tactic, and the critical entries still uncovered
```

See [sentinel/README.md](sentinel/README.md) for deployment and the three
queries that need tuning before they will work in your tenant.

## Contributing

Corrections and additions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
The bar is that an analyst who has never seen the behaviour could triage it from
the row alone. If you cannot name the benign twin, the entry is not finished.

## Sources

Written from public detection-engineering knowledge: MITRE ATT&CK and CAR,
LOLBAS, SANS *Hunt Evil*, Applied Incident Response, Microsoft Learn, Sigma,
Elastic detection-rules, Red Canary's Threat Detection Report, Splunk Security
Research and The DFIR Report. The prose is original. Nothing here comes from a
client engagement or non-public telemetry.

## Scope

Defensive. This describes what to watch for and how to tell it apart from normal
activity. It contains no working offensive code, and pull requests adding any
will be closed.

No warranty. Detection logic is a starting point for your environment, not a
drop-in rule set. Test before you deploy, and tune against your own baseline.

## Licence

MIT. See [LICENSE](LICENSE). Attribution is appreciated but not required.

---

Maintained by [Gold Cyber Command](https://github.com/GoldCyberCommand), a UK
security operations and detection engineering practice.
