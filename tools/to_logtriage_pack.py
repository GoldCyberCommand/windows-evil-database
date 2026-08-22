#!/usr/bin/env python3
"""Convert the evil database into machine-readable command-line rules.

    python3 tools/to_logtriage_pack.py                       # write output/logtriage-cmdline-rules.json
    python3 tools/to_logtriage_pack.py --merge path/to/known-bad.json

Emits each rule with an id, name, category, severity, ATT&CK technique, regex
and rationale. `--merge` appends them into any pack file holding a
`cmdline_rules` array, skipping ids that are already present.

Only rows whose `detection_hint` is a real, compilable regex are converted.
Rows whose hint is correlation or threshold logic ("A THEN B", "more than N
distinct destinations in 10 minutes") are skipped and listed, because a
command-line matcher cannot express them and the rule would never fire.

Severity maps conservatively: critical -> red, everything else -> amber.
Standard library only.
"""

import argparse
import csv
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CSV_PATH = os.path.join(ROOT, "output", "evil-database.csv")
OUT_PATH = os.path.join(ROOT, "output", "logtriage-cmdline-rules.json")

# markers that mean the hint describes correlation or thresholds, not a string match
PROSE = re.compile(
    r"\bAND\b|\bOR\b|\bTHEN\b|\bnot in\b|\bcount\(|\bdistinct\b|\bbaseline\b"
    r"|\bstddev\b|\bsum\(|\bthreshold\b|\bwithin\b|\bover\b|\bby \(|\bage <|>\s*\d",
)

SEV_MAP = {"critical": "red", "high": "amber", "medium": "amber"}


def category(tactic):
    return re.sub(r"[^a-z0-9]+", "-", tactic.lower()).strip("-")


def is_regex(hint):
    """A hint qualifies if it compiles and reads as a pattern, not as logic."""
    if not hint or PROSE.search(hint):
        return False
    if not re.search(r"[\\|()\[\]*+?{}]", hint):   # no metacharacters -> plain prose
        return False
    try:
        re.compile(hint, re.IGNORECASE)
    except re.error:
        return False
    return True


def convert(rows):
    rules, skipped = [], []
    for row in rows:
        hint = row["detection_hint"].strip()
        if not is_regex(hint):
            skipped.append((row["id"], row["behaviour"]))
            continue
        rules.append({
            "id": row["id"].lower(),
            "name": row["behaviour"],
            "category": category(row["tactic"]),
            "severity": SEV_MAP[row["severity"]],
            "mitre": row["technique_id"],
            "regex": hint,
            "why": row["malicious_because"],
            "sources": ["evil-database:" + row["id"]],
        })
    return rules, skipped


def merge_into(pack_path, rules):
    with open(pack_path, encoding="utf-8") as fh:
        pack = json.load(fh)
    existing = {r.get("id") for r in pack.get("cmdline_rules", [])}
    added = [r for r in rules if r["id"] not in existing]
    pack.setdefault("cmdline_rules", []).extend(added)
    pack["version"] = pack.get("version", 1) + 1
    with open(pack_path, "w", encoding="utf-8") as fh:
        json.dump(pack, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return len(added)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--merge", metavar="KNOWN_BAD_JSON",
                    help="append the rules into an existing known-bad.json pack")
    ap.add_argument("--list-skipped", action="store_true",
                    help="print every row that could not be converted")
    args = ap.parse_args()

    if not os.path.exists(CSV_PATH):
        sys.exit(f"missing {CSV_PATH} - run build.py first")
    with open(CSV_PATH, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    rules, skipped = convert(rows)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump({
            "name": "evil-database-cmdline",
            "version": 1,
            "description": "Command-line rules derived from the evil database "
                           "(behaviour reference for Windows detection engineering).",
            "cmdline_rules": rules,
        }, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print(f"{len(rules)} regex rules written to {os.path.relpath(OUT_PATH, ROOT)}")
    print(f"{len(skipped)} rows skipped (correlation or threshold logic, not a string match)")
    if args.list_skipped:
        for rid, name in skipped:
            print(f"  {rid}  {name}")
    if args.merge:
        n = merge_into(args.merge, rules)
        print(f"merged {n} new rules into {args.merge}")


if __name__ == "__main__":
    main()
