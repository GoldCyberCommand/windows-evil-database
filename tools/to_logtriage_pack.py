#!/usr/bin/env python3
"""Convert the evil database into machine-readable command-line rules.

    python3 tools/to_logtriage_pack.py                       # write output/logtriage-cmdline-rules.json
    python3 tools/to_logtriage_pack.py --merge path/to/known-bad.json   # add new ids only
    python3 tools/to_logtriage_pack.py --sync path/to/known-bad.json    # also update and retire evd-* rules

Emits each rule with an id, name, category, severity, ATT&CK technique, regex
and rationale. `--merge` appends them into any pack file holding a
`cmdline_rules` array, skipping ids that are already present.

A rule is emitted only when `data/rule_examples.py` proves it: it must catch
every known-bad line listed there and none of the normal ones. A hint that looks
like a regex but has no examples stops the build. Rows whose hint is correlation
or threshold logic ("A THEN B", "more than N distinct destinations in 10
minutes") are skipped and listed, because a command-line matcher cannot express
them and the rule would never fire.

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
sys.path.insert(0, ROOT)
from data.rule_examples import EXAMPLES, NOT_A_STRING_MATCH  # noqa: E402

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


def faults(row_id, hint):
    """Why this hint must not ship as a rule. Empty means proven."""
    try:
        rx = re.compile(hint, re.IGNORECASE)
    except re.error as err:
        return [f"{row_id}: does not compile: {err}"]
    bad, normal = EXAMPLES[row_id]
    if not bad or not normal:
        return [f"{row_id}: needs at least one known-bad and one normal example"]
    return ([f"{row_id}: misses known-bad line: {x}" for x in bad if not rx.search(x)]
            + [f"{row_id}: fires on normal line: {x}" for x in normal if rx.search(x)])


def convert(rows):
    rules, skipped, problems = [], [], []
    ids = {row["id"] for row in rows}
    problems += [f"{i}: in rule_examples.py but not in the database" for i in [*EXAMPLES, *NOT_A_STRING_MATCH] if i not in ids]
    for row in rows:
        hint = row["detection_hint"].strip()
        if row["id"] not in EXAMPLES:
            if is_regex(hint) and row["id"] not in NOT_A_STRING_MATCH:
                problems.append(f"{row['id']}: looks like a regex but has no examples in data/rule_examples.py")
            skipped.append((row["id"], row["behaviour"]))
            continue
        problems += faults(row["id"], hint)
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
    if problems:
        sys.exit("rules not proven:\n  " + "\n  ".join(problems))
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


def sync_into(pack_path, rules):
    """Make the pack's evd-* rules match this database. Every other rule is left alone."""
    with open(pack_path, encoding="utf-8") as fh:
        text = fh.read()
    pack = json.loads(text)
    indent = len(re.match(r"\{\s*\n( *)", text).group(1))        # keep the pack's own layout, so the diff shows only rules
    new, old = {r["id"]: r for r in rules}, pack.get("cmdline_rules", [])
    have = {r.get("id") for r in old}
    changed = [r["id"] for r in old if r.get("id") in new and r != new[r["id"]]]
    retired = [r["id"] for r in old if r.get("id", "").startswith("evd-") and r["id"] not in new]
    added = [i for i in new if i not in have]
    if changed or retired or added:
        pack["cmdline_rules"] = [new.get(r.get("id"), r) for r in old if r.get("id") not in retired] + [new[i] for i in added]
        pack["version"] = pack.get("version", 1) + 1
        with open(pack_path, "w", encoding="utf-8") as fh:
            json.dump(pack, fh, indent=indent, ensure_ascii=False)
            fh.write("\n")
    return changed, retired, added


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--merge", metavar="KNOWN_BAD_JSON",
                    help="append the rules into an existing known-bad.json pack")
    ap.add_argument("--sync", metavar="KNOWN_BAD_JSON",
                    help="update, add and retire evd-* rules in an existing pack")
    ap.add_argument("--examples", metavar="OUT_JSON",
                    help="write the known-bad and normal lines, for the receiving project's tests")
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
            "version": 2,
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
    if args.examples:
        with open(args.examples, "w", encoding="utf-8") as fh:
            json.dump({r["id"]: dict(zip(("bad", "normal"), EXAMPLES[r["id"].upper()])) for r in rules}, fh, indent=1)
            fh.write("\n")
    if args.sync:
        changed, retired, added = sync_into(args.sync, rules)
        print(f"synced {args.sync}: {len(changed)} updated, {len(added)} added, {len(retired)} retired {retired}")


if __name__ == "__main__":
    main()
