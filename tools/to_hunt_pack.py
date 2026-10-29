#!/usr/bin/env python3
"""Export every behaviour as a hunt card for Cyber Hunt Lab's Hunts tab."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import data

KEEP = ["id", "behaviour", "severity", "tactic", "technique_id", "technique_name",
        "look_for", "normal_looks_like", "data_source", "detection_hint", "false_positives"]

def main(out):
    rows = data.load()
    pack = {"name": "evil-hunts", "source": "GoldCyberCommand/windows-evil-database",
            "entries": [{k: r[k] for k in KEEP} | {"layer": data.artifact_of(r) or "Event log"} for r in rows]}
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(pack, fh, indent=1, ensure_ascii=False)
    print(f"wrote {out}: {len(rows)} hunt cards")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "output/evil-hunts.json")
