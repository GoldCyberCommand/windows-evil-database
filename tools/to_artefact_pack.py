#!/usr/bin/env python3
"""Export the forensic-artefact layers (memory, registry, filesystem, network)
as a compact JSON pack for Cyber Hunt Lab's collection checklist."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import data

KEEP = ["id", "behaviour", "severity", "tactic", "technique_id", "data_source",
        "normal_looks_like", "acquire_with"]

def main(out):
    rows = [r for r in data.load() if data.artifact_of(r)]
    pack = {"name": "evil-artefacts", "source": "GoldCyberCommand/windows-evil-database",
            "entries": [{k: r[k] for k in KEEP} | {"layer": data.artifact_of(r)} for r in rows]}
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(pack, fh, indent=1, ensure_ascii=False)
    print(f"wrote {out}: {len(rows)} artefact entries")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "output/evil-artefacts.json")
