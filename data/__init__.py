"""Loads every tactic module and returns one ordered list of behaviour rows."""

import importlib

from ._schema import FIELDS, artifact_of  # noqa: F401  (re-exported for build.py)

# kill-chain order - the order rows appear in every output
MODULES = [
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
]

# forensic-artefact layers: what evil looks like on disk, in memory and on the
# wire rather than in event logs. Each row names its own tactic.
ARTIFACT_MODULES = [
    "memory_forensics",
    "registry_forensics",
    "filesystem_forensics",
    "network_forensics",
]


def load():
    rows, seen = [], set()
    for name in MODULES + ARTIFACT_MODULES:
        try:
            mod = importlib.import_module(f"{__name__}.{name}")
        except ModuleNotFoundError:
            if name in ARTIFACT_MODULES:
                continue
            raise
        for row in mod.BEHAVIOURS:
            if row["id"] in seen:
                raise ValueError(f"duplicate id {row['id']}")
            seen.add(row["id"])
            row["tactic"] = row["tactic"] or mod.TACTIC
            if not row["tactic"]:
                raise ValueError(f"{row['id']}: no tactic")
            rows.append(row)
    return rows


def tactics():
    out = []
    for name in MODULES:
        out.append(importlib.import_module(f"{__name__}.{name}").TACTIC)
    return out
