"""Loads every tactic module and returns one ordered list of behaviour rows."""

import importlib

from ._schema import FIELDS  # noqa: F401  (re-exported for build.py)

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


def load():
    rows, seen = [], set()
    for name in MODULES:
        mod = importlib.import_module(f"{__name__}.{name}")
        for row in mod.BEHAVIOURS:
            if row["id"] in seen:
                raise ValueError(f"duplicate id {row['id']}")
            seen.add(row["id"])
            row["tactic"] = mod.TACTIC
            rows.append(row)
    return rows


def tactics():
    out = []
    for name in MODULES:
        out.append(importlib.import_module(f"{__name__}.{name}").TACTIC)
    return out
