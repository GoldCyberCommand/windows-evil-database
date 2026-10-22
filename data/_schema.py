"""Row constructor for the evil database.

One behaviour = one row. Fields are deliberately flat so the whole thing
collapses to a CSV without nesting, and every prose field is written to be
read by a human analyst, not just matched by a regex.
"""

FIELDS = [
    "id",
    "behaviour",
    "platform",
    "severity",
    "tactic",
    "technique_id",
    "technique_name",
    "malicious_because",
    "look_for",
    "normal_looks_like",
    "data_source",
    "detection_hint",
    "false_positives",
    "acquire_with",
]

SEVERITIES = {"critical", "high", "medium"}

ARTIFACT_PREFIXES = ("Memory", "Registry", "Filesystem", "Network")


def b(row_id, behaviour, sev, tech, tname, malicious, look, normal,
      src, hint="", fp="", platform="Windows", acquire="", tactic=None):
    if sev not in SEVERITIES:
        raise ValueError(f"{row_id}: bad severity {sev!r}")
    return {
        "id": row_id,
        "behaviour": behaviour,
        "platform": platform,
        "severity": sev,
        "tactic": tactic or "",
        "technique_id": tech,
        "technique_name": tname,
        "malicious_because": malicious,
        "look_for": look,
        "normal_looks_like": normal,
        "data_source": src,
        "detection_hint": hint,
        "false_positives": fp,
        "acquire_with": acquire,
    }


def artifact_of(row):
    src = row.get("data_source", "")
    for prefix in ARTIFACT_PREFIXES:
        if src.startswith(prefix + ":"):
            return prefix
    return ""
