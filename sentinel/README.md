# Microsoft Sentinel query pack

52 KQL queries covering behaviours from the Windows Evil Database. Every query is
standalone, carries its own tuning notes, and runs whether the estate has
Defender for Endpoint, plain Sysmon, or both.

See [INDEX.md](INDEX.md) for the full list and coverage by tactic.

## The idea

Most published KQL assumes one telemetry source. A query written against
`DeviceProcessEvents` returns nothing in a tenant without Defender for Endpoint,
and a query written against `SecurityEvent` ignores the richer Defender data
where it exists.

This pack solves that once. Four normalisation functions merge every common
Windows source into a single schema, and the behaviour queries are written
against those. Deploy the functions, and every query works.

| Function | Merges | Output |
|---|---|---|
| `EvilDbProcessEvents` | DeviceProcessEvents, SecurityEvent 4688, Sysmon 1 | Process creation |
| `EvilDbRegistryEvents` | DeviceRegistryEvents, Sysmon 12/13 | Registry modification |
| `EvilDbNetworkEvents` | DeviceNetworkEvents, Sysmon 3 | Outbound connections |
| `EvilDbFileEvents` | DeviceFileEvents, Sysmon 11 | File creation |

Each uses `union isfuzzy=true`, so a missing table is ignored rather than
failing the query. Sysmon is read from both `Event` and `WindowsEvent`, covering
the legacy and current AMA data-collection rules.

A `Source` column on every result tells you which table actually matched, so you
know what your coverage really is.

## Deploy

**1. Create the functions.** For each file in [`functions/`](functions/), open
Sentinel > Logs, paste the query, then **Save > Save as function** using the
filename as the function name and alias. Set the category to `EvilDb`.

Or with the Azure CLI:

```bash
for f in functions/*.kql; do
  name=$(basename "$f" .kql)
  az monitor log-analytics workspace saved-search create \
    --resource-group "<rg>" --workspace-name "<workspace>" \
    --saved-search-id "$name" --category EvilDb \
    --display-name "$name" --function-alias "$name" \
    --saved-query "@$f"
done
```

**2. Run a query.** Paste any file from [`queries/`](queries/) into Logs. Each
one opens with a `let LookBack = ...` you can widen for hunting.

**3. Promote what earns its place.** Turn a query into an analytics rule with
**+ New alert rule > Create Sentinel alert rule** from the Logs blade. The
`EvdId`, `Severity` and `Technique` columns are projected on every query so the
resulting incident carries its mapping.

## Tuning before you deploy

Every query header has a `Tuning` line. Read it. Three queries will not work
correctly until you edit them:

| Query | What you must change |
|---|---|
| `EVD-CRD-006` DCSync | Populate `AllowedSyncAccounts` with your Entra Connect and directory-sync accounts, or it fires on every sync cycle. |
| `EVD-COL-007` Forwarding rules | Replace `InternalDomains` with your accepted domains, or every internal rule reads as external. |
| `EVD-EXF-001` Large egress | Exclude your sanctioned backup and sync destinations before trusting the baseline. |

Several others carry placeholder allow-lists worth populating: `EVD-LAT-004`
(`ManagementHosts`), `EVD-PER-017` (`IamActors`), `EVD-CRD-001`
(`AllowedCallers` — allow-list by full path and signer, never by filename, since
a payload named `MsMpEng.exe` defeats a name match).

## Prerequisites

- **Command-line auditing.** `SecurityEvent 4688` without command lines makes
  roughly half of these blind. Enable "Include command line in process creation
  events" by Group Policy.
- **Directory Service Access auditing** on domain controllers for `EVD-CRD-006`.
- **Sysmon** with a maintained configuration if Defender for Endpoint is absent.
- **`OfficeActivity`** connector for `EVD-COL-007`.
- **`CommonSecurityLog`** firewall data for `EVD-EXF-001`.

## Coverage, stated honestly

52 queries against 224 documented behaviours, covering 31 of the 67 critical
entries. The gap is deliberate rather than hidden: the remaining behaviours are
documented in the database with their detection logic, and
[INDEX.md](INDEX.md) names every critical one still without a query.

Several behaviours in the database cannot be detected from Sentinel telemetry
alone — in-memory AMSI patching, ETW unhooking, timestomping — and want EDR
memory telemetry instead. Those are marked in the database rather than
approximated with a query that would not fire.

## Validation

```bash
python3 ../tools/check_sentinel.py
```

Checks that every query maps to a real database entry, that the header severity
and ATT&CK technique match the database, that brackets balance, and that only
shipped functions are referenced. Then regenerates `INDEX.md`. CI runs it on
every push.

## Licence

MIT, same as the rest of the repository. Test before you deploy, and tune
against your own baseline.
