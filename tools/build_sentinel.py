#!/usr/bin/env python3
"""
build_sentinel.py - package every tested detection as a Microsoft Sentinel analytics rule.

For each detections/<tactic>/<name>/detection.yml it takes the production build of the
rule (the exact KQL the tests proved, via prod_build.py) and writes
sentinel/<SourceRule>.yaml in the Azure-Sentinel analytics-rule format: schedule,
severity, ATT&CK tactic and techniques, entity mapping, and the rule's Hunter Directive
as the alert description.

The detection logic is not changed. Two deployment adjustments are made, and both are
marked in the query:

  1. Time window. A Sentinel scheduled rule sees at most 14 days of data and re-runs on a
     schedule, so the rule's look-back is set to the scheduled window (default: runs every
     1h over the last 2h - the overlap covers ingestion delay and correlation windows that
     straddle a run). Rules that compare against a history set their own schedule and
     window replacements under `sentinel:` in detection.yml.
  2. Severity. One line is appended mapping the rule's CRITICAL/HIGH/MEDIUM verdict to
     Sentinel's High/Medium/Low, so each alert carries the severity the rule decided.

Every generated query is compile-checked with Microsoft's Kusto language service against
the Defender schema.

    python tools/build_sentinel.py            # write sentinel/*.yaml, compile-check them
    python tools/build_sentinel.py --check    # exit 1 if sentinel/ is stale or a query fails
"""
import argparse
import glob
import os
import re
import sys
import uuid

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import kql_testkit as tk                              # noqa: E402
from prod_build import prod_build                     # noqa: E402
from semantic_check import STRICT_SCHEMA, analyze     # noqa: E402

OUT = os.path.join(ROOT, "sentinel")
DEFAULTS = {"frequency": "1h", "period": "2h", "window": "2h", "replace": {}}
ISO = {"h": "PT{}H", "d": "P{}D", "m": "PT{}M"}
SENTINEL_TACTIC = {
    "initial_access": "InitialAccess", "execution": "Execution", "persistence": "Persistence",
    "privilege_escalation": "PrivilegeEscalation", "defense_evasion": "DefenseEvasion",
    "credential_access": "CredentialAccess", "discovery": "Discovery",
    "lateral_movement": "LateralMovement", "collection": "Collection",
    "command_and_control": "CommandAndControl", "exfiltration": "Exfiltration", "impact": "Impact",
}
NAMESPACE = uuid.UUID("5b1e6a2c-6f3e-4f0a-9c55-6d7466000000")   # fixed: regenerating keeps rule ids


def read(path):
    return open(path, "rb").read().decode("utf-8-sig").replace("\r\n", "\n")


def strip_comments(text):
    return re.sub(r"//[^\n]*", "", text)


def split_top(text):
    """Split on commas that are not inside brackets."""
    parts, depth, cur = [], 0, ""
    for ch in text:
        depth += ch in "([{"
        depth -= ch in ")]}"
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p for p in parts if p.strip()]


def output_columns(query):
    """Columns the rule returns: its final `| project` list plus any `| extend` after it."""
    code = strip_comments(query)
    hits = [m for m in re.finditer(r"\|\s*project\b(?!-)", code)]
    if not hits:
        raise ValueError("rule has no final | project - cannot map entities")
    stages = re.split(r"\|\s*", code[hits[-1].end():])
    cols = [c.split("=")[0].strip() for c in split_top(stages[0])]
    for stage in stages[1:]:
        if stage.startswith("extend"):
            cols += [re.split(r"=(?!=)", c)[0].strip() for c in split_top(stage[len("extend"):])
                     if re.search(r"=(?!=)", c)]
    return cols


def pick(cols, *candidates):
    for c in candidates:
        for col in cols:
            if re.fullmatch(c, col, re.I):
                return col
    return None


def sentinel_query(rule_text, settings, cols):
    text = rule_text.rstrip()
    lets = re.findall(r"(let\s+(?:lookback|Lookback)\s*=\s*)([^;]+);", text)
    if len(lets) != 1:
        raise ValueError(f"expected one lookback let, found {len(lets)}")
    text = re.sub(r"(let\s+(?:lookback|Lookback)\s*=\s*)([^;]+);",
                  lambda m: f"{m.group(1)}{settings['window']};   // SENTINEL: scheduled window "
                            f"(production rule uses {m.group(2).strip()})", text, count=1)
    notes = []
    for old, new in settings["replace"].items():
        if text.count(old) < 1:
            raise ValueError(f"replace target not found: {old}")
        text = text.replace(old, new)
        notes.append(f"//   {old}  ->  {new}")
    if notes:
        text = ("// SENTINEL: history window shortened to fit Sentinel's 14-day maximum look-back:\n"
                + "\n".join(notes) + "\n" + text)
    sev = pick(cols, "Severity", "RiskLevel")
    directive = pick(cols, r"Hunt\w*_?Directives?")
    if sev:
        mapping = (f'case({sev} in~ ("CRITICAL", "HIGH"), "High", {sev} =~ "MEDIUM", "Medium", "Low")')
    elif directive:
        mapping = (f'case({directive} startswith "CRITICAL" or {directive} startswith "HIGH", "High", '
                   f'{directive} startswith "MEDIUM", "Medium", "Low")')
    else:
        raise ValueError("no severity or directive column to derive alert severity from")
    text += ("\n// SENTINEL: alert time and severity. Scheduled rules read TimeGenerated from the results;"
             "\n// AlertSeverity maps the rule's own verdict to Sentinel's High / Medium / Low."
             f"\n| extend TimeGenerated = Timestamp, AlertSeverity = {mapping}")
    # Trailing whitespace means nothing in KQL; trimming it keeps the YAML block exact.
    return "\n".join(line.rstrip() for line in text.split("\n"))


def iso(duration):
    num, unit = re.fullmatch(r"(\d+)([hdm])", duration).groups()
    return ISO[unit].format(num)


def tables_used(query):
    return [t for t in STRICT_SCHEMA if re.search(rf"\b{t}\b", query)]


def build(meta_path):
    folder = os.path.dirname(meta_path)
    meta = yaml.safe_load(open(meta_path, encoding="utf-8"))
    rule_file = os.path.join(folder, meta["source_rule"] + ".kql")
    rule_text, _ = prod_build(read(rule_file))
    settings = {**DEFAULTS, **(meta.get("sentinel") or {})}
    cols = output_columns(rule_text)
    query = sentinel_query(rule_text, settings, cols)

    tactic_slug = os.path.relpath(folder, os.path.join(ROOT, "detections")).split(os.sep)[0]
    host = pick(cols, "DeviceName", "TargetHost")
    account = pick(cols, "AccountName", "Account")
    score = pick(cols, "RiskScore", "MaxTotalScore")
    directive = pick(cols, r"Hunt\w*_?Directives?")

    entities = []
    if host:
        entities.append({"entityType": "Host", "fieldMappings": [{"identifier": "FullName", "columnName": host}]})
    if account:
        entities.append({"entityType": "Account", "fieldMappings": [{"identifier": "Name", "columnName": account}]})

    title = meta["title"]
    description = (f"{meta['minimum_truth']}\n\nReinforcement: {meta['reinforcement']}\n\n"
                   f"Minimum Truth Detection Framework (MTDF) by {meta.get('author', 'Ala Dabat')}. "
                   f"Tested against recorded adversary telemetry: "
                   f"https://github.com/azdabat/MTDF-Detection-Tests")
    rule = {
        "id": str(uuid.uuid5(NAMESPACE, meta["source_rule"])),
        "name": f"MTDF - {title}",
        "description": description,
        "severity": "High",
        "requiredDataConnectors": [{"connectorId": "MicrosoftThreatProtection",
                                    "dataTypes": tables_used(query)}],
        "queryFrequency": settings["frequency"],
        "queryPeriod": settings["period"],
        "triggerOperator": "gt",
        "triggerThreshold": 0,
        "tactics": [SENTINEL_TACTIC[tactic_slug]],
        "relevantTechniques": list(meta["techniques"]),
        "query": query + "\n",
        "entityMappings": entities,
        "customDetails": {"RiskScore": score} if score else {},
        "alertDetailsOverride": {
            "alertDisplayNameFormat": f"MTDF - {title}" + (f" on {{{{{host}}}}}" if host else ""),
            "alertDescriptionFormat": f"{{{{{directive}}}}}" if directive else title,
            "alertSeverityColumnName": "AlertSeverity",
        },
        "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {"enabled": True, "reopenClosedIncident": False,
                                      "lookbackDuration": "1d", "matchingMethod": "AllEntities"},
        },
        "version": "1.0.0",
        "kind": "Scheduled",
    }
    if not rule["customDetails"]:
        del rule["customDetails"]
    return meta["source_rule"], rule, cols


def dump(rule):
    """Write YAML with the query as a readable literal block (PyYAML would quote it)."""
    query = rule.pop("query")
    head = yaml.safe_dump({k: rule[k] for k in list(rule)[:list(rule).index("relevantTechniques") + 1]},
                          sort_keys=False, allow_unicode=True, width=120)
    tail = yaml.safe_dump({k: rule[k] for k in list(rule)[list(rule).index("relevantTechniques") + 1:]},
                          sort_keys=False, allow_unicode=True, width=120)
    body = "".join(("  " + line) if line.strip() else "\n" for line in query.splitlines(keepends=True))
    rule["query"] = query
    return head + "query: |\n" + body + tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if sentinel/ is stale or a query does not compile")
    args = ap.parse_args()

    built = [build(m) for m in sorted(glob.glob(os.path.join(ROOT, "detections", "*", "*", "detection.yml")))]

    # Compile-check every Sentinel query against the Defender schema.
    items = [{"name": name, "text": tk.build_query(rule["query"], {}, STRICT_SCHEMA)} for name, rule, _ in built]
    results = analyze(items)
    bad = 0
    for (name, rule, _), res in zip(built, results):
        errs = res["errors"]
        bad += bool(errs)
        print(f"  {'ERROR' if errs else 'clean'}  {name}")
        for e in errs[:6]:
            print(f"           line {e['line']}: {e['message']}  [{e['at']}]")

    stale = 0
    os.makedirs(OUT, exist_ok=True)
    for name, rule, _ in built:
        text = dump(rule)
        assert yaml.safe_load(text)["query"] == rule["query"], f"{name}: YAML round-trip changed the query"
        path = os.path.join(OUT, f"{name}.yaml")
        current = read(path) if os.path.exists(path) else None
        if current != text:
            stale += 1
            if not args.check:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)

    print(f"\n{len(built) - bad}/{len(built)} Sentinel queries compile clean (Microsoft Kusto language service)")
    if args.check:
        if stale:
            print(f"{stale} file(s) in sentinel/ are out of date - run: python tools/build_sentinel.py")
        return 1 if (bad or stale) else 0
    print(f"wrote {len(built)} rules to sentinel/ ({stale} changed)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
