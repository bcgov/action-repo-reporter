#!/usr/bin/env python3
"""Deterministic validator for agent-generated security triage JSON.

Enforces:
- Strict JSON object schema with no unexpected keys at any level.
- No authority fields (severity, score, disposition, dismissal, etc.) anywhere.
- Every claim cites at least one open finding ID from findings.json (never fixed IDs).
- Every citation's (file, line) matches an evidence entry on that finding (and is
  required whenever that finding has evidence).
- Prose fields cannot reference unknown finding IDs or CVE/GHSA/CWE identifiers
  absent from findings.json.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

FINDING_ID_RE = re.compile(r"\b([A-Z]{2,8}-\d{3})\b")
ADVISORY_RE = re.compile(
    r"\b(CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CWE-\d+)\b",
    re.I,
)

TOP_LEVEL_KEYS = frozenset(
    {"summary", "summary_citations", "groups", "remediation_items", "possible_false_positives"}
)
GROUP_KEYS = frozenset({"name", "rationale", "finding_ids", "citations"})
REMEDIATION_KEYS = frozenset(
    {"rank", "title", "finding_ids", "citations", "fix_direction", "rationale", "effort"}
)
FP_KEYS = frozenset({"finding_id", "citations", "reason"})
CITATION_KEYS = frozenset({"finding_id", "file", "line"})
ALLOWED_EFFORTS = frozenset({"small", "medium", "large"})

FORBIDDEN_KEYS = frozenset(
    {
        "severity",
        "effective_severity",
        "original_severity",
        "score",
        "risk_score",
        "disposition",
        "vex_status",
        "vex_justification",
        "fixed",
        "new_findings",
        "removed_findings",
        "deleted_findings",
        "dismissed",
        "dismiss",
        "suppress",
        "suppressed",
        "ignore",
        "ignored",
        "override",
        "status",
    }
)

MAX_SUMMARY_LEN = 600
MAX_TITLE_LEN = 160
MAX_TEXT_LEN = 1200
MAX_GROUPS = 25
MAX_ITEMS = 40
MAX_FP = 40
MAX_CITATIONS_PER_ITEM = 40
MAX_FINDING_IDS_PER_ITEM = 40
NON_FINDING_PREFIXES = frozenset(
    {"CWE-", "SHA-", "AES-", "CBC-", "GCM-", "ECB-", "HTTP-", "RFC-", "ISO-"}
)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def build_findings_index(
    findings_data: dict,
) -> tuple[dict[str, set[tuple[str, int]]], set[str], set[str]]:
    """Return (open_evidence_map, fixed_ids, known_advisories)."""
    open_map: dict[str, set[tuple[str, int]]] = {}
    advisories: set[str] = set()
    blob_parts: list[str] = []

    for finding in findings_data.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        fid = finding.get("id")
        if not isinstance(fid, str) or not fid:
            continue
        ev_pairs: set[tuple[str, int]] = set()
        for ev in finding.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            ev_file = ev.get("file")
            ev_line = ev.get("line")
            if isinstance(ev_file, str) and ev_file and _is_int(ev_line):
                ev_pairs.add((ev_file, ev_line))
        open_map[fid] = ev_pairs

        for key in ("title", "impact", "recommendation", "note", "snippet"):
            val = finding.get(key)
            if val:
                blob_parts.append(str(val))
        for cwe in finding.get("cwe") or []:
            if cwe:
                advisories.add(str(cwe).upper())
        for adv in finding.get("advisory_ids") or []:
            if adv:
                advisories.add(str(adv).upper())

    fixed_ids: set[str] = set()
    for item in findings_data.get("fixed") or []:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]:
            fixed_ids.add(item["id"])

    blob = "\n".join(blob_parts)
    for m in ADVISORY_RE.finditer(blob):
        advisories.add(m.group(1).upper())

    return open_map, fixed_ids, advisories


def _check_forbidden_keys(obj: object, path: str, errors: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in FORBIDDEN_KEYS:
                errors.append(f"{path}.{k}: forbidden authority key")
            _check_forbidden_keys(v, f"{path}.{k}", errors)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_forbidden_keys(item, f"{path}[{idx}]", errors)


def _check_text(
    value: object,
    path: str,
    max_len: int,
    open_ids: set[str],
    fixed_ids: set[str],
    known_advisories: set[str],
    errors: list[str],
    allowed_prose_ids: set[str] | None = None,
) -> set[str]:
    found_ids: set[str] = set()
    if not isinstance(value, str):
        errors.append(f"{path}: expected string")
        return found_ids
    if not value.strip():
        errors.append(f"{path}: must not be empty")
        return found_ids
    if "\x00" in value:
        errors.append(f"{path}: contains null byte")
        return found_ids
    if len(value) > max_len:
        errors.append(f"{path}: exceeds max length ({len(value)} > {max_len})")
    for m in FINDING_ID_RE.finditer(value):
        token = m.group(1)
        if any(token.startswith(prefix) for prefix in NON_FINDING_PREFIXES):
            continue
        if token in fixed_ids and token not in open_ids:
            errors.append(f"{path}: references fixed/non-open finding ID {token}")
        elif token not in open_ids:
            errors.append(f"{path}: references unknown finding ID {token}")
        elif allowed_prose_ids is not None and token not in allowed_prose_ids:
            errors.append(
                f"{path}: references uncited finding ID {token} (must appear in this entry's citations)"
            )
        else:
            found_ids.add(token)
    for m in ADVISORY_RE.finditer(value):
        token = m.group(1).upper()
        if token not in known_advisories:
            errors.append(f"{path}: references advisory/CWE not in findings.json: {m.group(1)}")
    return found_ids


def _check_keys(
    obj: dict,
    expected: frozenset[str],
    path: str,
    errors: list[str],
    optional: frozenset[str] = frozenset(),
) -> None:
    actual = set(obj.keys())
    required = expected - optional
    missing = sorted(required - actual)
    extra = sorted(actual - expected)
    if missing:
        errors.append(f"{path}: missing required key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{path}: unexpected key(s): {', '.join(extra)}")


def _validate_finding_id_list(
    raw_ids: object,
    path: str,
    open_ids: set[str],
    fixed_ids: set[str],
    errors: list[str],
) -> set[str]:
    if not isinstance(raw_ids, list) or not raw_ids:
        errors.append(f"{path}: must be a non-empty list of finding IDs")
        return set()
    if len(raw_ids) > MAX_FINDING_IDS_PER_ITEM:
        errors.append(f"{path}: exceeds max length ({len(raw_ids)} > {MAX_FINDING_IDS_PER_ITEM})")
    seen: set[str] = set()
    for idx, fid in enumerate(raw_ids):
        if not isinstance(fid, str) or not fid.strip():
            errors.append(f"{path}[{idx}]: finding ID must be a non-empty string")
            continue
        if fid in seen:
            errors.append(f"{path}[{idx}]: duplicate finding ID {fid}")
            continue
        if fid in fixed_ids and fid not in open_ids:
            errors.append(f"{path}[{idx}]: fixed/non-open finding ID {fid} is not allowed")
        elif fid not in open_ids:
            errors.append(f"{path}[{idx}]: unknown finding ID {fid}")
        else:
            seen.add(fid)
    return seen


def _validate_citations(
    raw_citations: object,
    path: str,
    allowed_ids: set[str],
    open_map: dict[str, set[tuple[str, int]]],
    fixed_ids: set[str],
    errors: list[str],
) -> set[str]:
    if not isinstance(raw_citations, list) or not raw_citations:
        errors.append(f"{path}: must be a non-empty list of citations")
        return set()
    if len(raw_citations) > MAX_CITATIONS_PER_ITEM:
        errors.append(f"{path}: exceeds max length ({len(raw_citations)} > {MAX_CITATIONS_PER_ITEM})")
    cited_ids: set[str] = set()
    for idx, cit in enumerate(raw_citations):
        cpath = f"{path}[{idx}]"
        if not isinstance(cit, dict):
            errors.append(f"{cpath}: expected object")
            continue
        _check_keys(cit, CITATION_KEYS, cpath, errors, optional=frozenset({"file", "line"}))
        fid = cit.get("finding_id")
        if not isinstance(fid, str) or not fid:
            errors.append(f"{cpath}.finding_id: must be a non-empty string")
            continue
        if fid in fixed_ids and fid not in open_map:
            errors.append(f"{cpath}.finding_id: fixed/non-open finding ID {fid} is not allowed")
            continue
        if fid not in open_map:
            errors.append(f"{cpath}.finding_id: unknown finding ID {fid}")
            continue
        if allowed_ids and fid not in allowed_ids:
            errors.append(f"{cpath}.finding_id: {fid} is not listed in parent finding_ids")

        ev_pairs = open_map[fid]
        has_file = "file" in cit
        has_line = "line" in cit
        if has_file != has_line:
            errors.append(f"{cpath}: file and line must be provided together")
            continue
        if ev_pairs:
            if not (has_file and has_line):
                errors.append(f"{cpath}: missing required file/line for finding {fid}")
                continue
            ev_file, ev_line = cit["file"], cit["line"]
            if not isinstance(ev_file, str) or not ev_file or not _is_int(ev_line):
                errors.append(f"{cpath}: malformed file/line citation")
                continue
            if (ev_file, ev_line) not in ev_pairs:
                errors.append(
                    f"{cpath}: citation {ev_file}:{ev_line} does not match evidence for {fid}"
                )
                continue
        elif has_file or has_line:
            errors.append(f"{cpath}: finding {fid} has no evidence; cannot cite file/line")
            continue
        cited_ids.add(fid)
    return cited_ids


def validate_triage(triage_data: object, findings_data: object) -> list[str]:
    """Validate triage_data against schema and findings_data. Return list of errors."""
    errors: list[str] = []
    if not isinstance(findings_data, dict):
        return ["findings.json: root must be a JSON object"]
    if not isinstance(triage_data, dict):
        return ["triage: root must be a JSON object"]

    _check_forbidden_keys(triage_data, "$", errors)
    _check_keys(triage_data, TOP_LEVEL_KEYS, "$", errors)

    open_map, fixed_ids, known_advisories = build_findings_index(findings_data)
    open_ids = set(open_map.keys())

    if open_ids:
        summary_cited = _validate_citations(
            triage_data.get("summary_citations"),
            "$.summary_citations",
            open_ids,
            open_map,
            fixed_ids,
            errors,
        )
    else:
        raw_sc = triage_data.get("summary_citations")
        if not isinstance(raw_sc, list):
            errors.append("$.summary_citations: expected list")
            summary_cited = set()
        elif raw_sc:
            errors.append("$.summary_citations: must be empty when findings.json has no open findings")
            summary_cited = set()
        else:
            summary_cited = set()

    if "summary" in triage_data:
        _check_text(
            triage_data["summary"],
            "$.summary",
            MAX_SUMMARY_LEN,
            open_ids,
            fixed_ids,
            known_advisories,
            errors,
            allowed_prose_ids=summary_cited,
        )

    groups = triage_data.get("groups")
    if not isinstance(groups, list):
        errors.append("$.groups: expected list")
    else:
        if len(groups) > MAX_GROUPS:
            errors.append(f"$.groups: exceeds max length ({len(groups)} > {MAX_GROUPS})")
        for idx, grp in enumerate(groups):
            gpath = f"$.groups[{idx}]"
            if not isinstance(grp, dict):
                errors.append(f"{gpath}: expected object")
                continue
            _check_keys(grp, GROUP_KEYS, gpath, errors)
            fids = _validate_finding_id_list(grp.get("finding_ids"), f"{gpath}.finding_ids", open_ids, fixed_ids, errors)
            cited = _validate_citations(grp.get("citations"), f"{gpath}.citations", fids, open_map, fixed_ids, errors)
            uncited = sorted(fids - cited)
            if uncited:
                errors.append(f"{gpath}: finding_ids missing citations: {', '.join(uncited)}")
            _check_text(
                grp.get("name"), f"{gpath}.name", MAX_TITLE_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )
            _check_text(
                grp.get("rationale"), f"{gpath}.rationale", MAX_TEXT_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )

    items = triage_data.get("remediation_items")
    if not isinstance(items, list):
        errors.append("$.remediation_items: expected list")
    else:
        if len(items) > MAX_ITEMS:
            errors.append(f"$.remediation_items: exceeds max length ({len(items)} > {MAX_ITEMS})")
        ranks: list[int] = []
        for idx, item in enumerate(items):
            ipath = f"$.remediation_items[{idx}]"
            if not isinstance(item, dict):
                errors.append(f"{ipath}: expected object")
                continue
            _check_keys(item, REMEDIATION_KEYS, ipath, errors)
            rank = item.get("rank")
            if not _is_int(rank) or rank < 1:
                errors.append(f"{ipath}.rank: must be a positive integer")
            else:
                ranks.append(rank)
            effort = item.get("effort")
            if not isinstance(effort, str) or effort not in ALLOWED_EFFORTS:
                errors.append(f"{ipath}.effort: must be one of {sorted(ALLOWED_EFFORTS)}")
            fids = _validate_finding_id_list(item.get("finding_ids"), f"{ipath}.finding_ids", open_ids, fixed_ids, errors)
            cited = _validate_citations(item.get("citations"), f"{ipath}.citations", fids, open_map, fixed_ids, errors)
            uncited = sorted(fids - cited)
            if uncited:
                errors.append(f"{ipath}: finding_ids missing citations: {', '.join(uncited)}")
            _check_text(
                item.get("title"), f"{ipath}.title", MAX_TITLE_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )
            _check_text(
                item.get("fix_direction"), f"{ipath}.fix_direction", MAX_TEXT_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )
            _check_text(
                item.get("rationale"), f"{ipath}.rationale", MAX_TEXT_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )
        if ranks and sorted(ranks) != list(range(1, len(items) + 1)):
            errors.append(f"$.remediation_items: ranks must be sequential 1..{len(items)}, got {ranks}")

    fps = triage_data.get("possible_false_positives")
    if not isinstance(fps, list):
        errors.append("$.possible_false_positives: expected list")
    else:
        if len(fps) > MAX_FP:
            errors.append(f"$.possible_false_positives: exceeds max length ({len(fps)} > {MAX_FP})")
        for idx, fp in enumerate(fps):
            fpath = f"$.possible_false_positives[{idx}]"
            if not isinstance(fp, dict):
                errors.append(f"{fpath}: expected object")
                continue
            _check_keys(fp, FP_KEYS, fpath, errors)
            fid = fp.get("finding_id")
            allowed: set[str] = set()
            if not isinstance(fid, str) or not fid:
                errors.append(f"{fpath}.finding_id: must be a non-empty string")
            elif fid in fixed_ids and fid not in open_ids:
                errors.append(f"{fpath}.finding_id: fixed/non-open finding ID {fid} is not allowed")
            elif fid not in open_ids:
                errors.append(f"{fpath}.finding_id: unknown finding ID {fid}")
            else:
                allowed = {fid}
            cited = _validate_citations(fp.get("citations"), f"{fpath}.citations", allowed, open_map, fixed_ids, errors)
            if allowed and not cited:
                errors.append(f"{fpath}: missing verified citation for {fid}")
            _check_text(
                fp.get("reason"), f"{fpath}.reason", MAX_TEXT_LEN,
                open_ids, fixed_ids, known_advisories, errors, allowed_prose_ids=cited,
            )

    if not open_ids:
        for key in ("groups", "remediation_items", "possible_false_positives"):
            if isinstance(triage_data.get(key), list) and triage_data[key]:
                errors.append(f"$.{key}: must be empty when findings.json has no open findings")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("triage_json", help="Path to agent triage JSON output")
    parser.add_argument("findings_json", help="Path to script-compiled findings.json")
    args = parser.parse_args()

    try:
        triage_data = json.loads(pathlib.Path(args.triage_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read triage JSON: {exc}", file=sys.stderr)
        return 1

    try:
        findings_data = json.loads(pathlib.Path(args.findings_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read findings JSON: {exc}", file=sys.stderr)
        return 1

    errors = validate_triage(triage_data, findings_data)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: {args.triage_json} passed schema and citation validation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
