#!/usr/bin/env python3
"""Render validated triage JSON into safe, reviewable Markdown.

Never emits free-form agent-authored Markdown: every agent-sourced string is
flattened and escaped, and the triage output is always re-validated against
findings.json before rendering.
"""
from __future__ import annotations

import argparse
import html
import importlib.util
import json
import pathlib
import re
import sys

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RE = re.compile(r"\s+")
_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()#+\-!|>~])")


def _load_validator():
    path = pathlib.Path(__file__).with_name("validate-triage.py")
    spec = importlib.util.spec_from_file_location("validate_triage", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load validator module from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def safe_text(value: str) -> str:
    """Escape HTML and Markdown control syntax; flatten newlines to single spaces."""
    cleaned = _CTRL_RE.sub("", value)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    cleaned = html.escape(cleaned, quote=False)
    cleaned = _MD_ESCAPE_RE.sub(r"\\\1", cleaned)
    return cleaned


def safe_code(value: str, *, in_table: bool = False) -> str:
    """Format an identifier or file path safely for plain inline display."""
    cleaned = _CTRL_RE.sub("", value)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    cleaned = html.escape(cleaned, quote=False)
    cleaned = cleaned.replace("`", "'")
    if in_table:
        cleaned = cleaned.replace("|", r"\|")
    return f"`{cleaned}`"


def _format_citations(citations: list[dict], *, in_table: bool = False) -> str:
    parts: list[str] = []
    for cit in citations:
        fid = cit["finding_id"]
        if "file" in cit and "line" in cit:
            loc = f"{cit['file']}:{cit['line']}"
            parts.append(f"{safe_code(fid, in_table=in_table)} ({safe_code(loc, in_table=in_table)})")
        else:
            parts.append(safe_code(fid, in_table=in_table))
    return ", ".join(parts)


def render_triage(
    triage_data: dict,
    findings_data: dict,
    *,
    report_link: str = "security-assessment.md",
    model: str | None = None,
) -> str:
    """Validate triage_data against findings_data and return safe Markdown."""
    validator = _load_validator()
    errors = validator.validate_triage(triage_data, findings_data)
    if errors:
        raise ValueError("Triage validation failed: " + "; ".join(errors[:5]))

    repo = str(findings_data.get("repository") or "unknown")
    commit = str(findings_data.get("commit") or "unknown")
    safe_link = report_link.replace("(", "%28").replace(")", "%29").replace(" ", "%20")

    lines = [
        f"# Draft Triage: {safe_code(repo)}",
        "",
        "> **DRAFT TRIAGE — NON-AUTHORITATIVE**",
        ">",
        "> This file is an automated triage draft rendered from validated structured JSON.",
        "> Findings, severities, dispositions, and risk scores remain exclusively in",
        f"> [{safe_text(report_link)}]({safe_link}), `findings.json`, and `score.json`.",
        "> Human review is required. No issues were filed and no repository was modified.",
        "",
        f"- **Repository:** {safe_code(repo)}",
        f"- **Commit:** {safe_code(commit)}",
    ]
    if model:
        lines.append(f"- **Model:** {safe_code(model)}")
    lines.extend(
        [
            "",
            "## Summary",
            "",
            safe_text(triage_data["summary"]),
            "",
        ]
    )
    summary_citations = triage_data.get("summary_citations") or []
    if summary_citations:
        lines.append(f"- **Citations:** {_format_citations(summary_citations)}")
        lines.append("")
    lines.extend(
        [
            "## Finding Groups",
            "",
        ]
    )

    groups = triage_data["groups"]
    if not groups:
        lines.append("_No finding groups._")
        lines.append("")
    else:
        for grp in groups:
            lines.append(f"### {safe_text(grp['name'])}")
            lines.append("")
            lines.append(f"- **Findings:** {', '.join(safe_code(fid) for fid in grp['finding_ids'])}")
            lines.append(f"- **Citations:** {_format_citations(grp['citations'])}")
            lines.append(f"- **Rationale:** {safe_text(grp['rationale'])}")
            lines.append("")

    lines.append("## Ranked Remediation Drafts")
    lines.append("")
    items = sorted(triage_data["remediation_items"], key=lambda x: x["rank"])
    if not items:
        lines.append("_No remediation drafts._")
        lines.append("")
    else:
        lines.append("| Rank | Title | Effort | Findings | Citations |")
        lines.append("|---|---|---|---|---|")
        for item in items:
            lines.append(
                f"| {item['rank']} | {safe_text(item['title'])} | {safe_code(item['effort'], in_table=True)} | "
                f"{', '.join(safe_code(fid, in_table=True) for fid in item['finding_ids'])} | "
                f"{_format_citations(item['citations'], in_table=True)} |"
            )
        lines.append("")
        for item in items:
            lines.append(f"### {item['rank']}. {safe_text(item['title'])}")
            lines.append("")
            lines.append(f"- **Effort:** {safe_code(item['effort'])}")
            lines.append(f"- **Citations:** {_format_citations(item['citations'])}")
            lines.append(f"- **Fix direction:** {safe_text(item['fix_direction'])}")
            lines.append(f"- **Rationale:** {safe_text(item['rationale'])}")
            lines.append("")

    lines.append("## Possible False Positives (Human Review Only — Not Dismissed)")
    lines.append("")
    fps = triage_data["possible_false_positives"]
    if not fps:
        lines.append("_None flagged._")
        lines.append("")
    else:
        for fp in fps:
            lines.append(f"- **{safe_code(fp['finding_id'])}** ({_format_citations(fp['citations'])}): {safe_text(fp['reason'])}")
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("triage_json", help="Path to validated triage JSON")
    parser.add_argument("findings_json", help="Path to script-compiled findings.json")
    parser.add_argument("--out", required=True, help="Output Markdown path (e.g. reports/triage.md)")
    parser.add_argument("--report-link", default="security-assessment.md")
    parser.add_argument("--model", default=None)
    args = parser.parse_args()

    try:
        triage_data = json.loads(pathlib.Path(args.triage_json).read_text(encoding="utf-8"))
        findings_data = json.loads(pathlib.Path(args.findings_json).read_text(encoding="utf-8"))
        markdown = render_triage(
            triage_data,
            findings_data,
            report_link=args.report_link,
            model=args.model,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: cannot render triage: {exc}", file=sys.stderr)
        return 1

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(markdown, encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
