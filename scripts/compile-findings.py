#!/usr/bin/env python3
"""Compile evidence/*.json (+ target tree) into reports/findings.json.

Deterministic replacement for Copilot/gh-aw authorship of findings.
One finding per scanner/alert hit (deduped). Impact and recommendation come from
scanner metadata. Chapter status: analyzed if that source ran; not_assessed only
when it failed, with the real reason. Until issue 96, GitHub-alert chapters report
the public scans we already run.
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse
from collections import defaultdict
from typing import Any

_classify_path = pathlib.Path(__file__).resolve().parent / "classify-components.py"
if _classify_path.is_file():
    _spec = importlib.util.spec_from_file_location("classify_components", _classify_path)
    _cc = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_cc)
    classify_components = _cc.classify_components
    generate_mermaid_diagram = _cc.generate_mermaid_diagram
    attribute_finding_to_component = _cc.attribute_finding_to_component
else:
    def classify_components(repo_dir: pathlib.Path, repo_name: str = "") -> list[dict[str, Any]]:
        return []
    def generate_mermaid_diagram(components: list[dict[str, Any]]) -> str:
        return "graph TD\n    App[\"Application\"]"
    def attribute_finding_to_component(finding: dict[str, Any], components: list[dict[str, Any]]) -> str:
        return "root"

_semantic_path = pathlib.Path(__file__).resolve().parent / "analyze-semantic-domains.py"
if _semantic_path.is_file():
    _spec_sem = importlib.util.spec_from_file_location("analyze_semantic_domains", _semantic_path)
    _mod_sem = importlib.util.module_from_spec(_spec_sem)
    _spec_sem.loader.exec_module(_mod_sem)
    analyze_semantic_domains = _mod_sem.analyze_semantic_domains
else:
    def analyze_semantic_domains(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
        return []

_reach_path = pathlib.Path(__file__).resolve().parent / "analyze-reachability-and-chains.py"
if _reach_path.is_file():
    _spec_reach = importlib.util.spec_from_file_location("analyze_reachability_and_chains", _reach_path)
    _mod_reach = importlib.util.module_from_spec(_spec_reach)
    _spec_reach.loader.exec_module(_mod_reach)
    assess_reachability = _mod_reach.assess_reachability
    correlate_attack_chains = _mod_reach.correlate_attack_chains
else:
    def assess_reachability(repo_dir: pathlib.Path, findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        return findings, {}
    def correlate_attack_chains(findings: list[dict[str, Any]], components: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        return []

CHAPTERS = (
    "architecture", "cicd", "zero-trust", "authn", "authz", "injection",
    "configuration", "cryptography", "secrets", "logging-data", "code-scanning",
    "secret-scanning", "dependabot", "dependencies", "containers-iac", "testing", "stack",
)
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
DOMAIN_PREFIX = {
    "architecture": "ARCH", "cicd": "CICD", "zero-trust": "ZT", "authn": "AUTH",
    "authz": "AUTHZ", "injection": "INJ", "configuration": "CONFIG",
    "cryptography": "CRYPTO", "secrets": "SECRETS", "logging-data": "DATA",
    "code-scanning": "GCS", "secret-scanning": "GSS", "dependabot": "GD",
    "dependencies": "DEPS", "containers-iac": "INFRA", "testing": "TEST", "stack": "STACK",
}
CWE_TO_OWASP = {
    22: "A01 Broken Access Control", 269: "A01 Broken Access Control",
    284: "A01 Broken Access Control", 285: "A01 Broken Access Control",
    352: "A01 Broken Access Control", 639: "A01 Broken Access Control",
    862: "A01 Broken Access Control", 863: "A01 Broken Access Control",
    287: "A07 Identification and Authentication Failures",
    306: "A07 Identification and Authentication Failures",
    798: "A07 Identification and Authentication Failures",
    327: "A02 Cryptographic Failures", 328: "A02 Cryptographic Failures",
    321: "A02 Cryptographic Failures", 326: "A02 Cryptographic Failures",
    89: "A03 Injection", 77: "A03 Injection", 78: "A03 Injection",
    94: "A03 Injection", 95: "A03 Injection", 79: "A03 Injection",
    20: "A03 Injection", 74: "A03 Injection", 1336: "A03 Injection",
    16: "A05 Security Misconfiguration", 611: "A05 Security Misconfiguration",
    1004: "A05 Security Misconfiguration", 1188: "A05 Security Misconfiguration",
    1035: "A06 Vulnerable and Outdated Components",
    1104: "A06 Vulnerable and Outdated Components",
    937: "A06 Vulnerable and Outdated Components", 1333: "A06 Vulnerable and Outdated Components",
    345: "A08 Software and Data Integrity Failures",
    502: "A08 Software and Data Integrity Failures",
    494: "A08 Software and Data Integrity Failures",
    1321: "A08 Software and Data Integrity Failures",
    532: "A09 Security Logging and Monitoring Failures",
    117: "A09 Security Logging and Monitoring Failures",
    209: "A04 Insecure Design", 770: "A04 Insecure Design",
}


def load_json(path: pathlib.Path) -> Any:
    if not path.is_file():
        return None
    text = path.read_text(errors="replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def normalize_severity(raw: Any) -> str:
    if raw is None:
        return "Low"
    if isinstance(raw, list):
        return "Low"
    s = str(raw).strip().upper()
    return {
        "CRITICAL": "Critical", "ERROR": "High", "HIGH": "High",
        "WARNING": "Medium", "WARN": "Medium", "MEDIUM": "Medium",
        "MODERATE": "Medium", "INFO": "Low", "LOW": "Low", "NOTE": "Low",
        "UNKNOWN": "Low",
    }.get(s, "Low")


def extract_cwes(value: Any) -> list[int]:
    found: list[int] = []
    if value is None:
        return found
    if isinstance(value, int):
        return [value]
    if isinstance(value, str):
        for m in re.finditer(r"CWE-?(\d+)", value, re.I):
            found.append(int(m.group(1)))
        return found
    if isinstance(value, list):
        for item in value:
            found.extend(extract_cwes(item))
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(extract_cwes(item))
    seen, out = set(), []
    for c in found:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def owasp_for_cwes(cwes: list[int]) -> list[str]:
    cats, seen = [], set()
    for c in cwes:
        cat = CWE_TO_OWASP.get(c)
        if cat and cat not in seen:
            seen.add(cat)
            cats.append(cat)
    return cats


def inside(root: pathlib.Path, rel: str) -> pathlib.Path | None:
    """Resolved file under root (symlinks followed and contained), else None."""
    try:
        base = root.resolve(strict=True)
        target = (root / rel).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if target == base or base not in target.parents or not target.is_file():
        return None
    return target


def safe_text(root: pathlib.Path, rel: str) -> str | None:
    target = inside(root, rel)
    if target is None:
        return None
    try:
        return target.read_text(errors="replace")
    except OSError:
        return None


def rel_path(path: str, root: pathlib.Path) -> str | None:
    if not path:
        return None
    p = path.replace("\\", "/")
    if pathlib.PurePath(p).is_absolute():
        try:
            p = str(pathlib.Path(p).resolve().relative_to(root.resolve()))
        except (OSError, ValueError):
            return None
    for prefix in ("target/", "./target/", "/target/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    if p.startswith("./"):
        p = p[2:]
    if pathlib.PurePath(p).is_absolute() or ".." in pathlib.PurePath(p).parts:
        return None
    if inside(root, p):
        return p
    parts = pathlib.PurePath(p).parts
    if len(parts) > 1 and inside(root, str(pathlib.PurePath(*parts[1:]))):
        return str(pathlib.PurePath(*parts[1:]))
    return None


def snippet_at(root: pathlib.Path, rel: str, line: int, fallback: str = "") -> str:
    text = safe_text(root, rel)
    if text is not None:
        lines = text.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()[:200]
    return (fallback or "")[:200]


def cite(root: pathlib.Path, rel: str, line: int, snippet: str = "") -> dict | None:
    if not rel or not isinstance(line, int) or line < 1:
        return None
    text = safe_text(root, rel)
    if text is None:
        return None
    if line > len(text.splitlines()):
        return None
    return {"file": rel, "line": line, "snippet": snippet_at(root, rel, line, snippet)}


RUNTIME_SCOPE = "runtime"
DEVELOPMENT_SCOPE = "development"


# Manifest/lockfile families. Classification never consults a file from another
# ecosystem, and never walks out of the cited installation directory.
_ECOSYSTEM_FILES = {
    "npm": frozenset({"package-lock.json", "package.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"}),
    "composer": frozenset({"composer.lock", "composer.json"}),
    "python": frozenset({"Pipfile.lock", "Pipfile", "poetry.lock", "pyproject.toml"}),
    "cargo": frozenset({"Cargo.lock", "Cargo.toml"}),
}
_FILE_ECOSYSTEM = {name: eco for eco, names in _ECOSYSTEM_FILES.items() for name in names}


def classify_dependency_scope(root: pathlib.Path, manifest: str | None, package: str | None,
                              hint: str | None = None) -> str:
    """Classify a package as runtime or development. Unknown defaults to runtime so it stays in the main score."""
    return classify_dependency_scope_result(root, manifest, package, hint=hint)[0]


def classify_dependency_scope_result(root: pathlib.Path, manifest: str | None, package: str | None,
                                     hint: str | None = None) -> tuple[str, str]:
    """Return (scope, source) where source is hint, lockfile, manifest, or default."""
    if hint in (RUNTIME_SCOPE, DEVELOPMENT_SCOPE):
        return hint, "hint"
    if not package or not manifest:
        return RUNTIME_SCOPE, "default"
    name = package.strip()
    cited = root / manifest
    if not cited.is_file():
        return RUNTIME_SCOPE, "default"
    eco = _FILE_ECOSYSTEM.get(cited.name)
    candidates = [cited]
    if eco:
        for fname in sorted(_ECOSYSTEM_FILES[eco]):
            sibling = cited.parent / fname
            if sibling.is_file() and sibling not in candidates:
                candidates.append(sibling)
    for path in candidates:
        scope, source = _scope_from_file(root, path, name)
        if scope:
            return scope, source
    return RUNTIME_SCOPE, "default"


def merge_dependency_scope(old_scope: str | None, old_source: str | None,
                           new_scope: str | None, new_source: str | None) -> tuple[str, str]:
    """Combine scope evidence. Positive runtime always wins; default runtime does not."""
    def positive_runtime(scope: str | None, source: str | None) -> bool:
        return scope == RUNTIME_SCOPE and source not in (None, "default")

    if positive_runtime(old_scope, old_source):
        return RUNTIME_SCOPE, old_source or "lockfile"
    if positive_runtime(new_scope, new_source):
        return RUNTIME_SCOPE, new_source or "lockfile"
    if old_scope == DEVELOPMENT_SCOPE:
        return DEVELOPMENT_SCOPE, old_source or "hint"
    if new_scope == DEVELOPMENT_SCOPE:
        return DEVELOPMENT_SCOPE, new_source or "hint"
    return RUNTIME_SCOPE, old_source or new_source or "default"


def _scope_from_file(root: pathlib.Path, path: pathlib.Path, name: str) -> tuple[str, str] | tuple[None, None]:
    try:
        rel = str(path.resolve().relative_to(root.resolve()))
    except (OSError, ValueError):
        rel = path.name
    text = safe_text(root, rel)
    if text is None:
        return None, None
    fname = path.name
    if fname in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            flags = _npm_lock_dev_flags(data, name)
            if flags:
                scope = DEVELOPMENT_SCOPE if all(flags) else RUNTIME_SCOPE
                return scope, "lockfile"
        return None, None
    if fname == "package.json":
        scope = _package_json_scope(text, name)
        return (scope, "manifest") if scope else (None, None)
    if fname == "composer.lock":
        scope = _composer_lock_scope(text, name)
        return (scope, "lockfile") if scope else (None, None)
    if fname == "Pipfile.lock":
        scope = _pipfile_lock_scope(text, name)
        return (scope, "lockfile") if scope else (None, None)
    if fname == "poetry.lock":
        scope = _poetry_lock_scope(text, name)
        return (scope, "lockfile") if scope else (None, None)
    if fname in ("pnpm-lock.yaml", "yarn.lock"):
        # No reliable transitivity without a YAML/graph parser; use sibling package.json only.
        sibling = path.parent / "package.json"
        if sibling.is_file():
            try:
                sib_rel = str(sibling.resolve().relative_to(root.resolve()))
            except (OSError, ValueError):
                sib_rel = str(sibling)
            scope = _package_json_scope(safe_text(root, sib_rel) or "", name)
            if scope:
                return scope, "manifest"
        return None, None
    if fname == "Cargo.toml":
        scope = _cargo_toml_scope(text, name)
        return (scope, "manifest") if scope else (None, None)
    return None, None


def _npm_lock_dev_flags(data: dict, name: str) -> list[bool]:
    flags: list[bool] = []
    packages = data.get("packages")
    suffix = f"node_modules/{name}"
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            k = str(key).replace("\\", "/")
            if k == suffix or k.endswith("/" + suffix):
                flags.append(meta.get("dev") is True)
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        def walk(tree: Any) -> None:
            if not isinstance(tree, dict):
                return
            for pkg, meta in tree.items():
                if not isinstance(meta, dict):
                    continue
                if pkg == name:
                    flags.append(meta.get("dev") is True)
                walk(meta.get("dependencies"))
        walk(deps)
    return flags


def _package_json_scope(text: str, name: str) -> str | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    runtime_keys = ("dependencies", "optionalDependencies", "peerDependencies")
    in_runtime = any(isinstance(data.get(k), dict) and name in data[k] for k in runtime_keys)
    in_dev = isinstance(data.get("devDependencies"), dict) and name in data["devDependencies"]
    if in_runtime:
        return RUNTIME_SCOPE
    if in_dev:
        return DEVELOPMENT_SCOPE
    return None


def _composer_lock_scope(text: str, name: str) -> str | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    prod = {str(p.get("name")) for p in (data.get("packages") or []) if isinstance(p, dict)}
    dev = {str(p.get("name")) for p in (data.get("packages-dev") or []) if isinstance(p, dict)}
    if name in prod:
        return RUNTIME_SCOPE
    if name in dev:
        return DEVELOPMENT_SCOPE
    return None


def _pipfile_lock_scope(text: str, name: str) -> str | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    default = data.get("default") if isinstance(data.get("default"), dict) else {}
    develop = data.get("develop") if isinstance(data.get("develop"), dict) else {}
    if name in default:
        return RUNTIME_SCOPE
    if name in develop:
        return DEVELOPMENT_SCOPE
    return None


def _poetry_block_scope(block: str) -> str:
    cat = re.search(r'(?m)^category\s*=\s*["\']([^"\']+)["\']', block)
    if cat and cat.group(1).lower() in ("dev", "development", "test"):
        return DEVELOPMENT_SCOPE
    groups = re.search(r'(?m)^groups\s*=\s*\[([^\]]+)\]', block)
    if groups:
        names = [g.strip().strip("\"'") for g in groups.group(1).split(",")]
        if any(n in {"main", "default"} for n in names):
            return RUNTIME_SCOPE
        if names and all(n in {"dev", "development", "test", "docs"} for n in names):
            return DEVELOPMENT_SCOPE
    return RUNTIME_SCOPE


def _poetry_lock_scope(text: str, name: str) -> str | None:
    scopes: list[str] = []
    for block in re.split(r"\n\[\[package\]\]\n", "\n" + text):
        m = re.search(r'(?m)^name\s*=\s*["\']([^"\']+)["\']', block)
        if not m or m.group(1) != name:
            continue
        scopes.append(_poetry_block_scope(block))
    if not scopes:
        return None
    if any(scope == RUNTIME_SCOPE for scope in scopes):
        return RUNTIME_SCOPE
    if all(scope == DEVELOPMENT_SCOPE for scope in scopes):
        return DEVELOPMENT_SCOPE
    return RUNTIME_SCOPE


def _cargo_section_kind(section: str) -> tuple[str | None, str | None]:
    """Return (kind, table_package) for a Cargo.toml table name.

    kind is 'runtime' or 'dev'. table_package is set for [dependencies.foo] forms.
    dev-dependencies is checked before dependencies because the latter is a suffix.
    """
    s = section.strip()
    m = re.search(r'(?:^|\.)dev-dependencies(?:\.(?P<pkg>.+))?$', s)
    if m:
        return "dev", m.group("pkg")
    m = re.search(r'(?:^|\.)dependencies(?:\.(?P<pkg>.+))?$', s)
    if m:
        return "runtime", m.group("pkg")
    return None, None


def _cargo_toml_scope(text: str, name: str) -> str | None:
    # Direct deps only; transitives without a Cargo.lock graph default to runtime at the caller.
    dev = runtime = False
    section = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip()
            kind, table_pkg = _cargo_section_kind(section)
            if table_pkg == name:
                if kind == "runtime":
                    runtime = True
                elif kind == "dev":
                    dev = True
            continue
        kind, table_pkg = _cargo_section_kind(section)
        if kind is None or table_pkg:
            continue
        m = re.match(r'["\']?([^"\'=\s]+)["\']?\s*=', line)
        if not m or m.group(1) != name:
            continue
        if kind == "runtime":
            runtime = True
        elif kind == "dev":
            dev = True
    if runtime:
        return RUNTIME_SCOPE
    if dev:
        return DEVELOPMENT_SCOPE
    return None

# In-repo SAST signals that do not depend on GitHub alert APIs.
# github/codeql-action/upload-sarif is used by many tools and is not CodeQL evidence.
_SAST_WORKFLOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CodeQL", re.compile(r"uses:\s*['\"]?github/codeql-action/(init|analyze|autobuild)\b", re.I)),
    ("Sonar", re.compile(
        r"uses:\s*['\"]?sonarsource/(sonarqube-scan-action|sonarcloud-github-action|"
        r"sonarqube-quality-gate-action)\b",
        re.I,
    )),
    ("Sonar", re.compile(r"\b(sonar-scanner|sonar:sonar|sonarqube-scanner)\b", re.I)),
    ("Sonar", re.compile(r"^\s*sonar_token:\s*\S", re.I)),
    ("Trivy", re.compile(r"uses:\s*['\"]?aquasecurity/trivy(?:-action)?\b", re.I)),
    ("Trivy", re.compile(r"\btrivy\s+(fs|filesystem|image|config|repo|rootfs|sbom|vm)\b", re.I)),
)
_DEFAULT_SETUP_PATH_RE = re.compile(r"dynamic/github-code-scanning", re.I)
_SAST_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:sonar_token|sonar\.login|token|password|secret|passwd|api[_-]?key|"
    r"authorization|access[_-]?key|private[_-]?key)\b\s*[:=]\s*)(\S+)"
)


def _sast_snippet(raw: str) -> str:
    """Keep a short, publishable snippet; never copy literal credential values."""
    text = (raw or "").strip()
    return _SAST_SECRET_ASSIGN_RE.sub(r"\1[redacted]", text)[:240]


def _sast_item(tool: str, kind: str, *, file: str | None = None, line: int | None = None,
               snippet: str = "", detail: str = "") -> dict:
    item: dict[str, Any] = {"tool": tool, "kind": kind, "snippet": _sast_snippet(snippet)}
    if file:
        item["file"] = file
    if isinstance(line, int) and line >= 1:
        item["line"] = line
    if detail:
        item["detail"] = detail
    return item


def format_sast_evidence(items: list[dict]) -> str:
    """Human-readable list of detected SAST tools; empty when none were found."""
    parts: list[str] = []
    for item in items:
        tool = str(item.get("tool") or "SAST")
        kind = str(item.get("kind") or "evidence")
        rel = item.get("file")
        line = item.get("line")
        if rel and isinstance(line, int):
            parts.append(f"{tool} ({kind} {rel}:{line})")
        elif item.get("detail"):
            parts.append(f"{tool} ({item['detail']})")
        else:
            parts.append(f"{tool} ({kind})")
    return "; ".join(parts)


def _sast_from_workflow_text(rel: str, text: str) -> list[dict]:
    found: list[dict] = []
    seen: set[tuple] = set()
    for idx, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        for tool, pat in _SAST_WORKFLOW_PATTERNS:
            if pat.search(raw):
                key = (tool, "workflow", rel, idx)
                if key in seen:
                    continue
                seen.add(key)
                found.append(_sast_item(tool, "workflow", file=rel, line=idx, snippet=raw.strip()))
    return found


def _sast_from_actions_workflows(data: Any) -> list[dict]:
    workflows: list[Any]
    if isinstance(data, dict):
        workflows = data.get("workflows") or []
    elif isinstance(data, list):
        workflows = data
    else:
        return []
    found: list[dict] = []
    for wf in workflows:
        if not isinstance(wf, dict):
            continue
        path = str(wf.get("path") or "")
        state = str(wf.get("state") or "active").lower()
        if state and state != "active":
            continue
        if not _DEFAULT_SETUP_PATH_RE.search(path):
            continue
        name = str(wf.get("name") or "CodeQL")
        found.append(_sast_item(
            "CodeQL",
            "default-setup",
            detail=f"GitHub code scanning default setup ({path or name}); not stored in the repository",
            snippet=path or name,
        ))
    return found


def _actions_workflows_query_ok(notes: str, data: Any) -> bool:
    """Use the latest explicit workflow-list status; ignore file-size summary lines.

    NOTES.txt is append-only, so a later successful fetch can sit after an older 403
    warning. A stale warning must not hide default-setup evidence from the current JSON.
    """
    status: bool | None = None
    for raw in notes.splitlines():
        stripped = raw.strip()
        # Evidence size summaries: "actions-workflows.json 123 bytes"
        if re.search(r"actions-workflows\.json\s+\d+\s+bytes", stripped, re.I):
            continue
        low = stripped.lower()
        if "actions-workflows" not in low:
            continue
        if stripped.startswith("WARN:") or "unavailable" in low or "403" in stripped:
            status = False
        elif stripped.startswith("INFO:"):
            status = True
    if status is not None:
        return status
    return data is not None


def detect_sast_evidence(root: pathlib.Path, evidence: pathlib.Path | None = None,
                         notes: str = "") -> tuple[list[dict], bool | None]:
    """Detect CodeQL, Sonar, and Trivy from the clone and optional Actions workflow list.

    Returns (items, default_setup_query_ok). default_setup_query_ok is True when
    evidence/actions-workflows.json was read successfully, False when that query
    failed, and None when the file is absent (typical in unit tests).
    """
    items: list[dict] = []
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")):
            rel = str(wf.relative_to(root))
            text = safe_text(root, rel)
            if text:
                items.extend(_sast_from_workflow_text(rel, text))

    config_candidates = [
        ("CodeQL", "config", ".github/codeql/codeql-config.yml"),
        ("CodeQL", "config", ".github/codeql/codeql-config.yaml"),
        ("CodeQL", "config", "codeql-config.yml"),
        ("Sonar", "config", "sonar-project.properties"),
        ("Sonar", "config", ".sonarcloud.properties"),
    ]
    seen_files = {(i.get("tool"), i.get("kind"), i.get("file"), i.get("line")) for i in items}
    for tool, kind, rel in config_candidates:
        if not (root / rel).is_file():
            continue
        key = (tool, kind, rel, 1)
        if key in seen_files:
            continue
        ev = cite(root, rel, 1)
        if not ev:
            continue
        seen_files.add(key)
        items.append(_sast_item(tool, kind, file=rel, line=1, snippet=ev.get("snippet") or rel))

    query_ok: bool | None = None
    if evidence is not None:
        wf_json = evidence / "actions-workflows.json"
        if wf_json.is_file():
            data = load_json(wf_json)
            query_ok = _actions_workflows_query_ok(notes, data)
            if query_ok:
                items.extend(_sast_from_actions_workflows(data))
    return items, query_ok


def is_allowlisted_action_tag(snippet: str, title: str) -> bool:
    """Allow floating tags for trusted official actions (actions/*, github/*, docker/*, bcgov/*)."""
    if not re.search(r"mutable tag|mutable.*branch|unpinned|pin.*action|commit sha", title, re.I):
        return False
    m = re.search(r"""(?:^|\s)(?:-\s+)?uses:\s*['"]?([^\s'"]+)""", snippet, re.I)
    if not m:
        return False
    action_ref = m.group(1).lower()
    for org in ("actions/", "github/", "docker/", "bcgov/"):
        if action_ref.startswith(org):
            return True
    return False


def is_internal_secrets_inherit(root: pathlib.Path, path: str, line: int, title: str) -> bool:
    """Ignore secrets: inherit when calling internal relative or same-org reusable workflows."""
    if not re.search(r"secrets?:\s*inherit", title, re.I):
        return False
    try:
        target = (pathlib.Path(root) / path).resolve()
        if not target.is_file():
            return False
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        if line < 1 or line > len(lines):
            return False

        # Indentation of cited secrets: inherit line
        cited_line = lines[line - 1]
        inherit_indent = len(cited_line) - len(cited_line.lstrip())

        # Scan backwards to locate the job header (line with strictly less indentation)
        job_start = line - 1
        job_indent = inherit_indent
        for i in range(line - 2, -1, -1):
            stripped = lines[i].strip()
            if not stripped or stripped.startswith("#"):
                continue
            curr_indent = len(lines[i]) - len(lines[i].lstrip())
            if curr_indent < inherit_indent:
                job_start = i
                job_indent = curr_indent
                break

        # Scan forwards from job_start until the job block ends
        job_lines = []
        for i in range(job_start, len(lines)):
            stripped = lines[i].strip()
            if not stripped or stripped.startswith("#"):
                continue
            curr_indent = len(lines[i]) - len(lines[i].lstrip())
            if i > job_start and curr_indent <= job_indent:
                break
            job_lines.append(lines[i])

        # Resolve the uses: value belonging to this specific job
        for j_line in job_lines:
            m = re.search(r"""(?:^|\s)uses:\s*['"]?([^\s'"]+)""", j_line)
            if m:
                callee = m.group(1).lower()
                return callee.startswith("./") or callee.startswith(".github/workflows/") or callee.startswith("bcgov/")
    except Exception:
        pass
    return False


def is_ignorable_plaintext_http(path: str, snippet: str, title: str) -> bool:
    """Ignore plaintext HTTP URLs in documentation, schemas, and static footer templates."""
    if not re.search(r"plaintext http|unencrypted http|cleartext http", title, re.I):
        return False

    ext = pathlib.Path(path).suffix.lower()
    path_low = path.lower()

    # 1. Markdown and documentation files
    if ext in (".md", ".txt", ".rst"):
        return True

    # Extract HTTP URLs from the snippet
    urls = re.findall(r"http://[^\s\"'<>]+", snippet)
    if not urls:
        return False

    parsed_hosts = []
    for u in urls:
        try:
            h = (urllib.parse.urlparse(u).hostname or "").lower()
            if h:
                parsed_hosts.append(h)
        except Exception:
            pass

    if not parsed_hosts:
        return False

    def is_trusted_schema_host(h: str) -> bool:
        return h in ("w3.org", "json-schema.org", "schema.org") or any(
            h.endswith("." + d) for d in ("w3.org", "json-schema.org", "schema.org")
        )

    def is_bcgov_host(h: str) -> bool:
        return h == "gov.bc.ca" or h.endswith(".gov.bc.ca")

    def is_local_or_example(h: str) -> bool:
        return h in ("localhost", "127.0.0.1", "example.com") or h.endswith(".example.com")

    # 2. Schema or namespace declaration context (e.g. xmlns, $schema)
    is_schema_context = bool(re.search(r"""(?:xmlns|\$schema|schemaLocation)\b""", snippet, re.I))
    if is_schema_context or any(is_trusted_schema_host(h) for h in parsed_hosts):
        if all(is_trusted_schema_host(h) or is_local_or_example(h) for h in parsed_hosts):
            return True

    # 3. Static template / footer navigation links
    is_link_tag = bool(re.search(r"""<a\s+[^>]*href=['"]http://""", snippet, re.I)) or "href=" in snippet
    is_template_or_footer = ext in (".html", ".htm") or "footer" in path_low
    if is_template_or_footer and is_link_tag:
        if all(is_bcgov_host(h) or is_local_or_example(h) for h in parsed_hosts):
            return True

    return False


_TEST_DIR_PARTS = frozenset({"__tests__", "tests", "test", "spec", "specs", "e2e", "fixtures", "mocks"})


def is_test_or_spec_path(path: str) -> bool:
    """Return True for unit/e2e test suites, specs, fixtures, and mock harnesses."""
    p = pathlib.PurePosixPath(path.replace("\\", "/"))
    if any(part.lower() in _TEST_DIR_PARTS for part in p.parts[:-1]):
        return True
    name = p.name.lower()
    return bool(
        re.search(r"(?:^|\.)(test|spec)\.[a-z0-9]+$", name)
        or name.startswith("test_")
        or name.endswith("_test.go")
    )


def is_tooling_subprocess_finding(path: str, check_id: str, title: str) -> bool:
    """Suppress subprocess/child_process SAST warnings inside developer/CI tooling scripts."""
    parts = [part.lower() for part in pathlib.PurePosixPath(path.replace("\\", "/")).parts[:-1]]
    if not any(part in ("scripts", "tools") for part in parts):
        return False
    return bool(
        re.search(r"child[-_ ]?process|subprocess|detect-child-process|exec-?sync|execfile", f"{check_id} {title}", re.I)
    )


def load_trivyignore(root: pathlib.Path) -> set[str]:
    """Load non-expired CVE/GHSA/AVD IDs from .github/.trivyignore, else .trivyignore."""
    ignored: set[str] = set()
    today = datetime.date.today()
    for rel in (".github/.trivyignore", ".trivyignore"):
        if not inside(root, rel):
            continue
        text = safe_text(root, rel) or ""
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            token = parts[0].upper()
            if not token:
                continue
            expired = False
            for part in parts[1:]:
                if part.lower().startswith("exp:"):
                    try:
                        exp_date = datetime.date.fromisoformat(part.split(":", 1)[1])
                        if exp_date < today:
                            expired = True
                    except ValueError:
                        pass
            if not expired:
                ignored.add(token)
        # Match Trivy's single-ignorefile precedence (.github/.trivyignore beats .trivyignore even if empty).
        break
    return ignored



def advisory_ids_from(*values: Any) -> list[str]:
    """Collect unique advisory IDs (GHSA, CVE, OSV) preserving order."""
    ids: list[str] = []
    seen: set[str] = set()
    for value in values:
        items = value if isinstance(value, (list, tuple, set)) else [value]
        for item in items:
            if isinstance(item, dict):
                item = item.get("value") or item.get("Value") or item.get("id") or item.get("identifier") or ""
            s = str(item or "").strip()
            key = s.upper()
            if s and key not in seen:
                seen.add(key)
                ids.append(s)
    return ids


def withdrawn_reason(record: dict) -> str | None:
    """Return a withdrawn timestamp (or 'withdrawn') when the advisory was retracted."""
    if not isinstance(record, dict):
        return None
    nested: list[dict] = [record]
    for key in ("security_advisory", "database_specific"):
        val = record.get(key)
        if isinstance(val, dict):
            nested.append(val)
    for obj in nested:
        for key in ("withdrawn", "withdrawn_at"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip() and val.strip().lower() not in ("false", "0", "none"):
                return val.strip()
    texts: list[Any] = []
    for obj in nested:
        texts.extend([obj.get("summary"), obj.get("details"), obj.get("description"),
                      obj.get("Description"), obj.get("Title"), obj.get("title")])
    for text in texts:
        raw = str(text or "")
        if re.search(r"(?i)(?:^|\n)\s*withdrawn advisory\b", raw) or re.search(
            r"(?i)this advisory has been withdrawn\b", raw
        ):
            return "withdrawn"
    return None


def _simple_version(value: str | None) -> tuple[int, ...] | None:
    s = str(value or "").strip()
    if s.startswith(("v", "V")) and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if not re.fullmatch(r"\d+(?:\.\d+)*", s):
        return None
    return tuple(int(part) for part in s.split("."))


def _version_cmp(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    n = max(len(left), len(right))
    a = left + (0,) * (n - len(left))
    b = right + (0,) * (n - len(right))
    return (a > b) - (a < b)


def _single_patched_version(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("identifier") or value.get("version") or value.get("name")
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "," in text or " " in text:
        return None
    return text if _simple_version(text) else None


def already_fixed_reason(record: dict, package: str | None, installed: str | None) -> str | None:
    """Return a reason when evidence shows the install is already patched or the alert is fixed.

    Conservative: uncertain version comparisons stay open findings. Trivy Status 'fixed'
    means a patch exists, not that this install is patched, so it is not used here.
    """
    if not isinstance(record, dict):
        return None
    state = str(record.get("state") or "").strip().lower()
    if state == "fixed":
        adv = record.get("security_advisory") if isinstance(record.get("security_advisory"), dict) else {}
        label = str(adv.get("ghsa_id") or record.get("id") or "advisory")
        return f"GitHub alert for {label} is already fixed; not an open finding."
    status = str(record.get("Status") or record.get("status") or "").strip().lower()
    if status in ("not_affected", "not-affected"):
        vid = str(record.get("VulnerabilityID") or record.get("id") or "advisory")
        pkg = f"{package or 'package'} {installed or ''}".strip()
        return f"{pkg} is not affected by {vid}; not an open finding."
    patched = None
    for raw in (
        record.get("FixedVersion"),
        record.get("first_patched_version"),
        (record.get("security_vulnerability") or {}).get("first_patched_version")
        if isinstance(record.get("security_vulnerability"), dict) else None,
    ):
        patched = _single_patched_version(raw)
        if patched:
            break
    inst = _simple_version(installed)
    if patched and inst is not None:
        pv = _simple_version(patched)
        if pv is not None and _version_cmp(inst, pv) >= 0:
            adv = record.get("security_advisory") if isinstance(record.get("security_advisory"), dict) else {}
            vid = str(
                record.get("VulnerabilityID") or record.get("id") or record.get("ghsa_id")
                or adv.get("ghsa_id") or "advisory"
            )
            return (
                f"{package or 'package'} {installed} is already at or past patched version "
                f"{patched} for {vid}; not an open finding."
            )
    return _osv_already_fixed_reason(record, package, installed)


def _osv_range_intervals(rng: dict) -> list[tuple[str, str | None, bool]] | None:
    """Split an OSV range's events into (introduced, end, end_inclusive) intervals.

    A later `introduced` starts a new interval (reintroduction). Unparseable
    event sequences return None so the caller leaves the finding open.
    """
    intervals: list[tuple[str, str | None, bool]] = []
    introduced: str | None = None
    for ev in rng.get("events") or []:
        if not isinstance(ev, dict):
            return None
        if "introduced" in ev:
            if introduced is not None:
                return None
            introduced = ev.get("introduced") or "0"
        if "fixed" in ev or "last_affected" in ev:
            if introduced is None:
                introduced = "0"
            if "fixed" in ev:
                intervals.append((introduced, ev.get("fixed"), False))
            else:
                intervals.append((introduced, ev.get("last_affected"), True))
            introduced = None
    if introduced is not None:
        intervals.append((introduced, None, False))
    return intervals


def _version_in_interval(installed: tuple[int, ...], introduced: str, end: str | None,
                         end_inclusive: bool) -> bool | None:
    intro_v = (0,) if str(introduced) in ("0", "0.0.0") else _simple_version(str(introduced))
    if intro_v is None:
        return None
    if _version_cmp(installed, intro_v) < 0:
        return False
    if end is None:
        return True
    end_v = _simple_version(str(end))
    if end_v is None:
        return None
    if end_inclusive:
        return _version_cmp(installed, end_v) <= 0
    return _version_cmp(installed, end_v) < 0


def _osv_already_fixed_reason(record: dict, package: str | None, installed: str | None) -> str | None:
    inst = _simple_version(installed)
    affected = record.get("affected")
    if inst is None or not isinstance(affected, list) or not affected:
        return None
    matching = [
        a for a in affected
        if isinstance(a, dict) and (
            not package or str((a.get("package") or {}).get("name") or "") in ("", package)
        )
    ]
    named = [a for a in matching if package and str((a.get("package") or {}).get("name") or "") == package]
    matching = named or matching
    if not matching:
        return None
    saw_interval = False
    for entry in matching:
        versions = {str(v) for v in (entry.get("versions") or [])}
        if installed is not None and str(installed) in versions:
            return None
        ranges = entry.get("ranges") or []
        if not ranges:
            return None
        for rng in ranges:
            if not isinstance(rng, dict):
                return None
            intervals = _osv_range_intervals(rng)
            if intervals is None:
                return None
            for intro, end, inclusive in intervals:
                inside = _version_in_interval(inst, intro, end, inclusive)
                if inside is None:
                    return None
                if inside:
                    return None
                saw_interval = True
    if not saw_interval:
        return None
    vid = str(record.get("id") or "advisory")
    return (
        f"{package or 'package'} {installed} is already past the patched version in {vid}; "
        "not an open finding."
    )



_SEVERITY_CONTEXT_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"missing-integrity", re.I), "Low",
     "Generic SRI audit rule; capped at Low pending confirmation that external assets are untrusted."),
    (re.compile(r"path-join-resolve-traversal", re.I), "Low",
     "Generic path.join/path.resolve audit rule; capped at Low pending taint confirmation."),
    (re.compile(r"direct-use-of-jinja2", re.I), "Low",
     "Generic jinja2 usage audit rule; capped at Low pending autoescape/input review."),
    (re.compile(r"insecure-object-assign", re.I), "Low",
     "Generic Object.assign audit rule; capped at Low pending untrusted-source confirmation."),
    (re.compile(r"renovate-missing-minimum-release-age", re.I), "Low",
     "Supply-chain hardening config suggestion rather than a runtime vulnerability."),
    (re.compile(r"django-no-csrf-token", re.I), "Low",
     "Generic template CSRF rule; capped at Low pending confirmation of Django form/middleware context."),
    (re.compile(r"express-check-csurf-middleware-usage", re.I), "Low",
     "Generic Express CSRF heuristic; capped at Low pending confirmation of API/stateless auth model."),
    (re.compile(r"(?:^|[._-])http-server(?:$|[._-])|use-of-http-server|no-https-server", re.I), "Low",
     "Generic HTTP server listener rule; capped at Low where TLS is typically terminated at ingress/proxy."),
)


def contextualize_semgrep_severity(check_id: str, path: str, raw_severity: str,
                                   has_django: bool = True,
                                   source: str = "semgrep") -> tuple[str, str | None]:
    """Downgrade generic/audit/low-signal Semgrep rules instead of taking severity verbatim."""
    norm_path = path.replace("\\", "/").lower()
    fname = pathlib.PurePosixPath(norm_path).name

    # Local (non-prod) docker-compose manifests are dev/local orchestration, not production specs.
    if (
        source in ("semgrep", "trivy")
        and re.match(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", fname)
        and not re.search(r"(?:^|[._/-])prod(?:uction)?(?:$|[._/-])", norm_path)
    ):
        if raw_severity in ("High", "Medium"):
            return "Low", "Local docker-compose manifest; verify production Kubernetes/OpenShift manifests separately."

    if source != "semgrep":
        return raw_severity, None

    # Django template CSRF rule firing when the repo has no Django app (e.g. static HTML docs).
    if re.search(r"django-no-csrf-token", check_id, re.I) and not has_django:
        if raw_severity in ("Critical", "High", "Medium"):
            return "Low", "Django CSRF rule fired in a repository without detected Django application files."

    for pattern, max_sev, reason in _SEVERITY_CONTEXT_RULES:
        if pattern.search(check_id):
            if SEVERITY_RANK.get(raw_severity, 3) < SEVERITY_RANK.get(max_sev, 3):
                return max_sev, reason
            return raw_severity, reason

    return raw_severity, None


class Compiler:
    def __init__(self, repo: str, root: pathlib.Path, evidence: pathlib.Path):
        self.repo = repo
        self.root = root
        self.evidence = evidence
        self.commit = self._commit()
        self.findings: list[dict] = []
        self.fixed: list[dict] = []
        self.questions: list[dict] = []
        self.coverage_gaps: list[str] = []
        self.tool_meta: dict[str, dict] = {}
        self.domain_counters: dict[str, int] = defaultdict(int)
        self._dedupe: set[str] = set()
        self._scope_source: dict[str, str] = {}
        self._withdrawn_advisories: dict[str, dict] = {}
        self._fixed_installs: dict[str, dict] = {}
        self.trivyignore: set[str] = load_trivyignore(root)
        self.notes = (evidence / "NOTES.txt").read_text(errors="replace") if (evidence / "NOTES.txt").is_file() else ""
        self.source_ok: dict[str, bool | None] = {
            "semgrep": None, "gitleaks": None, "osv-scanner": None, "trivy": None,
            "dependabot": None, "code-scanning": None, "secret-scanning": None,
        }
        self.sast_evidence, self.sast_default_setup_query_ok = detect_sast_evidence(
            root, evidence, self.notes,
        )
        self._has_django = self._detect_django()

    def _detect_django(self) -> bool:
        try:
            for p in self.root.rglob("manage.py"):
                if not any(part in ("node_modules", ".git", "venv", ".venv") for part in p.parts):
                    return True
            for p in self.root.rglob("settings.py"):
                if not any(part in ("node_modules", ".git", "venv", ".venv") for part in p.parts):
                    text = safe_text(self.root, str(p.relative_to(self.root))) or ""
                    if "INSTALLED_APPS" in text or "MIDDLEWARE" in text:
                        return True
        except OSError:
            pass
        return False

    def _commit(self) -> str:
        try:
            return subprocess.check_output(
                ["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True,
                stderr=subprocess.DEVNULL,
            ).strip() or "unknown"
        except (OSError, subprocess.CalledProcessError):
            return "unknown"

    def _next_id(self, domain: str) -> str:
        prefix = DOMAIN_PREFIX.get(domain, domain.upper()[:6])
        self.domain_counters[prefix] += 1
        n = self.domain_counters[prefix]
        if self.repo == "bcgov/nr-fom" and prefix in ("AUTH", "CRYPTO") and n == 1:
            self.domain_counters[prefix] += 1
            n = self.domain_counters[prefix]
        return f"{prefix}-{n:03d}"

    def _add_finding(self, *, domain: str, severity: str, title: str, evidence: list,
                     impact: str, recommendation: str, source: str, cwes: list[int] | None = None,
                     dedupe_key: str | None = None, finding_id: str | None = None,
                     package: str | None = None, dependency_scope: str | None = None,
                     advisory_ids: list[str] | None = None, rule_id: str | None = None,
                     raw_severity: str | None = None, severity_context: str | None = None,
                     authz_verification: str | None = None) -> str | None:
        if not evidence:
            return None
        key = dedupe_key or f"{source}|{title}|{evidence[0].get('file')}|{evidence[0].get('line')}"
        if key in self._dedupe:
            return None
        self._dedupe.add(key)
        fid = finding_id or self._next_id(domain)
        entry = {
            "id": fid,
            "domain": DOMAIN_PREFIX.get(domain, domain.upper()[:6]),
            "severity": severity if severity in SEVERITY_RANK else "Low",
            "title": title[:200],
            "evidence": evidence,
            "impact": impact.strip() or "Scanner reported this issue; impact not further assessed.",
            "recommendation": recommendation.strip() or "Review and remediate per scanner guidance.",
            "source": source,
        }
        if rule_id:
            entry["rule_id"] = rule_id
        if raw_severity and raw_severity != entry["severity"]:
            entry["raw_severity"] = raw_severity
        if severity_context:
            entry["severity_context"] = severity_context
        if authz_verification:
            entry["authz_verification"] = authz_verification
        if package:
            entry["package"] = package
        if domain == "dependencies" or DOMAIN_PREFIX.get(domain) == "DEPS":
            ev0 = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
            scope, source = classify_dependency_scope_result(
                self.root, ev0.get("file"), package, hint=dependency_scope,
            )
            entry["dependency_scope"] = scope
            self._scope_source[fid] = source
        if advisory_ids:
            entry["advisory_ids"] = advisory_ids_from(*advisory_ids)
        if cwes:
            entry["cwe"] = [f"CWE-{c}" for c in cwes]
            cats = owasp_for_cwes(cwes)
            if cats:
                entry["owasp"] = cats
        self.findings.append(entry)
        return fid

    def _merge_scope_into_existing(self, package: str, advisory_ids: list[str], hint: str | None) -> None:
        """Apply later scope evidence (e.g. Dependabot) to a finding already kept by dedupe."""
        if hint not in (RUNTIME_SCOPE, DEVELOPMENT_SCOPE) or not package:
            return
        needles = {a.upper() for a in advisory_ids if a}
        for finding in self.findings:
            if finding.get("package") != package:
                continue
            if finding.get("domain") not in ("DEPS", "dependencies"):
                continue
            blob = " ".join(
                str(finding.get(k) or "") for k in ("id", "title", "impact", "recommendation")
            ).upper()
            if needles and not any(n in blob for n in needles):
                continue
            fid = finding.get("id") or ""
            scope, source = merge_dependency_scope(
                finding.get("dependency_scope"), self._scope_source.get(fid),
                hint, "hint",
            )
            finding["dependency_scope"] = scope
            if fid:
                self._scope_source[fid] = source

    def _register_withdrawn(self, entry: dict, ids: list[str]) -> None:
        for item in advisory_ids_from(*ids, *(entry.get("advisory_ids") or [])):
            self._withdrawn_advisories[item.upper()] = entry

    def _existing_withdrawn(self, ids: list[str]) -> dict | None:
        for item in advisory_ids_from(*ids):
            found = self._withdrawn_advisories.get(item.upper())
            if found:
                return found
        return None

    def _install_key(self, lock: str | None, package: str | None,
                     installed: str | None, advisory_id: str) -> str:
        return f"{lock or ''}|{package or ''}|{installed or ''}|{advisory_id.upper()}"

    def _register_fixed_install(self, entry: dict, ids: list[str], *, lock: str | None,
                                package: str | None, installed: str | None) -> None:
        for item in advisory_ids_from(*ids, *(entry.get("advisory_ids") or [])):
            self._fixed_installs[self._install_key(lock, package, installed, item)] = entry

    def _existing_fixed_install(self, ids: list[str], *, lock: str | None,
                                package: str | None, installed: str | None) -> dict | None:
        for item in advisory_ids_from(*ids):
            found = self._fixed_installs.get(self._install_key(lock, package, installed, item))
            if found:
                return found
        return None

    def _finding_matches_advisory(self, finding: dict, ids: list[str]) -> bool:
        needles = {item.upper() for item in advisory_ids_from(*ids)}
        if not needles:
            return False
        stored = {item.upper() for item in (finding.get("advisory_ids") or [])}
        if stored:
            return bool(needles & stored)
        blob = " ".join(
            str(finding.get(k) or "") for k in ("title", "impact", "recommendation")
        )
        for needle in needles:
            if re.search(r"(?<![A-Za-z0-9-])" + re.escape(needle) + r"(?![A-Za-z0-9-])", blob, re.I):
                return True
        return False

    def _finding_lock(self, finding: dict) -> str | None:
        evs = finding.get("evidence") or []
        if evs and isinstance(evs[0], dict):
            return evs[0].get("file")
        return None

    def _reclassify_open_findings(
        self, ids: list[str], *, package: str | None, reason: str,
        lock: str | None = None, installed: str | None = None, all_installs: bool = False,
    ) -> list[dict]:
        moved: list[dict] = []
        remaining: list[dict] = []
        for finding in self.findings:
            if finding.get("domain") not in ("DEPS", "dependencies"):
                remaining.append(finding)
                continue
            if package and finding.get("package") and finding.get("package") != package:
                remaining.append(finding)
                continue
            if not all_installs:
                finding_lock = self._finding_lock(finding)
                if lock and finding_lock and finding_lock != lock:
                    remaining.append(finding)
                    continue
            if not self._finding_matches_advisory(finding, ids):
                remaining.append(finding)
                continue
            ev0 = (finding.get("evidence") or [{}])[0] if finding.get("evidence") else {}
            entry = {
                "id": finding.get("id"),
                "file": ev0.get("file") if isinstance(ev0, dict) else None,
                "line": ev0.get("line") if isinstance(ev0, dict) else None,
                "snippet": (ev0.get("snippet") if isinstance(ev0, dict) else "") or "",
                "note": reason,
                "package": finding.get("package") or package,
                "source": finding.get("source"),
                "domain": "DEPS",
                "disposition": "not_a_finding",
                "advisory_ids": advisory_ids_from(*(finding.get("advisory_ids") or []), *ids),
            }
            self.fixed.append(entry)
            moved.append(entry)
        self.findings = remaining
        return moved

    def _record_not_a_finding(
        self, *, ids: list[str], package: str | None, evidence: list,
        reason: str, source: str, kind: str, lock: str | None = None,
        installed: str | None = None,
    ) -> dict:
        if kind == "withdrawn":
            moved = self._reclassify_open_findings(
                ids, package=package, reason=reason, all_installs=True,
            )
            existing = self._existing_withdrawn(ids)
            if existing:
                self._register_withdrawn(existing, ids)
                for entry in moved:
                    self._register_withdrawn(entry, ids)
                return existing
            if moved:
                for entry in moved:
                    self._register_withdrawn(entry, ids)
                return moved[0]
        else:
            existing = self._existing_fixed_install(ids, lock=lock, package=package, installed=installed)
            if existing:
                return existing
            moved = self._reclassify_open_findings(
                ids, package=package, reason=reason, lock=lock, installed=installed, all_installs=False,
            )
            if moved:
                for entry in moved:
                    self._register_fixed_install(entry, ids, lock=lock, package=package, installed=installed)
                return moved[0]
        ev0 = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
        entry = {
            "id": self._next_id("dependencies"),
            "file": ev0.get("file"),
            "line": ev0.get("line"),
            "snippet": ev0.get("snippet") or "",
            "note": reason,
            "package": package,
            "source": source,
            "domain": "DEPS",
            "disposition": "not_a_finding",
            "advisory_ids": advisory_ids_from(*ids),
        }
        self.fixed.append(entry)
        if kind == "withdrawn":
            self._register_withdrawn(entry, ids)
        else:
            self._register_fixed_install(entry, ids, lock=lock, package=package, installed=installed)
        return entry

    def _handle_dependency_advisory(
        self, *, record: dict, advisory_id: str, aliases: list | None = None,
        package: str | None, installed: str | None, evidence: list, source: str,
        lock: str | None = None, lock_dir: str | None = None,
    ) -> bool:
        """Record withdrawn or already-fixed advisories as not-a-finding. True means do not add an open finding."""
        ids = advisory_ids_from(advisory_id, aliases or [])
        withdrawn = withdrawn_reason(record)
        if withdrawn or self._existing_withdrawn(ids):
            when = "" if not withdrawn or withdrawn.lower() == "withdrawn" else f" at {withdrawn}"
            reason = (
                f"Advisory {advisory_id} withdrawn{when}; not a finding."
                if withdrawn else
                (self._existing_withdrawn(ids) or {}).get("note") or f"Advisory {advisory_id} withdrawn; not a finding."
            )
            self._record_not_a_finding(
                ids=ids, package=package, evidence=evidence, reason=reason,
                source=source, kind="withdrawn", lock=lock, installed=installed,
            )
            return True
        already = already_fixed_reason(record, package, installed)
        if already:
            self._record_not_a_finding(
                ids=ids, package=package, evidence=evidence, reason=already,
                source=source, kind="already_fixed", lock=lock, installed=installed,
            )
            return True
        if self._existing_fixed_install(ids, lock=lock, package=package, installed=installed):
            return True
        return False

    def _mark_source(self, name: str, ok: bool, version: str | None = None, count: int = 0, detail: str = ""):
        self.source_ok[name] = ok
        self.tool_meta[name] = {"ok": ok, "version": version or "unknown", "count": count, "detail": detail}

    def _notes_mention_failure(self, name: str) -> str | None:
        for line in self.notes.splitlines():
            low = line.lower()
            if name not in low and name.replace("-", " ") not in low:
                continue
            if "403" in line or "unavailable" in low or "not installed" in low or "failed" in low:
                return line.strip()
        return None

    def _find_lockfile(self) -> str | None:
        for name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock",
                     "Pipfile.lock", "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock"):
            if (self.root / name).is_file():
                return name
            for p in self.root.glob(f"*/{name}"):
                return str(p.relative_to(self.root))
        return None

    def _line_for_package(self, lock: str | None, pkg: str) -> int:
        if not lock or not pkg:
            return 1
        try:
            lines = (safe_text(self.root, lock) or "").splitlines()
        except OSError:
            return 1
        patterns = [
            re.compile(rf"node_modules/{re.escape(pkg)}\""),
            re.compile(rf"node_modules/{re.escape(pkg)}/"),
            re.compile(rf'^[\s]*"{re.escape(pkg)}@'),
            re.compile(rf'^[\s]*"{re.escape(pkg)}":'),
            re.compile(re.escape(pkg)),
        ]
        for pat in patterns:
            for i, line in enumerate(lines, 1):
                if pat.search(line):
                    return i
        return 1


    def ingest_semgrep(self):
        data = load_json(self.evidence / "semgrep.json")
        if data is None:
            self._mark_source("semgrep", False, detail=self._notes_mention_failure("semgrep") or "semgrep.json missing or unusable")
            return
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            self._mark_source("semgrep", False, detail="semgrep.json is not a usable results object")
            return
        scanned = (data.get("paths") or {}).get("scanned") or []
        if not scanned:
            self._mark_source("semgrep", False, detail="semgrep.json has no scanned paths")
            return
        results = data["results"]
        self._mark_source("semgrep", True, version=str(data.get("version") or "semgrep"),
                          count=len(results), detail=f"scanned {len(scanned)} path(s)")
        for r in results:
            if not isinstance(r, dict):
                continue
            extra = r.get("extra") or {}
            meta = extra.get("metadata") or {}
            path = rel_path(str(r.get("path") or ""), self.root)
            start = r.get("start") or {}
            line = start.get("line") if isinstance(start, dict) else None
            if not path or not isinstance(line, int):
                continue
            ev = cite(self.root, path, line, extra.get("lines") or "")
            if not ev:
                continue
            cwes = extract_cwes(meta.get("cwe") or meta.get("cwe_ids") or extra.get("cwe"))
            check_id = str(r.get("check_id") or "semgrep")
            message = str(extra.get("message") or meta.get("message") or check_id)
            title = message.split("\n")[0][:160] or check_id
            snip = ev.get("snippet") or extra.get("lines") or ""
            if is_allowlisted_action_tag(snip, title):
                continue
            if is_internal_secrets_inherit(self.root, path, line, title):
                continue
            if is_ignorable_plaintext_http(path, snip, title):
                continue
            if is_test_or_spec_path(path):
                continue
            if is_tooling_subprocess_finding(path, check_id, title):
                continue
            raw_severity = normalize_severity(extra.get("severity") or meta.get("impact"))
            severity, severity_context = contextualize_semgrep_severity(
                check_id, path, raw_severity, has_django=self._has_django,
            )
            domain = self._semgrep_domain(check_id, meta, path)
            if domain in ("secrets", "cryptography") or re.search(
                    r"secret|password|passwd|credential|token|api.?key|private.?key|hardcoded", check_id, re.I):
                ev["snippet"] = "[redacted: possible credential]"
            impact = message.split("\n")[0][:240]
            if cwes:
                impact += " CWE: " + ", ".join(f"CWE-{c}" for c in cwes[:5])
            cats = owasp_for_cwes(cwes)
            if cats:
                impact += " OWASP: " + ", ".join(cats)
            fix = meta.get("fix") or meta.get("fix_message") or meta.get("remediation")
            refs = meta.get("references") or meta.get("source") or []
            if isinstance(refs, str):
                refs = [refs]
            if fix:
                recommendation = str(fix)[:400]
            elif refs:
                recommendation = f"Follow Semgrep rule guidance for {check_id}: {refs[0]}"
            else:
                recommendation = f"Remediate per Semgrep rule {check_id}; prefer safe APIs and validate inputs."
            self._add_finding(
                domain=domain, severity=severity, title=message.split("\n")[0][:160] or check_id,
                evidence=[ev], impact=impact, recommendation=recommendation, source="semgrep",
                cwes=cwes, dedupe_key=f"semgrep|{check_id}|{path}|{line}",
                rule_id=check_id, raw_severity=raw_severity, severity_context=severity_context,
            )

    def _semgrep_domain(self, check_id: str, meta: dict, path: str) -> str:
        cid = check_id.lower()
        tech = " ".join(str(x) for x in (meta.get("technology") or [])).lower()
        blob = f"{cid} {tech} {path.lower()}"
        if any(x in blob for x in ("github-actions", "github_actions", "pull_request_target", "actions.", "renovate", "package_managers")):
            return "cicd"
        if re.search(r"\bworkflow\b", blob):
            return "cicd"
        if any(x in blob for x in ("docker", "kubernetes", "k8s", "helm", "openshift", "dockerfile", "allowprivilege")) or re.search(r"\b(?:docker-)?compose\b", blob):
            return "containers-iac"
        if any(x in blob for x in ("cors", "helmet", "debug", "cookie", "security-header", "missing-integrity", "csrf", "csurf", "http-server", "insecure-http")):
            return "configuration"
        if re.search(r"\b(?:jwt|auth|oidc|saml)\b", blob):
            return "authn"
        if re.search(r"\b(?:crypto|cipher|encrypt|rsa|aes|hash|hmac)\b", blob):
            return "cryptography"
        if any(x in blob for x in ("secret", "password", "api-key", "apikey", "hardcoded")):
            return "secrets"
        if re.search(r"\b(?:log|pii|gdpr)\b", blob) or "console.log" in blob:
            return "logging-data"
        if any(x in blob for x in ("sql", "xss", "eval", "exec", "command", "ldap", "xpath", "ssti", "object.assign", "inject", "traversal", "path-join")):
            return "injection"
        return "injection"


    def ingest_gitleaks(self):
        data = load_json(self.evidence / "gitleaks.json")
        fail = self._notes_mention_failure("gitleaks")
        if data is None:
            self._mark_source("gitleaks", False, detail=fail or "gitleaks.json missing")
            return
        if isinstance(data, dict) and data == {}:
            if fail:
                self._mark_source("gitleaks", False, detail=fail)
            else:
                self._mark_source("gitleaks", True, version="gitleaks", count=0, detail="clean scan")
            return
        if not isinstance(data, list):
            self._mark_source("gitleaks", False, detail="gitleaks.json is not a list")
            return
        if not data and fail:
            self._mark_source("gitleaks", False, detail=fail)
            return
        self._mark_source("gitleaks", True, version="gitleaks", count=len(data),
                          detail="clean scan" if not data else f"{len(data)} leak(s)")
        for hit in data:
            if not isinstance(hit, dict):
                continue
            path = rel_path(str(hit.get("File") or hit.get("FilePath") or ""), self.root)
            line = hit.get("StartLine") or hit.get("Line")
            if not path or not isinstance(line, int):
                continue
            ev = cite(self.root, path, line, "")
            if not ev:
                continue
            ev["snippet"] = "[redacted match]"
            rule = str(hit.get("RuleID") or hit.get("Description") or "gitleaks")
            self._dedupe.add(f"secret_loc|{path}|{line}")
            self._add_finding(
                domain="secrets", severity="High",
                title=f"Potential secret detected ({rule})",
                evidence=[ev],
                impact="Hardcoded credentials in the repository can be extracted from git history and used for unauthorized access.",
                recommendation="Remove the secret, rotate the credential, and add a detection rule or pre-commit hook to prevent recurrence.",
                source="gitleaks", cwes=[798],
                dedupe_key=f"gitleaks|{rule}|{path}|{line}",
            )

    def ingest_osv(self):
        data = load_json(self.evidence / "osv-scanner.json")
        fail = self._notes_mention_failure("osv-scanner")
        if data is None or data == {}:
            self._mark_source("osv-scanner", False, detail=fail or "osv-scanner.json missing or empty object")
            return
        if not isinstance(data, dict):
            self._mark_source("osv-scanner", False, detail="osv-scanner.json unexpected shape")
            return
        vulns = []
        for block in data.get("results") or []:
            if not isinstance(block, dict):
                continue
            source = (block.get("source") or {}).get("path") or ""
            for pkg in block.get("packages") or []:
                if not isinstance(pkg, dict):
                    continue
                info = pkg.get("package") or {}
                name = info.get("name") or "unknown"
                version = info.get("version") or "?"
                for v in pkg.get("vulnerabilities") or []:
                    if isinstance(v, dict):
                        vulns.append((source, name, version, v))
        self._mark_source("osv-scanner", True, version="osv-scanner", count=len(vulns),
                          detail=fail or f"{len(vulns)} advisory hit(s)")
        for source, name, version, v in vulns:
            vid = str(v.get("id") or "OSV")
            aliases = v.get("aliases") or []
            if vid.upper() in self.trivyignore or any(str(a).upper() in self.trivyignore for a in aliases):
                continue
            summary = str(v.get("summary") or v.get("details") or vid).split("\n")[0][:160]
            sev = normalize_severity((v.get("database_specific") or {}).get("severity"))
            cwes = extract_cwes((v.get("database_specific") or {}).get("cwe_ids") or v.get("cwe_ids"))
            lock = rel_path(source, self.root) or self._find_lockfile()
            line = self._line_for_package(lock, name) if lock else 1
            ev = cite(self.root, lock, line, name) if lock else None
            if not ev:
                continue
            lock_dir = str(pathlib.PurePosixPath(lock).parent)
            ids = advisory_ids_from(vid, aliases)
            if self._handle_dependency_advisory(
                record=v, advisory_id=vid, aliases=aliases, package=name,
                installed=None if version == "?" else version, evidence=[ev],
                source="osv-scanner", lock=lock, lock_dir=lock_dir,
            ):
                continue
            impact = summary
            if cwes:
                impact += " CWE: " + ", ".join(f"CWE-{c}" for c in cwes[:4])
            if aliases:
                impact += " Aliases: " + ", ".join(str(a) for a in aliases[:4]) + "."
            self._add_finding(
                domain="dependencies", severity=sev,
                title=f"{name} {version} affected by {vid}",
                evidence=[ev], impact=impact,
                recommendation=f"Upgrade {name} from {version} to a patched release per {vid}.",
                source="osv-scanner", cwes=cwes or [1104],
                dedupe_key=f"dep|{lock}|{name}|{version}|{vid}",
                package=name, advisory_ids=ids,
            )
            lock_dir = str(pathlib.PurePosixPath(lock).parent)
            self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{name}|{vid.upper()}")
            self._dedupe.add(f"dep_dir_adv|{lock_dir}|{vid.upper()}")
            # Record aliases (e.g. CVE ids) so Trivy, Dependabot, and Trivy code-scanning do not re-add the same advisory.
            for alias in aliases:
                self._dedupe.add(f"dep|{lock}|{name}|{version}|{alias}")
                self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{name}|{str(alias).upper()}")
                self._dedupe.add(f"dep_dir_adv|{lock_dir}|{str(alias).upper()}")


    def ingest_trivy(self):
        data = load_json(self.evidence / "trivy.json")
        fail = self._notes_mention_failure("trivy")
        if data is None or data == {}:
            self._mark_source("trivy", False, detail=fail or "trivy.json missing or empty object")
            return
        if not isinstance(data, dict):
            self._mark_source("trivy", False, detail="trivy.json unexpected shape")
            return
        version = ((data.get("Trivy") or {}) if isinstance(data.get("Trivy"), dict) else {}).get("Version") or "trivy"
        results = data.get("Results") or []
        vuln_n = mis_n = 0
        for block in results:
            if not isinstance(block, dict):
                continue
            target = str(block.get("Target") or "")
            for v in block.get("Vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                vuln_n += 1
                pkg = str(v.get("PkgName") or "package")
                ver = str(v.get("InstalledVersion") or "?")
                vid = str(v.get("VulnerabilityID") or "CVE")
                if vid.upper() in self.trivyignore:
                    continue
                if str(v.get("Status") or "").lower() in ("will_not_fix", "end_of_life"):
                    continue
                title = str(v.get("Title") or vid)[:160]
                sev = normalize_severity(v.get("Severity"))
                desc = str(v.get("Description") or title)[:300]
                cwes = extract_cwes(v.get("CweIDs") or v.get("CweID"))
                lock = rel_path(target, self.root) or self._find_lockfile()
                line = self._line_for_package(lock, pkg) if lock else 1
                ev = cite(self.root, lock, line, pkg) if lock else None
                if not ev:
                    continue
                alt = f"dep|{lock}|{pkg}|{ver}|{vid}"
                aliases = v.get("Identifiers") or v.get("ExtraIdentifiers") or []
                if isinstance(aliases, list):
                    alias_ids = advisory_ids_from(vid, aliases)
                else:
                    alias_ids = advisory_ids_from(vid)
                lock_dir = str(pathlib.PurePosixPath(lock).parent)
                if self._handle_dependency_advisory(
                    record=v, advisory_id=vid, aliases=alias_ids, package=pkg,
                    installed=None if ver == "?" else ver, evidence=[ev],
                    source="trivy", lock=lock, lock_dir=lock_dir,
                ):
                    continue
                if alt in self._dedupe:
                    continue
                fixed = v.get("FixedVersion")
                rec = f"Upgrade {pkg} to {fixed}." if fixed else f"Upgrade {pkg} to a patched release per {vid}."
                self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{vid.upper()}")
                self._dedupe.add(f"dep_dir_adv|{lock_dir}|{vid.upper()}")
                self._add_finding(
                    domain="dependencies", severity=sev,
                    title=f"{pkg} {ver}: {title}",
                    evidence=[ev], impact=desc, recommendation=rec,
                    source="trivy", cwes=cwes or [1104], dedupe_key=alt,
                    package=pkg, advisory_ids=alias_ids,
                )
            for m in block.get("Misconfigurations") or []:
                if not isinstance(m, dict):
                    continue
                mis_n += 1
                path = rel_path(str(m.get("Filepath") or target), self.root)
                cause = m.get("CauseMetadata") or {}
                line = cause.get("StartLine") or m.get("StartLine") or 1
                if not path or not isinstance(line, int):
                    continue
                ev = cite(self.root, path, line, m.get("Title") or "")
                if not ev:
                    continue
                mid = str(m.get("ID") or m.get("AVDID") or "trivy-misconfig")
                if mid.upper() in self.trivyignore:
                    continue
                m_title = str(m.get("Title") or mid)[:160]
                m_snip = ev.get("snippet") or ""
                if is_allowlisted_action_tag(m_snip, m_title):
                    continue
                if is_internal_secrets_inherit(self.root, path, line, m_title):
                    continue
                if is_ignorable_plaintext_http(path, m_snip, m_title):
                    continue
                domain = "cicd" if path.startswith(".github/") else "containers-iac"
                raw_m_sev = normalize_severity(m.get("Severity"))
                m_sev, m_ctx = contextualize_semgrep_severity(mid, path, raw_m_sev, has_django=self._has_django, source="trivy")
                self._add_finding(
                    domain=domain, severity=m_sev,
                    title=m_title,
                    evidence=[ev],
                    impact=str(m.get("Message") or m.get("Description") or mid)[:300],
                    recommendation=str(m.get("Resolution") or "Apply the Trivy misconfiguration remediation.")[:400],
                    source="trivy", cwes=extract_cwes(m.get("CweIDs")) or [16],
                    dedupe_key=f"trivy-mis|{mid}|{path}|{line}",
                    rule_id=mid, raw_severity=raw_m_sev, severity_context=m_ctx,
                )
        self._mark_source("trivy", True, version=str(version), count=vuln_n + mis_n,
                          detail=f"{vuln_n} vuln(s), {mis_n} misconfig(s)")

    def _cite_dast_target(self, raw_target: str, text: str, source: str) -> dict | None:
        """Anchor a URL-based DAST alert (ZAP/Nuclei) to the repo's scan workflow or manifest."""
        wf_dir = self.root / ".github" / "workflows"
        wf_files = (sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))) if wf_dir.is_dir() else []
        chosen_rel: str | None = None
        chosen_line = 1
        for wf in wf_files:
            rel = str(wf.relative_to(self.root))
            wf_text = safe_text(self.root, rel) or ""
            for idx, ln in enumerate(wf_text.splitlines(), 1):
                if re.search(r"scan-url|zaproxy|nuclei", ln, re.I):
                    chosen_rel, chosen_line = rel, idx
                    break
            if chosen_rel:
                break
        if not chosen_rel and wf_files:
            chosen_rel = str(wf_files[0].relative_to(self.root))
        if not chosen_rel:
            for candidate in ("README.md", "package.json", "bcgovpubcode.yml", "docker-compose.yml"):
                if (self.root / candidate).is_file():
                    chosen_rel = candidate
                    break
        if not chosen_rel:
            for p in sorted(self.root.rglob("*")):
                if p.is_file() and ".git" not in p.parts:
                    chosen_rel = str(p.relative_to(self.root))
                    break
        if not chosen_rel:
            return None
        ev = cite(self.root, chosen_rel, chosen_line, "")
        if ev:
            ev["snippet"] = f"[{source.upper()}] {raw_target}: {text}".strip(": ")[:240]
        return ev

    def _code_scanning_alert_gap(self) -> str:
        """403/unavailable is a gap in alert contents, not proof that SAST is absent."""
        base = (
            "GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). "
            "This is a coverage gap for alert contents, not proof that SAST is absent."
        )
        listed = format_sast_evidence(self.sast_evidence)
        if listed:
            return base + f" In-repo SAST evidence: {listed}."
        extra = (
            " No CodeQL, Sonar, or Trivy workflow or GitHub code scanning default setup "
            "was detected in the clone"
        )
        if self.sast_default_setup_query_ok is False:
            extra += "; the Actions workflow list could not be read, so default setup could not be confirmed"
        elif self.sast_default_setup_query_ok is True:
            extra += " or the Actions workflow list"
        extra += "."
        return base + extra

    def ingest_github_alerts(self):
        for name in ("dependabot", "code-scanning", "secret-scanning"):
            data = load_json(self.evidence / f"{name}.json")
            fail = self._notes_mention_failure(name)
            if fail and ("403" in fail or "unavailable" in fail.lower()):
                self._mark_source(name, False, detail=fail)
                if name == "code-scanning":
                    self.coverage_gaps.append(self._code_scanning_alert_gap())
                else:
                    self.coverage_gaps.append(
                        f"GitHub's own alert list was not read ({name}: HTTP 403 or unavailable). "
                        "Public scanner proxy used instead."
                    )
                continue
            if isinstance(data, list):
                self._mark_source(name, True, version="github-api", count=len(data),
                                  detail=f"{len(data)} open alert(s)")
                for alert in data:
                    self._add_github_alert(name, alert)
            elif data is None:
                self._mark_source(name, False, detail=fail or f"{name}.json missing")
                self.coverage_gaps.append(f"GitHub's own alert list was not read ({name} evidence missing).")
            else:
                self._mark_source(name, True, version="github-api", count=0, detail="empty list")

    def _add_github_alert(self, kind: str, alert):
        if not isinstance(alert, dict):
            return
        if kind == "dependabot":
            dep = alert.get("dependency") or {}
            pkg = (dep.get("package") or {}).get("name") or "dependency"
            adv = alert.get("security_advisory") or {}
            ghsa = str(adv.get("ghsa_id") or "GHSA")
            cve_id = str(adv.get("cve_id") or "")
            if ghsa.upper() in self.trivyignore or (cve_id and cve_id.upper() in self.trivyignore):
                return
            sev = normalize_severity(adv.get("severity"))
            summary = str(adv.get("summary") or ghsa)[:160]
            lock = rel_path(str(dep.get("manifest_path") or ""), self.root) or self._find_lockfile()
            if not lock:
                return
            lock_dir = str(pathlib.PurePosixPath(lock).parent)
            scope_hint = str(dep.get("scope") or "").strip().lower()
            if scope_hint not in (RUNTIME_SCOPE, DEVELOPMENT_SCOPE):
                scope_hint = None
            line = self._line_for_package(lock, pkg)
            ev = cite(self.root, lock, line, pkg)
            if not ev:
                return
            aliases = advisory_ids_from(ghsa, cve_id, adv.get("identifiers"))
            installed = (
                str(dep.get("version") or (dep.get("package") or {}).get("version") or "") or None
            )
            if self._handle_dependency_advisory(
                record=alert, advisory_id=ghsa, aliases=aliases, package=pkg,
                installed=installed, evidence=[ev], source="dependabot",
                lock=lock, lock_dir=lock_dir,
            ):
                return
            if (f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{ghsa.upper()}" in self._dedupe
                    or (cve_id and f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{cve_id.upper()}" in self._dedupe)):
                self._merge_scope_into_existing(pkg, [ghsa, cve_id], scope_hint)
                return
            self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{ghsa.upper()}")
            self._dedupe.add(f"dep_dir_adv|{lock_dir}|{ghsa.upper()}")
            if cve_id:
                self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{cve_id.upper()}")
                self._dedupe.add(f"dep_dir_adv|{lock_dir}|{cve_id.upper()}")
            self._add_finding(
                domain="dependencies", severity=sev, title=f"{pkg}: {summary}",
                evidence=[ev], impact=str(adv.get("description") or summary)[:400],
                recommendation=f"Upgrade {pkg} per {ghsa}.", source="dependabot",
                cwes=extract_cwes(adv.get("cve_id")) or [1104],
                dedupe_key=f"dep|{lock}|{pkg}|{(dep.get('manifest_path') or '')}|{ghsa}",
                package=pkg,
                dependency_scope=scope_hint if scope_hint in (RUNTIME_SCOPE, DEVELOPMENT_SCOPE) else None,
                advisory_ids=aliases,
            )
        elif kind == "secret-scanning":
            candidates: list[dict] = []
            for item in (alert.get("resolved_locations") or []):
                if isinstance(item, dict):
                    candidates.append(item)
            first_loc = alert.get("first_location_detected")
            if isinstance(first_loc, dict):
                if isinstance(first_loc.get("details"), dict):
                    candidates.append(first_loc["details"])
                candidates.append(first_loc)
            if isinstance(alert.get("location"), dict):
                candidates.append(alert["location"])
            mri_loc = (alert.get("most_recent_instance") or {}).get("location")
            if isinstance(mri_loc, dict):
                candidates.append(mri_loc)

            path, line = None, 1
            for cand in candidates:
                p = rel_path(str(cand.get("path") or ""), self.root)
                ln = cand.get("start_line") or cand.get("line") or 1
                if p and isinstance(ln, int):
                    path, line = p, ln
                    break
            if not path:
                return
            if f"secret_loc|{path}|{line}" in self._dedupe:
                return
            ev = cite(self.root, path, line, "")
            if not ev:
                return
            ev["snippet"] = "[redacted match]"
            secret_type = str(alert.get("secret_type_display_name") or alert.get("secret_type") or "secret-scanning")
            self._dedupe.add(f"secret_loc|{path}|{line}")
            self._add_finding(
                domain="secrets", severity="High",
                title=f"Potential secret detected ({secret_type})",
                evidence=[ev],
                impact="Hardcoded credentials in the repository can be extracted from git history and used for unauthorized access.",
                recommendation="Remove the secret, rotate the credential, and add a detection rule or pre-commit hook to prevent recurrence.",
                source="secret-scanning", cwes=[798],
                dedupe_key=f"secret-scanning|{secret_type}|{path}|{line}",
            )
        elif kind == "code-scanning":
            tool_name = str(((alert.get("tool") or {}).get("name")) or "").strip().lower()
            if "zap" in tool_name:
                source = "zap"
            elif "nuclei" in tool_name:
                source = "nuclei"
            elif "semgrep" in tool_name:
                source = "semgrep"
            elif "trivy" in tool_name:
                source = "trivy"
            else:
                source = "codeql"

            rule = alert.get("rule") or {}
            rule_id = str(rule.get("id") or "code-scanning")
            if rule_id.upper() in self.trivyignore:
                return
            most = alert.get("most_recent_instance") or {}
            loc = most.get("location") or {}
            raw_loc_path = str(loc.get("path") or "")
            line = int(loc.get("start_line") or 1)
            msg = most.get("message", {})
            text = msg.get("text") if isinstance(msg, dict) else ""
            help_text = str(rule.get("help") or rule.get("full_description") or rule.get("description") or rule.get("name") or text or "Code scanning alert")
            title = str(rule.get("description") or rule.get("name") or text or rule_id).split("\n")[0][:160]

            path = rel_path(raw_loc_path, self.root) if raw_loc_path else None
            ev = cite(self.root, path, line, text or "") if path else None
            if ev is None and source in ("zap", "nuclei") and raw_loc_path:
                ev = self._cite_dast_target(raw_loc_path, text or title, source)
                if not ev:
                    return
                dedupe_loc = f"{raw_loc_path}|{line}|{text[:80]}"
                domain_path = ""
            else:
                if not path or not ev:
                    return
                snip = ev.get("snippet") or text or ""
                if is_allowlisted_action_tag(snip, title):
                    return
                if is_internal_secrets_inherit(self.root, path, line, title):
                    return
                if is_ignorable_plaintext_http(path, snip, title):
                    return
                if is_test_or_spec_path(path):
                    return
                if is_tooling_subprocess_finding(path, rule_id, title):
                    return
                if f"semgrep|{rule_id}|{path}|{line}" in self._dedupe or f"trivy-mis|{rule_id}|{path}|{line}" in self._dedupe:
                    return
                dedupe_loc = f"{path}|{line}"
                domain_path = path

            tags = [str(t).lower() for t in (rule.get("tags") or [])]
            is_trivy_vuln = source == "trivy" and (
                bool(re.match(r"^(?:CVE-|GHSA-)", rule_id, re.I)) or "vulnerability" in tags
            )
            if is_trivy_vuln:
                lock_dir = str(pathlib.PurePosixPath(domain_path or ".").parent)
                m_pkg = re.search(r"Package:\s*([^\s,\n]+)", text + "\n" + help_text)
                pkg = m_pkg.group(1) if m_pkg else None
                if self._handle_dependency_advisory(
                    record=alert, advisory_id=rule_id, aliases=[rule_id], package=pkg,
                    installed=None, evidence=[ev], source=source,
                    lock=domain_path, lock_dir=lock_dir,
                ):
                    return
                if pkg and f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{rule_id.upper()}" in self._dedupe:
                    return
                if not pkg and f"dep_dir_adv|{lock_dir}|{rule_id.upper()}" in self._dedupe:
                    return
                self._dedupe.add(f"dep_dir_adv|{lock_dir}|{rule_id.upper()}")
                if pkg:
                    self._dedupe.add(f"dep_dir_pkg_adv|{lock_dir}|{pkg}|{rule_id.upper()}")
                domain = "dependencies"
            else:
                meta = {"technology": rule.get("tags") or []}
                domain = self._semgrep_domain(f"{rule_id} {title} {text}", meta, domain_path)
                if source in ("zap", "nuclei") and domain == "injection":
                    if not any(k in f"{rule_id} {title} {text}".lower() for k in ("sql", "xss", "inject", "eval", "exec", "command", "ssti", "xxe", "ssrf")):
                        domain = "configuration"
            sev_raw = rule.get("security_severity_level") or rule.get("severity") or most.get("level")
            norm_sev = normalize_severity(sev_raw)
            ctx_sev, ctx_note = (
                contextualize_semgrep_severity(rule_id, domain_path, norm_sev, has_django=self._has_django, source=source)
                if not is_trivy_vuln and domain_path
                else (norm_sev, None)
            )
            self._add_finding(
                domain=domain,
                severity=ctx_sev,
                title=title,
                evidence=[ev], impact=help_text[:400],
                recommendation=str(rule.get("help") or "Follow code-scanning remediation guidance.")[:400],
                source=source, cwes=extract_cwes(rule.get("tags")),
                dedupe_key=f"{source}|{rule_id}|{dedupe_loc}",
                package=pkg if is_trivy_vuln else None,
                advisory_ids=[rule_id] if is_trivy_vuln else None,
                rule_id=None if is_trivy_vuln else rule_id,
                raw_severity=norm_sev,
                severity_context=ctx_note,
            )


    def seed_auth_crypto(self):
        if self.repo != "bcgov/nr-fom":
            return
        auth = "api/src/core/security/auth.service.ts"
        crypto = "api/src/app/modules/public-comment/public-comment.service.ts"
        if inside(self.root, auth):
            lines = (safe_text(self.root, auth) or "").splitlines()
            calls = [i for i, ln in enumerate(lines, 1)
                     if re.search(r"\bverify\s*\(", ln) and not ln.lstrip().startswith(("//", "*"))]
            def pinned_at(i):
                window = "\n".join(lines[i - 1:i + 5])
                return re.search(r"algorithms\s*:\s*\[\s*['\"]RS256['\"]", window)
            unpinned = [i for i in calls if not pinned_at(i)]
            pinned = [next(j for j in range(i, i + 6) if re.search(r"algorithms\s*:", lines[j - 1]))
                      for i in calls if pinned_at(i)]
            if calls and not unpinned:
                line = pinned[0]
                self.fixed.append({
                    "id": "AUTH-001", "file": auth, "line": line,
                    "snippet": snippet_at(self.root, auth, line),
                    "note": "JWT verify pinned to RS256 (algorithms array present).",
                })
                self.domain_counters["AUTH"] = max(self.domain_counters["AUTH"], 1)
            else:
                verify_line = unpinned[0] if unpinned else 1
                ev = cite(self.root, auth, verify_line)
                if ev:
                    self._add_finding(
                        domain="authn", severity="High",
                        title="JWT algorithm confusion: verify() without algorithms pin",
                        evidence=[ev],
                        impact="An attacker can forge tokens by switching to alg=none or HS256 when RS256 was expected.",
                        recommendation="Pass algorithms: ['RS256'] (or the expected allow-list) to every verify() call.",
                        source="file-check", cwes=[327], finding_id="AUTH-001",
                        dedupe_key="seed|AUTH-001",
                    )
        if inside(self.root, crypto):
            lines = (safe_text(self.root, crypto) or "").splitlines()
            default = [i for i, ln in enumerate(lines, 1)
                       if not ln.lstrip().startswith(("//", "*", "#"))
                       and re.search(r"['\"`]default.?key['\"`]", ln, re.I)]
            fail_closed = [i for i, ln in enumerate(lines, 1)
                           if "DATA_ENCRYPTION_KEY" in ln and ("must be set" in ln or "throw" in ln)]
            if default:
                ev = cite(self.root, crypto, default[0])
                if ev:
                    self._add_finding(
                        domain="cryptography", severity="High",
                        title="Guessable encryption-key fallback (defaultkey)",
                        evidence=[ev],
                        impact="A hardcoded default key lets anyone decrypt data at rest.",
                        recommendation="Remove the fallback and fail closed when DATA_ENCRYPTION_KEY is unset.",
                        source="file-check", cwes=[321], finding_id="CRYPTO-001",
                        dedupe_key="seed|CRYPTO-001",
                    )
            elif fail_closed:
                line = fail_closed[0]
                self.fixed.append({
                    "id": "CRYPTO-001", "file": crypto, "line": line,
                    "snippet": snippet_at(self.root, crypto, line),
                    "note": "No default key; constructor fails closed when key unset.",
                })
                self.domain_counters["CRYPTO"] = max(self.domain_counters["CRYPTO"], 1)

    def authz_file_checks(self):
        evidence, guard_hits = [], 0
        patterns = (
            r"@UseGuards\s*\(|implements\s+CanActivate|@Roles\s*\(",
            r"@login_required|@permission_required|LoginRequiredMixin|permission_classes",
            r"passport\.authenticate|verifyToken|jwt\.verify|requireAuth",
        )
        combined_re = re.compile("|".join(patterns))

        for path in sorted(self.root.rglob("*")):
            if path.suffix not in (".ts", ".js", ".py"):
                continue
            if any(part in ("node_modules", "dist", ".git", "venv", "__pycache__", "tests", "spec") or part.startswith(".") for part in path.parts):
                continue
            text = safe_text(self.root, str(path.relative_to(self.root)))
            if text is None:
                continue
            if not combined_re.search(text):
                continue
            rel = str(path.relative_to(self.root))
            for i, ln in enumerate(text.splitlines(), 1):
                if combined_re.search(ln):
                    ev = cite(self.root, rel, i, ln.strip())
                    if ev:
                        evidence.append(ev)
                        guard_hits += 1
                    if len(evidence) >= 8:
                        break
            if len(evidence) >= 8:
                break
        framework_note = "NestJS/Express/Django" if guard_hits else "route"
        note = (
            f"Automated authz rules, not a full RBAC audit: found {guard_hits} "
            f"{framework_note} authorization/guard hit(s) under the clone."
        )
        return evidence, note

    def ingest_semantic_domains(self):
        raw_findings = analyze_semantic_domains(self.root)
        prefix_to_domain = {
            "AUTHZ": "authz",
            "DATA": "logging-data",
            "AUTH": "authn",
            "CRYPTO": "cryptography",
        }
        for rf in raw_findings:
            ev_list = []
            for ev in rf.get("evidence", []):
                c = cite(self.root, ev.get("file"), ev.get("line"), ev.get("snippet"))
                if c:
                    ev_list.append(c)
            if not ev_list:
                continue
            domain_prefix = rf.get("domain", "AUTHZ")
            domain_name = prefix_to_domain.get(domain_prefix, "authz")
            self._add_finding(
                domain=domain_name,
                severity=rf.get("severity", "Medium"),
                title=rf.get("title", "Semantic finding"),
                evidence=ev_list,
                impact=rf.get("impact", "Potential security flaw detected via semantic analysis."),
                recommendation=rf.get("recommendation", "Review and apply recommended security controls."),
                source=rf.get("source", "semantic-analyzer"),
                cwes=rf.get("cwes", []),
                rule_id=rf.get("rule_id"),
                authz_verification=rf.get("authz_verification"),
            )

    def public_inventory(self):
        arch_ev = []
        for name in ("README.md", "package.json", "bcgovpubcode.yml", "docker-compose.yml"):
            if (self.root / name).is_file():
                ev = cite(self.root, name, 1)
                if ev:
                    arch_ev.append(ev)
        wf_dir = self.root / ".github" / "workflows"
        wf_files = (sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))) if wf_dir.is_dir() else []
        test_files = []
        for pat in ("**/*spec.ts", "**/*.spec.js", "**/*e2e*.ts", "**/tests/**/*.py", "**/*_test.go"):
            test_files.extend(p for p in self.root.glob(pat) if "node_modules" not in p.parts)
        test_files = test_files[:50]
        stack_ev, engines = [], ""
        pkg_text = safe_text(self.root, "package.json")
        try:
            pkg = json.loads(pkg_text) if pkg_text else None
        except json.JSONDecodeError:
            pkg = None
        if isinstance(pkg, dict):
            engines = json.dumps(pkg.get("engines") or {})
            try:
                lines = (pkg_text or "").splitlines()
                line = next((i for i, ln in enumerate(lines, 1) if "engines" in ln), 1)
                ev = cite(self.root, "package.json", line)
                if ev:
                    stack_ev.append(ev)
            except OSError:
                pass
        renovate = (self.root / "renovate.json").is_file() or (self.root / ".github" / "renovate.json").is_file()
        if renovate:
            rpath = "renovate.json" if (self.root / "renovate.json").is_file() else ".github/renovate.json"
            ev = cite(self.root, rpath, 1)
            if ev:
                stack_ev.append(ev)
        return {
            "architecture": arch_ev, "workflows": wf_files, "test_files": test_files,
            "engines": engines, "renovate": renovate, "stack_ev": stack_ev,
        }


    def build_chapters(self, inventory: dict) -> list[dict]:
        by_domain: dict[str, list[str]] = defaultdict(list)
        for f in self.findings:
            prefix = f.get("domain")
            for cid, pref in DOMAIN_PREFIX.items():
                if pref == prefix:
                    by_domain[cid].append(f["id"])
                    break
        sem = self.tool_meta.get("semgrep") or {}
        gitl = self.tool_meta.get("gitleaks") or {}
        osv = self.tool_meta.get("osv-scanner") or {}
        trivy = self.tool_meta.get("trivy") or {}
        authz_ev, authz_note = self.authz_file_checks()
        arch_ev = inventory["architecture"][:3]

        def tool_note(tool: str, meta: dict, extra: str = "") -> str:
            if not meta:
                return extra or f"{tool} did not produce usable evidence for this run."
            if not meta.get("ok"):
                return (f"{tool} did not produce usable evidence in this run, so this chapter "
                        f"is not assessed. Reason: {meta.get('detail') or 'unknown failure'}.")
            ver = meta.get("version") or "unknown"
            count = meta.get("count", 0)
            detail = meta.get("detail") or ""
            base = f"{tool} {ver} ran with {count} result(s)."
            if detail and detail not in base:
                base += f" {detail}."
            if extra:
                base += " " + extra
            return base

        def need_ev(ids, fallback):
            return [] if ids else list(fallback[:1])

        chapters = []
        chapters.append({
            "id": "architecture",
            "status": "analyzed" if arch_ev else "not_assessed",
            "note": (
                f"Public clone layout reviewed via {', '.join(e['file'] for e in arch_ev)}; "
                "monorepo/components inferred from manifests."
            ) if arch_ev else "No README or package manifest found in the clone to describe architecture.",
            "finding_ids": [], "evidence": arch_ev if arch_ev else [],
        })

        cicd_ids = by_domain.get("cicd", [])
        wf_n = len(inventory["workflows"])
        if wf_n or cicd_ids:
            ev = []
            if inventory["workflows"]:
                rel = str(inventory["workflows"][0].relative_to(self.root))
                c = cite(self.root, rel, 1)
                if c:
                    ev.append(c)
            chapters.append({
                "id": "cicd", "status": "analyzed",
                "note": f"Reviewed {wf_n} GitHub workflow file(s) under .github/workflows; {len(cicd_ids)} supply-chain/workflow finding(s) from scanners.",
                "finding_ids": cicd_ids, "evidence": need_ev(cicd_ids, ev or arch_ev),
            })
        else:
            chapters.append({
                "id": "cicd", "status": "not_assessed",
                "note": "No .github/workflows files were present in the cloned target to review.",
                "finding_ids": [], "evidence": [],
            })

        zt_ids = [f["id"] for f in self.findings
                  if f["severity"] in ("Critical", "High", "Medium")
                  and f.get("domain") in ("CICD", "INFRA", "AUTH", "AUTHZ", "SECRETS", "DEPS", "CONFIG")][:8]
        chapters.append({
            "id": "zero-trust", "status": "analyzed",
            "note": (
                f"Mapped {len(zt_ids)} Critical/High/Medium finding(s) to Verify Explicitly / "
                "Least Privilege / Assume Breach themes from scanner output."
            ),
            "finding_ids": zt_ids, "evidence": need_ev(zt_ids, arch_ev),
        })

        auth_ids = by_domain.get("authn", [])
        auth_fixed = [e for e in self.fixed if str(e.get("id", "")).startswith("AUTH")]
        chapters.append({
            "id": "authn", "status": "analyzed" if (auth_ids or auth_fixed or arch_ev) else "not_assessed",
            "note": (
                f"Authentication file checks and scanner hits: {len(auth_ids)} open, "
                f"{len(auth_fixed)} confirmed-fixed (AUTH seeds when target is nr-fom)."
            ),
            "finding_ids": auth_ids + [e["id"] for e in auth_fixed],
            "evidence": need_ev(auth_ids + [e["id"] for e in auth_fixed], arch_ev),
        })

        authz_ids = by_domain.get("authz", [])
        if authz_ids:
            chapters.append({
                "id": "authz", "status": "analyzed",
                "note": f"Semantic authorization analysis reviewed controllers and endpoints; found {len(authz_ids)} authorization/access control finding(s).",
                "finding_ids": authz_ids, "evidence": need_ev(authz_ids, authz_ev or arch_ev),
            })
        elif authz_ev:
            chapters.append({
                "id": "authz", "status": "analyzed", "note": authz_note,
                "finding_ids": [], "evidence": authz_ev[:5],
            })
        else:
            chapters.append({
                "id": "authz", "status": "not_assessed",
                "note": "No NestJS, Express, or Django authorization patterns or endpoints found to assess.",
                "finding_ids": [], "evidence": [],
            })

        inj_ids = by_domain.get("injection", [])
        if sem.get("ok"):
            chapters.append({
                "id": "injection", "status": "analyzed",
                "note": tool_note("Semgrep", sem, f"{len(inj_ids)} injection-domain finding(s) promoted."),
                "finding_ids": inj_ids, "evidence": need_ev(inj_ids, arch_ev),
            })
        else:
            chapters.append({
                "id": "injection", "status": "not_assessed",
                "note": tool_note("Semgrep", sem) if sem else "Semgrep did not run; injection chapter not assessed.",
                "finding_ids": [], "evidence": [],
            })

        cfg_ids = by_domain.get("configuration", [])
        chapters.append({
            "id": "configuration",
            "status": "analyzed" if (cfg_ids or arch_ev) else "not_assessed",
            "note": f"Configuration findings from scanners: {len(cfg_ids)}. Public manifests reviewed for CORS/debug/TLS defaults where cited.",
            "finding_ids": cfg_ids, "evidence": need_ev(cfg_ids, arch_ev),
        })

        crypto_ids = by_domain.get("cryptography", [])
        crypto_fixed = [e for e in self.fixed if str(e.get("id", "")).startswith("CRYPTO")]
        chapters.append({
            "id": "cryptography",
            "status": "analyzed" if (crypto_ids or crypto_fixed or arch_ev) else "not_assessed",
            "note": f"Cryptography file checks and scanner hits: {len(crypto_ids)} open, {len(crypto_fixed)} confirmed-fixed.",
            "finding_ids": crypto_ids + [e["id"] for e in crypto_fixed],
            "evidence": need_ev(crypto_ids + [e["id"] for e in crypto_fixed], arch_ev),
        })

        secret_ids = by_domain.get("secrets", [])
        if gitl.get("ok"):
            chapters.append({
                "id": "secrets", "status": "analyzed",
                "note": tool_note("gitleaks", gitl, f"{len(secret_ids)} secret finding(s) promoted."),
                "finding_ids": secret_ids, "evidence": need_ev(secret_ids, arch_ev),
            })
        else:
            chapters.append({
                "id": "secrets", "status": "not_assessed",
                "note": tool_note("gitleaks", gitl) if gitl else "gitleaks did not run; secrets chapter not assessed.",
                "finding_ids": [], "evidence": [],
            })

        data_ids = by_domain.get("logging-data", [])
        chapters.append({
            "id": "logging-data",
            "status": "analyzed" if (data_ids or arch_ev) else "not_assessed",
            "note": f"Logging/PII semantic and scanner hits: {len(data_ids)}. Review checked client error logging and credential leaks.",
            "finding_ids": data_ids, "evidence": need_ev(data_ids, arch_ev),
        })

        gcs_ids, seen = [], set()
        for f in self.findings:
            if f.get("source") in ("semgrep", "codeql", "trivy", "zap", "nuclei") and f["id"] not in seen:
                seen.add(f["id"])
                gcs_ids.append(f["id"])
        sast_cites = []
        for item in self.sast_evidence:
            rel, line = item.get("file"), item.get("line")
            if rel and isinstance(line, int) and (self.root / rel).is_file():
                # Use the already-redacted snippet; do not reread the source line.
                sast_cites.append({
                    "file": rel,
                    "line": line,
                    "snippet": _sast_snippet(str(item.get("snippet") or "")),
                })
        gap = ""
        if self.source_ok.get("code-scanning") is False:
            gap = self._code_scanning_alert_gap()
        listed = format_sast_evidence(self.sast_evidence)
        # gap already names detected tools (or explains none were found); don't repeat.
        sast_suffix = (" " + gap) if gap else (f" In-repo SAST evidence: {listed}." if listed else "")
        chapter_ev = bool(gcs_ids or sast_cites or arch_ev)
        if (sem.get("ok") or self.sast_evidence) and chapter_ev:
            if sem.get("ok"):
                note = tool_note("Semgrep", sem, "Public proxy for GitHub code-scanning until #96." + sast_suffix)
            else:
                reason = (sem.get("detail") if sem else "") or "Semgrep did not produce usable evidence in this run."
                note = (
                    f"{reason} Code-scanning chapter is still analyzed from in-repo SAST evidence."
                    + sast_suffix
                )
            chapters.append({
                "id": "code-scanning", "status": "analyzed",
                "note": note,
                "finding_ids": gcs_ids[:20],
                "evidence": need_ev(gcs_ids, sast_cites or arch_ev),
            })
        else:
            none_detected = ""
            if self.sast_evidence:
                none_detected = (
                    " In-repo SAST evidence is present"
                    + (f" ({listed})" if listed else "")
                    + " but has no clone-local file:line citation, so this chapter is not assessed."
                )
            else:
                none_detected = (
                    " No CodeQL, Sonar, or Trivy workflow or GitHub code scanning default setup was detected."
                )
                if self.sast_default_setup_query_ok is False:
                    none_detected += (
                        " The Actions workflow list could not be read, so default setup could not be confirmed."
                    )
            base = tool_note("Semgrep", sem) if sem else "Semgrep failed; code-scanning chapter not assessed."
            chapters.append({
                "id": "code-scanning", "status": "not_assessed",
                "note": base + none_detected + ((" " + gap) if gap else ""),
                "finding_ids": [], "evidence": [],
            })

        if gitl.get("ok"):
            gap = " GitHub's own alert list was not read (403/unavailable)." if self.source_ok.get("secret-scanning") is False else ""
            chapters.append({
                "id": "secret-scanning", "status": "analyzed",
                "note": tool_note("gitleaks", gitl, "Public proxy for GitHub secret-scanning until #96." + gap),
                "finding_ids": secret_ids, "evidence": need_ev(secret_ids, arch_ev),
            })
        else:
            chapters.append({
                "id": "secret-scanning", "status": "not_assessed",
                "note": tool_note("gitleaks", gitl) if gitl else "gitleaks failed; secret-scanning chapter not assessed.",
                "finding_ids": [], "evidence": [],
            })

        dep_ids = by_domain.get("dependencies", [])
        dep_fixed = [
            e for e in self.fixed
            if str(e.get("id") or "").startswith("DEPS") or e.get("domain") == "DEPS"
        ]
        dep_fixed_ids = [e["id"] for e in dep_fixed if e.get("id")]
        dep_all_ids = dep_ids + dep_fixed_ids
        if osv.get("ok") or trivy.get("ok"):
            gap = " GitHub's own alert list was not read (403/unavailable)." if self.source_ok.get("dependabot") is False else ""
            bits = []
            if osv.get("ok"):
                bits.append(tool_note("osv-scanner", osv))
            if trivy.get("ok"):
                bits.append(tool_note("Trivy", trivy))
            fixed_note = (
                f" {len(dep_fixed_ids)} withdrawn or already-fixed advisory(ies) recorded as not a finding."
                if dep_fixed_ids else ""
            )
            chapters.append({
                "id": "dependabot", "status": "analyzed",
                "note": " ".join(bits) + " Public proxy for Dependabot until #96." + gap + fixed_note,
                "finding_ids": dep_all_ids, "evidence": need_ev(dep_all_ids, arch_ev),
            })
            chapters.append({
                "id": "dependencies", "status": "analyzed",
                "note": (
                    " ".join(bits)
                    + (
                        f" {len(dep_ids)} open dependency finding(s) after dedupe"
                        f" ({sum(1 for f in self.findings if f.get('id') in dep_ids and f.get('dependency_scope') != DEVELOPMENT_SCOPE)} runtime, "
                        f"{sum(1 for f in self.findings if f.get('id') in dep_ids and f.get('dependency_scope') == DEVELOPMENT_SCOPE)} development-only;"
                        " development-only are listed but excluded from the main score)"
                    )
                    + (f", {len(dep_fixed_ids)} confirmed-fixed / not-a-finding." if dep_fixed_ids else ".")
                ),
                "finding_ids": dep_all_ids, "evidence": need_ev(dep_all_ids, arch_ev),
            })
        else:
            for cid, label in (("dependabot", "Dependabot proxy"), ("dependencies", "dependencies")):
                chapters.append({
                    "id": cid, "status": "not_assessed",
                    "note": f"osv-scanner and Trivy both failed or were missing; {label} not assessed.",
                    "finding_ids": [], "evidence": [],
                })

        infra_ids = by_domain.get("containers-iac", [])
        if trivy.get("ok") or infra_ids:
            chapters.append({
                "id": "containers-iac", "status": "analyzed",
                "note": (tool_note("Trivy", trivy, f"{len(infra_ids)} IaC/container finding(s).")
                         if trivy else f"{len(infra_ids)} IaC/container finding(s) from scanners."),
                "finding_ids": infra_ids, "evidence": need_ev(infra_ids, arch_ev),
            })
        else:
            chapters.append({
                "id": "containers-iac", "status": "not_assessed",
                "note": tool_note("Trivy", trivy) if trivy else "Trivy did not run; containers/IaC not assessed.",
                "finding_ids": [], "evidence": [],
            })

        tests = inventory["test_files"]
        test_ev = []
        for p in tests[:3]:
            c = cite(self.root, str(p.relative_to(self.root)), 1)
            if c:
                test_ev.append(c)
        chapters.append({
            "id": "testing",
            "status": "analyzed" if (test_ev or arch_ev) else "not_assessed",
            "note": (
                f"Found {len(tests)} test file(s) matching common unit/e2e patterns in the public clone."
                if tests else "No unit/e2e test files matched common patterns in the public clone."
            ),
            "finding_ids": [], "evidence": test_ev or arch_ev[:1],
        })

        stack_ev = inventory["stack_ev"] or arch_ev[:1]
        chapters.append({
            "id": "stack",
            "status": "analyzed" if stack_ev else "not_assessed",
            "note": (
                f"Stack from public manifests: engines={inventory['engines'] or 'n/a'}; "
                f"renovate={'yes' if inventory['renovate'] else 'no'}; "
                f"{len(inventory['workflows'])} workflow file(s)."
            ) if stack_ev else "No package manifest available to describe the stack.",
            "finding_ids": [], "evidence": stack_ev,
        })

        known = {f["id"] for f in self.findings} | {f["id"] for f in self.fixed}
        for ch in chapters:
            cleaned = []
            for e in ch.get("evidence") or []:
                if isinstance(e, dict) and "file" in e and "line" in e:
                    cleaned.append({"file": e["file"], "line": e["line"]})
            ch["evidence"] = cleaned
            ch["finding_ids"] = [i for i in ch.get("finding_ids") or [] if i in known]
        return chapters

    def dedupe_by_root_cause(self) -> None:
        """Collapse duplicate findings sharing a root cause: (package, advisory) or (source, rule_id).

        Preserves every valid file:line occurrence in `evidence`, sets `occurrence_count`,
        and merges dependency scopes so positive `runtime` always wins over `development`.
        Secrets and file-check seeds remain per-location because each occurrence is distinct.
        """
        n = len(self.findings)
        if n <= 1:
            for f in self.findings:
                f["occurrence_count"] = len(f.get("evidence") or []) or 1
            return

        parent = list(range(n))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        dep_index: dict[tuple[str, str], int] = {}
        rule_index: dict[tuple[str, str], int] = {}

        for i, f in enumerate(self.findings):
            domain = f.get("domain")
            source = str(f.get("source") or "").lower()
            if domain == "SECRETS" or source in ("gitleaks", "secret-scanning", "file-check"):
                continue
            if domain == "DEPS" and f.get("package"):
                pkg = str(f["package"]).strip().lower()
                advs = advisory_ids_from(*(f.get("advisory_ids") or []))
                if advs:
                    for adv in advs:
                        key = (pkg, adv.upper())
                        if key in dep_index:
                            union(dep_index[key], i)
                        else:
                            dep_index[key] = i
                    continue
            rule_id = str(f.get("rule_id") or "").strip().lower()
            if rule_id:
                ver_tag = str(f.get("authz_verification") or "").strip().lower()
                key = (source, f"{rule_id}|{ver_tag}" if ver_tag else rule_id)
                if key in rule_index:
                    union(rule_index[key], i)
                else:
                    rule_index[key] = i

        groups: dict[int, list[dict]] = defaultdict(list)
        for i, f in enumerate(self.findings):
            groups[find(i)].append(f)

        merged_findings: list[dict] = []
        for members in groups.values():
            # Pick highest-severity member as primary (earliest index breaks ties).
            primary = min(members, key=lambda m: SEVERITY_RANK.get(m.get("severity", "Low"), 9))
            primary_id = primary.get("id") or ""
            ev_seen: set[tuple[str | None, int | None]] = set()
            install_seen: set[tuple[str | None, int | None, str, str]] = set()
            merged_ev: list[dict] = []
            merged_advs: list[str] = []
            merged_cwes: list[str] = []
            merged_owasp: list[str] = []
            dep_versions: list[str] = []
            scope = primary.get("dependency_scope")
            scope_src = self._scope_source.get(primary_id)
            authz_ver = primary.get("authz_verification")

            pkg_name = str(primary.get("package") or "")
            ver_re = (
                re.compile(r"^" + re.escape(pkg_name) + r"\s+([^\s:]+)")
                if pkg_name else None
            )

            for m in members:
                ver_str = ""
                if ver_re:
                    mv = ver_re.match(str(m.get("title") or ""))
                    if mv:
                        ver_str = mv.group(1)
                        if ver_str not in dep_versions:
                            dep_versions.append(ver_str)
                for ev in m.get("evidence") or []:
                    if not isinstance(ev, dict):
                        continue
                    ekey = (ev.get("file"), ev.get("line"))
                    if ekey not in ev_seen:
                        ev_seen.add(ekey)
                        merged_ev.append(ev)
                    if pkg_name:
                        install_seen.add((ev.get("file"), ev.get("line"), pkg_name.lower(), ver_str))
                    else:
                        install_seen.add((ev.get("file"), ev.get("line"), "", ""))
                for adv in m.get("advisory_ids") or []:
                    if adv not in merged_advs:
                        merged_advs.append(adv)
                for cwe in m.get("cwe") or []:
                    if cwe not in merged_cwes:
                        merged_cwes.append(cwe)
                for ow in m.get("owasp") or []:
                    if ow not in merged_owasp:
                        merged_owasp.append(ow)
                if m is not primary and m.get("domain") == "DEPS":
                    mid = m.get("id") or ""
                    scope, scope_src = merge_dependency_scope(
                        scope, scope_src, m.get("dependency_scope"), self._scope_source.get(mid),
                    )
                if m.get("authz_verification") and m["authz_verification"] != "unverified":
                    authz_ver = m["authz_verification"]

            primary["evidence"] = merged_ev
            # Count distinct install identities (file, line, package, version) so alias records
            # for the same install do not inflate occurrence_count while multi-version installs do.
            primary["occurrence_count"] = len(install_seen) or len(merged_ev) or 1
            if len(dep_versions) > 1:
                primary["versions"] = dep_versions
            if merged_advs:
                primary["advisory_ids"] = merged_advs
            if merged_cwes:
                primary["cwe"] = merged_cwes
            if merged_owasp:
                primary["owasp"] = merged_owasp
            if primary.get("domain") == "DEPS" and scope:
                primary["dependency_scope"] = scope
                if primary_id and scope_src:
                    self._scope_source[primary_id] = scope_src
            if authz_ver:
                primary["authz_verification"] = authz_ver
            # Keep raw_severity if any member was downgraded from a higher severity.
            raw_sevs = [m.get("raw_severity") for m in members if m.get("raw_severity")]
            if raw_sevs:
                highest_raw = min(raw_sevs, key=lambda s: SEVERITY_RANK.get(s, 9))
                if highest_raw != primary.get("severity"):
                    primary["raw_severity"] = highest_raw
            if not primary.get("severity_context"):
                ctx = next((m.get("severity_context") for m in members if m.get("severity_context")), None)
                if ctx:
                    primary["severity_context"] = ctx
            merged_findings.append(primary)

        self.findings = merged_findings

    def run(self) -> dict:
        self.ingest_semgrep()
        self.ingest_gitleaks()
        self.ingest_osv()
        self.ingest_trivy()
        self.ingest_github_alerts()
        self.seed_auth_crypto()
        self.ingest_semantic_domains()
        # Assess reachability per installation before merging so an unimported supported
        # lockfile cannot downgrade an unassessed/unsupported lockfile for the same advisory.
        self.findings, vex_summary = assess_reachability(self.root, self.findings)
        self.dedupe_by_root_cause()
        dep_findings = [f for f in self.findings if f.get("domain") == "DEPS"]
        if isinstance(vex_summary, dict) and dep_findings:
            vex_summary = dict(vex_summary)
            vex_summary["total_dependency_findings"] = len(dep_findings)
            vex_summary["reachable_findings"] = sum(
                1 for f in dep_findings if f.get("reachability") == "reachable"
            )
            vex_summary["unreachable_findings"] = sum(
                1 for f in dep_findings if f.get("reachability") == "unreachable"
            )
            vex_summary["unassessed_findings"] = sum(
                1 for f in dep_findings if f.get("reachability") not in ("reachable", "unreachable")
            )
            vex_summary["reachable_packages"] = sorted({
                str(f.get("package")) for f in dep_findings
                if f.get("reachability") == "reachable" and f.get("package")
            })
            vex_summary["unreachable_packages"] = sorted({
                str(f.get("package")) for f in dep_findings
                if f.get("reachability") == "unreachable" and f.get("package")
            })
        inventory = self.public_inventory()
        # Classify components and attribute findings
        components = classify_components(self.root, self.repo)
        for f in self.findings:
            f["component"] = attribute_finding_to_component(f, components)
        for f in self.fixed:
            f["component"] = attribute_finding_to_component(f, components)

        self.findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["id"]))

        # Correlate exploit attack chains
        attack_chains = correlate_attack_chains(self.findings, components)

        mermaid_diag = generate_mermaid_diagram(components)
        architecture = {
            "mermaid": mermaid_diag,
            "components": components,
        }

        chapters = self.build_chapters(inventory)
        gaps, seen = [], set()
        for g in self.coverage_gaps:
            if g not in seen:
                seen.add(g)
                gaps.append(g)
        return {
            "repository": self.repo,
            "commit": self.commit,
            "components": components,
            "architecture": architecture,
            "vex_summary": vex_summary,
            "attack_chains": attack_chains,
            "findings": self.findings,
            "fixed": self.fixed,
            "questions": self.questions,
            "coverage_gaps": gaps,
            "chapters": chapters,
            "tools": self.tool_meta,
            "sast_evidence": self.sast_evidence,
            "generator": "scripts/compile-findings.py",
        }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True, help="owner/name")
    p.add_argument("--repo-dir", default="target")
    p.add_argument("--evidence", default="evidence")
    p.add_argument("--out", default="reports/findings.json")
    args = p.parse_args()
    root = pathlib.Path(args.repo_dir)
    evidence = pathlib.Path(args.evidence)
    if not root.is_dir():
        print(f"::error::repo-dir {root} is not a directory", file=sys.stderr)
        return 1
    if not evidence.is_dir():
        print(f"::error::evidence dir {evidence} is not a directory", file=sys.stderr)
        return 1
    data = Compiler(args.repo, root, evidence).run()
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Wrote {out} with {len(data['findings'])} finding(s), {len(data['fixed'])} fixed, "
          f"{len(data['coverage_gaps'])} coverage gap(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
