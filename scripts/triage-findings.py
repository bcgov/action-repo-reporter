#!/usr/bin/env python3
"""Bounded, non-blocking agentic triage runner for compiled findings.json.

Calls the GitHub Models chat-completions REST API using a read-only
`GITHUB_TOKEN` (no extra secrets), enforces per-repo and per-run token/input
caps, retries at most once on transient failures, validates output strictly via
validate-triage.py, and renders safe Markdown via render-triage.py.

On any skip, budget exhaustion, timeout, API error, or validation failure:
removes stale output files, writes a structured metadata file for workflow
summary observability, emits a `::warning::` annotation, and exits 0 so the
deterministic report publish path is never blocked.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

DEFAULT_ENDPOINT = "https://models.github.ai/inference/chat/completions"
DEFAULT_MODEL = "openai/gpt-4.1-mini"
DEFAULT_MAX_INPUT_CHARS = 60_000
DEFAULT_MAX_TOKENS_PER_REPO = 16_000
DEFAULT_MAX_TOKENS_PER_RUN = 60_000
DEFAULT_MAX_OUTPUT_TOKENS = 3_000
DEFAULT_TIMEOUT_SECONDS = 60
MAX_ALLOWED_RETRIES = 1
SNIPPET_CHAR_CAP = 200
RETRYABLE_HTTP_CODES = frozenset({429, 500, 502, 503, 504})

_DELIMITER_RE = re.compile(r"<\s*/?\s*findings_data\b", re.I)


class _TriageCallError(RuntimeError):
    def __init__(self, message: str, attempts: int, charged_tokens: int = 0):
        super().__init__(message)
        self.attempts = attempts
        self.charged_tokens = charged_tokens


def _deadline_alarm_handler(_signum, _frame):
    raise TimeoutError("repository triage deadline exceeded")


def _load_sibling(name: str, filename: str):
    path = pathlib.Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {filename} from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def neutralize_delimiter(text: str) -> str:
    """Prevent untrusted finding text from closing the <findings_data> wrapper."""
    return _DELIMITER_RE.sub(lambda m: m.group(0).replace("<", "&lt;"), text)


def estimate_tokens(text: str, max_output_tokens: int) -> int:
    """Conservative char-based token estimate for punctuation/path-heavy JSON."""
    return (len(text) + 2) // 3 + max_output_tokens


def build_findings_payload(findings_data: dict) -> dict:
    """Extract only bounded, open-finding fields needed for triage (drops fixed)."""
    open_items = []
    for f in findings_data.get("findings") or []:
        if not isinstance(f, dict):
            continue
        evidence = []
        for ev in (f.get("evidence") or [])[:5]:
            if not isinstance(ev, dict):
                continue
            entry: dict = {}
            if isinstance(ev.get("file"), str):
                entry["file"] = ev["file"]
            if isinstance(ev.get("line"), int) and not isinstance(ev.get("line"), bool):
                entry["line"] = ev["line"]
            if ev.get("snippet"):
                entry["snippet"] = str(ev["snippet"])[:SNIPPET_CHAR_CAP]
            if entry:
                evidence.append(entry)
        item = {
            "id": f.get("id"),
            "domain": f.get("domain"),
            "component": f.get("component"),
            "title": str(f.get("title") or "")[:300],
            "impact": str(f.get("impact") or "")[:500],
            "recommendation": str(f.get("recommendation") or "")[:500],
            "cwe": f.get("cwe") or [],
            "advisory_ids": f.get("advisory_ids") or [],
            "dependency_scope": f.get("dependency_scope"),
            "rule_id": f.get("rule_id"),
            "occurrence_count": f.get("occurrence_count"),
            "authz_verification": f.get("authz_verification"),
            "evidence": evidence,
        }
        open_items.append(item)
    return {
        "repository": findings_data.get("repository") or "unknown",
        "commit": findings_data.get("commit") or "unknown",
        "findings": open_items,
    }


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        raise ValueError(f"Invalid integer for {name}: {raw!r}")
    if val < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {val}")
    return val


def _remove_outputs(*paths: pathlib.Path | None) -> None:
    for p in paths:
        if p is not None:
            p.unlink(missing_ok=True)


def _write_meta(meta_path: pathlib.Path | None, meta: dict) -> None:
    if meta_path is None:
        return
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def _warn(repo: str, message: str) -> None:
    single = message.replace("\n", " ").replace("\r", " ")
    print(f"::warning::triage ({repo}): {single}", file=sys.stderr)


def call_github_models(
    *,
    endpoint: str,
    token: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_output_tokens: int,
    timeout_seconds: int,
    max_retries: int,
    attempt_est_tokens: int = 0,
    max_tokens_per_repo: int | None = None,
    run_remaining: int | None = None,
    opener=urllib.request.urlopen,
    sleeper=time.sleep,
    clock=time.monotonic,
) -> tuple[str, dict, int, int]:
    """Call GitHub Models chat completions within one hard wall-clock deadline.

    Reserves attempt_est_tokens before each attempt (including retries) so
    failed or timed-out calls still reduce the token budget.

    Returns (assistant_content, usage_dict, attempts, charged_tokens).
    """
    retries = max(0, min(max_retries, MAX_ALLOWED_RETRIES))
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": max_output_tokens,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/vnd.github+json",
    }

    deadline = clock() + timeout_seconds
    use_alarm = (
        hasattr(signal, "setitimer")
        and hasattr(signal, "SIGALRM")
        and threading.current_thread() is threading.main_thread()
    )
    prev_handler = None
    if use_alarm:
        prev_handler = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, _deadline_alarm_handler)

    def _can_retry(prior_reserved: int) -> str | None:
        if max_tokens_per_repo is not None and prior_reserved + attempt_est_tokens > max_tokens_per_repo:
            return (
                f"retry skipped: reserved tokens ({prior_reserved}) + retry estimate "
                f"({attempt_est_tokens}) exceed per-repo cap ({max_tokens_per_repo})"
            )
        if run_remaining is not None and prior_reserved + attempt_est_tokens > run_remaining:
            return (
                f"retry skipped: reserved tokens ({prior_reserved}) + retry estimate "
                f"({attempt_est_tokens}) exceed remaining per-run budget ({max(0, run_remaining)})"
            )
        return None

    last_err = ""
    attempt = 0
    reserved_tokens = 0
    try:
        for attempt in range(1, retries + 2):
            remaining = deadline - clock()
            if remaining <= 0:
                raise _TriageCallError(
                    f"repository timeout deadline ({timeout_seconds}s) exceeded",
                    attempt - 1,
                    reserved_tokens,
                )
            reserved_tokens += max(0, attempt_est_tokens)
            req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
            try:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, max(0.05, remaining))
                with opener(req, timeout=remaining) as resp:
                    chunks: list[bytes] = []
                    while True:
                        if clock() >= deadline:
                            raise TimeoutError("repository triage deadline exceeded")
                        chunk = resp.read(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    raw = b"".join(chunks).decode("utf-8", errors="replace")
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                parsed = json.loads(raw)
                choices = parsed.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    raise ValueError("API response missing choices[0]")
                msg = choices[0].get("message") or {}
                content = msg.get("content")
                if not isinstance(content, str) or not content.strip():
                    raise ValueError("API response missing assistant content")
                usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
                prior_reserved = reserved_tokens - max(0, attempt_est_tokens)
                reported_prompt = int(usage.get("prompt_tokens") or 0)
                reported_completion = int(usage.get("completion_tokens") or 0)
                reported_total = int(usage.get("total_tokens") or (reported_prompt + reported_completion))
                final_charge = prior_reserved + (reported_total if reported_total > 0 else max(0, attempt_est_tokens))
                return content.strip(), usage, attempt, final_charge
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    if clock() < deadline:
                        err_body = exc.read(4096).decode("utf-8", errors="replace")[:200]
                except (OSError, TimeoutError):
                    pass
                finally:
                    if use_alarm:
                        signal.setitimer(signal.ITIMER_REAL, 0)
                last_err = f"HTTP {exc.code}: {err_body}".strip()
                if exc.code in RETRYABLE_HTTP_CODES and attempt <= retries:
                    cap_reason = _can_retry(reserved_tokens)
                    if cap_reason:
                        raise _TriageCallError(f"{last_err}; {cap_reason} (attempts={attempt})", attempt, reserved_tokens) from None
                    wait_left = deadline - clock()
                    if wait_left <= 0.5:
                        raise _TriageCallError(
                            f"{last_err}; deadline exhausted before retry (attempts={attempt})",
                            attempt,
                            reserved_tokens,
                        ) from None
                    sleeper(min(2.0, wait_left))
                    continue
                raise _TriageCallError(f"{last_err} (attempts={attempt})", attempt, reserved_tokens) from None
            except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                last_err = f"transport error: {exc}"
                if attempt <= retries:
                    cap_reason = _can_retry(reserved_tokens)
                    if cap_reason:
                        raise _TriageCallError(f"{last_err}; {cap_reason} (attempts={attempt})", attempt, reserved_tokens) from None
                    wait_left = deadline - clock()
                    if wait_left <= 0.5:
                        raise _TriageCallError(
                            f"{last_err}; deadline exhausted before retry (attempts={attempt})",
                            attempt,
                            reserved_tokens,
                        ) from None
                    sleeper(min(2.0, wait_left))
                    continue
                raise _TriageCallError(f"{last_err} (attempts={attempt})", attempt, reserved_tokens) from None
            except json.JSONDecodeError as exc:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                raise _TriageCallError(
                    f"API response was not valid JSON: {exc} (attempts={attempt})",
                    attempt,
                    reserved_tokens,
                ) from None
            except ValueError as exc:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                raise _TriageCallError(f"{exc} (attempts={attempt})", attempt, reserved_tokens) from None
    finally:
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prev_handler)

    raise _TriageCallError(last_err or "triage request failed", attempt, reserved_tokens)


def run_triage(
    *,
    findings_path: pathlib.Path,
    prompt_path: pathlib.Path,
    json_out: pathlib.Path,
    md_out: pathlib.Path,
    meta_out: pathlib.Path | None = None,
    enabled: bool = False,
    model: str = DEFAULT_MODEL,
    endpoint: str = DEFAULT_ENDPOINT,
    token: str = "",
    max_input_chars: int = DEFAULT_MAX_INPUT_CHARS,
    max_tokens_per_repo: int = DEFAULT_MAX_TOKENS_PER_REPO,
    max_tokens_per_run: int = DEFAULT_MAX_TOKENS_PER_RUN,
    run_tokens_used: int = 0,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = MAX_ALLOWED_RETRIES,
    report_link: str = "security-assessment.md",
    opener=urllib.request.urlopen,
    sleeper=time.sleep,
    clock=time.monotonic,
) -> dict:
    """Execute bounded triage for a single repository; always returns meta dict."""
    meta: dict = {
        "repository": "unknown",
        "status": "skipped",
        "reason": "",
        "model": model,
        "estimated_tokens": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "attempts": 0,
    }

    try:
        findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
        if not isinstance(findings_data, dict):
            raise ValueError("findings.json root is not an object")
        raw_findings = findings_data.get("findings")
        if raw_findings is not None and not isinstance(raw_findings, list):
            raise ValueError("findings.json 'findings' must be a list")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        meta["status"] = "failed"
        meta["reason"] = f"cannot read findings.json: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn("unknown", meta["reason"])
        return meta

    repo = str(findings_data.get("repository") or "unknown")
    meta["repository"] = repo

    if not enabled:
        meta["status"] = "disabled"
        meta["reason"] = "triage disabled (set RSA_TRIAGE_ENABLED=true or dispatch enable_triage=true)"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        return meta

    if not endpoint.startswith("https://"):
        meta["status"] = "failed"
        meta["reason"] = "TRIAGE_ENDPOINT must use https://"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    try:
        validator = _load_sibling("validate_triage", "validate-triage.py")
        renderer = _load_sibling("render_triage", "render-triage.py")
    except Exception as exc:
        meta["status"] = "failed"
        meta["reason"] = f"cannot load triage helpers: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    if not (findings_data.get("findings") or []):
        try:
            empty_triage = {
                "summary": "No open findings in findings.json require triage.",
                "summary_citations": [],
                "groups": [],
                "remediation_items": [],
                "possible_false_positives": [],
            }
            md_text = renderer.render_triage(
                empty_triage, findings_data, report_link=report_link, model="deterministic-empty"
            )
            json_out.parent.mkdir(parents=True, exist_ok=True)
            md_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(json.dumps(empty_triage, indent=2) + "\n", encoding="utf-8")
            md_out.write_text(md_text, encoding="utf-8")
            meta["status"] = "ok_empty"
            meta["model"] = "deterministic-empty"
            meta["reason"] = "no open findings; skipped model call"
        except Exception as exc:
            meta["status"] = "failed"
            meta["reason"] = f"cannot render empty triage: {exc}"
            _remove_outputs(json_out, md_out)
            _warn(repo, meta["reason"])
        _write_meta(meta_out, meta)
        return meta

    if not token:
        meta["status"] = "skipped"
        meta["reason"] = "missing model token (GITHUB_TOKEN with models: read)"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    try:
        system_prompt = prompt_path.read_text(encoding="utf-8")
    except OSError as exc:
        meta["status"] = "failed"
        meta["reason"] = f"cannot read prompt file: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    try:
        payload_json = json.dumps(build_findings_payload(findings_data), ensure_ascii=False)
    except Exception as exc:
        meta["status"] = "failed"
        meta["reason"] = f"cannot build triage payload: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta
    safe_payload = neutralize_delimiter(payload_json)
    user_prompt = (
        "Triage the compiled security findings below. Return JSON only.\n\n"
        "<findings_data>\n"
        f"{safe_payload}\n"
        "</findings_data>\n"
    )

    if len(user_prompt) > max_input_chars:
        meta["status"] = "skipped_budget"
        meta["reason"] = f"input exceeds max chars ({len(user_prompt)} > {max_input_chars})"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    est_tokens = estimate_tokens(system_prompt + user_prompt, max_output_tokens)
    meta["estimated_tokens"] = est_tokens
    if est_tokens > max_tokens_per_repo:
        meta["status"] = "skipped_budget"
        meta["reason"] = f"estimated tokens ({est_tokens}) exceed per-repo cap ({max_tokens_per_repo})"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    remaining = max_tokens_per_run - run_tokens_used
    if est_tokens > remaining:
        meta["status"] = "skipped_budget"
        meta["reason"] = (
            f"estimated tokens ({est_tokens}) exceed remaining per-run budget "
            f"({max(0, remaining)} of {max_tokens_per_run})"
        )
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    try:
        content, usage, attempts, charged_tokens = call_github_models(
            endpoint=endpoint,
            token=token,
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_output_tokens=max_output_tokens,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            attempt_est_tokens=est_tokens,
            max_tokens_per_repo=max_tokens_per_repo,
            run_remaining=remaining,
            opener=opener,
            sleeper=sleeper,
            clock=clock,
        )
        meta["attempts"] = attempts
        meta["prompt_tokens"] = int(usage.get("prompt_tokens") or 0)
        meta["completion_tokens"] = int(usage.get("completion_tokens") or 0)
        meta["total_tokens"] = charged_tokens
    except _TriageCallError as exc:
        meta["attempts"] = exc.attempts
        meta["total_tokens"] = exc.charged_tokens
        meta["status"] = "failed"
        meta["reason"] = str(exc)
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta
    except Exception as exc:
        meta["status"] = "failed"
        meta["total_tokens"] = est_tokens
        meta["reason"] = str(exc)
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    try:
        triage_data = json.loads(content)
    except json.JSONDecodeError as exc:
        meta["status"] = "rejected_json"
        meta["reason"] = f"model output is not valid JSON: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    errors = validator.validate_triage(triage_data, findings_data)
    if errors:
        meta["status"] = "rejected_validation"
        meta["reason"] = "; ".join(errors[:6])
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, f"validation failed: {meta['reason']}")
        return meta

    try:
        md_text = renderer.render_triage(
            triage_data, findings_data, report_link=report_link, model=model
        )
        json_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(triage_data, indent=2) + "\n", encoding="utf-8")
        md_out.write_text(md_text, encoding="utf-8")
    except Exception as exc:
        meta["status"] = "failed"
        meta["reason"] = f"cannot render triage output: {exc}"
        _remove_outputs(json_out, md_out)
        _write_meta(meta_out, meta)
        _warn(repo, meta["reason"])
        return meta

    meta["status"] = "ok"
    meta["reason"] = "validated and rendered"
    _write_meta(meta_out, meta)
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("findings_json", help="Path to script-compiled findings.json")
    parser.add_argument("--prompt", default="prompts/security-triage.md")
    parser.add_argument("--json-out", required=True)
    parser.add_argument("--md-out", required=True)
    parser.add_argument("--meta-out", default=None)
    parser.add_argument("--run-tokens-used", type=int, default=0)
    parser.add_argument("--report-link", default="security-assessment.md")
    args = parser.parse_args()

    enabled = os.environ.get("TRIAGE_ENABLED", "false").lower() in ("1", "true", "yes")
    model = os.environ.get("TRIAGE_MODEL", "").strip() or DEFAULT_MODEL
    endpoint = os.environ.get("TRIAGE_ENDPOINT", "").strip() or DEFAULT_ENDPOINT
    token = os.environ.get("GITHUB_TOKEN", "").strip()

    try:
        max_input_chars = _env_int("TRIAGE_MAX_INPUT_CHARS", DEFAULT_MAX_INPUT_CHARS, minimum=100)
        max_tokens_per_repo = _env_int("TRIAGE_MAX_TOKENS_PER_REPO", DEFAULT_MAX_TOKENS_PER_REPO, minimum=100)
        max_tokens_per_run = _env_int("TRIAGE_MAX_TOKENS_PER_RUN", DEFAULT_MAX_TOKENS_PER_RUN, minimum=100)
        max_output_tokens = _env_int("TRIAGE_MAX_OUTPUT_TOKENS", DEFAULT_MAX_OUTPUT_TOKENS, minimum=100)
        timeout_seconds = _env_int("TRIAGE_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, minimum=1)
        max_retries = _env_int("TRIAGE_MAX_RETRIES", MAX_ALLOWED_RETRIES, minimum=0)
    except ValueError as exc:
        meta = {
            "repository": "unknown",
            "status": "failed",
            "reason": str(exc),
            "model": model,
            "estimated_tokens": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "attempts": 0,
        }
        _remove_outputs(pathlib.Path(args.json_out), pathlib.Path(args.md_out))
        _write_meta(pathlib.Path(args.meta_out) if args.meta_out else None, meta)
        _warn("config", str(exc))
        return 0

    meta = run_triage(
        findings_path=pathlib.Path(args.findings_json),
        prompt_path=pathlib.Path(args.prompt),
        json_out=pathlib.Path(args.json_out),
        md_out=pathlib.Path(args.md_out),
        meta_out=pathlib.Path(args.meta_out) if args.meta_out else None,
        enabled=enabled,
        model=model,
        endpoint=endpoint,
        token=token,
        max_input_chars=max_input_chars,
        max_tokens_per_repo=max_tokens_per_repo,
        max_tokens_per_run=max_tokens_per_run,
        run_tokens_used=max(0, args.run_tokens_used),
        max_output_tokens=max_output_tokens,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        report_link=args.report_link,
    )
    print(json.dumps(meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
