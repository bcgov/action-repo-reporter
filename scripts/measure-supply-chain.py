#!/usr/bin/env python3
"""Measure SBOM artifact and build-provenance attestation presence across repos.

Inspects recent completed GitHub Actions workflow runs for each repository and
reports, per repository and overall:
  - Denominator: ``bcgov/actions/builder`` jobs that actually pushed an image
    (reached the internal ``Generate SBOM`` or ``Check attestation permissions``
    composite-action steps without being skipped).
  - SBOM presence: runs with a non-expired ``sboms-*`` artifact matching the
    job's uploaded artifact name (or sanitized package prefix) and no
    ``[builder:sbom-*]`` failure annotation or failed upload ``outcome``.
  - Attestation success: jobs where the internal ``Attest`` step reported
    ``outcome=success`` and no ``[builder:attestation-*]`` failure/skip
    annotation is present.

Why job logs are parsed: GitHub's ``/actions/runs/{run_id}/jobs`` API exposes
only the outer composite-action step (``Run bcgov/actions/builder@...``), not
its internal steps. GitHub's ``/actions/jobs/{job_id}/logs`` endpoint emits
``##[start-action display=...;id=...]`` and
``##[end-action id=...;outcome=...;conclusion=...]`` lines for every internal
composite step — including the true ``outcome`` even under
``continue-on-error: true``.

Stdlib only. Requires a token in ``GITHUB_TOKEN`` or ``GH_TOKEN`` for live API
queries (``actions: read`` reads runs/jobs/artifacts/logs; ``checks: read``
enables annotation inspection for ``[builder:*]`` markers).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

# Default bcgov canary group from DerekRoberts/brain repo-rules.md.
# Personal side-project repos (e.g. MinionTech/*) are intentionally excluded
# from bcgov reporting defaults; pass --repos explicitly if needed.
DEFAULT_CANARY_REPOS: tuple[str, ...] = (
    "bcgov/nr-fom",
    "bcgov/nr-hydrometric-rating-curve",
    "bcgov/nr-old-growth",
    "bcgov/pubcode",
    "bcgov/nr-epd-organics-info",
)

BUILDER_STEP_RE = re.compile(r"bcgov/actions/builder(?:@|$|\s)")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
LOG_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?")
START_ACTION_RE = re.compile(r"^##\[start-action\s+([^\]]+)\]$")
END_ACTION_RE = re.compile(r"^##\[end-action\s+([^\]]+)\]$")
ARTIFACT_NAME_RE = re.compile(r"^\s*name:\s*(sboms-[^\s]+)\s*$")
BUILD_AND_PUSH_RE = re.compile(r"^Build and push (.+) Docker image$")

SBOM_FAIL_MARKERS = ("[builder:sbom-missing]", "[builder:sbom-upload-failed]")
ATTEST_SKIP_MARKERS = ("[builder:attestation-skipped]",)
ATTEST_FAIL_MARKERS = ("[builder:attestation-failed]",)
CHECK_STEP_NAME = "Check SBOM and attestation"
SBOM_GEN_STEP_NAME = "Generate SBOM"
SBOM_UPLOAD_STEP_NAME = "Upload SBOMs"
ATTEST_CHECK_STEP_NAME = "Check attestation permissions"
ATTEST_STEP_NAME = "Attest"

JsonFetcher = Callable[[str], Any]
TextFetcher = Callable[[str], str]


def sanitize_package_name(pkg: str) -> str:
    """Match ``builder/action.yml`` + ``ghcr_package()``: lowercase, ``tr '/:' '-' | tr -d ' '``."""
    return pkg.lower().replace("/", "-").replace(":", "-").replace(" ", "")


def parse_iso_timestamp(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(val)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """GitHub's /logs endpoint 302-redirects to blob storage that rejects Bearer auth."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_host = urllib.parse.urlsplit(req.full_url).netloc.lower()
        new_host = urllib.parse.urlsplit(newurl).netloc.lower()
        if old_host != new_host:
            new_req.remove_header("Authorization")
            new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_StripAuthOnCrossHostRedirect())


def make_github_fetcher(token: str | None, api_base: str = "https://api.github.com") -> JsonFetcher:
    base = api_base.rstrip("/")
    opener = _build_opener()

    def fetch(path: str) -> Any:
        url = f"{base}{path}" if path.startswith("/") else f"{base}/{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "bcgov-action-repo-reporter-supply-chain/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")[:200]
            except OSError:
                pass
            raise RuntimeError(f"HTTP {exc.code} for {path}: {body}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Request failed for {path}: {exc}") from exc

    return fetch


def make_github_text_fetcher(token: str | None, api_base: str = "https://api.github.com") -> TextFetcher:
    base = api_base.rstrip("/")
    opener = _build_opener()

    def fetch_text(path: str) -> str:
        url = f"{base}{path}" if path.startswith("/") else f"{base}/{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "bcgov-action-repo-reporter-supply-chain/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(req, timeout=30) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")[:200]
            except OSError:
                pass
            raise RuntimeError(f"HTTP {exc.code} for {path}: {body}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"Request failed for {path}: {exc}") from exc

    return fetch_text


def _parse_kv_fields(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_builder_log(log_text: str) -> dict[str, Any]:
    """Extract composite-action internal step outcomes and SBOM artifact name from a job log."""
    active_by_id: dict[str, str] = {}
    outcomes: dict[str, dict[str, str]] = {}
    sbom_artifact_name: str | None = None
    package_sanitized: str | None = None
    in_upload_sboms = False
    upload_action_id: str | None = None

    for raw_line in log_text.splitlines():
        line = LOG_PREFIX_RE.sub("", ANSI_RE.sub("", raw_line))
        start_match = START_ACTION_RE.match(line)
        if start_match:
            fields = _parse_kv_fields(start_match.group(1))
            aid = fields.get("id")
            display = fields.get("display", "")
            if aid:
                active_by_id[aid] = display
            if display == SBOM_UPLOAD_STEP_NAME:
                in_upload_sboms = True
                upload_action_id = aid
            if package_sanitized is None:
                pkg_match = BUILD_AND_PUSH_RE.match(display)
                if pkg_match:
                    package_sanitized = sanitize_package_name(pkg_match.group(1))
            continue

        end_match = END_ACTION_RE.match(line)
        if end_match:
            fields = _parse_kv_fields(end_match.group(1))
            aid = fields.get("id")
            if aid and aid in active_by_id:
                display = active_by_id.pop(aid)
                if display not in outcomes:
                    outcomes[display] = {
                        "outcome": fields.get("outcome", ""),
                        "conclusion": fields.get("conclusion", ""),
                    }
            if in_upload_sboms and (upload_action_id is None or aid == upload_action_id):
                in_upload_sboms = False
                upload_action_id = None
            continue

        if in_upload_sboms and sbom_artifact_name is None:
            art_match = ARTIFACT_NAME_RE.match(line)
            if art_match:
                sbom_artifact_name = art_match.group(1)

    return {
        "steps": outcomes,
        "sbom_artifact_name": sbom_artifact_name,
        "package_sanitized": package_sanitized,
    }


def _job_uses_builder(job: dict[str, Any]) -> bool:
    for step in job.get("steps") or []:
        if isinstance(step, dict) and BUILDER_STEP_RE.search(step.get("name") or ""):
            return True
    return False


def _step_by_name(steps: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for step in steps:
        if isinstance(step, dict) and step.get("name") == name:
            return step
    return None


def _job_pushed_image_from_steps(steps: list[dict[str, Any]]) -> bool:
    """True when step metadata directly contains non-skipped SBOM/attestation steps."""
    for step_name in (SBOM_GEN_STEP_NAME, ATTEST_CHECK_STEP_NAME):
        step = _step_by_name(steps, step_name)
        if step is not None and step.get("conclusion") not in (None, "skipped"):
            return True
    return False


def _job_pushed_image_from_log(parsed_steps: dict[str, dict[str, str]]) -> bool:
    """True when the composite-action log executed SBOM or attestation-check steps."""
    for step_name in (SBOM_GEN_STEP_NAME, ATTEST_CHECK_STEP_NAME):
        info = parsed_steps.get(step_name)
        if info is not None and info.get("conclusion") not in ("", "skipped"):
            return True
    return False


def _job_package_sanitized(steps: list[dict[str, Any]]) -> str | None:
    for step in steps:
        if not isinstance(step, dict):
            continue
        match = BUILD_AND_PUSH_RE.match(step.get("name") or "")
        if match:
            return sanitize_package_name(match.group(1))
    return None


def _match_sbom_artifact(
    artifacts: list[dict[str, Any]],
    exact_name: str | None,
    pkg_sanitized: str | None,
    pushed_jobs_in_run: int,
) -> tuple[bool, bool]:
    """Return ``(present_non_expired, saw_expired_only)``.

    Strict matching: when ``exact_name`` or ``pkg_sanitized`` is known, only
    matching artifacts count. The single-job fallback applies only when neither
    identifier could be derived.
    """
    candidates: list[dict[str, Any]] = []
    prefix = f"sboms-{pkg_sanitized}-" if pkg_sanitized else None
    for art in artifacts:
        if not isinstance(art, dict):
            continue
        name = art.get("name") or ""
        if not name.startswith("sboms-"):
            continue
        if exact_name:
            if name == exact_name:
                candidates.append(art)
        elif prefix:
            if name.startswith(prefix):
                candidates.append(art)
        elif pushed_jobs_in_run == 1:
            candidates.append(art)

    if not candidates:
        return (False, False)
    if any(not art.get("expired", False) for art in candidates):
        return (True, False)
    return (False, True)


def _classify_annotations(annotations: list[dict[str, Any]]) -> tuple[bool, bool, bool]:
    """Return ``(sbom_failed, attest_skipped, attest_failed)`` from ``[builder:*]`` markers."""
    sbom_failed = False
    attest_skipped = False
    attest_failed = False
    for ann in annotations:
        if not isinstance(ann, dict):
            continue
        msg = ann.get("message") or ""
        if any(m in msg for m in SBOM_FAIL_MARKERS):
            sbom_failed = True
        if any(m in msg for m in ATTEST_SKIP_MARKERS):
            attest_skipped = True
        if any(m in msg for m in ATTEST_FAIL_MARKERS):
            attest_failed = True
    return (sbom_failed, attest_skipped, attest_failed)


def _pct(num: int, denom: int) -> float | None:
    if denom <= 0:
        return None
    return round((num / denom) * 100.0, 1)


def measure_repo(
    repo: str,
    fetcher: JsonFetcher,
    *,
    log_fetcher: TextFetcher | None = None,
    days: int = 30,
    max_runs: int = 100,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Measure SBOM and attestation presence for one ``owner/repo``."""
    if "/" not in repo or repo.count("/") != 1:
        raise ValueError(f"Expected owner/repo slug, got: {repo!r}")

    current = now or dt.datetime.now(dt.timezone.utc)
    cutoff = current - dt.timedelta(days=days)
    result: dict[str, Any] = {
        "repo": repo,
        "window_days": days,
        "runs_scanned": 0,
        "pushed_jobs": 0,
        "sbom_ok": 0,
        "sbom_missing": 0,
        "sbom_expired": 0,
        "sbom_unknown": 0,
        "attestation_ok": 0,
        "attestation_skipped": 0,
        "attestation_failed": 0,
        "both_ok": 0,
        "pre_429_jobs": 0,
        "runs_truncated": False,
        "log_errors": 0,
        "sbom_pct": None,
        "attestation_pct": None,
        "errors": [],
        "annotation_errors": 0,
        "details": [],
    }

    per_page = min(max(max_runs, 1), 100)
    runs_payload = None
    try:
        query = urllib.parse.urlencode({"status": "completed", "per_page": per_page})
        runs_payload = fetcher(f"/repos/{repo}/actions/runs?{query}")
    except RuntimeError as exc:
        result["errors"].append(str(exc))
        return result

    runs = (runs_payload or {}).get("workflow_runs") or []
    total_runs = (runs_payload or {}).get("total_count")
    if isinstance(total_runs, int) and total_runs > len(runs) and len(runs) >= per_page:
        oldest_in_page = parse_iso_timestamp(runs[-1].get("created_at") or runs[-1].get("updated_at"))
        if oldest_in_page is None or oldest_in_page >= cutoff:
            result["runs_truncated"] = True

    recent_runs: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        created_at = parse_iso_timestamp(run.get("created_at") or run.get("updated_at"))
        if created_at is not None and created_at < cutoff:
            continue
        if not isinstance(run.get("id"), int):
            continue
        recent_runs.append(run)

    result["runs_scanned"] = len(recent_runs)

    def _fetch_run_bundle(run: dict[str, Any]) -> dict[str, Any]:
        run_id: int = run["id"]
        bundle: dict[str, Any] = {
            "run_id": run_id,
            "pushed_entries": [],
            "artifacts": [],
            "artifacts_error": False,
            "errors": [],
            "log_errors": 0,
        }
        try:
            jobs_payload = fetcher(f"/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")
        except RuntimeError as exc:
            bundle["errors"].append(f"run {run_id} jobs: {exc}")
            return bundle

        jobs = (jobs_payload or {}).get("jobs") or []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            steps = job.get("steps") or []
            job_id = job.get("id")

            # Path A: internal steps directly present (synthetic / non-composite mocks).
            if _job_pushed_image_from_steps(steps):
                bundle["pushed_entries"].append(
                    {
                        "job": job,
                        "from_log": False,
                        "internal_steps": {
                            s.get("name", ""): {
                                "outcome": s.get("outcome") or s.get("conclusion") or "",
                                "conclusion": s.get("conclusion") or "",
                            }
                            for s in steps
                            if isinstance(s, dict)
                        },
                        "sbom_artifact_name": None,
                        "package_sanitized": _job_package_sanitized(steps),
                    }
                )
                continue

            # Path B: real GitHub composite-action job — inspect its log.
            if _job_uses_builder(job) and isinstance(job_id, int) and log_fetcher is not None:
                try:
                    log_text = log_fetcher(f"/repos/{repo}/actions/jobs/{job_id}/logs")
                except RuntimeError:
                    bundle["log_errors"] += 1
                    continue
                parsed = parse_builder_log(log_text)
                if _job_pushed_image_from_log(parsed["steps"]):
                    bundle["pushed_entries"].append(
                        {
                            "job": job,
                            "from_log": True,
                            "internal_steps": parsed["steps"],
                            "sbom_artifact_name": parsed["sbom_artifact_name"],
                            "package_sanitized": parsed["package_sanitized"],
                        }
                    )

        if bundle["pushed_entries"]:
            try:
                art_payload = fetcher(f"/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100")
                bundle["artifacts"] = (art_payload or {}).get("artifacts") or []
            except RuntimeError as exc:
                bundle["artifacts_error"] = True
                bundle["errors"].append(f"run {run_id} artifacts: {exc}")

        return bundle

    bundles: list[dict[str, Any]] = []
    if recent_runs:
        workers = min(8, len(recent_runs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            bundles = list(pool.map(_fetch_run_bundle, recent_runs))

    for bundle in bundles:
        run_id = bundle["run_id"]
        result["errors"].extend(bundle["errors"])
        result["log_errors"] += bundle["log_errors"]
        pushed_entries = bundle["pushed_entries"]
        artifacts = bundle["artifacts"]
        artifacts_error = bundle["artifacts_error"]
        if not pushed_entries:
            continue

        for entry in pushed_entries:
            job = entry["job"]
            internal_steps: dict[str, dict[str, str]] = entry["internal_steps"]
            result["pushed_jobs"] += 1
            job_id = job.get("id")
            exact_art_name = entry["sbom_artifact_name"]
            pkg_sanitized = entry["package_sanitized"]
            has_429_check = CHECK_STEP_NAME in internal_steps
            if not has_429_check and not entry["from_log"]:
                result["pre_429_jobs"] += 1

            sbom_ann_fail = False
            attest_ann_skip = False
            attest_ann_fail = False
            if has_429_check and isinstance(job_id, int):
                try:
                    ann_payload = fetcher(f"/repos/{repo}/check-runs/{job_id}/annotations?per_page=100")
                    if isinstance(ann_payload, list):
                        sbom_ann_fail, attest_ann_skip, attest_ann_fail = _classify_annotations(ann_payload)
                except RuntimeError:
                    result["annotation_errors"] += 1

            upload_info = internal_steps.get(SBOM_UPLOAD_STEP_NAME)
            upload_outcome = upload_info.get("outcome") if upload_info else None
            upload_ok = upload_outcome == "success"
            art_present, art_expired_only = _match_sbom_artifact(
                artifacts,
                exact_art_name,
                pkg_sanitized,
                len(pushed_entries),
            )

            if artifacts_error and upload_ok and not sbom_ann_fail:
                sbom_ok = False
                result["sbom_unknown"] += 1
            else:
                sbom_ok = upload_ok and art_present and not sbom_ann_fail
                if sbom_ok:
                    result["sbom_ok"] += 1
                elif art_expired_only and upload_ok and not sbom_ann_fail:
                    result["sbom_expired"] += 1
                else:
                    result["sbom_missing"] += 1

            attest_info = internal_steps.get(ATTEST_STEP_NAME)
            attest_outcome = attest_info.get("outcome") if attest_info else None
            if attest_ann_fail or attest_outcome in ("failure", "cancelled", "timed_out"):
                result["attestation_failed"] += 1
                attest_ok = False
            elif attest_ann_skip or attest_info is None or attest_outcome == "skipped":
                result["attestation_skipped"] += 1
                attest_ok = False
            elif attest_outcome == "success":
                result["attestation_ok"] += 1
                attest_ok = True
            else:
                result["attestation_skipped"] += 1
                attest_ok = False

            if sbom_ok and attest_ok:
                result["both_ok"] += 1

            result["details"].append(
                {
                    "run_id": run_id,
                    "job_id": job_id,
                    "job_name": job.get("name") or "",
                    "package": pkg_sanitized,
                    "sbom_artifact_name": exact_art_name,
                    "sbom_ok": sbom_ok,
                    "sbom_expired": art_expired_only and upload_ok and not sbom_ann_fail,
                    "attestation_ok": attest_ok,
                    "has_429_check": has_429_check,
                    "from_log": entry["from_log"],
                }
            )

    result["sbom_pct"] = _pct(result["sbom_ok"], result["pushed_jobs"])
    result["attestation_pct"] = _pct(result["attestation_ok"], result["pushed_jobs"])
    return result


def measure_all(
    repos: list[str],
    fetcher: JsonFetcher,
    *,
    log_fetcher: TextFetcher | None = None,
    days: int = 30,
    max_runs: int = 100,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    current = now or dt.datetime.now(dt.timezone.utc)
    per_repo = [
        measure_repo(r, fetcher, log_fetcher=log_fetcher, days=days, max_runs=max_runs, now=current)
        for r in repos
    ]

    totals = {
        "pushed_jobs": sum(r["pushed_jobs"] for r in per_repo),
        "sbom_ok": sum(r["sbom_ok"] for r in per_repo),
        "sbom_missing": sum(r["sbom_missing"] for r in per_repo),
        "sbom_expired": sum(r["sbom_expired"] for r in per_repo),
        "sbom_unknown": sum(r["sbom_unknown"] for r in per_repo),
        "attestation_ok": sum(r["attestation_ok"] for r in per_repo),
        "attestation_skipped": sum(r["attestation_skipped"] for r in per_repo),
        "attestation_failed": sum(r["attestation_failed"] for r in per_repo),
        "both_ok": sum(r["both_ok"] for r in per_repo),
        "pre_429_jobs": sum(r["pre_429_jobs"] for r in per_repo),
    }
    totals["sbom_pct"] = _pct(totals["sbom_ok"], totals["pushed_jobs"])
    totals["attestation_pct"] = _pct(totals["attestation_ok"], totals["pushed_jobs"])

    return {
        "generated_at": current.isoformat(),
        "window_days": days,
        "repositories": per_repo,
        "totals": totals,
    }


def _fmt_ratio(ok: int, total: int, pct: float | None) -> str:
    if total == 0 or pct is None:
        return "n/a (0)"
    return f"{ok}/{total} ({pct:.1f}%)"


def render_markdown(report: dict[str, Any]) -> str:
    days = report.get("window_days", 30)
    lines = [
        f"## Canary Supply-Chain Measurement (last {days} days)",
        "",
        "Tracks `bcgov/actions/builder` jobs that pushed an image (denominator) and whether each produced a non-expired `sboms-*` artifact and a successful build-provenance attestation.",
        "",
        "| Repository | Pushed Builder Jobs | SBOM Artifact | Attestation | Missing / Expired SBOM | Skipped / Failed Attest | Notes |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report.get("repositories") or []:
        repo = r["repo"]
        repo_link = f"[{repo}](https://github.com/{repo})"
        pushed = r["pushed_jobs"]
        notes: list[str] = []
        if r.get("errors"):
            notes.append(f"{len(r['errors'])} API error(s)")
        if r.get("log_errors"):
            notes.append(f"{r['log_errors']} log read error(s)")
        if r.get("sbom_unknown"):
            notes.append(f"{r['sbom_unknown']} SBOM status unknown (artifact API error)")
        if r.get("runs_truncated"):
            notes.append("truncated at max-runs cap (older runs in window skipped)")
        if r.get("pre_429_jobs"):
            notes.append(f"{r['pre_429_jobs']} pre-#429 (continue-on-error masks in-step failures)")
        if r.get("annotation_errors"):
            notes.append(f"{r['annotation_errors']} annotation read error(s)")
        if pushed == 0 and not r.get("errors") and not r.get("log_errors"):
            notes.append("no pushed builder jobs in window")
        note_str = "; ".join(notes) if notes else "ok"
        lines.append(
            f"| {repo_link} | {pushed} | {_fmt_ratio(r['sbom_ok'], pushed, r['sbom_pct'])} | "
            f"{_fmt_ratio(r['attestation_ok'], pushed, r['attestation_pct'])} | "
            f"{r['sbom_missing']} / {r['sbom_expired']} | "
            f"{r['attestation_skipped']} / {r['attestation_failed']} | {note_str} |"
        )

    t = report.get("totals") or {}
    t_pushed = t.get("pushed_jobs", 0)
    lines.append(
        f"| **Total** | **{t_pushed}** | **{_fmt_ratio(t.get('sbom_ok', 0), t_pushed, t.get('sbom_pct'))}** | "
        f"**{_fmt_ratio(t.get('attestation_ok', 0), t_pushed, t.get('attestation_pct'))}** | "
        f"**{t.get('sbom_missing', 0)} / {t.get('sbom_expired', 0)}** | "
        f"**{t.get('attestation_skipped', 0)} / {t.get('attestation_failed', 0)}** | — |"
    )
    if t.get("pre_429_jobs", 0) > 0:
        lines.extend(
            [
                "",
                "> Note: jobs measured from step metadata without `bcgov/actions#429` annotations use `continue-on-error: true`, so in-step upload/attest failures can still appear as `conclusion: success`.",
            ]
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repos",
        default="",
        help="Comma-separated owner/repo list (default: bcgov canary group).",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=30,
        help="Lookback window in days (default: 30).",
    )
    parser.add_argument(
        "--max-runs",
        type=int,
        default=100,
        help="Max completed workflow runs to fetch per repo (1-100, default: 100).",
    )
    parser.add_argument("--json-out", default="", help="Optional path to write JSON report.")
    parser.add_argument("--md-out", default="", help="Optional path to write Markdown table.")
    args = parser.parse_args(argv)

    if args.days < 1:
        print("error: --days must be >= 1", file=sys.stderr)
        return 2
    if not (1 <= args.max_runs <= 100):
        print("error: --max-runs must be between 1 and 100", file=sys.stderr)
        return 2

    if args.repos.strip():
        repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    else:
        repos = list(DEFAULT_CANARY_REPOS)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    fetcher = make_github_fetcher(token)
    log_fetcher = make_github_text_fetcher(token)
    report = measure_all(repos, fetcher, log_fetcher=log_fetcher, days=args.days, max_runs=args.max_runs)
    md = render_markdown(report)

    if args.json_out:
        out_path = pathlib.Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        md_path = pathlib.Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md, encoding="utf-8")
    else:
        print(md, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
