# Multi-Repo Security Assessments (action-repo-reporter)

Central dashboard for automated **security assessments** across Forest Digital
Services (FDS) public repositories.

The monthly (or dispatch) pipeline clones each target, runs deterministic scanners
and GitHub security-alert collection, then **scripts** compile `findings.json` and
render the Markdown report (`scripts/compile-findings.py`, `scripts/render-report.py`).
An optional cover-letter digest may be added afterward; it cannot invent findings.
Reports land in this repo under `reports/<repo>/` via a single pull request.

## What you get and where

| Output | Path |
|---|---|
| Findings (JSON) | `reports/<repo>/findings.json` |
| Bounded security score | `reports/<repo>/score.json` (`100` = spotless, `0` = max risk; diminishing returns on Medium/Low) |
| Human report | `reports/<repo>/security-assessment.md` |
| Draft triage (optional) | `reports/<repo>/triage.md` and `triage.json` (non-authoritative draft only) |
| Canary supply-chain metrics | Workflow summary + `canary-supply-chain-metrics` artifact (`canary-supply-chain.json` / `.md`) |

**How to read severity:** Critical / High / Medium / Low. Scores use a bounded 0–100 scale where **100 is spotless and 0 is max risk** (`max(0, 100 - min(100, 25*C + min(40, 8*H) + min(15, round(4*ln(1+M))) + min(5, round(0.2*L))))`) so a few minor items do not tank well-maintained repos — `risk_score` (`100 - score`) is also recorded in `score.json`, and you should always read the findings table.

**Why scanners sometimes look empty**

| Source | Empty `[]` / `{}` usually means |
|---|---|
| Dependabot / code-scanning / secret-scanning | No open alerts **or** the workflow token cannot read cross-repo alerts. Cross-repo reads need repo secret `SECURITY_ALERTS_TOKEN` with `security-events: read` on each target. Without it, the default `GITHUB_TOKEN` only sees alerts for *this* repo. |
| Semgrep | Install/network failure (see workflow log / `evidence/NOTES.txt`). Usable clean scans have `results: []` and nonempty `paths.scanned`. |
| Gitleaks | No secrets found (`[]`) or tool missing. |
| Trivy / OSV | Tool missing, or a large JSON the compile script triages into dependency findings. |

Publish path: `generate-reports.yml` → download `*security-assessment` artifacts →
organize into `reports/<repo>/` →
`peter-evans/create-pull-request` on branch `chore/security-reports`.
A run that only writes files on the runner (or calls `noop` without that PR) is a
**failure** — artifacts alone are not a publish.

## How to run

**User-facing entrypoint:** Actions → **Multi-Repo Security Assessments**
(`generate-reports.yml`).

- **Schedule:** 1st of each month 14:00 UTC — all six targets.
- **workflow_dispatch:** same full set by default.
  - Optional input `repos`: comma-separated `owner/name` or bare names
    (e.g. `nr-fom,pubcode` or `bcgov/nr-fom`). Empty = all six:
    `bcgov/nr-fom`, `bcgov/nr-hydrometric-rating-curve`, `bcgov/nr-results-exam`,
    `bcgov/nr-seedtransfer-map`, `bcgov/pubcode`, `bcgov/quickstart-openshift`.
  - Optional input `enable_triage`: `true` to run the bounded, non-blocking draft
    triage step using GitHub Models (default `false`).
  - Optional input `triage_model`: model override (default `openai/gpt-4.1-mini`).

The reusable assessor (`.github/workflows/security-assessment.yml`) is
`workflow_call` only — do not dispatch it directly. Findings JSON and chapter
markdown are authored by scripts, not Copilot.

## Active security reports

After the first successful publish PR merges, browse:

* `reports/nr-fom/`
* `reports/nr-hydrometric-rating-curve/`
* `reports/nr-results-exam/`
* `reports/nr-seedtransfer-map/`
* `reports/pubcode/`
* `reports/quickstart-openshift/`

## Technical architecture

1. **Orchestrator:** [generate-reports.yml](.github/workflows/generate-reports.yml)
   selects targets, fans out, then `commit-reports` publishes one PR.
2. **Per target:** [security-assessment.yml](.github/workflows/security-assessment.yml)
   installs scanners, runs [scripts/security-evidence.sh](scripts/security-evidence.sh),
   scripts compile `reports/findings.json` + `reports/security-assessment.md`,
   [scripts/score.py](scripts/score.py) validates cites and scores.
3. **Secrets:** optional `SECURITY_ALERTS_TOKEN` for cross-repo alert APIs (explicitly mapped only to `assess`, never passed to `triage`).

## Draft Triage Step (Optional, Bounded, Non-Blocking)

After deterministic assessments finish, an isolated `triage` job in
[generate-reports.yml](.github/workflows/generate-reports.yml) can draft a
reviewable remediation triage artifact (`reports/<repo>/triage.md` and
`triage.json`) from each target's compiled `findings.json`.

- **What it does:** Groups related open findings, ranks remediation drafts with
  effort estimates and rationale, and flags possible false positives for human
  review.
- **What it cannot do:** It cannot create, delete, dismiss, suppress, re-score,
  or change the severity/disposition of any finding; file issues; merge PRs;
  write to any target repository; or read `SECURITY_ALERTS_TOKEN`. It runs with
  `permissions: { contents: read, models: read }` only, sees only bounded open
  findings inside `<findings_data>` delimiters, and never publishes free-form
  agent-authored Markdown (output is schema- and citation-validated by
  [scripts/validate-triage.py](scripts/validate-triage.py), then rendered safely
  by [scripts/render-triage.py](scripts/render-triage.py) and re-validated in
  `commit-reports`).
- **How to enable or disable:** Off by default. Enable per run via the
  `enable_triage` `workflow_dispatch` input, or persistently with repository
  variable `RSA_TRIAGE_ENABLED=true`. Set it to `false` (or remove it) to
  disable triage completely.
- **Cost and flake controls:** Configurable via repository variables:
  `RSA_TRIAGE_MODEL` (default `openai/gpt-4.1-mini`),
  `RSA_TRIAGE_MAX_INPUT_CHARS` (`60000`),
  `RSA_TRIAGE_MAX_TOKENS_PER_REPO` (`16000`),
  `RSA_TRIAGE_MAX_TOKENS_PER_RUN` (`60000`),
  `RSA_TRIAGE_MAX_OUTPUT_TOKENS` (`3000`), and
  `RSA_TRIAGE_TIMEOUT_SECONDS` (`60`), with at most 1 retry on transient HTTP
  429/5xx or transport errors. Note that GitHub Models free tier enforces an
  8,000 input token per-request cap (all five prior targets fit below that
  threshold; verify `quickstart-openshift` on its first triage run). Repositories with 0 open findings skip the model call. Any skip,
  budget exhaustion, timeout, API error, or validation failure emits a
  `::warning::` annotation, omits/removes stale `triage.md` and `triage.json`,
  records usage/status in the workflow summary, and still publishes the
  deterministic report byte-identically.
- **How to review:** Treat `triage.md` strictly as a draft checklist inside the
  reports pull request. Verify suggested remediation steps and any flagged
  possible false positives against `findings.json`, `score.json`, and
  `security-assessment.md` before acting on them.

## How to add repositories

1. Add the `owner/name` slug to the `ALL` array in
   [generate-reports.yml](.github/workflows/generate-reports.yml) (`select-targets` job).
2. Ensure `SECURITY_ALERTS_TOKEN` (if used) can read security alerts on that repo.
3. Commit and merge. Next schedule/dispatch includes it when `repos` is empty.

## Honest bar

This pipeline produces consistent, citable findings with per-finding impact and
recommendation, chapter write-ups even when a scan is clean, and honest coverage
gaps (including when GitHub's own alert list was not read due to token scope). It
does **not** write a long EY consulting narrative and is **not** a full
runtime penetration test. Green CI / schema pass is not EY quality.

GitHub-alert collection reads `dependabot`, `code-scanning` (including DAST URL
alerts from `bcgov/actions/scan-url` such as OWASP ZAP and Nuclei), and
`secret-scanning` alert lists when `SECURITY_ALERTS_TOKEN` has access,
deduplicating them against the public scans (`semgrep`, `gitleaks`,
`osv-scanner`, `trivy`, and semantic domain analyzers).
