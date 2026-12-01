# Cover letter: bcgov/pubcode

This digest summarizes the scripted security assessment for `bcgov/pubcode`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 18 (Critical 0, High 2, Medium 15, Low 1); confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority items (by severity order in findings.json):
- AUTHZ-001 (High): Unauthenticated mutating route in Express (POST /bulk-load)
- AUTHZ-002 (High): Unauthenticated mutating route in Express (DELETE /:repo_name)
- DEPS-001 (Medium): minimatch 10.2.6 affected by GHSA-g3hv-75wg-m249
- DEPS-002 (Medium): minimatch 10.2.6 affected by GHSA-g3hv-75wg-m249
- DEPS-003 (Medium): minimatch 10.2.6 affected by GHSA-g3hv-75wg-m249

3 development-only dependency finding(s) are listed in the report and excluded from the main score: DEPS-001, DEPS-002, DEPS-003.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:34); CodeQL (workflow .github/workflows/codeql.yml:70); CodeQL (workflow .github/workflows/codeql.yml:99); CodeQL (GitHub code scanning default setup (dynamic/github-code-scanning/codeql); not stored in the repository).
- GitHub's own alert list was not read (secret-scanning: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
