# Cover letter: bcgov/nr-results-exam

This digest summarizes the scripted security assessment for `bcgov/nr-results-exam`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 16 (Critical 2, High 0, Medium 10, Low 4); confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority items (by severity order in findings.json):
- DEPS-001 (Critical): cross-spawn 7.0.6 affected by GHSA-ghv9-86vm-4v8m
- DEPS-007 (Critical): cross-spawn 7.0.6 affected by GHSA-ghv9-86vm-4v8m
- DEPS-003 (Medium): minimatch 10.2.6 affected by GHSA-g3hv-75wg-m249
- DEPS-004 (Medium): stream-json 1.9.1 affected by GHSA-528h-pc64-c93x
- DEPS-005 (Medium): stream-json 1.9.1 affected by GHSA-hqr4-qq8f-hg3x

4 development-only dependency finding(s) are listed in the report and excluded from the main score: DEPS-001, DEPS-007, DEPS-003, DEPS-002.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Sonar, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:32); Sonar (workflow .github/workflows/analysis.yml:111); CodeQL (workflow .github/workflows/codeql.yml:37); CodeQL (workflow .github/workflows/codeql.yml:54).
- GitHub's own alert list was not read (secret-scanning: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
