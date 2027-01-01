# Cover letter: bcgov/pubcode

This digest summarizes the scripted security assessment for `bcgov/pubcode`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 17 (Critical 0, High 3, Medium 10, Low 4); dev-only excluded from score: 2; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- DEPS-008 (High): domutils 3.2.2 affected by GHSA-42h4-gpjh-8xhf
- DEPS-010 (High): domutils 3.2.2 affected by GHSA-67qx-9g9r-35qr
- DEPS-014 (High): parse5 7.3.0 affected by GHSA-wp8c-jm64-5g84
- AUTHZ-001 (Medium) (2 occurrences): Unauthenticated mutating route in Express (POST /bulk-load)
- DEPS-005 (Medium): css-what 6.2.2 affected by GHSA-2xp8-p559-r942

Development-only dependency findings (excluded from main score): 2 (Critical 0, High 0, Medium 2, Low 0) — DEPS-001, DEPS-002.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:34); CodeQL (workflow .github/workflows/codeql.yml:70); CodeQL (workflow .github/workflows/codeql.yml:99); CodeQL (GitHub code scanning default setup (dynamic/github-code-scanning/codeql); not stored in the repository).
- GitHub's own alert list was not read (secret-scanning: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
