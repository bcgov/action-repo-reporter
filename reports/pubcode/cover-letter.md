# Cover letter: bcgov/pubcode

This digest summarizes the scripted security assessment for `bcgov/pubcode`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 10 (Critical 0, High 0, Medium 6, Low 4); dev-only excluded from score: 3; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- AUTHZ-001 (Medium) (2 occurrences): Unauthenticated mutating route in Express (POST /bulk-load)
- DEPS-006 (Medium): css-what 6.2.2 affected by GHSA-2xp8-p559-r942
- DEPS-007 (Medium): css-what 6.2.2 affected by GHSA-4x64-245j-54h4
- DEPS-008 (Medium): css-what 6.2.2 affected by GHSA-9j36-46c5-8qff
- INFRA-001 (Medium) (2 occurrences): In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `s

Development-only dependency findings (excluded from main score): 3 (Critical 0, High 0, Medium 2, Low 1) — DEPS-001, DEPS-002, DEPS-005.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:34); CodeQL (workflow .github/workflows/codeql.yml:70); CodeQL (workflow .github/workflows/codeql.yml:99); CodeQL (GitHub code scanning default setup (dynamic/github-code-scanning/codeql); not stored in the repository).

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
