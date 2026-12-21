# Cover letter: bcgov/nr-results-exam

This digest summarizes the scripted security assessment for `bcgov/nr-results-exam`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 9 (Critical 0, High 0, Medium 6, Low 3); dev-only excluded from score: 8; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- DEPS-009 (Medium): stream-json 1.9.1 affected by GHSA-528h-pc64-c93x
- DEPS-010 (Medium): stream-json 1.9.1 affected by GHSA-hqr4-qq8f-hg3x
- DEPS-011 (Medium): stream-json 1.9.1 affected by GHSA-mjw6-4jj6-33hc
- INFRA-002 (Medium): In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `s
- INFRA-004 (Medium): In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `s

Development-only dependency findings (excluded from main score): 8 (Critical 1, High 2, Medium 2, Low 3) — DEPS-001, DEPS-002, DEPS-003, DEPS-006, DEPS-007, DEPS-004, DEPS-005, DEPS-008.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Sonar, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:32); Sonar (workflow .github/workflows/analysis.yml:111); CodeQL (workflow .github/workflows/codeql.yml:37); CodeQL (workflow .github/workflows/codeql.yml:54).

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
