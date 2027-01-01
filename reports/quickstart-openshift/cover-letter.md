# Cover letter: bcgov/quickstart-openshift

This digest summarizes the scripted security assessment for `bcgov/quickstart-openshift`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 2 (Critical 0, High 0, Medium 2, Low 0); dev-only excluded from score: 0; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- AUTHZ-001 (Medium): Unprotected mutating endpoint in NestJS controller (Post)
- CONFIG-001 (Medium): Access-Control-Allow-Origin response header is set to "*". This will disable CORS Same Origin Policy restrictions.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Sonar, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Sonar (workflow .github/workflows/analysis.yml:59); Sonar (workflow .github/workflows/analysis.yml:93); Trivy (workflow .github/workflows/analysis.yml:124); Trivy (workflow .github/workflows/analysis.yml:158); CodeQL (GitHub code scanning default setup (dynamic/github-code-scanning/codeql); not stored in the repository).
- GitHub's own alert list was not read (secret-scanning: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
