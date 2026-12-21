# Cover letter: bcgov/nr-hydrometric-rating-curve

This digest summarizes the scripted security assessment for `bcgov/nr-hydrometric-rating-curve`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 9 (Critical 0, High 2, Medium 3, Low 4); dev-only excluded from score: 0; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- CICD-001 (High): Using variable interpolation `${{...}}` with `github` context data in a `run:` step could allow an attacker to inject their own code into the runner. This would
- INFRA-002 (High): Root file system is not read-only
- AUTHZ-001 (Medium) (5 occurrences): Unprotected mutating Django view function: rctool_import
- INFRA-004 (Medium): Specific capabilities added
- INJ-003 (Medium): Possibility of prototype polluting function detected. By adding or modifying attributes of an object prototype, it is possible to create attributes that exist o

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.
- GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable). This is a coverage gap for alert contents, not proof that SAST is absent. In-repo SAST evidence: Trivy (workflow .github/workflows/analysis.yml:32); CodeQL (GitHub code scanning default setup (dynamic/github-code-scanning/codeql); not stored in the repository).
- GitHub's own alert list was not read (secret-scanning: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
