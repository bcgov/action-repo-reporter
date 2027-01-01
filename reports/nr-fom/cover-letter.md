# Cover letter: bcgov/nr-fom

This digest summarizes the scripted security assessment for `bcgov/nr-fom`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 5 (Critical 0, High 1, Medium 2, Low 2); dev-only excluded from score: 15; confirmed-fixed / not-a-finding: 2. Chapters analyzed: 17; not_assessed: 0.

Highest-priority scored items (by severity order in findings.json):
- CICD-001 (High): Using variable interpolation `${{...}}` with `github` context data in a `run:` step could allow an attacker to inject their own code into the runner. This would
- CONFIG-001 (Medium): Access-Control-Allow-Origin response header is set to "*". This will disable CORS Same Origin Policy restrictions.
- INFRA-001 (Medium) (8 occurrences): In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `s
- DEPS-020 (Low): parse5 7.3.0 affected by GHSA-wp8c-jm64-5g84
- INJ-001 (Low): Depending on the context, user control data in `Object.assign` can cause web response to include data that it should not have or can lead to a mass assignment v

Confirmed-fixed / not-a-finding: AUTH-001, CRYPTO-001.

Development-only dependency findings (excluded from main score): 15 (Critical 0, High 0, Medium 6, Low 9) — DEPS-001, DEPS-010, DEPS-011, DEPS-015, DEPS-016, DEPS-017, DEPS-002, DEPS-003, DEPS-004, DEPS-006, DEPS-012, DEPS-013, DEPS-014, DEPS-021, DEPS-022.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL, Sonar, Trivy. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
