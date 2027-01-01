# Cover letter: bcgov/nr-seedtransfer-map

This digest summarizes the scripted security assessment for `bcgov/nr-seedtransfer-map`. The source of truth is the compiled report at [security-assessment.md](security-assessment.md).

Open findings: 4 (Critical 0, High 0, Medium 0, Low 4); dev-only excluded from score: 7; confirmed-fixed / not-a-finding: 0. Chapters analyzed: 16; not_assessed: 1.

Highest-priority scored items (by severity order in findings.json):
- CICD-001 (Low): This Renovate configuration does not set a minimum release age. Newly published packages can be malicious or unstable. Add `"minimumReleaseAge": "7 days"` withi
- CONFIG-001 (Low) (4 occurrences): This tag is missing an 'integrity' subresource integrity attribute. The 'integrity' attribute allows for the browser to verify that externally hosted files (for
- CONFIG-005 (Low): Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks.
- INJ-001 (Low) (3 occurrences): Detected possible user input going into a `path.join` or `path.resolve` function. This could possibly lead to a path traversal vulnerability,  where the attacke

Development-only dependency findings (excluded from main score): 7 (Critical 0, High 0, Medium 0, Low 7) — DEPS-001, DEPS-002, DEPS-003, DEPS-004, DEPS-005, DEPS-006, DEPS-007.

In-repo SAST evidence (workflows, config, or GitHub default setup): CodeQL. A 403 reading GitHub alerts is a gap in alert contents, not proof that SAST is absent.

Named coverage gaps:
- GitHub's own alert list was not read (dependabot: HTTP 403 or unavailable). Public scanner proxy used instead.

See chapters `architecture`, `cicd`, `zero-trust`, `authn` in the full report for tool versions and counts.

This cover letter does not add findings. Green CI / schema pass is not EY consulting quality; read the scripted chapters and per-finding impact/recommendation fields.
