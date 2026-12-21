"""Regression tests use temporary repos and scanner stubs; no API calls/dispatch."""
import copy
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("chapters", ROOT / "scripts/validate-chapters.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def render(data):
    text = "# Assessment\n\n## Scope\n| Domain | Status | Findings |\n|---|---|---|\n"
    for c in data["chapters"]:
        text += f"| {c['id']} | {c['status']} | {len(c['finding_ids'])} |\n"
    findings = {f.get("id"): f for f in data.get("findings") or [] if isinstance(f, dict)}
    for c in data["chapters"]:
        text += f"\n## {c['id']}\nStatus: {c['status']}\n{c['note']}\n"
        # Substance beyond note+IDs so the raised chapter gate can pass in unit tests.
        text += "Tooling detail: scripted chapter body includes impact context for citations.\n"
        for fid in c["finding_ids"]:
            f = findings.get(fid) or {}
            text += f"{fid} {f.get('title','')} impact:{f.get('impact','n/a')}\n"
        for e in c["evidence"]:
            if isinstance(e, dict):
                text += f"{e.get('file')}:{e.get('line')}\n"
    return text


class ChapterGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "auth.ts").write_text("verify(token, {algorithms: ['RS256']});\n")
        self.data = {"findings": [], "fixed": [], "chapters": [
            {"id": name, "status": "not_assessed", "note": "Cross repository alert access denied with HTTP 403 for this source.",
             "finding_ids": [], "evidence": []} for name in gate.CHAPTERS]}

    def errors(self, markdown=None):
        return gate.validate(self.data, render(self.data) if markdown is None else markdown, self.root)

    def analyze(self):
        self.data["chapters"][3].update(status="analyzed", note="JWT validation pins accepted algorithms explicitly on the verification call.",
                                       evidence=[{"file": "auth.ts", "line": 1}])

    def test_explicit_not_assessed_with_specific_reason(self):
        self.assertEqual([], self.errors())

    def test_analyzed_with_valid_source(self):
        self.analyze()
        self.assertEqual([], self.errors())

    def test_cited_finding_and_fixed_support_analysis(self):
        for fixed in (False, True):
            with self.subTest(fixed=fixed):
                self.data["findings"] = []
                self.data["fixed"] = []
                entry = {"id": "AUTH-001", "evidence": [{"file": "auth.ts", "line": 1}],
                         "impact": "Algorithm confusion can forge tokens.",
                         "recommendation": "Pin algorithms on verify calls.",
                         "title": "JWT alg pin"}
                if not fixed:
                    entry["severity"] = "High"
                self.data["fixed" if fixed else "findings"] = [entry]
                c = self.data["chapters"][3]
                c.update(status="analyzed", note="The referenced verification finding is supported by the inspected source.", finding_ids=["AUTH-001"])
                self.assertEqual([], self.errors())

    def test_old_shallow_claim_rejected(self):
        for c in self.data["chapters"]:
            c.update(status="analyzed", note="Limited review; scanners clean/quiet except noted.")
        self.assertTrue(any("requires cited" in e for e in self.errors()))
        self.assertTrue(any("placeholder" in e for e in self.errors()))

    def test_plausible_prose_without_evidence_rejected(self):
        self.data["chapters"][4].update(status="analyzed", note="The authorization controls appear sufficient based on a limited manual review.")
        self.assertTrue(any("requires cited" in e for e in self.errors()))

    def test_missing_and_duplicate_chapters_rejected(self):
        self.data["chapters"][-1] = copy.deepcopy(self.data["chapters"][0])
        self.assertTrue(self.errors())
        self.data["chapters"].pop()
        self.assertTrue(self.errors())

    def test_invalid_source_citations_rejected(self):
        self.analyze()
        for ev in ({"file": "missing", "line": 1}, {"file": "auth.ts", "line": 2},
                   {"file": "../escape", "line": 1}, {"file": "/etc/passwd", "line": 1},
                   {"file": "auth.ts", "line": True}, "auth.ts:1"):
            with self.subTest(ev=ev):
                self.data["chapters"][3]["evidence"] = [ev]
                self.assertTrue(any("invalid source" in e for e in self.errors()))

    def test_symlink_escape_rejected(self):
        (self.root / "escape").symlink_to("/etc/passwd")
        self.analyze()
        self.data["chapters"][3]["evidence"] = [{"file": "escape", "line": 1}]
        self.assertTrue(self.errors())

    def test_unknown_or_uncited_finding_rejected(self):
        self.analyze()
        self.data["chapters"][3].update(evidence=[], finding_ids=["AUTH-999"])
        self.assertTrue(self.errors())
        self.data["findings"] = [{"id": "AUTH-999", "severity": "High", "evidence": [{"file": "missing", "line": 1}]}]
        self.assertTrue(self.errors())

    def test_finding_without_severity_cannot_support_analyzed(self):
        self.analyze()
        self.data["chapters"][3].update(evidence=[], finding_ids=["AUTH-001"])
        self.data["findings"] = [{"id": "AUTH-001", "evidence": [{"file": "auth.ts", "line": 1}]}]
        self.assertTrue(self.errors())

    def test_top_level_evidence_only_supports_fixed_not_open_findings(self):
        self.analyze()
        self.data["chapters"][3].update(evidence=[], finding_ids=["AUTH-001"])
        entry = {"id": "AUTH-001", "severity": "High", "file": "auth.ts", "line": 1}
        self.data["findings"] = [entry]
        self.assertTrue(self.errors())
        self.data["findings"] = []
        self.data["fixed"] = [entry]
        self.assertEqual([], self.errors())

    def test_markdown_citations_require_exact_file_and_line(self):
        self.analyze()
        markdown = render(self.data)
        for wrong in ("auth.ts:10", "other/auth.ts:1", "/auth.ts:1", "auth.ts:1oops", "other:auth.ts:1"):
            with self.subTest(citation=wrong):
                self.assertTrue(any("missing source citation" in e for e in self.errors(markdown.replace("auth.ts:1", wrong))))
        for valid in ("`auth.ts:1`", "(auth.ts:1)", "[auth.ts:1](https://example.test/source)"):
            with self.subTest(citation=valid):
                self.assertEqual([], self.errors(markdown.replace("auth.ts:1", valid)))

    def test_markdown_must_match_status_note_cites_and_scope(self):
        self.analyze()
        correct = render(self.data)
        mutations = [correct.replace("Status: analyzed", "Status: not_assessed"),
                     correct.replace("auth.ts:1", ""),
                     correct.replace(self.data["chapters"][3]["note"], "Different conclusion entirely"),
                     correct.replace("| authn | analyzed | 0 |", "| authn | not_assessed | 0 |"),
                     correct + "\n## authn\nStatus: analyzed\n"]
        for markdown in mutations:
            with self.subTest(markdown=markdown):
                self.assertTrue(self.errors(markdown))

    def test_generic_not_assessed_reason_rejected(self):
        self.data["chapters"][0]["note"] = "not assessed"
        self.assertTrue(self.errors())

    def test_cli_fails_loud_without_publishing(self):
        findings = self.root / "findings.json"
        report = self.root / "report.md"
        findings.write_text(json.dumps({"chapters": []}))
        report.write_text("# shallow report")
        result = subprocess.run([sys.executable, str(ROOT / "scripts/validate-chapters.py"), str(findings), str(report),
                                 "--repo-dir", str(self.root)], capture_output=True, text=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("::error::Chapter substance gate", result.stderr)


class SemgrepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        self.out = self.root / "evidence"
        self.out.mkdir()
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin")

    def run_scan(self, content, code=0, stderr=""):
        binary = self.bin / "semgrep"
        binary.write_text("#!/usr/bin/env python3\nimport json,sys\n"
                          f"open(sys.argv[sys.argv.index('-o')+1], 'w').write({content!r})\n"
                          f"print({stderr!r}, file=sys.stderr)\nsys.exit({code})\n")
        binary.chmod(0o755)
        return subprocess.run(["bash", str(ROOT / "scripts/run-semgrep.sh"), str(self.out), "target"],
                              env=self.env, text=True, capture_output=True)

    def test_clean_scan_is_usable(self):
        result = self.run_scan('{"results": [], "paths": {"scanned": ["target/auth.ts"]}}')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], json.loads((self.out / "semgrep.json").read_text())["results"])

    def test_findings_are_usable(self):
        self.assertEqual(0, self.run_scan('{"results": [{"check_id":"rule"}], "paths": {"scanned": ["x"]}}').returncode)

    def test_import_failure_names_error_and_removes_stale_json(self):
        (self.out / "semgrep.json").write_text('{"stale":true}')
        result = self.run_scan('{}', 2, "TypeError: Metaclasses with custom tp_new are not supported.")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("TypeError: Metaclasses", result.stderr)
        self.assertIn("Semgrep runtime/scan failed (exit 2)", result.stderr)
        self.assertFalse((self.out / "semgrep.json").exists())

    def test_invalid_missing_or_zero_scanned_evidence_fails(self):
        for output in ('{}', '', '{broken', '{"results":[]}', '{"results":[],"paths":{"scanned":[]}}'):
            with self.subTest(output=output):
                result = self.run_scan(output)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("invalid/unusable evidence", result.stderr)
                self.assertFalse((self.out / "semgrep.json").exists())

    def test_missing_scanner_fails_loud(self):
        result = subprocess.run(["bash", str(ROOT / "scripts/run-semgrep.sh"), str(self.out), "target"],
                                env=self.env, text=True, capture_output=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("Semgrep runtime unavailable", result.stderr)


class PipelineFailureTests(unittest.TestCase):
    def test_failed_assessment_cannot_publish_diagnostic_artifacts(self):
        workflow = (ROOT / ".github/workflows/generate-reports.yml").read_text()
        organize = workflow.split("      - name: Organize Reports\n", 1)[1]
        shell = organize.split("        run: |\n", 1)[1].split("      - name:", 1)[0]
        shell = "\n".join(line[10:] for line in shell.splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            for state in ("failure", "cancelled", "skipped"):
                with self.subTest(state=state):
                    result = subprocess.run(["bash", "-c", shell], cwd=tmp,
                                            env=dict(os.environ, ASSESS_RESULT=state), text=True, capture_output=True)
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn("refusing to publish", result.stdout)
                    self.assertFalse((pathlib.Path(tmp) / "reports").exists())

    def test_installer_names_failed_command_and_runtime_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            python = root / "python3.14"
            python.write_text("#!/bin/sh\necho 'venv creation failed: ensurepip unavailable' >&2\nexit 7\n")
            python.chmod(0o755)
            result = subprocess.run(["bash", str(ROOT / "scripts/install-semgrep.sh")],
                                    env=dict(os.environ, PATH=tmp + ":/usr/bin:/bin", RUNNER_TEMP=tmp,
                                             GITHUB_PATH=str(root / "path")), text=True, capture_output=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Semgrep install/runtime preflight failed", result.stderr)
            self.assertIn("ensurepip unavailable", result.stderr)
            self.assertIn("python3.14 -m venv", result.stderr)



class RaisedBarTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "auth.ts").write_text("verify(token, {algorithms: ['RS256']});\n")
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.data = {"findings": [], "fixed": [], "chapters": [
            {"id": name, "status": "not_assessed",
             "note": "Cross repository alert access denied with HTTP 403 for this source.",
             "finding_ids": [], "evidence": []} for name in gate.CHAPTERS]}

    def test_finding_requires_impact_and_recommendation(self):
        self.data["findings"] = [{
            "id": "INJ-001", "severity": "Low",
            "evidence": [{"file": "auth.ts", "line": 1}],
            "title": "x",
        }]
        self.data["chapters"][5].update(
            status="analyzed",
            note="Semgrep 1.0 ran with 1 result(s) and promoted an injection finding.",
            finding_ids=["INJ-001"],
        )
        errors = gate.validate(self.data, render(self.data), self.root, self.evidence)
        self.assertTrue(any("impact" in e for e in errors))
        self.data["findings"][0]["impact"] = "User input reaches a dangerous sink."
        self.data["findings"][0]["recommendation"] = "Validate and encode output."
        # still needs markdown substance; render helper supplies it
        # also need semgrep evidence if we mark injection analyzed with scanner rule —
        # injection is a scanner chapter; without evidence file, skip-check does not fire.
        errors = gate.validate(self.data, render(self.data), self.root, self.evidence)
        self.assertEqual([], errors, errors)

    def test_scanner_chapter_cannot_skip_when_evidence_exists(self):
        (self.evidence / "semgrep.json").write_text(json.dumps({
            "results": [], "paths": {"scanned": ["auth.ts"]}, "version": "1.0"
        }))
        # code-scanning left not_assessed despite usable semgrep evidence
        errors = gate.validate(self.data, render(self.data), self.root, self.evidence)
        self.assertTrue(any("code-scanning" in e and "not_assessed" in e for e in errors), errors)

    def test_note_plus_ids_only_rejected(self):
        self.data["findings"] = [{
            "id": "INJ-001", "severity": "Low", "title": "eval",
            "impact": "User input reaches eval.",
            "recommendation": "Remove eval of untrusted input.",
            "evidence": [{"file": "auth.ts", "line": 1}],
        }]
        self.data["chapters"][5].update(
            status="analyzed",
            note="Semgrep 1.0 ran with 1 result(s) on the injection ruleset today.",
            finding_ids=["INJ-001"], evidence=[],
        )
        # Hand-build a #95-shaped shallow markdown section for injection only
        md = render(self.data)
        # Replace injection section with note+ids only
        shallow = []
        for line in md.splitlines():
            shallow.append(line)
        md2 = md
        import re as _re
        md2 = _re.sub(
            r"## injection\nStatus: analyzed\n.*?(?=\n## |\Z)",
            "## injection\nStatus: analyzed\nSemgrep 1.0 ran with 1 result(s) on the injection ruleset today.\n- INJ-001\n\n",
            md2,
            count=1,
            flags=_re.S,
        )
        errors = gate.validate(self.data, md2, self.root, self.evidence)
        self.assertTrue(any("only a note plus IDs" in e for e in errors), errors)


class DigestTests(unittest.TestCase):
    def test_digest_cite_check_drops_unknown_finding(self):
        spec = importlib.util.spec_from_file_location("digest", ROOT / "scripts/write-digest.py")
        dig = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dig)
        data = {
            "repository": "bcgov/nr-fom",
            "findings": [{"id": "DEPS-001", "severity": "High", "title": "x",
                          "impact": "GHSA-aaaa-bbbb-cccc in pkg", "recommendation": "upgrade"}],
            "fixed": [],
            "chapters": [{"id": c, "status": "analyzed"} for c in gate.CHAPTERS],
            "coverage_gaps": [],
        }
        fids, ch, adv = dig.allowed_refs(data)
        bad = "See FIND-999 and CVE-2099-0001 in architecture."
        errs = dig.cite_check(bad, fids, ch, adv)
        self.assertTrue(errs)

    def test_deterministic_digest_passes_cite_check(self):
        spec = importlib.util.spec_from_file_location("digest", ROOT / "scripts/write-digest.py")
        dig = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dig)
        data = {
            "repository": "bcgov/nr-fom",
            "findings": [{"id": "DEPS-001", "severity": "High", "title": "joi advisory",
                          "impact": "DoS", "recommendation": "upgrade"}],
            "fixed": [{"id": "AUTH-001"}],
            "chapters": [{"id": c, "status": "analyzed"} for c in gate.CHAPTERS],
            "coverage_gaps": ["GitHub's own alert list was not read (code-scanning: HTTP 403 or unavailable)."],
        }
        text = dig.deterministic_digest(data, "reports/nr-fom/security-assessment.md")
        fids, ch, adv = dig.allowed_refs(data)
        self.assertEqual([], dig.cite_check(text, fids, ch, adv), text)


class DashboardSummaryTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("dashboard", ROOT / "scripts/render-dashboard-summary.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_empty_reports_renders_clean_message(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            out = mod.render_dashboard(pathlib.Path(tmp))
            self.assertIn("No organized target reports found.", out)

    def test_rollup_table_and_target_details_rendered(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "nr-fom"
            target.mkdir()
            (target / "score.json").write_text(json.dumps({
                "score": 94,
                "counts": {"Critical": 0, "High": 5, "Medium": 34, "Low": 1}
            }))
            (target / "findings.json").write_text(json.dumps({
                "repository": "bcgov/nr-fom",
                "commit": "abc1234",
                "findings": [{"id": "DEPS-001", "severity": "High", "title": "joi"}],
                "fixed": [{"id": "AUTH-001", "note": "RS256 pinned"}],
                "coverage_gaps": ["No alerts API access"]
            }))
            (target / "cover-letter.md").write_text("Executive cover letter text with [security-assessment.md](security-assessment.md).")

            out = mod.render_dashboard(root)
            self.assertIn("# Multi-Repo Security Assessments Dashboard", out)
            self.assertIn("| [bcgov/nr-fom](https://github.com/bcgov/nr-fom) | **94** / 100 | 0 | 5 | 34 | 1 | 1 | 1 | `bcgov-nr-fom-security-assessment` |", out)
            self.assertIn("<summary><strong>bcgov/nr-fom</strong> — Score: 94 / 100 (1 findings, 1 fixed)</summary>", out)
            self.assertIn("Executive cover letter text with [security-assessment.md](https://github.com/bcgov/action-repo-reporter/blob/main/reports/nr-fom/security-assessment.md).", out)
            self.assertIn("**Confirmed Fixed:**", out)
            self.assertIn("- `AUTH-001`: RS256 pinned", out)
            self.assertIn("- **DEPS-001** [High]: joi", out)
            self.assertIn("- No alerts API access", out)
            # Ensure file on disk was not mutated
            self.assertEqual("Executive cover letter text with [security-assessment.md](security-assessment.md).", (target / "cover-letter.md").read_text())

    def test_rollup_table_with_artifact_map(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "nr-fom"
            target.mkdir()
            (target / "score.json").write_text(json.dumps({
                "score": 94,
                "counts": {"Critical": 0, "High": 5, "Medium": 34, "Low": 1}
            }))
            (target / "findings.json").write_text(json.dumps({
                "repository": "bcgov/nr-fom",
                "commit": "abc1234",
                "findings": [],
                "fixed": []
            }))
            art_map = {
                "bcgov-nr-fom-security-assessment": "https://github.com/bcgov/action-repo-reporter/actions/runs/123/artifacts/456"
            }
            out = mod.render_dashboard(root, art_map)
            self.assertIn("| [bcgov/nr-fom](https://github.com/bcgov/nr-fom) | **94** / 100 | 0 | 5 | 34 | 1 | 0 | 0 | [`bcgov-nr-fom-security-assessment`](https://github.com/bcgov/action-repo-reporter/actions/runs/123/artifacts/456) |", out)




class CompileTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_crypto_comment_is_not_default_key_and_fail_closed_is_fixed(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "t"
            svc = root / "api/src/app/modules/public-comment"
            svc.mkdir(parents=True)
            (svc / "public-comment.service.ts").write_text(
                "const key = process.env.DATA_ENCRYPTION_KEY;\n"
                "// never use a guessable default key\n"
                "throw new Error('DATA_ENCRYPTION_KEY environment variable must be set.');\n")
            ev = pathlib.Path(tmp) / "e"; ev.mkdir()
            c = mod.Compiler("bcgov/nr-fom", root, ev)
            c.seed_auth_crypto()
            self.assertEqual(["CRYPTO-001"], [f["id"] for f in c.fixed])
            self.assertEqual([], c.findings)

    def test_trivy_cve_alias_of_osv_ghsa_is_deduped(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "t"; root.mkdir()
            (root / "package-lock.json").write_text('{\n "node_modules/joi": {}\n}\n')
            ev = pathlib.Path(tmp) / "e"; ev.mkdir()
            (ev / "osv-scanner.json").write_text(json.dumps({"results": [{"source": {"path": "package-lock.json"},
                "packages": [{"package": {"name": "joi", "version": "18.3.0"}, "vulnerabilities": [
                    {"id": "GHSA-4528-x5fx-h6hg", "aliases": ["CVE-2026-118772"], "summary": "ReDoS",
                     "database_specific": {"severity": "HIGH"}}]}]}]}))
            (ev / "trivy.json").write_text(json.dumps({"Trivy": {"Version": "0.76.1"}, "Results": [
                {"Target": "package-lock.json", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-118772", "PkgName": "joi", "InstalledVersion": "18.3.0", "Severity": "HIGH"}]}]}))
            c = mod.Compiler("bcgov/x", root, ev)
            c.ingest_osv(); c.ingest_trivy()
            self.assertEqual(1, len(c.findings))


class ReviewRegressionTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("compile_findings2", ROOT / "scripts/compile-findings.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_absolute_path_inside_root_becomes_relative(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp); (root / "api").mkdir(); (root / "api/package-lock.json").write_text("{}\n")
            self.assertEqual("api/package-lock.json", mod.rel_path(str(root / "api/package-lock.json"), root))
            self.assertIsNone(mod.rel_path("/etc/passwd", root))

    def test_symlink_escape_not_read(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp); (root / "leak").symlink_to("/etc/hostname")
            self.assertIsNone(mod.cite(root, "leak", 1))

    def test_auth_fixed_only_when_every_verify_pinned(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "t"; d = root / "api/src/core/security"; d.mkdir(parents=True)
            (d / "auth.service.ts").write_text("verify(a, k, {\n  algorithms: ['RS256'],\n});\nverify(b, k);\n")
            ev = pathlib.Path(tmp) / "e"; ev.mkdir()
            c = mod.Compiler("bcgov/nr-fom", root, ev); c.seed_auth_crypto()
            self.assertEqual([], c.fixed)
            self.assertEqual(["AUTH-001"], [f["id"] for f in c.findings])
            self.assertEqual(4, c.findings[0]["evidence"][0]["line"])

    def test_gitleaks_empty_with_failure_note_is_not_clean(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "t"; root.mkdir()
            ev = pathlib.Path(tmp) / "e"; ev.mkdir()
            (ev / "gitleaks.json").write_text("[]")
            (ev / "NOTES.txt").write_text("WARN: gitleaks not installed\n")
            c = mod.Compiler("bcgov/x", root, ev); c.ingest_gitleaks()
            self.assertFalse(c.tool_meta["gitleaks"]["ok"])


class ComponentTopologyTests(unittest.TestCase):
    def load_modules(self):
        spec_cc = importlib.util.spec_from_file_location("cc", ROOT / "scripts/classify-components.py")
        mod_cc = importlib.util.module_from_spec(spec_cc)
        spec_cc.loader.exec_module(mod_cc)

        spec_cf = importlib.util.spec_from_file_location("cf", ROOT / "scripts/compile-findings.py")
        mod_cf = importlib.util.module_from_spec(spec_cf)
        spec_cf.loader.exec_module(mod_cf)

        spec_rr = importlib.util.spec_from_file_location("rr", ROOT / "scripts/render-report.py")
        mod_rr = importlib.util.module_from_spec(spec_rr)
        spec_rr.loader.exec_module(mod_rr)
        return mod_cc, mod_cf, mod_rr

    def test_nr_fom_layout_classification(self):
        cc, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            (t / "admin" / "angular.json").parent.mkdir(parents=True)
            (t / "admin" / "angular.json").write_text("{}")
            (t / "admin" / "Caddyfile").write_text(":8080")
            (t / "public" / "angular.json").parent.mkdir(parents=True)
            (t / "public" / "angular.json").write_text("{}")
            (t / "api" / "src" / "core" / "security").mkdir(parents=True)
            (t / "api" / "nest-cli.json").write_text("{}")
            (t / "db").mkdir()

            comps = cc.classify_components(t, "bcgov/nr-fom")
            c_ids = {c["id"]: c for c in comps}

            self.assertIn("admin-web-server", c_ids)
            self.assertIn("admin", c_ids)
            self.assertEqual("frontend", c_ids["admin"]["type"])
            self.assertIn("public", c_ids)
            self.assertEqual("frontend", c_ids["public"]["type"])
            self.assertIn("api", c_ids)
            self.assertEqual("api", c_ids["api"]["type"])
            self.assertIn("auth-gateway", c_ids)
            self.assertEqual("auth-gateway", c_ids["auth-gateway"]["type"])
            self.assertIn("database", c_ids)
            self.assertEqual("database", c_ids["database"]["type"])

    def test_nested_portals_and_batch_classification(self):
        cc, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            (t / "frontend" / "src" / "app" / "admin").mkdir(parents=True)
            (t / "frontend" / "src" / "app" / "public").mkdir(parents=True)
            (t / "frontend" / "angular.json").write_text("{}")
            (t / "api" / "src" / "core" / "security").mkdir(parents=True)
            (t / "api" / "src" / "batch").mkdir(parents=True)
            (t / "api" / "nest-cli.json").write_text("{}")
            (t / "Caddyfile").write_text(":8080")
            (t / "db").mkdir()

            comps = cc.classify_components(t, "bcgov/nr-fom")
            c_ids = {c["id"]: c for c in comps}

            self.assertIn("admin-portal", c_ids)
            self.assertIn("public-portal", c_ids)
            self.assertIn("auth-gateway", c_ids)
            self.assertIn("api-src-batch", c_ids)
            self.assertEqual("batch", c_ids["api-src-batch"]["type"])

    def test_django_and_crawler_classification(self):
        cc, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            (t / "frontend" / "rctool" / "migrations").mkdir(parents=True)
            (t / "frontend" / "manage.py").write_text("# django")
            (t / "frontend" / "nginx.conf.template").write_text("# nginx")
            (t / "compose.yml").write_text("services:\n  db:\n    image: postgres:15\n")
            comps = cc.classify_components(t, "bcgov/nr-hydrometric-rating-curve")
            c_ids = {c["id"]: c for c in comps}
            self.assertIn("frontend-ingress", c_ids)
            self.assertIn("frontend-app", c_ids)
            self.assertIn("database", c_ids)

        with tempfile.TemporaryDirectory() as tmp2:
            t2 = pathlib.Path(tmp2)
            (t2 / "api" / "src").mkdir(parents=True)
            (t2 / "api" / "package.json").write_text('{"dependencies": {"express": "^4.0"}}')
            (t2 / "crawler" / "src").mkdir(parents=True)
            (t2 / "database").mkdir()
            comps2 = cc.classify_components(t2, "bcgov/pubcode")
            c_ids2 = {c["id"]: c for c in comps2}
            self.assertIn("crawler", c_ids2)
            self.assertEqual("batch", c_ids2["crawler"]["type"])
            self.assertIn("api", c_ids2)
            self.assertIn("database", c_ids2)

    def test_finding_attribution_and_risk_ranking(self):
        cc, cf, rr = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "target"; root.mkdir()
            (root / "api" / "src" / "core" / "security").mkdir(parents=True)
            (root / "api" / "nest-cli.json").write_text("{}")
            (root / "admin" / "angular.json").parent.mkdir(parents=True)
            (root / "admin" / "angular.json").write_text("{}")
            (root / "db").mkdir()
            ev = pathlib.Path(tmp) / "evidence"; ev.mkdir()

            compiler = cf.Compiler("bcgov/nr-fom", root, ev)
            compiler.findings = [
                {
                    "id": "AUTH-002",
                    "severity": "Critical",
                    "title": "Bypass in auth gateway",
                    "evidence": [{"file": "api/src/core/security/auth.guard.ts", "line": 10}],
                    "impact": "Full authentication bypass",
                    "recommendation": "Fix the guard check",
                    "domain": "AUTH",
                    "source": "semgrep",
                },
                {
                    "id": "DEPS-001",
                    "severity": "High",
                    "title": "Vulnerable lib in admin",
                    "evidence": [{"file": "admin/package.json", "line": 15}],
                    "impact": "XSS in admin portal",
                    "recommendation": "Upgrade library",
                    "domain": "DEPS",
                    "source": "osv-scanner",
                },
                {
                    "id": "API-001",
                    "severity": "Medium",
                    "title": "Unvalidated param in api",
                    "evidence": [{"file": "api/src/controllers/fom.controller.ts", "line": 20}],
                    "impact": "Input validation gap",
                    "recommendation": "Use class-validator",
                    "domain": "INJ",
                    "source": "semgrep",
                },
            ]

            data = compiler.run()
            self.assertIn("components", data)
            self.assertIn("architecture", data)
            self.assertIn("mermaid", data["architecture"])
            self.assertTrue(data["architecture"]["mermaid"].startswith("graph TD"))

            findings_by_id = {f["id"]: f for f in data["findings"]}
            self.assertEqual("auth-gateway", findings_by_id["AUTH-002"].get("component"))
            self.assertEqual("admin", findings_by_id["DEPS-001"].get("component"))
            self.assertEqual("api", findings_by_id["API-001"].get("component"))

            md = rr.render(data)
            self.assertIn("## Component risk ranking", md)
            # auth-gateway has Critical (10), admin has High (5), api has Medium (2)
            self.assertIn("Authentication Gateway (`auth-gateway`) — Risk Score: 10", md)
            self.assertIn("Admin Portal (`admin`) — Risk Score: 5", md)
            self.assertIn("API Service (`api`) — Risk Score: 2", md)
            self.assertIn("### Architecture overview", md)
            self.assertIn("```mermaid", md)

    def test_copilot_review_edge_cases(self):
        cc, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            # 1. Merge paths for auth-gateway (both api/src/core/security and api/src/auth)
            (t / "api" / "src" / "core" / "security").mkdir(parents=True)
            (t / "api" / "src" / "auth").mkdir(parents=True)
            (t / "api" / "requirements.txt").write_text("fastapi==0.100.0\n")
            (t / "api" / "src" / "main.py").write_text("# main")

            # 2. Nested portals & shared frontend
            (t / "frontend" / "src" / "app" / "admin").mkdir(parents=True)
            (t / "frontend" / "package.json").write_text('{"dependencies": {"react": "^18.0"}}')

            # 3. Ingress
            (t / "Caddyfile").write_text(":8080\nreverse_proxy api:3000\n")

            comps = cc.classify_components(t, "test-repo")
            c_by_id = {c["id"]: c for c in comps}

            # Verify auth-gateway merged both paths
            self.assertIn("auth-gateway", c_by_id)
            self.assertIn("api/src/core/security", c_by_id["auth-gateway"]["paths"])
            self.assertIn("api/src/auth", c_by_id["auth-gateway"]["paths"])

            # Verify api-src is NOT registered as a separate duplicate component
            self.assertIn("api", c_by_id)
            self.assertNotIn("api-src", c_by_id)

            # Verify frontend is retained alongside admin-portal
            self.assertIn("admin-portal", c_by_id)
            self.assertIn("frontend", c_by_id)

            # Verify attribution of shared frontend file vs nested admin file
            f_shared = {"title": "Shared UI flaw", "evidence": [{"file": "frontend/package.json"}]}
            f_admin = {"title": "Admin flaw", "evidence": [{"file": "frontend/src/app/admin/users.tsx"}]}
            self.assertEqual("frontend", cc.attribute_finding_to_component(f_shared, comps))
            self.assertEqual("admin-portal", cc.attribute_finding_to_component(f_admin, comps))

            # Verify confirmed-fixed / seed findings with top-level file or cite attribute properly
            fixed_auth = {"id": "AUTH-001", "file": "api/src/auth/token.py", "title": "Token flaw"}
            fixed_cite = {"id": "AUTH-002", "cite": "api/src/core/security/keycloak.py:42", "title": "Keycloak flaw"}
            self.assertEqual("auth-gateway", cc.attribute_finding_to_component(fixed_auth, comps))
            self.assertEqual("auth-gateway", cc.attribute_finding_to_component(fixed_cite, comps))

            # Verify Mermaid diagram retains ingress connections alongside frontends
            diagram = cc.generate_mermaid_diagram(comps)
            self.assertIn("node_web_server", diagram)
            self.assertIn("node_api", diagram)
            self.assertIn("node_frontend", diagram)

        # 4. Root-level Django project mapping to '.'
        with tempfile.TemporaryDirectory() as tmp2:
            t2 = pathlib.Path(tmp2)
            (t2 / "manage.py").write_text("# django")
            (t2 / "myapp" / "views.py").parent.mkdir(parents=True)
            (t2 / "myapp" / "views.py").write_text("# view")
            comps2 = cc.classify_components(t2, "django-repo")
            c_by_id2 = {c["id"]: c for c in comps2}
            self.assertIn("django-app", c_by_id2)
            self.assertIn(".", c_by_id2["django-app"]["paths"])

            f_view = {"title": "View flaw", "evidence": [{"file": "myapp/views.py"}]}
            self.assertEqual("django-app", cc.attribute_finding_to_component(f_view, comps2))


class SemanticAnalyzersTests(unittest.TestCase):
    def load_modules(self):
        spec_sem = importlib.util.spec_from_file_location("sem", ROOT / "scripts/analyze-semantic-domains.py")
        mod_sem = importlib.util.module_from_spec(spec_sem)
        spec_sem.loader.exec_module(mod_sem)

        spec_cf = importlib.util.spec_from_file_location("cf", ROOT / "scripts/compile-findings.py")
        mod_cf = importlib.util.module_from_spec(spec_cf)
        spec_cf.loader.exec_module(mod_cf)

        spec_vc = importlib.util.spec_from_file_location("vc", ROOT / "scripts/validate-chapters.py")
        mod_vc = importlib.util.module_from_spec(spec_vc)
        spec_vc.loader.exec_module(mod_vc)

        spec_rr = importlib.util.spec_from_file_location("rr", ROOT / "scripts/render-report.py")
        mod_rr = importlib.util.module_from_spec(spec_rr)
        spec_rr.loader.exec_module(mod_rr)
        return mod_sem, mod_cf, mod_vc, mod_rr

    def test_nestjs_route_protection_analyzer(self):
        sem, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            ctrl = t / "src" / "items.controller.ts"
            ctrl.parent.mkdir(parents=True)
            ctrl.write_text(
                "@Controller('items')\n"
                "export class ItemsController {\n"
                "  @Post('create')\n"
                "  createItem(@Body() dto: any) { return true; }\n"
                "\n"
                "  @UseGuards(JwtAuthGuard)\n"
                "  @Put(':id')\n"
                "  updateItem() { return true; }\n"
                "\n"
                "  @Post('login')\n"
                "  login() { return true; }\n"
                "}\n"
            )
            findings = sem.analyze_authz_nestjs(t)
            self.assertEqual(1, len(findings))
            self.assertEqual("Medium", findings[0]["severity"])
            self.assertEqual("unverified", findings[0]["authz_verification"])
            self.assertIn("createItem", findings[0]["evidence"][0]["snippet"])
            self.assertEqual("AUTHZ", findings[0]["domain"])

    def test_express_route_protection_analyzer(self):
        sem, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            router_file = t / "src" / "api.router.ts"
            router_file.parent.mkdir(parents=True)
            router_file.write_text(
                "import express from 'express';\n"
                "const router = express.Router();\n"
                "router.post('/users', createHandler);\n"
                "router.post('/login', authHandler);\n"
                "router.put('/users/:id', verifyToken, updateHandler);\n"
            )
            findings = sem.analyze_authz_express(t)
            self.assertEqual(1, len(findings))
            self.assertIn("/users", findings[0]["title"])
            self.assertEqual("AUTHZ", findings[0]["domain"])

    def test_django_views_authorization_analyzer(self):
        sem, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            views_file = t / "myapp" / "views.py"
            views_file.parent.mkdir(parents=True)
            views_file.write_text(
                "from django.http import HttpResponse\n"
                "def mutate_resource(request):\n"
                "    if request.method in ['POST', 'PUT']:\n"
                "        return HttpResponse('mutated')\n"
                "    return HttpResponse('ok')\n"
                "\n"
                "class UnprotectedAPIView(APIView):\n"
                "    def post(self, request):\n"
                "        return Response('created')\n"
            )
            findings = sem.analyze_authz_django(t)
            self.assertEqual(2, len(findings))
            self.assertTrue(all(f["domain"] == "AUTHZ" for f in findings))

    def test_sensitive_logging_and_token_hygiene(self):
        sem, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            log_file = t / "src" / "client.ts"
            log_file.parent.mkdir(parents=True)
            log_file.write_text(
                "import axios from 'axios';\n"
                "try {\n"
                "  await axios.get('/api');\n"
                "} catch (err) {\n"
                "  logger.error(err);\n"
                "}\n"
                "console.log('Got bearer token', token);\n"
                "if (token === expectedToken) { authenticate(); }\n"
                "const secret = process.env.JWT_SECRET || 'insecure-default-key';\n"
            )
            findings = sem.analyze_semantic_domains(t)
            domains = {f["domain"] for f in findings}
            self.assertIn("DATA", domains)
            self.assertIn("CRYPTO", domains)
            self.assertIn("AUTH", domains)

    def test_copilot_regression_edge_cases(self):
        sem, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)

            # 1. Symlink escape check
            (t / "external").mkdir()
            (t / "external" / "leak.ts").write_text("@Controller('leak')\nexport class LeakController { @Post() save() {} }")
            src_dir = t / "src"
            src_dir.mkdir()
            (src_dir / "symlink.ts").symlink_to(t / "external" / "leak.ts")
            # Should not follow symlinks outside/inside without regular file
            self.assertEqual([], sem.analyze_authz_nestjs(src_dir))

            # 2. NestJS decorator ordering: @Controller followed by @UseGuards protects class
            ctrl_file = src_dir / "users.controller.ts"
            ctrl_file.write_text(
                "@Controller('users')\n"
                "@UseGuards(JwtAuthGuard)\n"
                "export class UsersController {\n"
                "  @Post()\n"
                "  create() { return true; }\n"
                "}\n"
            )
            self.assertEqual([], sem.analyze_authz_nestjs(t))

            # 3. NestJS method decorator block scoping: guarded method does not protect next method
            items_ctrl = src_dir / "items.controller.ts"
            items_ctrl.write_text(
                "@Controller('items')\n"
                "export class ItemsController {\n"
                "  @UseGuards(AuthGuard)\n"
                "  @Post()\n"
                "  create() { return true; }\n"
                "  @Delete(':id')\n"
                "  remove() { return true; }\n"
                "}\n"
            )
            findings = sem.analyze_authz_nestjs(t)
            self.assertEqual(1, len(findings))
            self.assertIn("Delete", findings[0]["title"])

            # 4. Express: resource routes /authors and /publications are NOT exempted as auth
            route_f = src_dir / "resources.router.ts"
            route_f.write_text(
                "import express from 'express';\n"
                "const router = express.Router();\n"
                "router.post('/authors', saveAuthor);\n"
                "router.delete('/publications/:id', deletePub);\n"
            )
            exp_findings = sem.analyze_authz_express(t)
            self.assertEqual(2, len(exp_findings))

            # 5. Express: router.use(requireAuth) protects downstream routes
            guarded_router = src_dir / "guarded.router.ts"
            guarded_router.write_text(
                "import express from 'express';\n"
                "const router = express.Router();\n"
                "router.use(requireAuth);\n"
                "router.post('/items', createHandler);\n"
            )
            self.assertEqual(2, len(sem.analyze_authz_express(t))) # Still only 2 from resources.router.ts

            # 6. Django: request.method == 'POST' recognized; permission_classes = [] or [AllowAny] flagged
            py_views = t / "views.py"
            py_views.write_text(
                "from rest_framework.views import APIView\n"
                "from rest_framework.permissions import AllowAny, IsAuthenticated\n"
                "def func_post_equality(request):\n"
                "    if request.method == 'POST':\n"
                "        Item.objects.create()\n"
                "class EmptyPermView(APIView):\n"
                "    permission_classes = []\n"
                "    def post(self, request):\n"
                "        pass\n"
                "class AllowAnyPermView(APIView):\n"
                "    permission_classes = [AllowAny]\n"
                "    def post(self, request):\n"
                "        pass\n"
                "class ProtectedView(APIView):\n"
                "    permission_classes = [IsAuthenticated]\n"
                "    def post(self, request):\n"
                "        pass\n"
            )
            dj_findings = sem.analyze_authz_django(t)
            self.assertEqual(3, len(dj_findings))

            # 7. Sensitive logging: string literal labels not flagged, but raw error objects are
            log_test = src_dir / "logger_test.ts"
            log_test.write_text(
                "import axios from 'axios';\n"
                "logger.warn('Invalid token');\n"
                "console.info('JWT validation failed');\n"
                "await axios.get('/api');\n"
                "logger.error(err, err.message);\n"
            )
            data_findings = sem.analyze_sensitive_logging(t)
            self.assertEqual(1, len(data_findings))
            self.assertEqual("Raw HTTP client error object passed directly to logger", data_findings[0]["title"])

            # 8. Token crypto hygiene: Python os.environ.get fallback forms
            py_sec = t / "secrets.py"
            py_sec.write_text(
                "import os\n"
                "s1 = os.environ.get('SECRET_KEY', 'insecure-default')\n"
                "s2 = os.environ.get('TOKEN_SECRET') or 'fallback-secret'\n"
            )
            crypto_findings = sem.analyze_token_crypto_hygiene(t)
            self.assertEqual(2, len(crypto_findings))

    def test_full_compiler_and_chapter_validation_with_semantic_findings(self):
        _, cf, vc, rr = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "target"; root.mkdir()
            (root / "README.md").write_text("# Demo Project\nArchitecture info.\n")
            (root / "package.json").write_text('{"name": "demo", "engines": {"node": ">=20"}}')
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: push\njobs: {}\n")

            # NestJS unprotected route
            ctrl = root / "api" / "src" / "fom.controller.ts"
            ctrl.parent.mkdir(parents=True)
            ctrl.write_text(
                "@Controller('fom')\n"
                "export class FomController {\n"
                "  @Post('update')\n"
                "  updateRecord() { return true; }\n"
                "}\n"
            )
            # Sensitive logging
            log_f = root / "api" / "src" / "logger.ts"
            log_f.write_text(
                "import axios from 'axios';\n"
                "function logCall(err: any, token: string) {\n"
                "  logger.error(err);\n"
                "  console.log('Session accessToken: ', token);\n"
                "}\n"
            )
            ev = pathlib.Path(tmp) / "evidence"; ev.mkdir()

            compiler = cf.Compiler("bcgov/test-semantic", root, ev)
            data = compiler.run()

            # Verify semantic findings were ingested
            finding_ids = [f["id"] for f in data["findings"]]
            self.assertTrue(any(fid.startswith("AUTHZ") for fid in finding_ids))
            self.assertTrue(any(fid.startswith("DATA") for fid in finding_ids))

            # Verify authz chapter status is analyzed
            authz_ch = next(c for c in data["chapters"] if c["id"] == "authz")
            self.assertEqual("analyzed", authz_ch["status"])
            self.assertTrue(len(authz_ch["finding_ids"]) > 0)

            # Verify logging-data chapter status is analyzed
            data_ch = next(c for c in data["chapters"] if c["id"] == "logging-data")
            self.assertEqual("analyzed", data_ch["status"])
            self.assertTrue(len(data_ch["finding_ids"]) > 0)

            # Verify report renders cleanly
            md = rr.render(data)
            self.assertIn("## authz", md)
            self.assertIn("## logging-data", md)

            # Verify validate-chapters passes with zero errors
            errors = vc.validate(data, md, root, ev)
            self.assertEqual([], errors)


class ReachabilityAndAttackChainingTests(unittest.TestCase):
    def load_modules(self):
        spec_rc = importlib.util.spec_from_file_location("rc", ROOT / "scripts/analyze-reachability-and-chains.py")
        mod_rc = importlib.util.module_from_spec(spec_rc)
        spec_rc.loader.exec_module(mod_rc)

        spec_cf = importlib.util.spec_from_file_location("cf", ROOT / "scripts/compile-findings.py")
        mod_cf = importlib.util.module_from_spec(spec_cf)
        spec_cf.loader.exec_module(mod_cf)

        spec_vc = importlib.util.spec_from_file_location("vc", ROOT / "scripts/validate-chapters.py")
        mod_vc = importlib.util.module_from_spec(spec_vc)
        spec_vc.loader.exec_module(mod_vc)

        spec_rr = importlib.util.spec_from_file_location("rr", ROOT / "scripts/render-report.py")
        mod_rr = importlib.util.module_from_spec(spec_rr)
        spec_rr.loader.exec_module(mod_rr)

        spec_ds = importlib.util.spec_from_file_location("ds", ROOT / "scripts/render-dashboard-summary.py")
        mod_ds = importlib.util.module_from_spec(spec_ds)
        spec_ds.loader.exec_module(mod_ds)
        return mod_rc, mod_cf, mod_vc, mod_rr, mod_ds

    def test_import_extraction_js_ts_and_python(self):
        rc, _, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)

            # JS/TS files
            src = t / "src"
            src.mkdir()
            (src / "app.ts").write_text(
                "import { get } from 'lodash';\n"
                "import express from 'express';\n"
                "import { Controller } from '@nestjs/common';\n"
                "const axios = require('axios');\n"
                "import('dotenv/config');\n"
            )

            # Python file
            (src / "worker.py").write_text(
                "import yaml\n"
                "from pyjwt import decode\n"
                "from dateutil.parser import parse\n"
            )

            # Ignored paths (e.g. tests or node_modules)
            ignored = t / "tests"
            ignored.mkdir()
            (ignored / "app.test.ts").write_text("import supertest from 'supertest';\n")

            imported = rc.extract_imported_packages(t)
            # Check lodash, express, @nestjs/common, axios, dotenv
            self.assertIn("lodash", imported)
            self.assertIn("express", imported)
            self.assertIn("@nestjs/common", imported)
            self.assertNotIn("@nestjs", imported)
            self.assertIn("axios", imported)
            self.assertIn("dotenv", imported)

            # Check Python imports and aliases
            self.assertIn("yaml", imported)
            self.assertIn("pyyaml", imported)
            self.assertIn("pyjwt", imported)
            self.assertIn("dateutil", imported)
            self.assertIn("python-dateutil", imported)

            # supertest from ignored dir should NOT be in imported
            self.assertNotIn("supertest", imported)

    def test_reachability_vex_tagging(self):
        rc, _, _, _, _ = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            (t / "index.ts").write_text("import express from 'express';\n")

            findings = [
                {
                    "id": "DEP-001",
                    "domain": "dependencies",
                    "package": "express",
                    "title": "express 4.16.0 affected by CVE-2022-24999",
                    "severity": "High",
                },
                {
                    "id": "DEP-002",
                    "domain": "dependencies",
                    "package": "uncalled-transitive-pkg",
                    "title": "uncalled-transitive-pkg 1.0.0 affected by CVE-2023-1111",
                    "severity": "High",
                },
            ]

            assessed, summary = rc.assess_reachability(t, findings)
            self.assertEqual(2, summary["total_dependency_findings"])
            self.assertEqual(1, summary["reachable_findings"])
            self.assertEqual(1, summary["unreachable_findings"])
            self.assertEqual(["express"], summary["reachable_packages"])
            self.assertEqual(["uncalled-transitive-pkg"], summary["unreachable_packages"])

            # Reachable finding checks
            f1 = next(f for f in assessed if f["id"] == "DEP-001")
            self.assertEqual("reachable", f1["reachability"])
            self.assertEqual("affected", f1["vex_status"])
            self.assertIn("Directly imported", f1["vex_justification"])
            self.assertEqual("High", f1["severity"])

            # Unreachable finding checks
            f2 = next(f for f in assessed if f["id"] == "DEP-002")
            self.assertEqual("unreachable", f2["reachability"])
            self.assertEqual("not_affected", f2["vex_status"])
            self.assertIn("not_in_execute_path", f2["vex_justification"])
            self.assertEqual("Low", f2["effective_severity"])

    def test_correlate_attack_chains_scenarios(self):
        rc, _, _, _, _ = self.load_modules()

        findings = [
            # Scenario 1: DATA + AUTHZ
            {"id": "DATA-001", "domain": "logging-data", "title": "Sensitive token logged to console", "severity": "High"},
            {"id": "AUTHZ-001", "domain": "authz", "title": "Unprotected mutating endpoint @Post('admin')", "severity": "High"},
            # Scenario 2: AUTHN fallback + CRYPTO
            {"id": "AUTHN-001", "domain": "authn", "title": "Hardcoded JWT secret fallback in auth service", "severity": "High"},
            {"id": "CRYPTO-001", "domain": "cryptography", "title": "Insecure non-constant-time token verify", "severity": "Medium"},
            # Scenario 3: Reachable DEPS + SECRETS
            {"id": "DEP-001", "domain": "dependencies", "title": "lodash 4.17.15: Prototype pollution", "reachability": "reachable", "severity": "High"},
            {"id": "SEC-001", "domain": "secrets", "title": "Gitleaks API key in git history", "severity": "High"},
            # Scenario 4: CONFIG + AUTHN
            {"id": "CFG-001", "domain": "configuration", "title": "Permissive CORS origin wildcard *", "severity": "Medium"},
        ]

        chains = rc.correlate_attack_chains(findings)
        self.assertGreaterEqual(len(chains), 3)

        titles = [c["title"] for c in chains]
        self.assertTrue(any("Credential Disclosure" in t for t in titles))
        self.assertTrue(any("Hardcoded Secret Fallback" in t for t in titles))
        self.assertTrue(any("Reachable Component Flaw" in t for t in titles))
        self.assertTrue(any("Permissive Configuration" in t for t in titles))

        for chain in chains:
            self.assertIn("id", chain)
            self.assertIn("severity", chain)
            self.assertIn("narrative", chain)
            self.assertIn("remediation", chain)
            self.assertIn("mermaid", chain)
            self.assertTrue(chain["mermaid"].startswith("graph LR"))

    def test_end_to_end_compiler_and_report_integration(self):
        rc, cf, vc, rr, ds = self.load_modules()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "target"
            target.mkdir()
            evidence = tmp_path / "evidence"
            evidence.mkdir()

            # Create basic target structure
            (target / "README.md").write_text("# Demo Project\nArchitecture info.\n")
            (target / "package.json").write_text('{"name": "demo", "engines": {"node": ">=20"}}')
            (target / "package-lock.json").write_text('{\n  "name": "demo",\n  "packages": {\n    "node_modules/lodash": {\n      "version": "4.17.15"\n    }\n  }\n}\n')
            (target / ".github" / "workflows").mkdir(parents=True)
            (target / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: push\njobs: {}\n")

            # Source code importing lodash
            src = target / "src"
            src.mkdir()
            (src / "app.ts").write_text(
                "import { merge } from 'lodash';\n"
                "console.log('User bearer token:', token);\n"
            )

            # Evidence files
            (evidence / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {
                        "source": {"path": "package-lock.json", "type": "lockfile"},
                        "packages": [
                            {
                                "package": {"name": "lodash", "version": "4.17.15"},
                                "vulnerabilities": [
                                    {
                                        "id": "GHSA-p6mc-m468-83gw",
                                        "summary": "Prototype Pollution in lodash",
                                        "database_specific": {"severity": "High"},
                                    }
                                ]
                            },
                            {
                                "package": {"name": "uncalled-dep", "version": "1.0.0"},
                                "vulnerabilities": [
                                    {
                                        "id": "GHSA-uncalled-1111",
                                        "summary": "Flaw in uncalled-dep",
                                        "database_specific": {"severity": "High"},
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }))
            (evidence / "semgrep.json").write_text(json.dumps({"results": [], "paths": {"scanned": ["src/app.ts"]}}))
            (evidence / "gitleaks.json").write_text(json.dumps([]))

            compiler = cf.Compiler("bcgov/test-reachability", target, evidence)
            data = compiler.run()

            # Verify VEX summary
            self.assertIn("vex_summary", data)
            vex = data["vex_summary"]
            self.assertEqual(2, vex["total_dependency_findings"])
            self.assertEqual(1, vex["reachable_findings"])
            self.assertEqual(1, vex["unreachable_findings"])
            self.assertEqual(["lodash"], vex["reachable_packages"])

            # Verify attack chains
            self.assertIn("attack_chains", data)
            chains = data["attack_chains"]
            self.assertTrue(len(chains) >= 1)

            # Verify report generation
            md = rr.render(data)
            self.assertIn("## Attack chains (exploit correlation)", md)
            self.assertIn("### VEX Reachability Analysis", md)
            self.assertIn("graph LR", md)
            self.assertIn("VEX status: `affected`", md)
            self.assertIn("VEX status: `not_affected`", md)

            # Validate report against chapter substance gate
            errors = vc.validate(data, md, target, evidence)
            self.assertEqual([], errors)

            # Test dashboard summary rendering
            rep_dir = tmp_path / "reports"
            target_rep = rep_dir / "target"
            target_rep.mkdir(parents=True)
            (target_rep / "findings.json").write_text(json.dumps(data))
            (target_rep / "score.json").write_text(json.dumps({"score": 85, "counts": {"Critical": 0, "High": 2, "Medium": 0, "Low": 0}}))
            dash_md = ds.render_dashboard(rep_dir)
            self.assertIn("Exploit Attack Chains", dash_md)
            self.assertIn("VEX Reachability", dash_md)


class NoiseFiltersAndScoringTests(unittest.TestCase):
    def test_is_allowlisted_action_tag(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        # Official allowed orgs should be ignored
        title = "GitHub Actions step uses a mutable tag or branch reference."
        self.assertTrue(cf.is_allowlisted_action_tag("uses: actions/checkout@v4", title))
        self.assertTrue(cf.is_allowlisted_action_tag("- uses: actions/setup-node@v4", title))
        self.assertTrue(cf.is_allowlisted_action_tag("uses: github/codeql-action/upload-sarif@v3", title))
        self.assertTrue(cf.is_allowlisted_action_tag("uses: docker/setup-buildx-action@v3", title))
        self.assertTrue(cf.is_allowlisted_action_tag("uses: bcgov/action-builder@v1.0.0", title))

        # Untrusted third-party actions with floating tags should NOT be ignored
        self.assertFalse(cf.is_allowlisted_action_tag("uses: random-user/action@main", title))
        self.assertFalse(cf.is_allowlisted_action_tag("uses: evil-corp/build@v1", title))
        self.assertFalse(cf.is_allowlisted_action_tag("uses: untrusted-actions/build@main", title))
        self.assertFalse(cf.is_allowlisted_action_tag("uses: my-docker/action@v1", title))

        # Different title should not match
        self.assertFalse(cf.is_allowlisted_action_tag("uses: actions/checkout@v4", "SQL injection in query"))

    def test_is_internal_secrets_inherit(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            wf_dir = t / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf = wf_dir / "caller.yml"
            wf.write_text(
                "name: MultiJob\n"
                "jobs:\n"
                "  internal-job:\n"
                "    uses: ./.github/workflows/reusable.yml\n"
                "    secrets: inherit\n"
                "  external-job:\n"
                "    uses: evil-org/repo/.github/workflows/malicious.yml@main\n"
                "    secrets: inherit\n"
            )

            title = "This workflow uses `secrets: inherit` to pass all of the calling workflow's secrets"
            # Line 5 is secrets: inherit in internal-job -> True
            self.assertTrue(cf.is_internal_secrets_inherit(t, ".github/workflows/caller.yml", 5, title))
            # Line 8 is secrets: inherit in external-job -> False (must not bleed from adjacent job)
            self.assertFalse(cf.is_internal_secrets_inherit(t, ".github/workflows/caller.yml", 8, title))

    def test_is_ignorable_plaintext_http(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        title = "This link points to a plaintext HTTP URL. Prefer an encrypted HTTPS URL if possible."
        # Ignorable documentation
        self.assertTrue(cf.is_ignorable_plaintext_http("README.md", "http://example.com", title))

        # Ignorable footer link with valid *.gov.bc.ca host
        self.assertTrue(cf.is_ignorable_plaintext_http("footer.component.html", '<a href="http://www2.gov.bc.ca/copyright">Copyright</a>', title))

        # Subdomain spoofing attacker URL in footer must NOT be ignored
        self.assertFalse(cf.is_ignorable_plaintext_http("footer.component.html", '<a href="http://gov.bc.ca.attacker.test/phish">Copyright</a>', title))

        # Schema declarations with trusted schema hosts
        self.assertTrue(cf.is_ignorable_plaintext_http("schema.json", '{"$schema": "http://json-schema.org/draft-07/schema#"}', title))
        self.assertTrue(cf.is_ignorable_plaintext_http("icon.svg", '<svg xmlns="http://www.w3.org/2000/svg">', title))

        # Config / appsettings JSON with runtime API endpoints must NOT be ignored
        self.assertFalse(cf.is_ignorable_plaintext_http("appsettings.json", '{"apiUrl": "http://api.internal.service/data"}', title))

        # Actual production API endpoint in code must NOT be ignored
        self.assertFalse(cf.is_ignorable_plaintext_http("src/api.ts", "const url = 'http://api.gov.bc.ca/private';", title))
        self.assertFalse(cf.is_ignorable_plaintext_http("src/api.ts", "const url = 'http://api.internal.service:8080/data';", title))

    def test_sensitive_logging_refinements(self):
        spec = importlib.util.spec_from_file_location("sem", ROOT / "scripts/analyze-semantic-domains.py")
        sem = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sem)

        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            src = t / "src"
            src.mkdir()

            # Scalar properties (message, code, status) should NOT be flagged
            scalar_file = src / "scalar_log.ts"
            scalar_file.write_text(
                "import axios from 'axios';\n"
                "try {\n"
                "  await axios.get('/api');\n"
                "} catch (axiosError) {\n"
                "  logger.error(axiosError.message);\n"
                "  console.info(err.response.status);\n"
                "  logger.warn(err.code);\n"
                "}\n"
            )
            f_scalar = sem.analyze_sensitive_logging(t)
            self.assertEqual(0, len(f_scalar))

            # Raw error object or err.config must be flagged
            raw_file = src / "raw_log.ts"
            raw_file.write_text(
                "import axios from 'axios';\n"
                "try {\n"
                "  await axios.get('/api');\n"
                "} catch (err) {\n"
                "  logger.error(err);\n"
                "  logger.error('Config:', err.config);\n"
                "}\n"
            )
            f_raw = sem.analyze_sensitive_logging(t)
            self.assertEqual(2, len(f_raw))

            # Fetch with literal argument followed by catch logging err
            fetch_file = src / "fetch_log.ts"
            fetch_file.write_text(
                "fetch('/api/users')\n"
                "  .then(res => res.json())\n"
                "  .catch(err => {\n"
                "    console.error(err);\n"
                "  });\n"
            )
            f_fetch = sem.analyze_sensitive_logging(t)
            # raw_log.ts (2) + fetch_log.ts (1) = 3
            self.assertEqual(3, len(f_fetch))

    def test_compute_risk_score(self):
        spec = importlib.util.spec_from_file_location("score", ROOT / "scripts/score.py")
        score_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(score_mod)

        # 0 findings = 0 score
        self.assertEqual(0, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 0, "Low": 0}))

        # 1 Critical = 25
        self.assertEqual(25, score_mod.compute_risk_score({"Critical": 1, "High": 0, "Medium": 0, "Low": 0}))

        # 4 Critical = 100
        self.assertEqual(100, score_mod.compute_risk_score({"Critical": 4, "High": 0, "Medium": 0, "Low": 0}))

        # High cap is 40 (5 Highs = 40, 10 Highs = 40)
        self.assertEqual(8, score_mod.compute_risk_score({"Critical": 0, "High": 1, "Medium": 0, "Low": 0}))
        self.assertEqual(40, score_mod.compute_risk_score({"Critical": 0, "High": 5, "Medium": 0, "Low": 0}))
        self.assertEqual(40, score_mod.compute_risk_score({"Critical": 0, "High": 10, "Medium": 0, "Low": 0}))

        # Medium diminishing returns (cap 15)
        self.assertEqual(3, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 1, "Low": 0}))
        # 10 mediums: round(4 * ln(11)) = round(4 * 2.398) = round(9.59) = 10
        self.assertEqual(10, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 10, "Low": 0}))
        # 100 mediums: capped at 15
        self.assertEqual(15, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 100, "Low": 0}))

        # Low cap is 5
        self.assertEqual(1, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 0, "Low": 5}))
        self.assertEqual(5, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 0, "Low": 25}))
        self.assertEqual(5, score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 0, "Low": 100}))

        # Typical well-maintained repo (e.g. nr-fom post-filtering): 0 C, 0 H, 3 M, 5 L -> risk=7, score=93
        nr_fom_score = score_mod.compute_risk_score({"Critical": 0, "High": 0, "Medium": 3, "Low": 5})
        self.assertTrue(0 <= nr_fom_score <= 15)
        self.assertEqual(100, score_mod.compute_score({"Critical": 0, "High": 0, "Medium": 0, "Low": 0}))
        self.assertEqual(93, score_mod.compute_score({"Critical": 0, "High": 0, "Medium": 3, "Low": 5}))
        self.assertEqual(96, score_mod.compute_score({"Critical": 0, "High": 0, "Medium": 2, "Low": 0}))
        self.assertEqual(0, score_mod.compute_score({"Critical": 4, "High": 0, "Medium": 0, "Low": 0}))

    def test_backtick_template_logging_and_test_exclusion(self):
        spec = importlib.util.spec_from_file_location("sem", ROOT / "scripts/analyze-semantic-domains.py")
        sem = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sem)

        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            src = t / "src"
            src.mkdir()

            # Static prose inside backtick template literals must not trigger DATA-001,
            # while real interpolated credentials inside template literals (including
            # expressions with nested object braces) still flag.
            svc = src / "CognitoAuthService.ts"
            svc.write_text(
                "console.error(`Token refresh failed: ${response.status} - ${errorText}`);\n"
                "console.info(`Authorization token: ${accessToken}`);\n"
                "console.info(`${JSON.stringify({}) + accessToken}`);\n"
                "console.info(`Status: ${fmt('}', { k: 1 }) || 'ok'} - token label`);\n"
            )
            # Unit tests and spec/fixture files must be skipped by semantic analyzers
            tests_dir = t / "backend" / "__tests__"
            tests_dir.mkdir(parents=True)
            (tests_dir / "health.test.js").write_text("console.error(accessToken);\n")
            (src / "deploy-template.spec.ts").write_text("console.error(refreshToken);\n")

            findings = sem.analyze_sensitive_logging(t)
            self.assertEqual(2, len(findings))
            self.assertEqual(["src/CognitoAuthService.ts", "src/CognitoAuthService.ts"], [f["evidence"][0]["file"] for f in findings])
            self.assertEqual([2, 3], [f["evidence"][0]["line"] for f in findings])

    def test_semgrep_test_and_tooling_subprocess_filters(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        self.assertTrue(cf.is_test_or_spec_path("backend/__tests__/health.test.js"))
        self.assertTrue(cf.is_test_or_spec_path("api/src/app/modules/deploy-template.spec.ts"))
        self.assertTrue(cf.is_test_or_spec_path("fixtures/mock-auth.ts"))
        self.assertFalse(cf.is_test_or_spec_path("src/api.ts"))
        self.assertFalse(cf.is_test_or_spec_path("src/logger_test.ts"))

        self.assertTrue(
            cf.is_tooling_subprocess_finding(
                "scripts/generate-security-report.js",
                "javascript.lang.security.detect-child-process.detect-child-process",
                "Detected calls to child_process",
            )
        )
        self.assertFalse(
            cf.is_tooling_subprocess_finding(
                "src/api.js",
                "javascript.lang.security.detect-child-process.detect-child-process",
                "Detected calls to child_process",
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            (root / "backend" / "__tests__").mkdir(parents=True)
            (root / "scripts").mkdir(parents=True)
            (root / "src").mkdir(parents=True)
            ev.mkdir(parents=True)

            (root / "backend" / "__tests__" / "health.test.js").write_text("app.use(cors());\n")
            (root / "scripts" / "generate-security-report.js").write_text("execSync(cmd);\n")
            (root / "src" / "api.js").write_text("execSync(userInput);\n")

            semgrep_payload = {
                "version": "1.0.0",
                "paths": {"scanned": ["backend/__tests__/health.test.js", "scripts/generate-security-report.js", "src/api.js"]},
                "results": [
                    {
                        "check_id": "javascript.express.security.audit.express-check-csurf-middleware-usage",
                        "path": "backend/__tests__/health.test.js",
                        "start": {"line": 1},
                        "extra": {"severity": "WARNING", "message": "Missing CSRF middleware", "lines": "app.use(cors());"},
                    },
                    {
                        "check_id": "javascript.lang.security.detect-child-process.detect-child-process",
                        "path": "scripts/generate-security-report.js",
                        "start": {"line": 1},
                        "extra": {"severity": "ERROR", "message": "Detected calls to child_process", "lines": "execSync(cmd);"},
                    },
                    {
                        "check_id": "javascript.lang.security.detect-child-process.detect-child-process",
                        "path": "src/api.js",
                        "start": {"line": 1},
                        "extra": {"severity": "ERROR", "message": "Detected calls to child_process", "lines": "execSync(userInput);"},
                    },
                ],
            }
            (ev / "semgrep.json").write_text(json.dumps(semgrep_payload))
            (ev / "gitleaks.json").write_text(
                json.dumps(
                    [
                        {
                            "RuleID": "generic-api-key",
                            "Description": "Generic API Key",
                            "File": "backend/__tests__/health.test.js",
                            "StartLine": 1,
                            "Match": "REDACTED",
                        }
                    ]
                )
            )

            comp = cf.Compiler("org/repo", root, ev)
            comp.ingest_semgrep()
            comp.ingest_gitleaks()

            semgrep_files = [f["evidence"][0]["file"] for f in comp.findings if f["source"] == "semgrep"]
            gitleaks_files = [f["evidence"][0]["file"] for f in comp.findings if f["source"] == "gitleaks"]
            self.assertEqual(["src/api.js"], semgrep_files)
            self.assertEqual(["backend/__tests__/health.test.js"], gitleaks_files)

    def test_trivyignore_and_unfixed_parity(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        ev_script = (ROOT / "scripts/security-evidence.sh").read_text()
        self.assertIn("--ignore-unfixed", ev_script)
        self.assertIn("--skip-dirs node_modules,coverage,dist,.git", ev_script)
        self.assertIn("target/.github/.trivyignore", ev_script)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            (root / ".github").mkdir(parents=True)
            ev.mkdir(parents=True)

            (root / "package-lock.json").write_text('{\n  "node_modules/axios": {},\n  "node_modules/lodash": {}\n}\n')
            (root / "Dockerfile").write_text("FROM node:24-alpine\n")
            (root / ".github" / ".trivyignore").write_text(
                "# Accepted advisory in dev tooling\n"
                "CVE-2026-1111 exp:2099-12-31 # active exception\n"
                "CVE-2026-3333 exp:2020-01-01 # expired exception must resurface\n"
                "AVD-DS-0002\n"
            )
            # When .github/.trivyignore exists, root .trivyignore must NOT be merged.
            (root / ".trivyignore").write_text("CVE-2026-9999\n")

            (ev / "osv-scanner.json").write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "source": {"path": "package-lock.json"},
                                "packages": [
                                    {
                                        "package": {"name": "axios", "version": "1.0.0"},
                                        "vulnerabilities": [
                                            {
                                                "id": "GHSA-1111-2222-3333",
                                                "aliases": ["CVE-2026-1111"],
                                                "summary": "Ignored via active .trivyignore",
                                                "database_specific": {"severity": "HIGH"},
                                            }
                                        ],
                                    },
                                    {
                                        "package": {"name": "lodash", "version": "4.17.20"},
                                        "vulnerabilities": [
                                            {
                                                "id": "GHSA-9999-8888-7777",
                                                "aliases": ["CVE-2026-9999"],
                                                "summary": "Active prototype pollution",
                                                "database_specific": {"severity": "HIGH"},
                                            }
                                        ],
                                    },
                                ],
                            }
                        ]
                    }
                )
            )
            (ev / "trivy.json").write_text(
                json.dumps(
                    {
                        "Trivy": {"Version": "0.76.1"},
                        "Results": [
                            {
                                "Target": "package-lock.json",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2026-1111",
                                        "PkgName": "axios",
                                        "InstalledVersion": "1.0.0",
                                        "Severity": "HIGH",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2026-3333",
                                        "PkgName": "axios",
                                        "InstalledVersion": "1.0.0",
                                        "Severity": "HIGH",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2026-3333",
                                        "PkgName": "axios",
                                        "InstalledVersion": "2.0.0",
                                        "Severity": "HIGH",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2026-2222",
                                        "PkgName": "axios",
                                        "InstalledVersion": "1.0.0",
                                        "Severity": "MEDIUM",
                                        "Status": "will_not_fix",
                                    },
                                ],
                            },
                            {
                                "Target": "Dockerfile",
                                "Misconfigurations": [
                                    {
                                        "ID": "AVD-DS-0002",
                                        "Title": "Ignored Dockerfile check",
                                        "Severity": "LOW",
                                        "CauseMetadata": {"StartLine": 1},
                                    }
                                ],
                            },
                        ],
                    }
                )
            )

            comp = cf.Compiler("bcgov/repo", root, ev)
            comp.ingest_osv()
            comp.ingest_trivy()
            titles = [f["title"] for f in comp.findings]
            # lodash GHSA-9999 (not ignored because .github/.trivyignore took precedence) + expired CVE-2026-3333 (both 1.0.0 and 2.0.0 retained)
            self.assertEqual(3, len(comp.findings), titles)
            self.assertTrue(any("GHSA-9999-8888-7777" in t for t in titles))
            self.assertTrue(any("axios 1.0.0: CVE-2026-3333" in t for t in titles))
            self.assertTrue(any("axios 2.0.0: CVE-2026-3333" in t for t in titles))

            # Empty .github/.trivyignore also stops fallback to root .trivyignore
            (root / ".github" / ".trivyignore").write_text("")
            self.assertEqual(set(), cf.load_trivyignore(root))

    def test_multi_tool_code_scanning_dast_and_secret_scanning_ingestion(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / "src").mkdir(parents=True)
            (root / "backend" / "__tests__").mkdir(parents=True)
            ev.mkdir(parents=True)

            (root / ".github" / "workflows" / "scheduled.yml").write_text(
                "name: Scheduled\n"
                "jobs:\n"
                "  zap:\n"
                "    steps:\n"
                "      - uses: bcgov/actions/scan-url@deadbeef\n"
            )
            (root / "src" / "api.ts").write_text("const a = eval(req.body.x);\nconst k = 'secret1';\nconst k2 = 'secret2';\nconst k3 = 'secret3';\n")
            (root / "backend" / "__tests__" / "api.test.ts").write_text("eval('1+1');\n")
            (root / "package-lock.json").write_text('{\n  "node_modules/lodash": {}\n}\n')

            # Local semgrep, trivy, & gitleaks
            (ev / "semgrep.json").write_text(
                json.dumps(
                    {
                        "version": "1.179.0",
                        "paths": {"scanned": ["src/api.ts"]},
                        "results": [
                            {
                                "check_id": "javascript.lang.security.audit.eval-detected",
                                "path": "src/api.ts",
                                "start": {"line": 1},
                                "extra": {"severity": "ERROR", "message": "Detected eval", "lines": "const a = eval(req.body.x);"},
                            }
                        ],
                    }
                )
            )
            (ev / "trivy.json").write_text(
                json.dumps(
                    {
                        "Trivy": {"Version": "0.76.1"},
                        "Results": [
                            {
                                "Target": "package-lock.json",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2026-5555",
                                        "PkgName": "lodash",
                                        "InstalledVersion": "4.17.20",
                                        "Severity": "HIGH",
                                    }
                                ],
                            }
                        ],
                    }
                )
            )
            (ev / "gitleaks.json").write_text(
                json.dumps(
                    [
                        {
                            "RuleID": "generic-api-key",
                            "File": "src/api.ts",
                            "StartLine": 2,
                            "Match": "REDACTED",
                        }
                    ]
                )
            )
            (ev / "code-scanning.json").write_text(
                json.dumps(
                    [
                        # Duplicate of local semgrep finding -> must be deduped
                        {
                            "tool": {"name": "Semgrep"},
                            "rule": {"id": "javascript.lang.security.audit.eval-detected", "security_severity_level": "high", "description": "Detected eval"},
                            "most_recent_instance": {"location": {"path": "src/api.ts", "start_line": 1}, "message": {"text": "Detected eval"}},
                        },
                        # Duplicate of local Trivy CVE -> must be deduped
                        {
                            "tool": {"name": "Trivy"},
                            "rule": {"id": "CVE-2026-5555", "security_severity_level": "high", "description": "lodash vuln", "tags": ["vulnerability"]},
                            "most_recent_instance": {"location": {"path": "package-lock.json", "start_line": 2}, "message": {"text": "Package: lodash"}},
                        },
                        # New Trivy CVE from code-scanning only -> must get domain DEPS
                        {
                            "tool": {"name": "Trivy"},
                            "rule": {"id": "CVE-2026-6666", "security_severity_level": "medium", "description": "lodash other vuln", "tags": ["vulnerability"]},
                            "most_recent_instance": {"location": {"path": "package-lock.json", "start_line": 2}, "message": {"text": "Package: lodash"}},
                        },
                        # Test file in code-scanning -> must be filtered out
                        {
                            "tool": {"name": "CodeQL"},
                            "rule": {"id": "js/eval-usage", "security_severity_level": "high", "description": "Eval in test"},
                            "most_recent_instance": {"location": {"path": "backend/__tests__/api.test.ts", "start_line": 1}, "message": {"text": "Eval in test"}},
                        },
                        # ZAP DAST URL alert from bcgov/actions/scan-url -> must be retained and anchored to scheduled.yml:5
                        {
                            "tool": {"name": "ZAP"},
                            "rule": {"id": "10038", "severity": "warning", "description": "Content Security Policy (CSP) Header Not Set", "tags": ["CWE-693"]},
                            "most_recent_instance": {
                                "location": {"path": "myapp-test.apps.silver.devops.gov.bc.ca/api", "start_line": 1},
                                "message": {"text": "Content Security Policy (CSP) Header Not Set: GET https://myapp-test.apps.silver.devops.gov.bc.ca/api"},
                            },
                        },
                    ]
                )
            )
            (ev / "secret-scanning.json").write_text(
                json.dumps(
                    [
                        # Same file:line as gitleaks (line 2) -> must be deduped
                        {
                            "secret_type": "generic_api_key",
                            "secret_type_display_name": "Generic API Key",
                            "first_location_detected": {"type": "commit", "details": {"path": "src/api.ts", "start_line": 2}},
                        },
                        # API-shaped details nested location -> must be ingested
                        {
                            "secret_type": "github_pat",
                            "secret_type_display_name": "GitHub Personal Access Token",
                            "first_location_detected": {"type": "commit", "details": {"path": "src/api.ts", "start_line": 3}},
                        },
                        # Enriched resolved_locations (from locations_url) -> must be ingested
                        {
                            "secret_type": "aws_access_key_id",
                            "secret_type_display_name": "AWS Access Key ID",
                            "locations_url": "https://api.github.com/repos/bcgov/myapp/secret-scanning/alerts/9/locations",
                            "resolved_locations": [{"path": "src/api.ts", "start_line": 4}],
                        },
                    ]
                )
            )

            comp = cf.Compiler("bcgov/myapp", root, ev)
            comp.ingest_semgrep()
            comp.ingest_trivy()
            comp.ingest_gitleaks()
            comp.ingest_github_alerts()

            by_source = [(f["source"], f["domain"], f["evidence"][0]["file"], f["evidence"][0]["line"]) for f in comp.findings]
            self.assertIn(("semgrep", "INJ", "src/api.ts", 1), by_source)
            self.assertIn(("trivy", "DEPS", "package-lock.json", 2), by_source)
            self.assertIn(("gitleaks", "SECRETS", "src/api.ts", 2), by_source)
            self.assertIn(("secret-scanning", "SECRETS", "src/api.ts", 3), by_source)
            self.assertIn(("secret-scanning", "SECRETS", "src/api.ts", 4), by_source)
            self.assertIn(("zap", "CONFIG", ".github/workflows/scheduled.yml", 5), by_source)
            # 1 semgrep + 2 trivy CVEs (CVE-2026-5555 local, CVE-2026-6666 code-scanning) + 1 gitleaks + 2 secret-scanning + 1 zap = 7
            self.assertEqual(7, len(comp.findings), by_source)


class RuntimeDevDependencySplitTests(unittest.TestCase):
    """#120: development-only dependency findings stay listed but leave the main score."""

    def load(self):
        spec_cf = importlib.util.spec_from_file_location("cf", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec_cf)
        spec_cf.loader.exec_module(cf)
        spec_sc = importlib.util.spec_from_file_location("score", ROOT / "scripts/score.py")
        score = importlib.util.module_from_spec(spec_sc)
        spec_sc.loader.exec_module(score)
        spec_rr = importlib.util.spec_from_file_location("rr", ROOT / "scripts/render-report.py")
        rr = importlib.util.module_from_spec(spec_rr)
        spec_rr.loader.exec_module(rr)
        return cf, score, rr

    def test_classify_npm_lockfile_and_manifests(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lock = {
                "packages": {
                    "": {"dependencies": {"express": "4.18.0"}, "devDependencies": {"jest": "29.0.0"}},
                    "node_modules/express": {"version": "4.18.0"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                    "node_modules/minimatch": {"version": "3.0.4", "dev": True},
                    "apps/api/node_modules/minimatch": {"version": "5.1.0"},
                }
            }
            (root / "package-lock.json").write_text(json.dumps(lock))
            (root / "package.json").write_text(json.dumps({
                "dependencies": {"express": "4.18.0"},
                "devDependencies": {"jest": "29.0.0"},
            }))
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "package-lock.json", "express"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "package-lock.json", "jest"))
            # One production install of minimatch beats a dev-only copy
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "package-lock.json", "minimatch"))
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "package.json", "express"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "package.json", "jest"))
            # Unknown transitives with no lock flags default to runtime (stay in the score)
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "package-lock.json", "left-pad"))

    def test_classify_composer_pipfile_poetry_cargo(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "composer.lock").write_text(json.dumps({
                "packages": [{"name": "symfony/http-foundation"}],
                "packages-dev": [{"name": "phpunit/phpunit"}],
            }))
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "composer.lock", "symfony/http-foundation"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "composer.lock", "phpunit/phpunit"))
            (root / "Pipfile.lock").write_text(json.dumps({
                "default": {"requests": {"version": "==2.0.0"}},
                "develop": {"pytest": {"version": "==8.0.0"}},
            }))
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "Pipfile.lock", "requests"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "Pipfile.lock", "pytest"))
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "django"\ncategory = "main"\n\n'
                '[[package]]\nname = "pytest"\ncategory = "dev"\n'
            )
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "poetry.lock", "django"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "poetry.lock", "pytest"))
            (root / "Cargo.toml").write_text(
                "[dependencies]\nserde = \"1\"\n[dev-dependencies]\nmockito = \"1\"\n"
            )
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "Cargo.toml", "serde"))
            self.assertEqual("development", cf.classify_dependency_scope(root, "Cargo.toml", "mockito"))

    def test_dev_only_listed_but_excluded_from_main_score(self):
        cf, score, rr = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            root.mkdir(); ev.mkdir()
            (root / "README.md").write_text("# demo\n")
            (root / "src").mkdir()
            (root / "src" / "app.ts").write_text("import express from 'express';\n")
            (root / "package.json").write_text(json.dumps({
                "name": "demo",
                "dependencies": {"express": "4.18.0"},
                "devDependencies": {"minimatch": "3.0.4"},
            }))
            (root / "package-lock.json").write_text(json.dumps({
                "packages": {
                    "": {"dependencies": {"express": "4.18.0"}, "devDependencies": {"minimatch": "3.0.4"}},
                    "node_modules/express": {"version": "4.18.2"},
                    "node_modules/minimatch": {"version": "3.0.4", "dev": True},
                },
                "dependencies": {
                    "express": {"version": "4.18.2"},
                    "minimatch": {"version": "3.0.4", "dev": True},
                },
            }))
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {
                        "source": {"path": "package-lock.json"},
                        "packages": [
                            {
                                "package": {"name": "express", "version": "4.18.2"},
                                "vulnerabilities": [{
                                    "id": "GHSA-runtime-demo",
                                    "summary": "express runtime issue",
                                    "database_specific": {"severity": "HIGH"},
                                }],
                            },
                            {
                                "package": {"name": "minimatch", "version": "3.0.4"},
                                "vulnerabilities": [{
                                    "id": "GHSA-g3hv-75wg-m249",
                                    "summary": "minimatch ReDoS",
                                    "database_specific": {"severity": "HIGH"},
                                }],
                            },
                        ],
                    }
                ]
            }))
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            deps = [f for f in data["findings"] if f.get("domain") == "DEPS"]
            by_pkg = {f["package"]: f for f in deps}
            self.assertIn("express", by_pkg)
            self.assertIn("minimatch", by_pkg)
            self.assertEqual("runtime", by_pkg["express"]["dependency_scope"])
            self.assertEqual("development", by_pkg["minimatch"]["dependency_scope"])

            findings_path = pathlib.Path(tmp) / "findings.json"
            findings_path.write_text(json.dumps(data, indent=2))
            out = pathlib.Path(tmp) / "score.json"
            rc = score.main.__wrapped__ if hasattr(score.main, "__wrapped__") else None
            # Call score.main via argv
            old_argv = sys.argv
            try:
                sys.argv = ["score.py", str(findings_path), "--repo-dir", str(root), "--out", str(out)]
                try:
                    score.main()
                    rc_code = 0
                except SystemExit as exc:
                    rc_code = exc.code or 0
            finally:
                sys.argv = old_argv
            self.assertEqual(0, rc_code)
            scored = json.loads(out.read_text())
            self.assertIn("GHSA-g3hv-75wg-m249", by_pkg["minimatch"]["title"])
            self.assertEqual([by_pkg["minimatch"]["id"]], scored["dev_dependency_ids"])
            self.assertEqual("High", by_pkg["express"]["severity"])
            self.assertEqual(1, scored["counts"]["High"])
            self.assertEqual(0, scored["counts"]["Low"] + scored["counts"]["Medium"] + scored["counts"]["Critical"])
            self.assertEqual(1, scored["dev_dependency_counts"]["High"] + scored["dev_dependency_counts"]["Low"]
                             + scored["dev_dependency_counts"]["Medium"] + scored["dev_dependency_counts"]["Critical"])
            self.assertEqual(2, scored["accepted"])
            self.assertEqual(1, scored["accepted_for_score"])
            # Main score is 92 (100 - 8 for one High), not 84 (100 - 16 for two Highs)
            self.assertEqual(92, scored["score"])
            self.assertEqual(8, scored["risk_score"])

            md = rr.render(data)
            self.assertIn("development-only", md)
            self.assertIn("excluded from the main score", md)
            self.assertIn(by_pkg["minimatch"]["id"], md)
            self.assertIn(by_pkg["express"]["id"], md)
            chapter = next(c for c in data["chapters"] if c["id"] == "dependencies")
            self.assertIn(by_pkg["minimatch"]["id"], chapter["finding_ids"])
            self.assertIn("development-only are listed but excluded from the main score", chapter["note"])

    def test_dependabot_scope_hint_and_unknown_defaults_runtime(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            root.mkdir(); ev.mkdir()
            (root / "README.md").write_text("# demo\n")
            (root / "package-lock.json").write_text(json.dumps({
                "packages": {
                    "node_modules/left-pad": {"version": "1.3.0"},
                    "node_modules/eslint": {"version": "8.0.0"},
                }
            }))
            (ev / "dependabot.json").write_text(json.dumps([
                {
                    "dependency": {
                        "package": {"name": "eslint"},
                        "manifest_path": "package-lock.json",
                        "scope": "development",
                    },
                    "security_advisory": {"ghsa_id": "GHSA-dev-hint", "severity": "high", "summary": "eslint dev"},
                },
                {
                    "dependency": {
                        "package": {"name": "left-pad"},
                        "manifest_path": "package-lock.json",
                    },
                    "security_advisory": {"ghsa_id": "GHSA-runtime-unknown", "severity": "medium", "summary": "left-pad"},
                },
            ]))
            comp = cf.Compiler("bcgov/myapp", root, ev)
            comp.ingest_github_alerts()
            by_pkg = {f["package"]: f for f in comp.findings if f.get("package")}
            self.assertEqual("development", by_pkg["eslint"]["dependency_scope"])
            self.assertEqual("runtime", by_pkg["left-pad"]["dependency_scope"])

    def test_does_not_use_other_ecosystem_or_parent_manifests(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(json.dumps({"devDependencies": {"debug": "4.0.0"}}))
            (root / "poetry.lock").write_text('[[package]]\nname = "debug"\ncategory = "main"\n')
            # Poetry cite must not inherit npm devDependencies for the same name
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "poetry.lock", "debug"))
            service = root / "service"
            service.mkdir()
            (service / "yarn.lock").write_text('# yarn lockfile v1\n')
            # A service yarn lock must not inherit the root package.json dev entry
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "service/yarn.lock", "debug"))

    def test_poetry_runtime_block_wins_over_earlier_dev_block(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "foo"\ncategory = "dev"\n\n'
                '[[package]]\nname = "foo"\ngroups = ["main"]\n'
            )
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "poetry.lock", "foo"))

    def test_cargo_target_runtime_overrides_dev_declaration(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Cargo.toml").write_text(
                "[dev-dependencies]\n"
                "openssl = \"0.10\"\n"
                "[target.'cfg(unix)'.dependencies]\n"
                "openssl = \"0.10\"\n"
                "[dependencies.serde]\n"
                "version = \"1\"\n"
            )
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "Cargo.toml", "openssl"))
            self.assertEqual("runtime", cf.classify_dependency_scope(root, "Cargo.toml", "serde"))

    def test_dependabot_scope_merges_into_existing_finding(self):
        cf, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            root.mkdir(); ev.mkdir()
            (root / "README.md").write_text("# demo\n")
            (root / "yarn.lock").write_text("# yarn lockfile v1\n")
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "yarn.lock"},
                    "packages": [{
                        "package": {"name": "eslint", "version": "8.0.0"},
                        "vulnerabilities": [{"id": "GHSA-dev-hint", "summary": "eslint", "database_specific": {"severity": "HIGH"}}],
                    }],
                }]
            }))
            (ev / "dependabot.json").write_text(json.dumps([{
                "dependency": {
                    "package": {"name": "eslint"},
                    "manifest_path": "yarn.lock",
                    "scope": "development",
                },
                "security_advisory": {"ghsa_id": "GHSA-dev-hint", "severity": "high", "summary": "eslint"},
            }]))
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            deps = [f for f in data["findings"] if f.get("package") == "eslint"]
            self.assertEqual(1, len(deps), deps)
            self.assertEqual("development", deps[0]["dependency_scope"])

            # Positive runtime lockfile evidence still wins over a later development hint
            root2 = pathlib.Path(tmp) / "repo2"
            ev2 = pathlib.Path(tmp) / "evidence2"
            root2.mkdir(); ev2.mkdir()
            (root2 / "README.md").write_text("# demo\n")
            (root2 / "package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/express": {"version": "4.18.2"}}
            }))
            (ev2 / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "express", "version": "4.18.2"},
                        "vulnerabilities": [{"id": "GHSA-runtime", "summary": "express", "database_specific": {"severity": "HIGH"}}],
                    }],
                }]
            }))
            (ev2 / "dependabot.json").write_text(json.dumps([{
                "dependency": {
                    "package": {"name": "express"},
                    "manifest_path": "package-lock.json",
                    "scope": "development",
                },
                "security_advisory": {"ghsa_id": "GHSA-runtime", "severity": "high", "summary": "express"},
            }]))
            data2 = cf.Compiler("bcgov/myapp", root2, ev2).run()
            deps2 = [f for f in data2["findings"] if f.get("package") == "express"]
            self.assertEqual(1, len(deps2), deps2)
            self.assertEqual("runtime", deps2[0]["dependency_scope"])

class SastEvidenceOn403Tests(unittest.TestCase):
    """#119: CodeQL/Sonar/Trivy stay visible as SAST evidence when alert APIs 403."""

    def load_cf(self):
        spec = importlib.util.spec_from_file_location("compile_findings", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cf)
        spec_rr = importlib.util.spec_from_file_location("render_report", ROOT / "scripts/render-report.py")
        rr = importlib.util.module_from_spec(spec_rr)
        spec_rr.loader.exec_module(rr)
        return cf, rr

    def _repo(self, tmp, workflows=None, extras=None, notes_403=True, semgrep_ok=True, workflows_api=None, workflows_api_fail=False, readme=True, extra_notes=None):
        root = pathlib.Path(tmp) / "repo"
        ev = pathlib.Path(tmp) / "evidence"
        (root / ".github" / "workflows").mkdir(parents=True)
        ev.mkdir(parents=True)
        if readme:
            (root / "README.md").write_text("# demo\n")
        (root / "src").mkdir()
        (root / "src" / "app.ts").write_text("export const ok = 1;\n")
        if workflows:
            for name, body in workflows.items():
                (root / ".github" / "workflows" / name).write_text(body)
        else:
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: push\njobs: {}\n")
        if extras:
            for rel, body in extras.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
        notes = []
        if notes_403:
            notes.append("WARN: code-scanning unavailable: gh: Resource not accessible by integration (HTTP 403)")
            (ev / "code-scanning.json").write_text("[]\n")
        if semgrep_ok:
            (ev / "semgrep.json").write_text(json.dumps({
                "version": "1.184.0",
                "paths": {"scanned": ["src/app.ts"]},
                "results": [],
            }))
        if workflows_api is not None:
            (ev / "actions-workflows.json").write_text(json.dumps(workflows_api))
        if workflows_api_fail:
            (ev / "actions-workflows.json").write_text("{}\n")
            notes.append("WARN: actions-workflows unavailable: gh: Resource not accessible by integration (HTTP 403)")
        if extra_notes:
            notes.extend(extra_notes)
        if notes:
            (ev / "NOTES.txt").write_text("\n".join(notes) + "\n")
        return root, ev

    def test_detects_codeql_sonar_trivy_workflows_and_skips_upload_sarif(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(tmp, workflows={
                "analysis.yml": (
                    "name: Analysis\n"
                    "jobs:\n"
                    "  codeql:\n"
                    "    steps:\n"
                    "      - uses: github/codeql-action/init@v4\n"
                    "      - uses: github/codeql-action/analyze@v4\n"
                    "      - uses: github/codeql-action/upload-sarif@v4\n"
                    "  sonar:\n"
                    "    steps:\n"
                    "      - uses: bcgov/actions/test-and-analyse@main\n"
                    "        with:\n"
                    "          sonar_token: ${{ env.sonar_token }}\n"
                    "  trivy:\n"
                    "    steps:\n"
                    "      - uses: aquasecurity/trivy-action@v0.36.0\n"
                    "        with:\n"
                    "          scan-type: fs\n"
                ),
                "scheduled.yml": (
                    "name: Other\n"
                    "jobs:\n"
                    "  zap:\n"
                    "    steps:\n"
                    "      - uses: github/codeql-action/upload-sarif@v4\n"
                ),
            })
            items, query_ok = cf.detect_sast_evidence(root, ev)
            self.assertIsNone(query_ok)
            tools = {(i["tool"], i["kind"], i.get("file")) for i in items}
            self.assertIn(("CodeQL", "workflow", ".github/workflows/analysis.yml"), tools)
            self.assertIn(("Sonar", "workflow", ".github/workflows/analysis.yml"), tools)
            self.assertIn(("Trivy", "workflow", ".github/workflows/analysis.yml"), tools)
            # upload-sarif alone, including the scheduled.yml copy, is not CodeQL
            codeql_files = {i["file"] for i in items if i["tool"] == "CodeQL"}
            self.assertNotIn(".github/workflows/scheduled.yml", codeql_files)
            self.assertFalse(any("upload-sarif" in (i.get("snippet") or "") for i in items if i["tool"] == "CodeQL"))

            # Commented-out uses must not count
            (root / ".github" / "workflows" / "commented.yml").write_text(
                "name: No\n#      - uses: github/codeql-action/init@v4\n"
            )
            items2, _ = cf.detect_sast_evidence(root, ev)
            self.assertFalse(any(i.get("file") == ".github/workflows/commented.yml" for i in items2))

    def test_403_with_in_repo_sast_does_not_imply_no_sast(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(tmp, workflows={
                "analysis.yml": (
                    "name: Analysis\n"
                    "jobs:\n"
                    "  sast:\n"
                    "    steps:\n"
                    "      - uses: github/codeql-action/init@v4\n"
                    "      - uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25\n"
                    "      - uses: SonarSource/sonarqube-scan-action@v6\n"
                ),
            })
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            chapter = next(c for c in data["chapters"] if c["id"] == "code-scanning")
            self.assertEqual("analyzed", chapter["status"])
            blob = "\n".join(data["coverage_gaps"] + [chapter["note"], json.dumps(data.get("sast_evidence"))])
            self.assertIn("not proof that SAST is absent", blob)
            self.assertIn("CodeQL", blob)
            self.assertIn("Sonar", blob)
            self.assertIn("Trivy", blob)
            self.assertNotRegex(blob, r"\bNo SAST\b")
            md = rr.render(data)
            self.assertIn("## SAST evidence", md)
            self.assertIn("**CodeQL**", md)
            self.assertIn("**Sonar**", md)
            self.assertIn("**Trivy**", md)
            self.assertNotRegex(md, r"\bNo SAST\b")
            self.assertTrue(any(
                e.get("file") == ".github/workflows/analysis.yml"
                for e in chapter["evidence"]
            ) or any(f.get("source") == "semgrep" for f in data["findings"]))

    def test_default_setup_from_actions_workflow_list(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                workflows={"ci.yml": "name: CI\non: push\njobs: {}\n"},
                workflows_api={
                    "total_count": 2,
                    "workflows": [
                        {"name": "CI", "path": ".github/workflows/ci.yml", "state": "active"},
                        {"name": "CodeQL", "path": "dynamic/github-code-scanning/codeql.yml", "state": "active"},
                        {"name": "Old CodeQL", "path": "dynamic/github-code-scanning/codeql.yml", "state": "disabled"},
                    ],
                },
            )
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            tools = [(i["tool"], i["kind"]) for i in data["sast_evidence"]]
            self.assertIn(("CodeQL", "default-setup"), tools)
            self.assertEqual(1, sum(1 for t, k in tools if t == "CodeQL" and k == "default-setup"))
            chapter = next(c for c in data["chapters"] if c["id"] == "code-scanning")
            self.assertEqual("analyzed", chapter["status"])
            self.assertIn("default setup", chapter["note"])
            self.assertIn("not proof that SAST is absent", " ".join(data["coverage_gaps"]))
            md = rr.render(data)
            self.assertIn("default setup", md)
            self.assertNotRegex(md, r"\bNo SAST\b")

    def test_semgrep_failure_still_analyzed_when_codeql_present(self):
        cf, _ = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                workflows={"codeql.yml": "jobs:\n  x:\n    steps:\n      - uses: github/codeql-action/analyze@v4\n"},
                semgrep_ok=False,
            )
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            chapter = next(c for c in data["chapters"] if c["id"] == "code-scanning")
            self.assertEqual("analyzed", chapter["status"])
            self.assertIn("CodeQL", chapter["note"])
            self.assertTrue(any(e.get("file") == ".github/workflows/codeql.yml" for e in chapter["evidence"]))
            self.assertNotRegex(chapter["note"], r"\bNo SAST\b")

    def test_403_without_detected_sast_does_not_say_no_sast(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                workflows={"ci.yml": "name: CI\non: push\njobs: {}\n"},
                workflows_api={"total_count": 1, "workflows": [
                    {"name": "CI", "path": ".github/workflows/ci.yml", "state": "active"},
                ]},
            )
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            self.assertEqual([], data["sast_evidence"])
            gaps = " ".join(data["coverage_gaps"])
            self.assertIn("not proof that SAST is absent", gaps)
            self.assertIn("No CodeQL, Sonar, or Trivy workflow or GitHub code scanning default setup", gaps)
            self.assertNotRegex(gaps, r"\bNo SAST\b")
            md = rr.render(data)
            self.assertIn("## SAST evidence", md)
            self.assertNotRegex(md, r"\bNo SAST\b")

    def test_actions_workflows_403_is_shown_as_query_gap(self):
        cf, _ = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(tmp, workflows_api_fail=True)
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            gaps = " ".join(data["coverage_gaps"])
            self.assertIn("default setup could not be confirmed", gaps)
            self.assertIn("not proof that SAST is absent", gaps)
            self.assertNotRegex(gaps, r"\bNo SAST\b")

    def test_config_files_count_as_sast_evidence(self):
        cf, _ = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                extras={
                    ".github/codeql/codeql-config.yml": "name: default\n",
                    "sonar-project.properties": "sonar.projectKey=demo\n",
                },
            )
            items, _ = cf.detect_sast_evidence(root, ev)
            tools = {(i["tool"], i["kind"], i["file"]) for i in items}
            self.assertIn(("CodeQL", "config", ".github/codeql/codeql-config.yml"), tools)
            self.assertIn(("Sonar", "config", "sonar-project.properties"), tools)


    def test_redacts_secret_like_sast_snippets(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(tmp, workflows={
                "analysis.yml": (
                    "name: Analysis\n"
                    "jobs:\n"
                    "  sonar:\n"
                    "    steps:\n"
                    "      - uses: SonarSource/sonarqube-scan-action@v6\n"
                    "        with:\n"
                    "          sonar_token: s3cret-literal-token\n"
                ),
            })
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            blob = json.dumps(data) + "\n" + rr.render(data)
            self.assertNotIn("s3cret-literal-token", blob)
            self.assertTrue(any("[redacted]" in (i.get("snippet") or "") for i in data["sast_evidence"]))
            self.assertTrue(any(i["tool"] == "Sonar" for i in data["sast_evidence"]))

    def test_default_setup_only_without_readme_is_not_analyzed(self):
        cf, rr = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                readme=False,
                semgrep_ok=False,
                workflows={"ci.yml": "name: CI\non: push\njobs: {}\n"},
                workflows_api={
                    "total_count": 1,
                    "workflows": [
                        {"name": "CodeQL", "path": "dynamic/github-code-scanning/codeql.yml", "state": "active"},
                    ],
                },
            )
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            self.assertTrue(any(i["kind"] == "default-setup" for i in data["sast_evidence"]))
            chapter = next(c for c in data["chapters"] if c["id"] == "code-scanning")
            self.assertEqual("not_assessed", chapter["status"])
            self.assertEqual([], chapter["evidence"])
            self.assertIn("CodeQL", chapter["note"])
            self.assertIn("default setup", chapter["note"])
            self.assertNotRegex(chapter["note"], r"\bNo SAST\b")
            md = rr.render(data)
            self.assertIn("default setup", md)
            self.assertNotRegex(md, r"\bNo SAST\b")
            # validate-chapters must not reject the code-scanning chapter for missing cites
            spec_vc = importlib.util.spec_from_file_location("vc", ROOT / "scripts/validate-chapters.py")
            vc = importlib.util.module_from_spec(spec_vc)
            spec_vc.loader.exec_module(vc)
            errors = [e for e in vc.validate(data, md, root, ev) if e.startswith("code-scanning:")]
            self.assertEqual([], errors)

    def test_stale_workflows_warning_does_not_hide_later_success(self):
        cf, _ = self.load_cf()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._repo(
                tmp,
                workflows_api={
                    "total_count": 1,
                    "workflows": [
                        {"name": "CodeQL", "path": "dynamic/github-code-scanning/codeql.yml", "state": "active"},
                    ],
                },
                extra_notes=[
                    "WARN: actions-workflows unavailable: gh: Resource not accessible by integration (HTTP 403)",
                    "INFO: actions-workflows → 1 workflow(s)",
                    "  actions-workflows.json 180 bytes",
                ],
            )
            data = cf.Compiler("bcgov/myapp", root, ev).run()
            self.assertTrue(any(i["kind"] == "default-setup" for i in data["sast_evidence"]))
            self.assertTrue(data.get("sast_evidence"))
            # latest status is success, so the stale 403 must not be treated as current
            self.assertNotIn("default setup could not be confirmed", " ".join(data["coverage_gaps"]))

class WithdrawnFixedAdvisoryTests(unittest.TestCase):
    def load(self):
        spec_cf = importlib.util.spec_from_file_location("cf_withdrawn", ROOT / "scripts/compile-findings.py")
        cf = importlib.util.module_from_spec(spec_cf)
        spec_cf.loader.exec_module(cf)
        spec_sc = importlib.util.spec_from_file_location("sc_withdrawn", ROOT / "scripts/score.py")
        sc = importlib.util.module_from_spec(spec_sc)
        spec_sc.loader.exec_module(sc)
        return cf, sc

    def _lockfile_repo(self, tmp, lock_name="package-lock.json", body=None):
        root = pathlib.Path(tmp) / "repo"
        ev = pathlib.Path(tmp) / "evidence"
        root.mkdir()
        ev.mkdir()
        (root / "README.md").write_text("# demo\n")
        (root / lock_name).write_text(body or '{\n  "packages": {\n    "node_modules/deepmerge": { "version": "4.3.1" }\n  }\n}\n')
        return root, ev

    def test_osv_withdrawn_advisory_is_not_an_open_finding(self):
        cf, sc = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{
                            "id": "GHSA-gcqx-w48m-w2h4",
                            "aliases": ["CVE-2026-93753"],
                            "summary": "Withdrawn Advisory: deepmerge mergeObject() allows prototype poisoning of returned objects",
                            "withdrawn": "2026-11-16T18:55:38Z",
                            "database_specific": {"severity": "LOW"},
                        }],
                    }],
                }]
            }))
            data = cf.Compiler("bcgov/nr-fom", root, ev).run()
            self.assertEqual([], [f["title"] for f in data["findings"] if "deepmerge" in f.get("title", "") or "GHSA-gcqx-w48m-w2h4" in f.get("title", "")])
            fixed = [e for e in data["fixed"] if "GHSA-gcqx-w48m-w2h4" in (e.get("note") or "")]
            self.assertEqual(1, len(fixed), data["fixed"])
            self.assertEqual("not_a_finding", fixed[0]["disposition"])
            self.assertIn("withdrawn at 2026-11-16T18:55:38Z", fixed[0]["note"])
            self.assertEqual("package-lock.json", fixed[0]["file"])
            self.assertTrue(fixed[0]["line"] >= 1)
            deps = next(c for c in data["chapters"] if c["id"] == "dependencies")
            self.assertIn(fixed[0]["id"], deps["finding_ids"])
            self.assertIn("not-a-finding", deps["note"])

            findings_path = pathlib.Path(tmp) / "findings.json"
            findings_path.write_text(json.dumps(data))
            out = pathlib.Path(tmp) / "score.json"
            argv = ["score.py", str(findings_path), "--repo-dir", str(root), "--out", str(out)]
            old = sys.argv
            try:
                sys.argv = argv
                with self.assertRaises(SystemExit) as cm:
                    sc.main()
                self.assertEqual(0, cm.exception.code)
            finally:
                sys.argv = old
            score = json.loads(out.read_text())
            self.assertEqual(100, score["score"])
            self.assertEqual(0, score["risk_score"])
            self.assertEqual([], score["rejected"])
            self.assertEqual([fixed[0]["id"]], score["fixed_accepted"])

    def test_withdrawn_text_without_timestamp_still_classifies(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{
                            "id": "GHSA-gcqx-w48m-w2h4",
                            "summary": "Withdrawn Advisory: deepmerge prototype poisoning",
                            "database_specific": {"severity": "LOW"},
                        }],
                    }],
                }]
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertIn("withdrawn", c.fixed[0]["note"])

    def test_dependabot_withdrawn_reclassifies_existing_osv_finding(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{
                            "id": "GHSA-gcqx-w48m-w2h4",
                            "aliases": ["CVE-2026-93753"],
                            "summary": "deepmerge prototype poisoning",
                            "database_specific": {"severity": "LOW"},
                        }],
                    }],
                }]
            }))
            (ev / "dependabot.json").write_text(json.dumps([{
                "state": "open",
                "dependency": {"package": {"name": "deepmerge"}, "manifest_path": "package-lock.json"},
                "security_advisory": {
                    "ghsa_id": "GHSA-gcqx-w48m-w2h4",
                    "cve_id": "CVE-2026-93753",
                    "summary": "Withdrawn Advisory: deepmerge",
                    "withdrawn_at": "2026-11-16T18:55:38Z",
                    "severity": "low",
                },
            }]))
            c = cf.Compiler("bcgov/nr-fom", root, ev)
            c.ingest_osv()
            self.assertEqual(1, len(c.findings))
            open_id = c.findings[0]["id"]
            c.ingest_github_alerts()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertEqual(open_id, c.fixed[0]["id"])
            self.assertIn("withdrawn at 2026-11-16T18:55:38Z", c.fixed[0]["note"])

    def test_trivy_cve_alias_of_withdrawn_ghsa_is_not_readded(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{
                            "id": "GHSA-gcqx-w48m-w2h4",
                            "aliases": ["CVE-2026-93753"],
                            "summary": "Withdrawn Advisory: deepmerge",
                            "withdrawn": "2026-11-16T18:55:38Z",
                        }],
                    }],
                }]
            }))
            (ev / "trivy.json").write_text(json.dumps({
                "Trivy": {"Version": "0.76.1"},
                "Results": [{
                    "Target": "package-lock.json",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2026-93753",
                        "PkgName": "deepmerge",
                        "InstalledVersion": "4.3.1",
                        "Severity": "LOW",
                        "Title": "deepmerge prototype poisoning",
                    }],
                }],
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            c.ingest_trivy()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))

    def test_already_patched_version_is_not_an_open_finding(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp, body='{\n  "packages": {\n    "node_modules/left-pad": { "version": "1.3.0" }\n  }\n}\n')
            (ev / "trivy.json").write_text(json.dumps({
                "Results": [{
                    "Target": "package-lock.json",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2020-1",
                        "PkgName": "left-pad",
                        "InstalledVersion": "1.3.0",
                        "FixedVersion": "1.3.0",
                        "Severity": "HIGH",
                        "Title": "left-pad",
                    }],
                }],
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_trivy()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertIn("already at or past patched version 1.3.0", c.fixed[0]["note"])

    def test_unpatched_and_ambiguous_versions_stay_open(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp, body='{\n  "packages": {\n    "node_modules/left-pad": { "version": "1.2.0" }\n  }\n}\n')
            (ev / "trivy.json").write_text(json.dumps({
                "Results": [{
                    "Target": "package-lock.json",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2020-1",
                            "PkgName": "left-pad",
                            "InstalledVersion": "1.2.0",
                            "FixedVersion": "1.3.0",
                            "Severity": "HIGH",
                            "Title": "still vulnerable",
                        },
                        {
                            "VulnerabilityID": "CVE-2020-2",
                            "PkgName": "left-pad",
                            "InstalledVersion": "1.2.0",
                            "FixedVersion": "1.3.0, 2.0.1",
                            "Severity": "HIGH",
                            "Title": "ambiguous patch list",
                        },
                        {
                            "VulnerabilityID": "CVE-2020-3",
                            "PkgName": "left-pad",
                            "InstalledVersion": "1.2.0",
                            "FixedVersion": "1.3.0",
                            "Status": "fixed",
                            "Severity": "HIGH",
                            "Title": "status fixed means a patch exists",
                        },
                    ],
                }],
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_trivy()
            vids = " ".join(f["title"] for f in c.findings)
            self.assertEqual(3, len(c.findings), vids)
            self.assertEqual([], c.fixed)

    def test_github_alert_state_fixed_is_not_an_open_finding(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "dependabot.json").write_text(json.dumps([{
                "state": "fixed",
                "dependency": {"package": {"name": "deepmerge"}, "manifest_path": "package-lock.json", "version": "4.3.1"},
                "security_advisory": {"ghsa_id": "GHSA-fixed-0000-0000", "severity": "high", "summary": "already remediated"},
            }]))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_github_alerts()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertIn("already fixed", c.fixed[0]["note"])

    def test_osv_affected_range_already_past_patch_is_not_open(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp, body='{\n  "packages": {\n    "node_modules/foo": { "version": "2.1.0" }\n  }\n}\n')
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{
                    "source": {"path": "package-lock.json"},
                    "packages": [{
                        "package": {"name": "foo", "version": "2.1.0"},
                        "vulnerabilities": [{
                            "id": "GHSA-already-fixed",
                            "summary": "foo issue",
                            "affected": [{
                                "package": {"name": "foo", "ecosystem": "npm"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
                            }],
                        }],
                    }],
                }]
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertIn("already past the patched version", c.fixed[0]["note"])


    def test_osv_reintroduced_range_stays_open(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp, body='{\n  "packages": {\n    "node_modules/foo": { "version": "2.1.0" }\n  }\n}\n')
            vuln = {
                "id": "GHSA-reintro-0000",
                "summary": "foo reintroduced",
                "affected": [{
                    "package": {"name": "foo", "ecosystem": "npm"},
                    "ranges": [{"type": "SEMVER", "events": [
                        {"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"},
                    ]}],
                }],
            }
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{"source": {"path": "package-lock.json"}, "packages": [
                    {"package": {"name": "foo", "version": "2.1.0"}, "vulnerabilities": [vuln]}
                ]}]
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            self.assertEqual(1, len(c.findings), c.fixed)
            self.assertEqual([], c.fixed)

    def test_substring_advisory_id_does_not_reclassify_another_cve(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            root.mkdir(); ev.mkdir()
            (root / "package-lock.json").write_text(
                '{\n  "packages": {\n    "node_modules/pkg": { "version": "1.0.0" }\n  }\n}\n'
            )
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{"source": {"path": "package-lock.json"}, "packages": [{
                    "package": {"name": "pkg", "version": "1.0.0"},
                    "vulnerabilities": [
                        {"id": "CVE-2025-1000", "summary": "short id", "withdrawn": "2026-01-01T00:00:00Z"},
                        {"id": "CVE-2025-10000", "summary": "longer sibling id"},
                    ],
                }]}]
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            open_ids = [a for f in c.findings for a in (f.get("advisory_ids") or [])]
            self.assertEqual(["CVE-2025-10000"], open_ids)
            notes = " ".join(e.get("note") or "" for e in c.fixed)
            self.assertIn("CVE-2025-1000", notes)
            self.assertNotIn("CVE-2025-10000 withdrawn", notes)

    def test_already_fixed_in_one_lockfile_does_not_hide_another_install(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            (root / "api").mkdir(parents=True)
            (root / "web").mkdir(parents=True)
            ev.mkdir()
            (root / "api/package-lock.json").write_text(
                '{\n  "packages": {\n    "node_modules/foo": { "version": "2.0.0" }\n  }\n}\n'
            )
            (root / "web/package-lock.json").write_text(
                '{\n  "packages": {\n    "node_modules/foo": { "version": "1.0.0" }\n  }\n}\n'
            )
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {"source": {"path": "api/package-lock.json"}, "packages": [{
                        "package": {"name": "foo", "version": "2.0.0"},
                        "vulnerabilities": [{
                            "id": "GHSA-scope-0000",
                            "summary": "foo issue",
                            "affected": [{
                                "package": {"name": "foo"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
                            }],
                        }],
                    }]},
                    {"source": {"path": "web/package-lock.json"}, "packages": [{
                        "package": {"name": "foo", "version": "1.0.0"},
                        "vulnerabilities": [{
                            "id": "GHSA-scope-0000",
                            "summary": "foo issue",
                            "affected": [{
                                "package": {"name": "foo"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
                            }],
                        }],
                    }]},
                ]
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            self.assertEqual(1, len(c.fixed), c.fixed)
            self.assertEqual("api/package-lock.json", c.fixed[0]["file"])
            self.assertEqual(1, len(c.findings), c.findings)
            self.assertEqual("web/package-lock.json", c.findings[0]["evidence"][0]["file"])

    def test_trivy_description_field_detects_withdrawal(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root, ev = self._lockfile_repo(tmp)
            (ev / "trivy.json").write_text(json.dumps({
                "Results": [{"Target": "package-lock.json", "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2026-93753",
                    "PkgName": "deepmerge",
                    "InstalledVersion": "4.3.1",
                    "Severity": "LOW",
                    "Title": "deepmerge prototype poisoning",
                    "Description": "This advisory has been withdrawn. It does not describe a security vulnerability.",
                }]}],
            }))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_trivy()
            self.assertEqual([], c.findings)
            self.assertEqual(1, len(c.fixed))
            self.assertIn("withdrawn", c.fixed[0]["note"])

    def test_withdrawal_reclassifies_every_matching_lockfile(self):
        cf, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "evidence"
            (root / "api").mkdir(parents=True)
            (root / "web").mkdir(parents=True)
            ev.mkdir()
            (root / "api/package-lock.json").write_text(
                '{\n  "packages": {\n    "node_modules/deepmerge": { "version": "4.3.1" }\n  }\n}\n'
            )
            (root / "web/package-lock.json").write_text(
                '{\n  "packages": {\n    "node_modules/deepmerge": { "version": "4.3.1" }\n  }\n}\n'
            )
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {"source": {"path": "api/package-lock.json"}, "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{"id": "GHSA-gcqx-w48m-w2h4", "summary": "deepmerge"}],
                    }]},
                    {"source": {"path": "web/package-lock.json"}, "packages": [{
                        "package": {"name": "deepmerge", "version": "4.3.1"},
                        "vulnerabilities": [{"id": "GHSA-gcqx-w48m-w2h4", "summary": "deepmerge"}],
                    }]},
                ]
            }))
            (ev / "dependabot.json").write_text(json.dumps([{
                "state": "open",
                "dependency": {"package": {"name": "deepmerge"}, "manifest_path": "api/package-lock.json"},
                "security_advisory": {
                    "ghsa_id": "GHSA-gcqx-w48m-w2h4",
                    "summary": "Withdrawn Advisory: deepmerge",
                    "withdrawn_at": "2026-11-16T18:55:38Z",
                    "severity": "low",
                },
            }]))
            c = cf.Compiler("bcgov/myapp", root, ev)
            c.ingest_osv()
            self.assertEqual(2, len(c.findings))
            c.ingest_github_alerts()
            self.assertEqual([], c.findings)
            self.assertEqual(2, len(c.fixed))
            self.assertEqual({"api/package-lock.json", "web/package-lock.json"}, {e["file"] for e in c.fixed})


class DedupeAndContextualizeTests(unittest.TestCase):
    def load(self):
        def _mod(name, path):
            spec = importlib.util.spec_from_file_location(name, ROOT / path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        return (
            _mod("cf_d", "scripts/compile-findings.py"),
            _mod("sem_d", "scripts/analyze-semantic-domains.py"),
            _mod("score_d", "scripts/score.py"),
            _mod("rr_d", "scripts/render-report.py"),
            _mod("dig_d", "scripts/write-digest.py"),
        )

    def test_semgrep_rule_dedupes_with_occurrence_count_and_preserves_evidence(self):
        cf, _, _, rr, dig = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "ev"
            ev.mkdir(parents=True)
            for svc in ("admin", "api", "db", "public"):
                d = root / svc
                d.mkdir(parents=True)
                (d / "openshift.deploy.yml").write_text("containers:\n  - name: app\n")
            (ev / "semgrep.json").write_text(json.dumps({
                "version": "1.0",
                "paths": {"scanned": [f"{s}/openshift.deploy.yml" for s in ("admin", "api", "db", "public")]},
                "results": [
                    {
                        "check_id": "yaml.kubernetes.security.allow-privilege-escalation.allow-privilege-escalation",
                        "path": f"{svc}/openshift.deploy.yml",
                        "start": {"line": 2},
                        "extra": {"severity": "WARNING", "message": "Pod allows privilege escalation", "lines": "  - name: app"},
                    }
                    for svc in ("admin", "api", "db", "public")
                ],
            }))
            data = cf.Compiler("bcgov/demo", root, ev).run()
            infra = [f for f in data["findings"] if f["domain"] == "INFRA"]
            self.assertEqual(1, len(infra))
            self.assertEqual(4, infra[0]["occurrence_count"])
            self.assertEqual(4, len(infra[0]["evidence"]))
            self.assertEqual(
                "yaml.kubernetes.security.allow-privilege-escalation.allow-privilege-escalation",
                infra[0]["rule_id"],
            )
            md = rr.render(data)
            self.assertIn("**Occurrences:** 4", md)
            digest = dig.deterministic_digest(data, "security-assessment.md")
            self.assertIn("(4 occurrences)", digest)

    def test_docker_compose_services_dedupe_and_cap_to_low(self):
        cf, _, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "ev"
            root.mkdir(); ev.mkdir()
            (root / "docker-compose.yml").write_text(
                "services:\n  db:\n    image: x\n  api:\n    image: y\n  web:\n    image: z\n"
            )
            (ev / "semgrep.json").write_text(json.dumps({
                "version": "1.0",
                "paths": {"scanned": ["docker-compose.yml"]},
                "results": [
                    {
                        "check_id": "yaml.docker-compose.security.no-new-privileges.no-new-privileges",
                        "path": "docker-compose.yml",
                        "start": {"line": ln},
                        "extra": {"severity": "WARNING", "message": f"Service '{svc}' allows setuid", "lines": "image: x"},
                    }
                    for svc, ln in (("db", 2), ("api", 4), ("web", 6))
                ],
            }))
            data = cf.Compiler("bcgov/demo", root, ev).run()
            self.assertEqual(1, len(data["findings"]))
            f = data["findings"][0]
            self.assertEqual(3, f["occurrence_count"])
            self.assertEqual("Low", f["severity"])
            self.assertEqual("Medium", f["raw_severity"])
            self.assertIn("docker-compose", f["severity_context"].lower())

    def test_dependency_dedupes_across_lockfiles_and_runtime_wins(self):
        cf, _, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "ev"
            (root / "backend").mkdir(parents=True)
            (root / "frontend").mkdir(parents=True)
            ev.mkdir()
            (root / "backend/package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/cross-spawn": {"version": "7.0.6", "dev": True}}
            }))
            (root / "frontend/package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/cross-spawn": {"version": "7.0.6"}}
            }))
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {
                        "source": {"path": "backend/package-lock.json"},
                        "packages": [{
                            "package": {"name": "cross-spawn", "version": "7.0.6"},
                            "vulnerabilities": [{
                                "id": "GHSA-ghv9-86vm-4v8m",
                                "aliases": ["CVE-2026-137199"],
                                "summary": "Command injection",
                                "database_specific": {"severity": "CRITICAL"},
                            }],
                        }],
                    },
                    {
                        "source": {"path": "frontend/package-lock.json"},
                        "packages": [{
                            "package": {"name": "cross-spawn", "version": "7.0.6"},
                            "vulnerabilities": [{
                                "id": "CVE-2026-137199",
                                "aliases": [],
                                "summary": "Command injection",
                                "database_specific": {"severity": "CRITICAL"},
                            }],
                        }],
                    },
                ]
            }))
            data = cf.Compiler("bcgov/demo", root, ev).run()
            deps = [f for f in data["findings"] if f["domain"] == "DEPS"]
            self.assertEqual(1, len(deps))
            self.assertEqual(2, deps[0]["occurrence_count"])
            self.assertEqual(
                {"backend/package-lock.json", "frontend/package-lock.json"},
                {e["file"] for e in deps[0]["evidence"]},
            )
            # Runtime install in frontend must win over dev-only install in backend.
            self.assertEqual("runtime", deps[0]["dependency_scope"])

    def test_semgrep_domain_word_boundaries_and_context_caps(self):
        cf, _, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "ev"
            (root / "scripts").mkdir(parents=True)
            (root / "docs").mkdir(parents=True)
            (root / ".github/workflows").mkdir(parents=True)
            ev.mkdir()
            (root / "scripts/export.js").write_text("path.join(a, b)\n")
            (root / "docs/index.html").write_text("<script src='x'></script>\n<form></form>\n")
            (root / "renovate.json").write_text("{}\n")
            (root / ".github/workflows/ci.yml").write_text("run: echo ${{ github.event.issue.title }}\n")
            (ev / "semgrep.json").write_text(json.dumps({
                "version": "1.0",
                "paths": {"scanned": ["scripts/export.js", "docs/index.html", "renovate.json", ".github/workflows/ci.yml"]},
                "results": [
                    {
                        "check_id": "javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal",
                        "path": "scripts/export.js", "start": {"line": 1},
                        "extra": {"severity": "WARNING", "message": "path.join traversal", "lines": "path.join(a, b)"},
                    },
                    {
                        "check_id": "html.security.audit.missing-integrity.missing-integrity",
                        "path": "docs/index.html", "start": {"line": 1},
                        "extra": {"severity": "WARNING", "message": "missing SRI", "lines": "<script src='x'></script>"},
                    },
                    {
                        "check_id": "python.django.security.django-no-csrf-token.django-no-csrf-token",
                        "path": "docs/index.html", "start": {"line": 2},
                        "extra": {"severity": "WARNING", "message": "missing csrf_token", "lines": "<form></form>"},
                    },
                    {
                        "check_id": "package_managers.renovate.renovate-missing-minimum-release-age",
                        "path": "renovate.json", "start": {"line": 1},
                        "extra": {"severity": "WARNING", "message": "missing minimumReleaseAge", "lines": "{}"},
                    },
                    {
                        "check_id": "yaml.github-actions.security.run-shell-injection.run-shell-injection",
                        "path": ".github/workflows/ci.yml", "start": {"line": 1},
                        "extra": {"severity": "ERROR", "message": "shell injection", "lines": "run: echo ..."},
                    },
                ],
            }))
            data = cf.Compiler("bcgov/demo", root, ev).run()
            by_rule = {f["rule_id"]: f for f in data["findings"]}
            pt = by_rule["javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal"]
            self.assertEqual("INJ", pt["domain"])
            self.assertEqual("Low", pt["severity"])
            self.assertEqual("Medium", pt["raw_severity"])
            self.assertEqual("CONFIG", by_rule["html.security.audit.missing-integrity.missing-integrity"]["domain"])
            self.assertEqual("Low", by_rule["html.security.audit.missing-integrity.missing-integrity"]["severity"])
            csrf = by_rule["python.django.security.django-no-csrf-token.django-no-csrf-token"]
            self.assertEqual("CONFIG", csrf["domain"])
            self.assertEqual("Low", csrf["severity"])
            ren = by_rule["package_managers.renovate.renovate-missing-minimum-release-age"]
            self.assertEqual("CICD", ren["domain"])
            self.assertEqual("Low", ren["severity"])
            # Non-audit High shell injection stays High.
            self.assertEqual("High", by_rule["yaml.github-actions.security.run-shell-injection.run-shell-injection"]["severity"])

    def test_secrets_are_not_collapsed_across_distinct_files(self):
        cf, _, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            ev = pathlib.Path(tmp) / "ev"
            root.mkdir(); ev.mkdir()
            (root / "a.env").write_text("TOKEN=abc\n")
            (root / "b.env").write_text("TOKEN=def\n")
            (ev / "gitleaks.json").write_text(json.dumps([
                {"RuleID": "generic-api-key", "File": "a.env", "StartLine": 1},
                {"RuleID": "generic-api-key", "File": "b.env", "StartLine": 1},
            ]))
            data = cf.Compiler("bcgov/demo", root, ev).run()
            self.assertEqual(2, len(data["findings"]))

    def test_authz_middleware_verification_and_unverified_downgrade(self):
        _, sem, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Express parent-router auth mount suppresses route warning.
            t1 = pathlib.Path(tmp) / "exp"
            (t1 / "src/routes").mkdir(parents=True)
            (t1 / "src/app.js").write_text(
                "const express = require('express');\n"
                "const app = express();\n"
                "const itemsRouter = require('./routes/items');\n"
                "app.use('/api', requireAuth, itemsRouter);\n"
            )
            (t1 / "src/routes/items.js").write_text(
                "const router = require('express').Router();\n"
                "router.post('/bulk', handler);\n"
            )
            self.assertEqual([], sem.analyze_authz_express(t1))

            # 2. Django DRF DEFAULT_PERMISSION_CLASSES suppresses implicit CBV, keeps explicit AllowAny as High.
            t2 = pathlib.Path(tmp) / "dj"
            (t2 / "proj").mkdir(parents=True)
            (t2 / "proj/settings.py").write_text(
                "MIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']\n"
                "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"
            )
            (t2 / "proj/views.py").write_text(
                "from rest_framework.views import APIView\n"
                "def fbv(request):\n"
                "    if request.method == 'POST':\n"
                "        pass\n"
                "class ImplicitDRF(APIView):\n"
                "    def post(self, request): pass\n"
                "class OpenDRF(APIView):\n"
                "    permission_classes = [AllowAny]\n"
                "    def post(self, request): pass\n"
            )
            dj = sem.analyze_authz_django(t2)
            by_title = {f["title"]: f for f in dj}
            self.assertFalse(any("ImplicitDRF" in k for k in by_title))
            fbv = next(v for k, v in by_title.items() if "fbv" in k)
            # Bare Django AuthenticationMiddleware does NOT enforce auth -> still Medium/unverified.
            self.assertEqual("Medium", fbv["severity"])
            self.assertEqual("unverified", fbv["authz_verification"])
            open_cbv = next(v for k, v in by_title.items() if "OpenDRF" in k)
            self.assertEqual("High", open_cbv["severity"])
            self.assertEqual("explicit_allow_any", open_cbv["authz_verification"])

            # 3. Django LoginRequiredMiddleware suppresses FBV warnings.
            (t2 / "proj/settings.py").write_text(
                "MIDDLEWARE = ['myapp.middleware.LoginRequiredMiddleware']\n"
            )
            dj2 = sem.analyze_authz_django(t2)
            self.assertFalse(any("fbv" in f["title"] for f in dj2))

            # 4. NestJS APP_GUARD suppresses unguarded controller warnings.
            t3 = pathlib.Path(tmp) / "nest"
            (t3 / "src").mkdir(parents=True)
            (t3 / "src/app.module.ts").write_text("export const p = { provide: APP_GUARD, useClass: AuthGuard };\n")
            (t3 / "src/items.controller.ts").write_text(
                "@Controller('items')\nexport class ItemsController {\n  @Post()\n  create() {}\n}\n"
            )
            self.assertEqual([], sem.analyze_authz_nestjs(t3))

    def test_cover_letter_and_report_counts_match_scored_counts(self):
        _, _, score, rr, dig = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            root.mkdir()
            (root / "backend").mkdir()
            (root / "backend/package-lock.json").write_text("{}\n")
            data = {
                "repository": "bcgov/nr-results-exam",
                "commit": "abc123",
                "findings": [
                    {
                        "id": "DEPS-001", "domain": "DEPS", "severity": "Critical",
                        "title": "cross-spawn dev crit", "dependency_scope": "development",
                        "evidence": [{"file": "backend/package-lock.json", "line": 1}],
                        "impact": "Only in dev tooling.", "recommendation": "Upgrade cross-spawn.",
                        "source": "osv-scanner",
                    },
                    {
                        "id": "DEPS-002", "domain": "DEPS", "severity": "High",
                        "title": "cross-spawn dev high", "dependency_scope": "development",
                        "evidence": [{"file": "backend/package-lock.json", "line": 1}],
                        "impact": "Only in dev tooling.", "recommendation": "Upgrade cross-spawn.",
                        "source": "osv-scanner",
                    },
                    {
                        "id": "INJ-001", "domain": "INJ", "severity": "Medium",
                        "title": "runtime medium issue", "occurrence_count": 3,
                        "evidence": [{"file": "backend/package-lock.json", "line": 1}],
                        "impact": "Runtime issue impact.", "recommendation": "Fix runtime issue.",
                        "source": "semgrep",
                    },
                ],
                "fixed": [],
                "chapters": [{"id": c, "status": "analyzed"} for c in gate.CHAPTERS],
                "coverage_gaps": [],
            }
            fp = pathlib.Path(tmp) / "findings.json"
            fp.write_text(json.dumps(data))
            sp = pathlib.Path(tmp) / "score.json"
            old_argv = sys.argv
            try:
                sys.argv = ["score.py", str(fp), "--repo-dir", str(root), "--out", str(sp)]
                try:
                    score.main()
                except SystemExit:
                    pass
            finally:
                sys.argv = old_argv
            scored = json.loads(sp.read_text())
            self.assertEqual({"Critical": 0, "High": 0, "Medium": 1, "Low": 0}, scored["counts"])
            cover = dig.deterministic_digest(data, "security-assessment.md")
            self.assertIn("Open findings: 1 (Critical 0, High 0, Medium 1, Low 0);", cover)
            self.assertIn("dev-only excluded from score: 2;", cover)
            self.assertIn("Development-only dependency findings (excluded from main score): 2 (Critical 1, High 1, Medium 0, Low 0)", cover)
            self.assertIn("(3 occurrences)", cover)
            md = rr.render(data)
            self.assertIn("1 scored open finding(s) (Critical 0, High 0, Medium 1, Low 0);", md)
            self.assertIn("| Severity (dev-only, excluded from score) | Count |", md)

    def test_generate_reports_includes_quickstart_openshift(self):
        wf = (ROOT / ".github/workflows/generate-reports.yml").read_text()
        self.assertIn('"bcgov/quickstart-openshift"', wf)

    def test_review_regressions_authz_dedupe_versions_and_dashboard(self):
        cf, sem, _, rr, dig = self.load()
        spec_ds = importlib.util.spec_from_file_location("ds_r", ROOT / "scripts/render-dashboard-summary.py")
        ds = importlib.util.module_from_spec(spec_ds)
        spec_ds.loader.exec_module(ds)

        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)

            # 1 & 2: DRF permissions.IsAuthenticated (ast.Attribute) must NOT be flagged,
            # and unverified CBV + explicit AllowAny CBV must NOT merge into one High finding.
            dj = t / "dj"
            (dj / "app").mkdir(parents=True)
            (dj / "manage.py").write_text("# manage\n")
            (dj / "app/urls.py").write_text(
                "# login_required(CommentedView)\n"
                "urlpatterns = [path('x/', login_required(views.WrappedView.as_view()))]\n"
            )
            (dj / "app/views.py").write_text(
                "from rest_framework import permissions\n"
                "from rest_framework.views import APIView\n"
                "class AttrProtected(APIView):\n"
                "    permission_classes = [permissions.IsAuthenticated]\n"
                "    def post(self, request): pass\n"
                "class WrappedView(APIView):\n"
                "    def post(self, request): pass\n"
                "class UnverifiedCBV(APIView):\n"
                "    def post(self, request): pass\n"
                "class OpenCBV(APIView):\n"
                "    permission_classes = [permissions.AllowAny]\n"
                "    def post(self, request): pass\n"
            )
            dj_findings = sem.analyze_authz_django(dj)
            titles = [f["title"] for f in dj_findings]
            self.assertFalse(any("AttrProtected" in x for x in titles), titles)
            self.assertFalse(any("WrappedView" in x for x in titles), titles)
            ev = t / "dj_ev"; ev.mkdir()
            c_dj = cf.Compiler("bcgov/dj", dj, ev)
            c_dj.ingest_semantic_domains()
            c_dj.dedupe_by_root_cause()
            authz = [f for f in c_dj.findings if f["domain"] == "AUTHZ"]
            self.assertEqual(2, len(authz), authz)
            by_ver = {f["authz_verification"]: f for f in authz}
            self.assertEqual("Medium", by_ver["unverified"]["severity"])
            self.assertEqual("High", by_ver["explicit_allow_any"]["severity"])

            # 3: NestJS commented or ThrottlerGuard must NOT suppress controller warnings.
            nest = t / "nest"
            (nest / "src").mkdir(parents=True)
            (nest / "src/app.module.ts").write_text(
                "// { provide: APP_GUARD, useClass: JwtAuthGuard }\n"
                "export const p = { provide: APP_GUARD, useClass: ThrottlerGuard };\n"
            )
            (nest / "src/items.controller.ts").write_text(
                "@Controller('items')\nexport class ItemsController {\n  @Post()\n  create() {}\n}\n"
            )
            self.assertEqual(1, len(sem.analyze_authz_nestjs(nest)))

            # 4: Express parameterized middleware (keycloak.protect()) guards target router,
            # and router.use(requireAuth) must NOT leak to app.use('/public', openRouter).
            exp = t / "exp"
            (exp / "routes").mkdir(parents=True)
            (exp / "app.js").write_text(
                "const itemsRouter = require('./routes/items.router');\n"
                "const openRouter = require('./routes/open.router');\n"
                "const inner = express.Router();\n"
                "inner.use(requireAuth);\n"
                "app.use('/api', keycloak.protect(), itemsRouter);\n"
                "app.use('/public', openRouter);\n"
            )
            (exp / "routes/items.router.js").write_text("router.post('/x', handler);\n")
            (exp / "routes/open.router.js").write_text("router.post('/y', handler);\n")
            exp_findings = sem.analyze_authz_express(exp)
            self.assertEqual(1, len(exp_findings), exp_findings)
            self.assertIn("/y", exp_findings[0]["title"])

            # 6: Multiple vulnerable versions of one package on the same lockfile line.
            repo = t / "deps"
            dep_ev = t / "deps_ev"
            repo.mkdir(); dep_ev.mkdir()
            (repo / "package-lock.json").write_text('{\n  "node_modules/minimatch": {}\n}\n')
            (dep_ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{"source": {"path": "package-lock.json"}, "packages": [
                    {"package": {"name": "minimatch", "version": "9.0.9"}, "vulnerabilities": [
                        {"id": "GHSA-g3hv-75wg-m249", "summary": "ReDoS", "database_specific": {"severity": "MEDIUM"}}
                    ]},
                    {"package": {"name": "minimatch", "version": "10.2.6"}, "vulnerabilities": [
                        {"id": "GHSA-g3hv-75wg-m249", "summary": "ReDoS", "database_specific": {"severity": "MEDIUM"}}
                    ]},
                ]}]
            }))
            dep_data = cf.Compiler("bcgov/deps", repo, dep_ev).run()
            self.assertEqual(1, len(dep_data["findings"]))
            self.assertEqual(2, dep_data["findings"][0]["occurrence_count"])
            self.assertEqual(["9.0.9", "10.2.6"], dep_data["findings"][0]["versions"])

            # 7: Dashboard summary excludes dev-only from Total Findings and Top Open Findings.
            rep_root = t / "reports" / "demo"
            rep_root.mkdir(parents=True)
            (rep_root / "score.json").write_text(json.dumps({
                "score": 3, "counts": {"Critical": 0, "High": 0, "Medium": 1, "Low": 0},
                "accepted_for_score": 1, "dev_dependency_ids": ["DEPS-001"],
            }))
            (rep_root / "findings.json").write_text(json.dumps({
                "repository": "bcgov/demo", "commit": "abc", "fixed": [],
                "findings": [
                    {"id": "DEPS-001", "severity": "Critical", "dependency_scope": "development", "title": "dev crit"},
                    {"id": "INJ-001", "severity": "Medium", "title": "real med", "occurrence_count": 2},
                ],
            }))
            dash = ds.render_dashboard(t / "reports")
            self.assertIn("| 0 | 0 | 1 | 0 | 1 | 0 |", dash)
            self.assertIn("(1 findings, 1 dev-only, 0 fixed)", dash)
            self.assertIn("**Top Open Findings (1 of 1):**", dash)
            self.assertNotIn("- **DEPS-001** [Critical]", dash)

            # 8: Prod compose files and real .audit. SQLi are NOT capped; composer path is not containers-iac.
            sev_prod, _ = cf.contextualize_semgrep_severity("trivy-mis", "docker-compose.prod.yml", "High", source="trivy")
            self.assertEqual("High", sev_prod)
            sev_audit, _ = cf.contextualize_semgrep_severity("python.lang.security.audit.sqli.formatted-sql", "app.py", "High", source="semgrep")
            self.assertEqual("High", sev_audit)
            sev_http_client, _ = cf.contextualize_semgrep_severity("generic.insecure-http-request", "app.py", "High", source="semgrep")
            self.assertEqual("High", sev_http_client)
            sev_codeql, _ = cf.contextualize_semgrep_severity("js/missing-integrity", "a.html", "High", source="codeql")
            self.assertEqual("High", sev_codeql)
            self.assertNotEqual("containers-iac", c_dj._semgrep_domain("php.lang.security.eval", {}, "vendor/composer/autoload.php"))

    def test_copilot_review_round_two_regressions(self):
        cf, sem, _, _, _ = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)

            # 1. NestJS monorepo apps/a guard must NOT suppress apps/b controller.
            nest = t / "nest_mono"
            (nest / "apps/a/src").mkdir(parents=True)
            (nest / "apps/b/src").mkdir(parents=True)
            (nest / "nest-cli.json").write_text("{}\n")
            (nest / "package.json").write_text("{}\n")
            (nest / "apps/a/src/app.module.ts").write_text(
                "export const p = { provide: APP_GUARD, useClass: JwtAuthGuard };\n"
            )
            (nest / "apps/b/src/items.controller.ts").write_text(
                "@Controller('items')\nexport class ItemsController {\n  @Post()\n  create() {}\n}\n"
            )
            self.assertEqual(1, len(sem.analyze_authz_nestjs(nest)))

            # 2. Express middleware AFTER router must NOT suppress router findings.
            exp = t / "exp_order"
            (exp / "routes").mkdir(parents=True)
            (exp / "app.js").write_text(
                "const itemsRouter = require('./routes/items.router');\n"
                "app.use('/api', itemsRouter, requireAuth);\n"
            )
            (exp / "routes/items.router.js").write_text("router.post('/x', handler);\n")
            self.assertEqual(1, len(sem.analyze_authz_express(exp)))

            # 3, 4, 5. Django MIDDLEWARE=[], REST_FRAMEWORK={}, and dual-mounted view.
            dj = t / "dj_r2"
            (dj / "app").mkdir(parents=True)
            (dj / "manage.py").write_text("# manage\n")
            (dj / "app/settings.py").write_text(
                "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n"
                "MIDDLEWARE = []\n"
                "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"
                "REST_FRAMEWORK = {}\n"
            )
            (dj / "app/urls.py").write_text(
                "from app import views\n"
                "urlpatterns = [\n"
                "    path('secure/', login_required(views.DualView.as_view())),\n"
                "    path('open/', views.DualView.as_view()),\n"
                "]\n"
            )
            (dj / "app/views.py").write_text(
                "from rest_framework.views import APIView\n"
                "def fbv(request):\n"
                "    if request.method == 'POST': pass\n"
                "class ImplicitDRF(APIView):\n"
                "    def post(self, request): pass\n"
                "class DualView(APIView):\n"
                "    def post(self, request): pass\n"
            )
            titles = [f["title"] for f in sem.analyze_authz_django(dj)]
            self.assertTrue(any("fbv" in x for x in titles), titles)
            self.assertTrue(any("ImplicitDRF" in x for x in titles), titles)
            self.assertTrue(any("DualView" in x for x in titles), titles)

            # 6. Production directory components exempt compose files from Low cap.
            for prod_path in ("production/docker-compose.yml", "deploy/prod/compose.yml"):
                sev, _ = cf.contextualize_semgrep_severity("trivy-mis", prod_path, "High", source="trivy")
                self.assertEqual("High", sev, prod_path)

            # 7. Alias records for the same package/version/lockfile line count as 1 install.
            repo = t / "alias"
            ev = t / "alias_ev"
            repo.mkdir(); ev.mkdir()
            (repo / "package-lock.json").write_text('{\n  "node_modules/minimatch": {}\n}\n')
            (ev / "osv-scanner.json").write_text(json.dumps({
                "results": [{"source": {"path": "package-lock.json"}, "packages": [
                    {"package": {"name": "minimatch", "version": "10.2.6"}, "vulnerabilities": [
                        {"id": "CVE-2026-1111", "aliases": [], "summary": "ReDoS", "database_specific": {"severity": "MEDIUM"}},
                        {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1111"], "summary": "ReDoS", "database_specific": {"severity": "MEDIUM"}},
                    ]},
                ]}]
            }))
            alias_data = cf.Compiler("bcgov/alias", repo, ev).run()
            self.assertEqual(1, len(alias_data["findings"]))
            self.assertEqual(1, alias_data["findings"][0]["occurrence_count"])

            # 8. Unimported supported lockfile must NOT downgrade an unsupported lockfile for the same advisory.
            rm = t / "reach_merge"
            rm_ev = t / "reach_ev"
            (rm / "web").mkdir(parents=True)
            (rm / "svc").mkdir(parents=True)
            rm_ev.mkdir()
            (rm / "web/package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/foo": {"version": "1.0.0"}}
            }))
            (rm / "svc/go.sum").write_text("foo v1.0.0 h1:abc\n")
            (rm_ev / "osv-scanner.json").write_text(json.dumps({
                "results": [
                    {"source": {"path": "web/package-lock.json"}, "packages": [
                        {"package": {"name": "foo", "version": "1.0.0"}, "vulnerabilities": [
                            {"id": "GHSA-merge-reach", "summary": "vuln", "database_specific": {"severity": "HIGH"}}
                        ]}
                    ]},
                    {"source": {"path": "svc/go.sum"}, "packages": [
                        {"package": {"name": "foo", "version": "1.0.0"}, "vulnerabilities": [
                            {"id": "GHSA-merge-reach", "summary": "vuln", "database_specific": {"severity": "HIGH"}}
                        ]}
                    ]},
                ]
            }))
            rm_data = cf.Compiler("bcgov/rm", rm, rm_ev).run()
            self.assertEqual(1, len(rm_data["findings"]))
            self.assertEqual("High", rm_data["findings"][0]["severity"])
            self.assertEqual(2, rm_data["findings"][0]["occurrence_count"])
            self.assertEqual([], rm_data["vex_summary"]["unreachable_packages"])

            # 9. Django urls.py relative imports, mixed import styles, and csrf_exempt wrappers.
            dj_u = t / "dj_urls"
            (dj_u / "app1").mkdir(parents=True)
            (dj_u / "app2").mkdir(parents=True)
            (dj_u / "manage.py").write_text("# manage\n")
            (dj_u / "app1/urls.py").write_text(
                "from . import views\n"
                "from app1.views import DualView\n"
                "urlpatterns = [\n"
                "    path('a/', login_required(views.ItemView.as_view())),\n"
                "    path('b/', login_required(views.DualView.as_view())),\n"
                "    path('c/', DualView.as_view()),\n"
                "    path('d/', login_required(views.CsrfView.as_view())),\n"
                "    path('e/', csrf_exempt(views.CsrfView.as_view())),\n"
                "]\n"
            )
            (dj_u / "app1/views.py").write_text(
                "from rest_framework.views import APIView\n"
                "class ItemView(APIView):\n    def post(self, request): pass\n"
                "class DualView(APIView):\n    def post(self, request): pass\n"
                "class CsrfView(APIView):\n    def post(self, request): pass\n"
            )
            (dj_u / "app2/views.py").write_text(
                "from rest_framework.views import APIView\n"
                "class ItemView(APIView):\n    def post(self, request): pass\n"
            )
            dj_u_findings = [(f["evidence"][0]["file"], f["title"]) for f in sem.analyze_authz_django(dj_u)]
            self.assertFalse(any(p == "app1/views.py" and "ItemView" in ttl for p, ttl in dj_u_findings), dj_u_findings)
            self.assertTrue(any(p == "app2/views.py" and "ItemView" in ttl for p, ttl in dj_u_findings), dj_u_findings)
            self.assertTrue(any("DualView" in ttl for _, ttl in dj_u_findings), dj_u_findings)
            self.assertTrue(any("CsrfView" in ttl for _, ttl in dj_u_findings), dj_u_findings)


if __name__ == "__main__":
    unittest.main()
