"""Unit tests for scripts/measure-supply-chain.py (bcgov/actions#428)."""
from __future__ import annotations

import datetime as dt
import importlib.util
import pathlib
import sys
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "measure-supply-chain.py"
SPEC = importlib.util.spec_from_file_location("measure_supply_chain", SCRIPT_PATH)
assert SPEC and SPEC.loader
msc = importlib.util.module_from_spec(SPEC)
sys.modules["measure_supply_chain"] = msc
SPEC.loader.exec_module(msc)

NOW = dt.datetime(2026, 12, 28, 18, 0, 0, tzinfo=dt.timezone.utc)
RECENT = "2026-12-20T12:00:00Z"
OLD = "2026-10-01T12:00:00Z"


def _make_fetcher(routes: dict[str, object]):
    def fetch(path: str):
        if path not in routes:
            raise RuntimeError(f"unexpected path: {path}")
        val = routes[path]
        if isinstance(val, Exception):
            raise val
        return val

    return fetch


def _builder_steps(
    pkg: str = "backend",
    *,
    sbom_gen: str = "success",
    sbom_upload: str | None = "success",
    attest_check: str = "success",
    attest: str | None = "success",
    check_step: str | None = "success",
) -> list[dict]:
    steps = [
        {"name": f"Build and push {pkg} Docker image", "conclusion": "success"},
        {"name": "Generate SBOM", "conclusion": sbom_gen},
    ]
    if sbom_upload is not None:
        steps.append({"name": "Upload SBOMs", "conclusion": sbom_upload})
    steps.append({"name": "Check attestation permissions", "conclusion": attest_check})
    if attest is not None:
        steps.append({"name": "Attest", "conclusion": attest})
    if check_step is not None:
        steps.append({"name": "Check SBOM and attestation", "conclusion": check_step})
    return steps


class MeasureSupplyChainTests(unittest.TestCase):
    def test_healthy_pushed_job(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 101, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/101/jobs?per_page=100": {
                    "jobs": [{"id": 201, "name": "build-backend", "steps": _builder_steps("backend")}]
                },
                "/repos/bcgov/nr-fom/actions/runs/101/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-backend-test", "expired": False}]
                },
                "/repos/bcgov/nr-fom/check-runs/201/annotations?per_page=100": [],
            }
        )
        res = msc.measure_repo("bcgov/nr-fom", fetcher, days=30, now=NOW)
        self.assertEqual(res["pushed_jobs"], 1)
        self.assertEqual(res["sbom_ok"], 1)
        self.assertEqual(res["attestation_ok"], 1)
        self.assertEqual(res["both_ok"], 1)
        self.assertEqual(res["sbom_pct"], 100.0)
        self.assertEqual(res["attestation_pct"], 100.0)
        self.assertEqual(res["pre_429_jobs"], 0)

    def test_missing_sbom_and_skipped_attestation(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/pubcode/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 102, "created_at": RECENT}]
                },
                "/repos/bcgov/pubcode/actions/runs/102/jobs?per_page=100": {
                    "jobs": [
                        {
                            "id": 202,
                            "name": "build-api",
                            "steps": _builder_steps(
                                "api",
                                sbom_upload="skipped",
                                attest="skipped",
                                check_step=None,
                            ),
                        }
                    ]
                },
                "/repos/bcgov/pubcode/actions/runs/102/artifacts?per_page=100": {"artifacts": []},
            }
        )
        res = msc.measure_repo("bcgov/pubcode", fetcher, days=30, now=NOW)
        self.assertEqual(res["pushed_jobs"], 1)
        self.assertEqual(res["sbom_missing"], 1)
        self.assertEqual(res["attestation_skipped"], 1)
        self.assertEqual(res["sbom_pct"], 0.0)
        self.assertEqual(res["attestation_pct"], 0.0)
        self.assertEqual(res["pre_429_jobs"], 1)

    def test_expired_sbom_artifact_tracked_separately(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-old-growth/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 103, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-old-growth/actions/runs/103/jobs?per_page=100": {
                    "jobs": [{"id": 203, "name": "build-app", "steps": _builder_steps("app")}]
                },
                "/repos/bcgov/nr-old-growth/actions/runs/103/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-app-v1", "expired": True}]
                },
                "/repos/bcgov/nr-old-growth/check-runs/203/annotations?per_page=100": [],
            }
        )
        res = msc.measure_repo("bcgov/nr-old-growth", fetcher, days=30, now=NOW)
        self.assertEqual(res["sbom_expired"], 1)
        self.assertEqual(res["sbom_missing"], 0)
        self.assertEqual(res["sbom_ok"], 0)
        self.assertEqual(res["attestation_ok"], 1)

    def test_annotation_markers_override_continue_on_error_success(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 104, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/104/jobs?per_page=100": {
                    "jobs": [{"id": 204, "name": "build-backend", "steps": _builder_steps("backend")}]
                },
                "/repos/bcgov/nr-fom/actions/runs/104/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-backend-pr1", "expired": False}]
                },
                "/repos/bcgov/nr-fom/check-runs/204/annotations?per_page=100": [
                    {"message": "[builder:sbom-upload-failed] upload failed"},
                    {"message": "[builder:attestation-failed] token denied"},
                ],
            }
        )
        res = msc.measure_repo("bcgov/nr-fom", fetcher, days=30, now=NOW)
        self.assertEqual(res["sbom_ok"], 0)
        self.assertEqual(res["sbom_missing"], 1)
        self.assertEqual(res["attestation_ok"], 0)
        self.assertEqual(res["attestation_failed"], 1)

    def test_multi_job_run_matches_per_package_and_computes_ratio(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 105, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/105/jobs?per_page=100": {
                    "jobs": [
                        {"id": 205, "name": "build-backend", "steps": _builder_steps("apps/backend")},
                        {
                            "id": 206,
                            "name": "build-frontend",
                            "steps": _builder_steps("apps/frontend", sbom_upload="skipped", attest="success"),
                        },
                        {
                            "id": 207,
                            "name": "fork-pr-no-push",
                            "steps": _builder_steps(
                                "docs",
                                sbom_gen="skipped",
                                sbom_upload="skipped",
                                attest_check="skipped",
                                attest="skipped",
                                check_step="skipped",
                            ),
                        },
                    ]
                },
                "/repos/bcgov/nr-fom/actions/runs/105/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-apps-backend-main", "expired": False}]
                },
                "/repos/bcgov/nr-fom/check-runs/205/annotations?per_page=100": [],
                "/repos/bcgov/nr-fom/check-runs/206/annotations?per_page=100": [],
            }
        )
        res = msc.measure_repo("bcgov/nr-fom", fetcher, days=30, now=NOW)
        self.assertEqual(res["pushed_jobs"], 2)
        self.assertEqual(res["sbom_ok"], 1)
        self.assertEqual(res["sbom_missing"], 1)
        self.assertEqual(res["sbom_pct"], 50.0)
        self.assertEqual(res["attestation_ok"], 2)
        self.assertEqual(res["attestation_pct"], 100.0)

    def test_zero_pushed_jobs_and_date_window(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 100, "created_at": OLD}]
                },
            }
        )
        res = msc.measure_repo("bcgov/nr-fom", fetcher, days=30, now=NOW)
        self.assertEqual(res["runs_scanned"], 0)
        self.assertEqual(res["pushed_jobs"], 0)
        self.assertIsNone(res["sbom_pct"])
        self.assertIsNone(res["attestation_pct"])

    def test_api_error_recorded_not_masked(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": RuntimeError("HTTP 403 forbidden"),
            }
        )
        report = msc.measure_all(["bcgov/nr-fom"], fetcher, days=30, now=NOW)
        r = report["repositories"][0]
        self.assertEqual(len(r["errors"]), 1)
        self.assertIn("403", r["errors"][0])
        md = msc.render_markdown(report)
        self.assertIn("1 API error(s)", md)
        self.assertIn("n/a (0)", md)

    def test_artifacts_error_counts_unknown_not_missing(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 106, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/106/jobs?per_page=100": {
                    "jobs": [{"id": 208, "name": "build-backend", "steps": _builder_steps("Backend")}]
                },
                "/repos/bcgov/nr-fom/actions/runs/106/artifacts?per_page=100": RuntimeError("HTTP 502"),
                "/repos/bcgov/nr-fom/check-runs/208/annotations?per_page=100": RuntimeError("HTTP 403"),
            }
        )
        report = msc.measure_all(["bcgov/nr-fom"], fetcher, days=30, now=NOW)
        r = report["repositories"][0]
        self.assertEqual(r["sbom_unknown"], 1)
        self.assertEqual(r["sbom_missing"], 0)
        self.assertEqual(r["annotation_errors"], 1)
        md = msc.render_markdown(report)
        self.assertIn("1 SBOM status unknown", md)
        self.assertIn("1 annotation read error(s)", md)

    def test_uppercase_package_sanitization_and_truncation_note(self):
        self.assertEqual(msc.sanitize_package_name("Apps/Backend:Main"), "apps-backend-main")
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=1": {
                    "total_count": 5,
                    "workflow_runs": [{"id": 107, "created_at": RECENT}],
                },
                "/repos/bcgov/nr-fom/actions/runs/107/jobs?per_page=100": {
                    "jobs": [{"id": 209, "name": "build-backend", "steps": _builder_steps("Backend", check_step=None)}]
                },
                "/repos/bcgov/nr-fom/actions/runs/107/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-backend-main", "expired": False}]
                },
            }
        )
        report = msc.measure_all(["bcgov/nr-fom"], fetcher, days=30, max_runs=1, now=NOW)
        r = report["repositories"][0]
        self.assertTrue(r["runs_truncated"])
        self.assertEqual(r["sbom_ok"], 1)
        md = msc.render_markdown(report)
        self.assertIn("truncated at max-runs cap", md)
        self.assertIn("pre-#429", md)

    def test_composite_action_job_parsed_from_logs(self):
        """Matches real GitHub API shape (e.g. bcgov/nr-fom run 52282446273)."""
        sample_log = "\n".join(
            [
                "2026-12-28T11:11:06.087Z ##[start-action display=Generate SBOM;id=__bcgov_actions.sbom]",
                "2026-12-28T11:11:11.489Z \u2713 SBOMs generated successfully (CycloneDX and SPDX)",
                "2026-12-28T11:11:11.490Z ##[end-action id=__bcgov_actions.sbom;outcome=success;conclusion=success;duration_ms=5400]",
                "2026-12-28T11:11:11.491Z ##[start-action display=Upload SBOMs;id=__bcgov_actions.__actions_upload-artifact]",
                "2026-12-28T11:11:11.496Z   name: sboms-public-1296",
                "2026-12-28T11:11:12.727Z ##[end-action id=__bcgov_actions.__actions_upload-artifact;outcome=success;conclusion=success;duration_ms=1235]",
                "2026-12-28T11:11:12.728Z ##[start-action display=Check attestation permissions;id=__bcgov_actions.attest_check]",
                "2026-12-28T11:11:12.746Z ##[end-action id=__bcgov_actions.attest_check;outcome=success;conclusion=success;duration_ms=19]",
                "2026-12-28T11:11:12.747Z ##[start-action display=Attest;id=__bcgov_actions.attest]",
                "2026-12-28T11:11:14.666Z ##[end-action id=__bcgov_actions.attest;outcome=failure;conclusion=success;duration_ms=1918]",
            ]
        )
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 52282446273, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/52282446273/jobs?per_page=100": {
                    "jobs": [
                        {
                            "id": 161685802137,
                            "name": "Build (public)",
                            "steps": [
                                {"name": "Set up job", "conclusion": "success"},
                                {
                                    "name": "Run bcgov/actions/builder@4e1b94f9b87caa951ea18ff325024fd144b97c12",
                                    "conclusion": "success",
                                },
                            ],
                        }
                    ]
                },
                "/repos/bcgov/nr-fom/actions/runs/52282446273/artifacts?per_page=100": {
                    "artifacts": [
                        {"name": "sboms-admin-1296", "expired": False},
                        {"name": "sboms-public-1296", "expired": False},
                    ]
                },
            }
        )
        log_fetcher = _make_fetcher({"/repos/bcgov/nr-fom/actions/jobs/161685802137/logs": sample_log})
        res = msc.measure_repo("bcgov/nr-fom", fetcher, log_fetcher=log_fetcher, days=30, now=NOW)
        self.assertEqual(res["pushed_jobs"], 1)
        self.assertEqual(res["sbom_ok"], 1)
        # True outcome=failure is detected even though conclusion=success under continue-on-error!
        self.assertEqual(res["attestation_ok"], 0)
        self.assertEqual(res["attestation_failed"], 1)
        self.assertTrue(res["details"][0]["from_log"])
        self.assertEqual(res["details"][0]["sbom_artifact_name"], "sboms-public-1296")

    def test_single_job_fallback_does_not_accept_wrong_package_artifact(self):
        fetcher = _make_fetcher(
            {
                "/repos/bcgov/nr-fom/actions/runs?status=completed&per_page=100": {
                    "workflow_runs": [{"id": 108, "created_at": RECENT}]
                },
                "/repos/bcgov/nr-fom/actions/runs/108/jobs?per_page=100": {
                    "jobs": [{"id": 210, "name": "build-backend", "steps": _builder_steps("backend")}]
                },
                "/repos/bcgov/nr-fom/actions/runs/108/artifacts?per_page=100": {
                    "artifacts": [{"name": "sboms-frontend-main", "expired": False}]
                },
                "/repos/bcgov/nr-fom/check-runs/210/annotations?per_page=100": [],
            }
        )
        res = msc.measure_repo("bcgov/nr-fom", fetcher, days=30, now=NOW)
        self.assertEqual(res["sbom_ok"], 0)
        self.assertEqual(res["sbom_missing"], 1)


if __name__ == "__main__":
    unittest.main()
