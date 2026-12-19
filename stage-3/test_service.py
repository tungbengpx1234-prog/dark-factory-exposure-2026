import copy
import hashlib
import json
import os
import tempfile
import unittest

from service import create_app


class ExposureStage3Tests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.state_path = os.path.join(self.tempdir.name, "state.json")
        app = create_app(self.state_path)
        app.testing = True
        self.client = app.test_client()

    def tearDown(self):
        self.tempdir.cleanup()

    def auth(self, token):
        return {"Authorization": f"Bearer {token}"}

    def auth_idem(self, token, key):
        return {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": key,
        }

    def reset_payload(self):
        return {
            "teams": [{"team_id": "t1", "token": "team-t1"}],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 4],
                }
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }

    def reset(self):
        res = self.client.post("/_test/reset", json=self.reset_payload())
        self.assertEqual(res.status_code, 204)

    def post(self, path, headers, body):
        return self.client.post(path, headers=headers, data=json.dumps(body), content_type="application/json")

    def test_release_requires_and_via_and_as_of(self):
        self.reset()

        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r1"),
                {"package": "libz", "version": "1.0.0", "day": 0},
            ).status_code,
            201,
        )

        api_release = self.post(
            "/releases",
            self.auth_idem("feed-token", "r2"),
            {
                "package": "api",
                "version": "1.0.0",
                "day": 1,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                    }
                ],
            },
        )
        self.assertEqual(api_release.status_code, 201)
        self.assertEqual(
            api_release.get_json()["release"]["requires"],
            [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        )

        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r3"),
                {
                    "package": "worker",
                    "version": "1.0.0",
                    "day": 2,
                    "requires": [
                        {
                            "package": "libz",
                            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                        }
                    ],
                },
            ).status_code,
            201,
        )

        self.assertEqual(
            self.post(
                "/advisories",
                self.auth_idem("feed-token", "a1"),
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 3,
                },
            ).status_code,
            201,
        )

        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s1"),
                {
                    "day": 4,
                    "packages": [
                        {"package": "api", "version": "1.0.0"},
                        {"package": "worker", "version": "1.0.0"},
                        {"package": "libz", "version": "1.0.0"},
                    ],
                },
            ).status_code,
            200,
        )

        now = self.client.get("/exposures", headers=self.auth("ops-token"))
        self.assertEqual(now.status_code, 200)
        self.assertEqual(now.get_json()["exposures"][0]["via"], ["api", "worker"])

        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s2"),
                {
                    "day": 5,
                    "packages": [{"package": "libz", "version": "1.0.0"}],
                },
            ).status_code,
            200,
        )

        current = self.client.get("/exposures", headers=self.auth("ops-token"))
        self.assertEqual(current.status_code, 200)
        self.assertEqual(current.get_json()["exposures"][0]["via"], ["libz"])

        historical = self.client.get("/exposures?as_of=4", headers=self.auth("ops-token"))
        self.assertEqual(historical.status_code, 200)
        self.assertEqual(historical.get_json()["exposures"][0]["via"], ["api", "worker"])

    def test_requires_validation_rejects_self_and_duplicate(self):
        self.reset()

        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r1"),
                {
                    "package": "pkg1",
                    "version": "1.0.0",
                    "day": 1,
                    "requires": [
                        {
                            "package": "pkg1",
                            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                        }
                    ],
                },
            ).status_code,
            422,
        )

        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r2"),
                {
                    "package": "pkg1",
                    "version": "1.0.0",
                    "day": 1,
                    "requires": [
                        {
                            "package": "libz",
                            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                        },
                        {
                            "package": "libz",
                            "range": {"introduced": "2.0.0", "fixed": "3.0.0"},
                        },
                    ],
                },
            ).status_code,
            422,
        )

    def test_plan_rule3_and_fallback_set(self):
        payload = {
            "teams": [{"team_id": "t1", "token": "team-t1"}],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 5,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                }
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }
        self.assertEqual(self.client.post("/_test/reset", json=payload).status_code, 204)

        releases = [
            ("libz", "1.0.0", 0, []),
            (
                "api",
                "1.0.0",
                1,
                [{"package": "libz", "range": {"introduced": "0.0.0", "fixed": "1.1.0"}}],
            ),
            (
                "worker",
                "1.0.0",
                2,
                [{"package": "libz", "range": {"introduced": "0.0.0", "fixed": "1.1.0"}}],
            ),
            ("libz", "1.1.0", 3, []),
            (
                "api",
                "2.0.0",
                4,
                [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}],
            ),
            (
                "worker",
                "2.0.0",
                5,
                [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}],
            ),
            ("libz", "2.0.0", 6, []),
        ]
        for index, (package, version, day, requires) in enumerate(releases, start=1):
            body = {"package": package, "version": version, "day": day}
            if requires:
                body["requires"] = requires
            res = self.post("/releases", self.auth_idem("feed-token", f"r{index}"), body)
            self.assertEqual(res.status_code, 201)

        self.assertEqual(
            self.post(
                "/advisories",
                self.auth_idem("feed-token", "a1"),
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "0.0.0", "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 100,
                    "day": 7,
                },
            ).status_code,
            201,
        )

        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s1"),
                {
                    "day": 8,
                    "packages": [
                        {"package": "api", "version": "1.0.0"},
                        {"package": "worker", "version": "1.0.0"},
                        {"package": "libz", "version": "1.0.0"},
                    ],
                },
            ).status_code,
            200,
        )

        plan_too_small = self.post(
            "/plans",
            self.auth_idem("ops-token", "p1"),
            {"day": 9, "slots": 2},
        )
        self.assertEqual(plan_too_small.status_code, 201)
        self.assertEqual(plan_too_small.get_json()["plan"]["upgrades"], [])

        plan = self.post(
            "/plans",
            self.auth_idem("ops-token", "p2"),
            {"day": 10, "slots": 3},
        )
        self.assertEqual(plan.status_code, 201)
        upgrades = {
            (item["ecosystem"], item["package"], item["version"])
            for item in plan.get_json()["plan"]["upgrades"]
        }
        self.assertEqual(
            upgrades,
            {
                ("plain", "api", "2.0.0"),
                ("plain", "worker", "2.0.0"),
                ("plain", "libz", "1.1.0"),
            },
        )

    def test_as_of_deployment_and_summary(self):
        self.reset()

        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r1"),
                {"package": "libz", "version": "1.0.0", "day": 0},
            ).status_code,
            201,
        )
        self.assertEqual(
            self.post(
                "/advisories",
                self.auth_idem("feed-token", "a1"),
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 1,
                },
            ).status_code,
            201,
        )
        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s1"),
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.post(
                "/deployments/d1/changes",
                self.auth_idem("ops-token", "c1"),
                {"day": 3, "criticality": 5},
            ).status_code,
            200,
        )

        dep_old = self.client.get("/deployments/d1?as_of=2", headers=self.auth("ops-token"))
        self.assertEqual(dep_old.status_code, 200)
        self.assertEqual(dep_old.get_json()["deployment"]["criticality"], 3)

        dep_new = self.client.get("/deployments/d1?as_of=3", headers=self.auth("ops-token"))
        self.assertEqual(dep_new.status_code, 200)
        self.assertEqual(dep_new.get_json()["deployment"]["criticality"], 5)

        summary_old = self.client.get("/summary?as_of=2", headers=self.auth("ops-token"))
        self.assertEqual(summary_old.status_code, 200)
        self.assertEqual(summary_old.get_json()["risk"], 150)

        summary_new = self.client.get("/summary?as_of=3", headers=self.auth("ops-token"))
        self.assertEqual(summary_new.status_code, 200)
        self.assertEqual(summary_new.get_json()["risk"], 250)

    def test_import_stage2_and_as_of_floor(self):
        self.reset()
        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r1"),
                {"package": "libz", "version": "1.0.0", "day": 5},
            ).status_code,
            201,
        )

        exported = self.client.get("/_test/export")
        self.assertEqual(exported.status_code, 200)
        stage3_doc = exported.get_json()

        stage2_state = copy.deepcopy(stage3_doc["state"])
        stage2_state["format"] = "exposure-stage2-state-v1"
        stage2_state.pop("as_of_floor", None)

        imported = self.client.post(
            "/_test/import",
            json={
                "format": "exposure-stage2-export-v1",
                "state": stage2_state,
                "signature": "legacy-signature",
            },
        )
        self.assertEqual(imported.status_code, 204)

        valid_as_of = self.client.get("/summary?as_of=5", headers=self.auth("ops-token"))
        self.assertEqual(valid_as_of.status_code, 200)

        invalid_as_of = self.client.get("/summary?as_of=4", headers=self.auth("ops-token"))
        self.assertEqual(invalid_as_of.status_code, 422)
        self.assertEqual(invalid_as_of.get_json()["error"]["code"], "validation_failed")

    def test_import_rejects_forged_stage3_signature(self):
        self.reset()

        exported = self.client.get("/_test/export")
        self.assertEqual(exported.status_code, 200)
        doc = exported.get_json()

        forged = copy.deepcopy(doc)
        forged["state"]["highest_day"] = 999

        payload = {"format": forged["format"], "state": forged["state"]}
        public_style_raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        forged["signature"] = hashlib.sha256(
            ("exposure-stage3-export-signature-v1|" + public_style_raw).encode("utf-8")
        ).hexdigest()

        imported = self.client.post("/_test/import", json=forged)
        self.assertEqual(imported.status_code, 422)
        self.assertEqual(imported.get_json()["error"]["code"], "validation_failed")

        summary = self.client.get("/summary", headers=self.auth("ops-token"))
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.get_json()["day"], 0)

    def test_dashboard_contract_elements(self):
        page = self.client.get("/dashboard")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn('data-testid="dashboard-token"', html)
        self.assertIn('data-testid="dashboard-open"', html)
        self.assertIn('data-testid="dashboard-refresh"', html)
        self.assertIn('data-testid="dashboard-error"', html)
        self.assertIn('data-testid="summary-day"', html)
        self.assertIn('data-testid="exposures-ecosystem"', html)
        self.assertIn('data-testid="exposures"', html)
        self.assertNotIn('src="http://', html)
        self.assertNotIn('src="https://', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
