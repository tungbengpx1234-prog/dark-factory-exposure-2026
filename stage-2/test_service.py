import copy
import hashlib
import json
import os
import tempfile
import unittest

from service import create_app


class ExposureStage2Tests(unittest.TestCase):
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

    def test_idempotency_replay_before_stale_time(self):
        self.reset()

        first = self.post(
            "/releases",
            self.auth_idem("feed-token", "k-1"),
            {"package": "libz", "version": "1.0.0", "day": 6},
        )
        self.assertEqual(first.status_code, 201)

        next_day = self.post(
            "/releases",
            self.auth_idem("feed-token", "k-2"),
            {"package": "libz", "version": "1.1.0", "day": 7},
        )
        self.assertEqual(next_day.status_code, 201)

        replay = self.post(
            "/releases",
            self.auth_idem("feed-token", "k-1"),
            {"package": "libz", "version": "1.0.0", "day": 6},
        )
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.get_json(), first.get_json())

        reuse_conflict = self.post(
            "/releases",
            self.auth_idem("feed-token", "k-1"),
            {"package": "libz", "version": "1.2.0", "day": 8},
        )
        self.assertEqual(reuse_conflict.status_code, 409)
        self.assertEqual(reuse_conflict.get_json()["error"]["code"], "idempotency_key_reuse")

    def test_ecosystem_payloads_and_filter(self):
        self.reset()

        self.post(
            "/releases",
            self.auth_idem("feed-token", "r1"),
            {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
        )
        self.post(
            "/advisories",
            self.auth_idem("feed-token", "a1"),
            {
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 1,
            },
        )
        scan = self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "s1"),
            {
                "day": 2,
                "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
            },
        )
        self.assertEqual(scan.status_code, 200)
        self.assertEqual(scan.get_json()["deployment"]["packages"][0]["ecosystem"], "heron")

        all_exp = self.client.get("/exposures", headers=self.auth("ops-token"))
        self.assertEqual(all_exp.status_code, 200)
        self.assertEqual(len(all_exp.get_json()["exposures"]), 1)
        self.assertEqual(all_exp.get_json()["exposures"][0]["ecosystem"], "heron")

        filtered = self.client.get("/exposures?ecosystem=heron", headers=self.auth("ops-token"))
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(len(filtered.get_json()["exposures"]), 1)

        empty_filtered = self.client.get("/exposures?ecosystem=crane", headers=self.auth("ops-token"))
        self.assertEqual(empty_filtered.status_code, 200)
        self.assertEqual(empty_filtered.get_json()["exposures"], [])

    def test_non_plain_slot_sharing_and_yank_freeze(self):
        payload = {
            "teams": [{"team_id": "t1", "token": "team-t1"}],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 5,
                    "windows": [1],
                },
                {
                    "deployment_id": "d2",
                    "team_id": "t1",
                    "criticality": 4,
                    "windows": [1],
                },
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }
        self.assertEqual(self.client.post("/_test/reset", json=payload).status_code, 204)

        self.post(
            "/releases",
            self.auth_idem("feed-token", "r1"),
            {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
        )
        self.post(
            "/releases",
            self.auth_idem("feed-token", "r2"),
            {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
        )

        self.post(
            "/advisories",
            self.auth_idem("feed-token", "a1"),
            {
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 95,
                "likelihood": 400,
                "day": 2,
            },
        )

        self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "s1"),
            {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
        )
        self.post(
            "/deployments/d2/scans",
            self.auth_idem("scanner-token", "s2"),
            {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
        )

        plan = self.post(
            "/plans",
            self.auth_idem("ops-token", "p1"),
            {"day": 8, "slots": 1},
        )
        self.assertEqual(plan.status_code, 201)
        self.assertEqual(len(plan.get_json()["plan"]["upgrades"]), 2)

        yank = self.post(
            "/yanks",
            self.auth_idem("feed-token", "y1"),
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9},
        )
        self.assertEqual(yank.status_code, 200)
        self.assertEqual(yank.get_json()["yank"]["version"], "2.0")

        freeze = self.post(
            "/freezes",
            self.auth_idem("ops-token", "f1"),
            {"deployment_id": "d1", "from": 10, "until": 12, "day": 9},
        )
        self.assertEqual(freeze.status_code, 201)

    def test_import_stage1_document_and_reject_mutation(self):
        stage1_doc = {
            "format": "exposure-stage1-export-v1",
            "state": {
                "format": "exposure-stage1-state-v1",
                "highest_day": 0,
                "reset": self.reset_payload(),
                "teams": {"t1": {"team_id": "t1", "token": "team-t1"}},
                "deployments": {
                    "d1": {
                        "deployment_id": "d1",
                        "team_id": "t1",
                        "criticality": 3,
                        "windows": [0, 1, 4],
                        "packages": [],
                        "last_scan_day": None,
                        "changes": [],
                    }
                },
                "roles": {
                    "feed": "feed-token",
                    "scanner": "scanner-token",
                    "ops": "ops-token",
                },
                "active_tokens": {
                    "feed-token": {"type": "feed"},
                    "scanner-token": {"type": "scanner"},
                    "ops-token": {"type": "ops"},
                    "team-t1": {"type": "team", "team_id": "t1"},
                },
                "token_history": {
                    "feed-token": True,
                    "scanner-token": True,
                    "ops-token": True,
                    "team-t1": True,
                },
                "token_events": [],
                "releases": {},
                "release_events": [],
                "advisories": {},
                "advisory_events": [],
                "scan_events": [],
                "plans": {},
                "plan_events": [],
                "exposures_open": {},
                "exposures_history": [],
                "idempotency": {},
            },
        }

        imported = self.client.post("/_test/import", json=stage1_doc)
        self.assertEqual(imported.status_code, 204)

        dep = self.client.get("/deployments/d1", headers=self.auth("ops-token"))
        self.assertEqual(dep.status_code, 200)
        self.assertEqual(dep.get_json()["deployment"]["packages"], [])

        bad_doc = copy.deepcopy(stage1_doc)
        bad_doc["state"]["active_tokens"] = {}
        bad_import = self.client.post("/_test/import", json=bad_doc)
        self.assertEqual(bad_import.status_code, 422)
        self.assertEqual(bad_import.get_json()["error"]["code"], "validation_failed")

    def test_import_rejects_forged_stage2_signature(self):
        self.reset()

        exported = self.client.get("/_test/export")
        self.assertEqual(exported.status_code, 200)
        doc = exported.get_json()

        forged = copy.deepcopy(doc)
        forged["state"]["highest_day"] = 999

        payload = {"format": forged["format"], "state": forged["state"]}
        public_style_raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        forged["signature"] = hashlib.sha256(
            ("exposure-stage2-export-signature-v1|" + public_style_raw).encode("utf-8")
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
