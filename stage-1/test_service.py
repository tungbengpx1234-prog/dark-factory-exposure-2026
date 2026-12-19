import json
import os
import tempfile
import unittest

from service import create_app


class ExposureServiceTests(unittest.TestCase):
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

    def test_exposure_lifecycle_and_summary(self):
        self.reset()

        self.post(
            "/releases",
            self.auth_idem("feed-token", "r1"),
            {"package": "libz", "version": "1.0.0", "day": 0},
        )

        advisory = self.post(
            "/advisories",
            self.auth_idem("feed-token", "a1"),
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 75,
                "likelihood": 120,
                "day": 1,
            },
        )
        self.assertEqual(advisory.status_code, 201)

        scan = self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "s1"),
            {
                "day": 2,
                "packages": [{"package": "libz", "version": "1.0.0"}],
            },
        )
        self.assertEqual(scan.status_code, 200)

        team_exposures = self.client.get("/exposures", headers=self.auth("team-t1"))
        self.assertEqual(team_exposures.status_code, 200)
        exposure_list = team_exposures.get_json()["exposures"]
        self.assertEqual(len(exposure_list), 1)
        self.assertEqual(exposure_list[0]["opened_day"], 2)
        self.assertEqual(exposure_list[0]["fix_by"], 32)

        exploited = self.post(
            "/advisories/A1/exploited",
            self.auth_idem("feed-token", "e1"),
            {"day": 3},
        )
        self.assertEqual(exploited.status_code, 200)

        summary = self.client.get("/summary", headers=self.auth("ops-token"))
        self.assertEqual(summary.status_code, 200)
        summary_body = summary.get_json()
        self.assertEqual(summary_body["day"], 3)
        self.assertEqual(summary_body["open_exposures"], 1)
        self.assertEqual(summary_body["exploited_open"], 1)
        self.assertEqual(summary_body["risk"], 2250)

        close_scan = self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "s2"),
            {"day": 4, "packages": []},
        )
        self.assertEqual(close_scan.status_code, 200)

        no_exposure = self.client.get("/exposures", headers=self.auth("team-t1"))
        self.assertEqual(no_exposure.status_code, 200)
        self.assertEqual(no_exposure.get_json()["exposures"], [])

    def test_plan_and_token_rotation(self):
        self.reset()

        self.post(
            "/releases",
            self.auth_idem("feed-token", "r-1"),
            {"package": "libz", "version": "1.0.0", "day": 0},
        )
        self.post(
            "/releases",
            self.auth_idem("feed-token", "r-2"),
            {"package": "libz", "version": "1.1.0", "day": 1},
        )
        self.post(
            "/advisories",
            self.auth_idem("feed-token", "a-1"),
            {
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 90,
                "likelihood": 500,
                "day": 2,
            },
        )
        self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "s-1"),
            {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )

        plan = self.post(
            "/plans",
            self.auth_idem("ops-token", "p-1"),
            {"day": 4, "slots": 2},
        )
        self.assertEqual(plan.status_code, 201)
        upgrades = plan.get_json()["plan"]["upgrades"]
        self.assertEqual(
            upgrades,
            [{"deployment_id": "d1", "package": "libz", "version": "1.1.0"}],
        )

        rotate = self.post(
            "/tokens",
            self.auth_idem("ops-token", "tok-1"),
            {"team_id": "t1", "token": "team-t1-new", "day": 5},
        )
        self.assertEqual(rotate.status_code, 200)

        old_access = self.client.get("/deployments/d1", headers=self.auth("team-t1"))
        self.assertEqual(old_access.status_code, 401)
        new_access = self.client.get("/deployments/d1", headers=self.auth("team-t1-new"))
        self.assertEqual(new_access.status_code, 200)

    def test_export_import_restores_idempotency_records(self):
        self.reset()

        first = self.post(
            "/releases",
            self.auth_idem("feed-token", "persist-k"),
            {"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.assertEqual(first.status_code, 201)

        exported = self.client.get("/_test/export")
        self.assertEqual(exported.status_code, 200)
        doc = exported.get_json()

        self.reset()
        imported = self.client.post("/_test/import", json=doc)
        self.assertEqual(imported.status_code, 204)

        replay = self.post(
            "/releases",
            self.auth_idem("feed-token", "persist-k"),
            {"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.get_json(), first.get_json())

    def test_idempotency_key_reuse_on_different_concrete_path(self):
        payload = {
            "teams": [{"team_id": "t1", "token": "team-t1"}],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 4],
                },
                {
                    "deployment_id": "d2",
                    "team_id": "t1",
                    "criticality": 2,
                    "windows": [0, 2],
                },
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }
        self.assertEqual(self.client.post("/_test/reset", json=payload).status_code, 204)

        release = self.post(
            "/releases",
            self.auth_idem("feed-token", "rel-k"),
            {"package": "libz", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(release.status_code, 201)

        first_scan = self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "scan-k"),
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(first_scan.status_code, 200)

        second_scan = self.post(
            "/deployments/d2/scans",
            self.auth_idem("scanner-token", "scan-k"),
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(second_scan.status_code, 409)
        self.assertEqual(second_scan.get_json()["error"]["code"], "idempotency_key_reuse")

        d2 = self.client.get("/deployments/d2", headers=self.auth("ops-token"))
        self.assertEqual(d2.status_code, 200)
        self.assertIsNone(d2.get_json()["deployment"]["last_scan_day"])

    def test_import_rejects_mutated_document_and_keeps_state(self):
        self.reset()

        exported = self.client.get("/_test/export")
        self.assertEqual(exported.status_code, 200)
        doc = exported.get_json()
        doc["state"]["active_tokens"] = {}

        imported = self.client.post("/_test/import", json=doc)
        self.assertEqual(imported.status_code, 422)
        self.assertEqual(imported.get_json()["error"]["code"], "validation_failed")

        summary = self.client.get("/summary", headers=self.auth("ops-token"))
        self.assertEqual(summary.status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
