import json
import os
import tempfile
import unittest

from service import create_app


class ExposureStage4Tests(unittest.TestCase):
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
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                },
                {
                    "deployment_id": "d2",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                },
                {
                    "deployment_id": "d3",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                },
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }

    def reset(self):
        res = self.client.post("/_test/reset", json=self.reset_payload())
        self.assertEqual(res.status_code, 204)

    def post(self, path, headers, body):
        return self.client.post(
            path,
            headers=headers,
            data=json.dumps(body),
            content_type="application/json",
        )

    def setup_libz(self):
        self.reset()
        for idx, version in enumerate(("1.0.0", "1.1.0", "1.2.0"), start=1):
            self.assertEqual(
                self.post(
                    "/releases",
                    self.auth_idem("feed-token", f"r{idx}"),
                    {"package": "libz", "version": version, "day": 0},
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
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 50,
                    "likelihood": 10,
                    "day": 0,
                },
            ).status_code,
            201,
        )
        self.assertEqual(
            self.post(
                "/deployments/d3/scans",
                self.auth_idem("scanner-token", "s0"),
                {
                    "day": 0,
                    "packages": [{"package": "libz", "version": "1.0.0"}],
                },
            ).status_code,
            200,
        )

    def exposures(self, params=None):
        params = params or {}
        return self.client.get("/exposures", headers=self.auth("ops-token"), query_string=params)

    def test_amendment_changes_coverage_and_withdrawal_closes(self):
        self.setup_libz()
        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s1"),
                {
                    "day": 2,
                    "packages": [{"package": "libz", "version": "1.1.0"}],
                },
            ).status_code,
            200,
        )

        amended = self.post(
            "/advisories/A1/amendments",
            self.auth_idem("feed-token", "m1"),
            {
                "day": 3,
                "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            },
        )
        self.assertEqual(amended.status_code, 200)
        advisory = amended.get_json()["advisory"]
        self.assertEqual(advisory["amended_day"], 3)
        self.assertIsNone(advisory["withdrawn_day"])

        listed = self.exposures()
        self.assertEqual(listed.status_code, 200)
        rows = listed.get_json()["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"]) for r in rows], [("d1", 3), ("d3", 0)])

        withdrawn = self.post(
            "/advisories/A1/withdrawal",
            self.auth_idem("feed-token", "w1"),
            {"day": 4},
        )
        self.assertEqual(withdrawn.status_code, 200)
        self.assertEqual(withdrawn.get_json()["advisory"]["withdrawn_day"], 4)

        current = self.exposures()
        self.assertEqual(current.status_code, 200)
        self.assertEqual(current.get_json()["exposures"], [])

        past = self.exposures({"as_of": 3})
        self.assertEqual(past.status_code, 200)
        self.assertEqual(len(past.get_json()["exposures"]), 2)

        rejected = self.post(
            "/advisories/A1/exploited",
            self.auth_idem("feed-token", "x1"),
            {"day": 4},
        )
        self.assertEqual(rejected.status_code, 409)
        self.assertEqual(rejected.get_json()["error"]["code"], "withdrawn")

    def test_late_scan_and_known_views(self):
        self.setup_libz()
        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r20"),
                {"package": "libq", "version": "1.0.0", "day": 20},
            ).status_code,
            201,
        )
        self.assertEqual(
            self.post(
                "/deployments/d1/scans",
                self.auth_idem("scanner-token", "s6"),
                {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code,
            200,
        )

        now = self.exposures({"deployment_id": "d1"})
        self.assertEqual(now.status_code, 200)
        row = now.get_json()["exposures"][0]
        self.assertEqual(row["opened_day"], 6)
        self.assertEqual(row["fix_by"], 96)

        as_of_6 = self.exposures({"as_of": 6})
        self.assertEqual(as_of_6.status_code, 200)
        self.assertEqual([r["deployment_id"] for r in as_of_6.get_json()["exposures"]], ["d1", "d3"])

        as_of_5 = self.exposures({"as_of": 5})
        self.assertEqual(as_of_5.status_code, 200)
        self.assertEqual([r["deployment_id"] for r in as_of_5.get_json()["exposures"]], ["d3"])

        known_before = self.exposures({"as_of": 6, "known": 10})
        self.assertEqual(known_before.status_code, 200)
        self.assertEqual([r["deployment_id"] for r in known_before.get_json()["exposures"]], ["d3"])

        bad_known = self.exposures({"known": 10})
        self.assertEqual(bad_known.status_code, 422)

        stale = self.post(
            "/deployments/d2/scans",
            self.auth_idem("scanner-token", "s5"),
            {"day": 5, "packages": []},
        )
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(stale.get_json()["error"]["code"], "stale_time")

    def test_acceptance_changes_risk_and_planning(self):
        self.setup_libz()
        accepted = self.post(
            "/acceptances",
            self.auth_idem("team-t1", "acc1"),
            {
                "deployment_id": "d3",
                "advisory_id": "A1",
                "until": 20,
                "day": 5,
            },
        )
        self.assertEqual(accepted.status_code, 201)
        self.assertEqual(accepted.get_json()["acceptance"]["from"], 5)

        listed = self.exposures()
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.get_json()["exposures"][0]["accepted_until"], 20)

        summary = self.client.get("/summary", headers=self.auth("ops-token"))
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.get_json()["risk"], 0)

        past_summary = self.client.get("/summary", headers=self.auth("ops-token"), query_string={"as_of": 4})
        self.assertEqual(past_summary.status_code, 200)
        self.assertEqual(past_summary.get_json()["risk"], 150)

        plan = self.post(
            "/plans",
            self.auth_idem("ops-token", "p1"),
            {"day": 6, "slots": 1},
        )
        self.assertEqual(plan.status_code, 201)
        self.assertEqual(plan.get_json()["plan"]["upgrades"], [])

    def test_exploit_since_and_known(self):
        self.setup_libz()
        self.assertEqual(
            self.post(
                "/releases",
                self.auth_idem("feed-token", "r30"),
                {"package": "pkgx", "version": "1.0.0", "day": 30},
            ).status_code,
            201,
        )
        exploit = self.post(
            "/advisories/A1/exploited",
            self.auth_idem("feed-token", "x30"),
            {"day": 30, "since": 2},
        )
        self.assertEqual(exploit.status_code, 200)
        self.assertEqual(exploit.get_json()["advisory"]["exploited_day"], 2)

        summary_now = self.client.get("/summary", headers=self.auth("ops-token"), query_string={"as_of": 5})
        self.assertEqual(summary_now.status_code, 200)
        self.assertEqual(summary_now.get_json()["exploited_open"], 1)

        summary_known = self.client.get(
            "/summary",
            headers=self.auth("ops-token"),
            query_string={"as_of": 5, "known": 10},
        )
        self.assertEqual(summary_known.status_code, 200)
        self.assertEqual(summary_known.get_json()["exploited_open"], 0)

    def test_import_stage3_sets_scan_and_known_floor(self):
        stage3_state = {
            "format": "exposure-stage3-state-v1",
            "highest_day": 5,
            "as_of_floor": 0,
            "reset": self.reset_payload(),
            "teams": {"t1": {"team_id": "t1", "token": "team-t1"}},
            "deployments": {
                "d1": {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                    "packages": [],
                    "last_scan_day": None,
                    "changes": [],
                }
            },
            "roles": {"feed": "feed-token", "scanner": "scanner-token", "ops": "ops-token"},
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
            "yanks_events": [],
            "freezes": [],
            "freeze_events": [],
            "exposures_open": {},
            "exposures_history": [],
            "idempotency": {},
        }
        imported = self.client.post(
            "/_test/import",
            json={"format": "exposure-stage3-export-v1", "state": stage3_state},
        )
        self.assertEqual(imported.status_code, 204)

        stale_scan = self.post(
            "/deployments/d1/scans",
            self.auth_idem("scanner-token", "late"),
            {"day": 4, "packages": []},
        )
        self.assertEqual(stale_scan.status_code, 409)
        self.assertEqual(stale_scan.get_json()["error"]["code"], "stale_time")

        bad_known = self.client.get(
            "/summary",
            headers=self.auth("ops-token"),
            query_string={"as_of": 5, "known": 4},
        )
        self.assertEqual(bad_known.status_code, 422)
        self.assertEqual(bad_known.get_json()["error"]["code"], "validation_failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
