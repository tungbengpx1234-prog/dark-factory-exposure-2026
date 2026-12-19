import copy
import json
import os
import re
import threading
from contextlib import contextmanager

from flask import Flask, Response, jsonify, request


VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

STATE_FORMAT = "exposure-stage1-state-v1"
EXPORT_FORMAT = "exposure-stage1-export-v1"

IDEMPOTENT_PATHS = {
    "/releases",
    "/advisories",
    "/advisories/{advisory_id}/exploited",
    "/deployments/{deployment_id}/scans",
    "/deployments/{deployment_id}/changes",
    "/tokens",
    "/plans",
}


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def parse_version(value):
    if not isinstance(value, str):
        return None
    match = VERSION_RE.fullmatch(value)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def compare_versions(a, b):
    va = parse_version(a)
    vb = parse_version(b)
    if va is None or vb is None:
        raise ValueError("invalid version")
    if va < vb:
        return -1
    if va > vb:
        return 1
    return 0


def version_in_range(version, range_obj):
    introduced = range_obj["introduced"]
    fixed = range_obj["fixed"]
    if introduced is not None and compare_versions(version, introduced) < 0:
        return False
    if fixed is not None and compare_versions(version, fixed) >= 0:
        return False
    return True


def version_in_ranges(version, ranges):
    for range_obj in ranges:
        if version_in_range(version, range_obj):
            return True
    return False


def fix_by_for_severity(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def error_obj(code, message):
    return {"error": {"code": code, "message": message}}


class ValidationError(Exception):
    pass


class StateStore:
    def __init__(self, state_path):
        self.state_path = state_path
        self.state_dir = os.path.dirname(state_path)
        self.lock = threading.RLock()
        os.makedirs(self.state_dir, exist_ok=True)
        self.state = self._load_state()

    def _default_state(self):
        return {
            "format": STATE_FORMAT,
            "highest_day": 0,
            "reset": None,
            "teams": {},
            "deployments": {},
            "roles": {"feed": None, "scanner": None, "ops": None},
            "active_tokens": {},
            "token_history": {},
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
        }

    def _load_state(self):
        if not os.path.exists(self.state_path):
            return self._default_state()
        with open(self.state_path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        self._validate_internal_state(loaded)
        return loaded

    def _validate_internal_state(self, value):
        if not isinstance(value, dict):
            raise ValueError("state must be object")
        if value.get("format") != STATE_FORMAT:
            raise ValueError("unknown state format")

    def save(self):
        serialized = json.dumps(self.state, sort_keys=True, separators=(",", ":"))
        temp_path = f"{self.state_path}.tmp"

        with open(temp_path, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temp_path, self.state_path)

        dir_fd = os.open(self.state_dir, os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    @contextmanager
    def locked(self):
        with self.lock:
            yield


class ExposureService:
    def __init__(self, store):
        self.store = store
        self.app = Flask(__name__)
        self._register_routes()

    def _json_response(self, payload, status):
        return jsonify(payload), status

    def _error(self, status, code, message):
        return self._json_response(error_obj(code, message), status)

    def _parse_json_body(self):
        raw = request.get_data(cache=True, as_text=True)
        if raw is None or raw == "":
            raise ValidationError("missing request body")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValidationError("malformed json") from exc
        if not isinstance(body, dict):
            raise ValidationError("body must be an object")
        return body

    def _require_exact_fields(self, obj, required, optional=None):
        optional = optional or set()
        if not isinstance(obj, dict):
            raise ValidationError("object expected")
        keys = set(obj.keys())
        allowed = set(required) | set(optional)
        if keys - allowed:
            raise ValidationError("unexpected field")
        if set(required) - keys:
            raise ValidationError("missing field")

    def _validate_day(self, value):
        if not is_int(value) or value < 0:
            raise ValidationError("day must be a non-negative integer")
        return value

    def _validate_id(self, value):
        if not isinstance(value, str) or not ID_RE.fullmatch(value):
            raise ValidationError("invalid id")
        return value

    def _validate_package(self, value):
        if not isinstance(value, str) or not PACKAGE_RE.fullmatch(value):
            raise ValidationError("invalid package")
        return value

    def _validate_version(self, value):
        if parse_version(value) is None:
            raise ValidationError("invalid version")
        return value

    def _validate_windows(self, value):
        if not isinstance(value, list) or len(value) == 0:
            raise ValidationError("windows must be a non-empty list")
        seen = set()
        windows = []
        for entry in value:
            if not is_int(entry) or entry < 0 or entry > 6:
                raise ValidationError("invalid maintenance window")
            if entry in seen:
                raise ValidationError("duplicate maintenance window")
            seen.add(entry)
            windows.append(entry)
        windows.sort()
        return windows

    def _validate_criticality(self, value):
        if not is_int(value) or value < 1 or value > 5:
            raise ValidationError("criticality must be between 1 and 5")
        return value

    def _validate_token(self, value):
        if not isinstance(value, str) or value == "":
            raise ValidationError("token must be a non-empty string")
        return value

    def _validate_range(self, value):
        self._require_exact_fields(value, {"introduced", "fixed"})
        introduced = value["introduced"]
        fixed = value["fixed"]
        if introduced is not None:
            self._validate_version(introduced)
        if fixed is not None:
            self._validate_version(fixed)
        if introduced is not None and fixed is not None:
            if compare_versions(introduced, fixed) >= 0:
                raise ValidationError("introduced must be older than fixed")
        return {"introduced": introduced, "fixed": fixed}

    def _canonical_path(self):
        path = request.path
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            return "/advisories/{advisory_id}/exploited"
        if path.startswith("/deployments/") and path.endswith("/scans"):
            return "/deployments/{deployment_id}/scans"
        if path.startswith("/deployments/") and path.endswith("/changes"):
            return "/deployments/{deployment_id}/changes"
        return path

    def _get_auth_token(self):
        auth_value = request.headers.get("Authorization")
        if auth_value is None or not auth_value.startswith("Bearer "):
            return None
        token = auth_value[len("Bearer ") :]
        if token == "":
            return None
        return token

    def _authenticate(self, state):
        token = self._get_auth_token()
        if token is None:
            return None
        return state["active_tokens"].get(token)

    def _caller_scope(self, caller):
        if caller["type"] == "team":
            return f"team:{caller['team_id']}"
        return caller["type"]

    def _check_stale_time(self, state, day):
        return day < state["highest_day"]

    def _deployment_payload(self, dep):
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": sorted(dep["packages"], key=lambda item: item["package"]),
            "last_scan_day": dep["last_scan_day"],
        }

    def _advisory_payload(self, advisory):
        return {
            "advisory_id": advisory["advisory_id"],
            "package": advisory["package"],
            "ranges": copy.deepcopy(advisory["ranges"]),
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def _exposure_payload(self, state, exposure):
        advisory = state["advisories"][exposure["advisory_id"]]
        highest_day = state["highest_day"]
        return {
            "deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"],
            "package": exposure["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": highest_day > exposure["fix_by"],
        }

    def _upsert_open_exposure(self, state, deployment_id, advisory_id, package, version, opened_day):
        key = f"{deployment_id}|{advisory_id}"
        existing = state["exposures_open"].get(key)
        if existing is not None:
            existing["version"] = version
            return

        advisory = state["advisories"][advisory_id]
        exposure = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "package": package,
            "version": version,
            "opened_day": opened_day,
            "fix_by": fix_by_for_severity(opened_day, advisory["severity"]),
        }
        state["exposures_open"][key] = exposure
        history_entry = copy.deepcopy(exposure)
        history_entry["closed_day"] = None
        state["exposures_history"].append(history_entry)

    def _close_exposure(self, state, deployment_id, advisory_id, closed_day):
        key = f"{deployment_id}|{advisory_id}"
        existing = state["exposures_open"].pop(key, None)
        if existing is None:
            return
        for history_entry in reversed(state["exposures_history"]):
            if (
                history_entry["deployment_id"] == deployment_id
                and history_entry["advisory_id"] == advisory_id
                and history_entry["closed_day"] is None
            ):
                history_entry["closed_day"] = closed_day
                return

    def _refresh_exposures_for_deployment(self, state, deployment_id, day):
        dep = state["deployments"][deployment_id]
        package_versions = {item["package"]: item["version"] for item in dep["packages"]}

        for advisory_id, advisory in state["advisories"].items():
            package = advisory["package"]
            current_version = package_versions.get(package)
            exposed = (
                current_version is not None
                and version_in_ranges(current_version, advisory["ranges"])
            )
            if exposed:
                self._upsert_open_exposure(
                    state,
                    deployment_id,
                    advisory_id,
                    package,
                    current_version,
                    day,
                )
            else:
                self._close_exposure(state, deployment_id, advisory_id, day)

    def _open_exposures_for_new_advisory(self, state, advisory_id, day):
        advisory = state["advisories"][advisory_id]
        package = advisory["package"]
        for deployment_id, dep in state["deployments"].items():
            package_versions = {item["package"]: item["version"] for item in dep["packages"]}
            version = package_versions.get(package)
            if version is None:
                continue
            if version_in_ranges(version, advisory["ranges"]):
                self._upsert_open_exposure(
                    state,
                    deployment_id,
                    advisory_id,
                    package,
                    version,
                    day,
                )

    def _exposure_weight(self, state, exposure, day):
        dep = state["deployments"][exposure["deployment_id"]]
        advisory = state["advisories"][exposure["advisory_id"]]
        weight = dep["criticality"] * advisory["severity"]
        if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
            weight *= 10
        if day > exposure["fix_by"]:
            weight *= 5
        return weight

    def _released_versions_newer_than(self, state, package, current_version):
        versions = state["releases"].get(package, [])
        return [version for version in versions if compare_versions(version, current_version) > 0]

    def _candidate_upgrade_for_exposure(self, state, exposure):
        newer_versions = self._released_versions_newer_than(
            state, exposure["package"], exposure["version"]
        )
        if not newer_versions:
            return None
        advisory = state["advisories"][exposure["advisory_id"]]
        for version in newer_versions:
            if not version_in_ranges(version, advisory["ranges"]):
                return version
        return None

    def _validate_idempotency_key(self):
        key = request.headers.get("Idempotency-Key")
        if key is None:
            raise ValidationError("missing idempotency key")
        if not isinstance(key, str) or len(key) < 1 or len(key) > 200:
            raise ValidationError("invalid idempotency key")
        return key

    def _idempotency_lookup(self, state, caller_scope, key, path, body_canonical):
        caller_records = state["idempotency"].setdefault(caller_scope, {})
        if key not in caller_records:
            return None
        record = caller_records[key]
        if record["path"] != path or record["body"] != body_canonical:
            return "reuse_conflict"
        return record

    def _record_idempotency_response(
        self,
        state,
        caller_scope,
        key,
        path,
        body_canonical,
        status,
        payload,
    ):
        state["idempotency"].setdefault(caller_scope, {})[key] = {
            "path": path,
            "body": body_canonical,
            "status": status,
            "payload": payload,
        }

    def _finalize_day_on_success(self, state, status, day):
        if status in (200, 201) and day > state["highest_day"]:
            state["highest_day"] = day

    def _require_caller(self, state, allowed):
        caller = self._authenticate(state)
        if caller is None:
            return None, self._error(401, "unauthenticated", "missing or unknown token")
        if caller["type"] not in allowed:
            return None, self._error(403, "forbidden", "caller may not perform this operation")
        return caller, None

    def _lookup_deployment_for_caller(self, state, caller, deployment_id):
        if not isinstance(deployment_id, str) or not ID_RE.fullmatch(deployment_id):
            return None
        dep = state["deployments"].get(deployment_id)
        if dep is None:
            return None
        if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
            return None
        return dep

    def _register_routes(self):
        app = self.app

        @app.get("/health")
        def health():
            return self._json_response({"status": "ok"}, 200)

        @app.post("/_test/reset")
        def test_reset():
            with self.store.locked():
                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(
                        body,
                        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
                    )

                    teams = body["teams"]
                    deployments = body["deployments"]
                    feed_token = self._validate_token(body["feed_token"])
                    scanner_token = self._validate_token(body["scanner_token"])
                    ops_token = self._validate_token(body["ops_token"])

                    if not isinstance(teams, list):
                        raise ValidationError("teams must be a list")
                    if not isinstance(deployments, list):
                        raise ValidationError("deployments must be a list")

                    team_map = {}
                    deployment_map = {}
                    active_tokens = {}
                    token_history = {}

                    def add_token(token, caller):
                        if token in token_history:
                            raise ValidationError("tokens must be unique")
                        token_history[token] = True
                        active_tokens[token] = caller

                    add_token(feed_token, {"type": "feed"})
                    add_token(scanner_token, {"type": "scanner"})
                    add_token(ops_token, {"type": "ops"})

                    for team_item in teams:
                        self._require_exact_fields(team_item, {"team_id", "token"})
                        team_id = self._validate_id(team_item["team_id"])
                        token = self._validate_token(team_item["token"])
                        if team_id in team_map:
                            raise ValidationError("duplicate team")
                        team_map[team_id] = {"team_id": team_id, "token": token}
                        add_token(token, {"type": "team", "team_id": team_id})

                    for dep_item in deployments:
                        self._require_exact_fields(
                            dep_item,
                            {"deployment_id", "team_id", "criticality", "windows"},
                        )
                        deployment_id = self._validate_id(dep_item["deployment_id"])
                        team_id = self._validate_id(dep_item["team_id"])
                        criticality = self._validate_criticality(dep_item["criticality"])
                        windows = self._validate_windows(dep_item["windows"])
                        if deployment_id in deployment_map:
                            raise ValidationError("duplicate deployment")
                        if team_id not in team_map:
                            raise ValidationError("deployment references unknown team")
                        deployment_map[deployment_id] = {
                            "deployment_id": deployment_id,
                            "team_id": team_id,
                            "criticality": criticality,
                            "windows": windows,
                            "packages": [],
                            "last_scan_day": None,
                            "changes": [],
                        }

                    reset_snapshot = {
                        "teams": [
                            {"team_id": team["team_id"], "token": team["token"]}
                            for _, team in sorted(team_map.items())
                        ],
                        "deployments": [
                            {
                                "deployment_id": dep["deployment_id"],
                                "team_id": dep["team_id"],
                                "criticality": dep["criticality"],
                                "windows": dep["windows"],
                            }
                            for _, dep in sorted(deployment_map.items())
                        ],
                        "feed_token": feed_token,
                        "scanner_token": scanner_token,
                        "ops_token": ops_token,
                    }

                    self.store.state = {
                        "format": STATE_FORMAT,
                        "highest_day": 0,
                        "reset": reset_snapshot,
                        "teams": team_map,
                        "deployments": deployment_map,
                        "roles": {
                            "feed": feed_token,
                            "scanner": scanner_token,
                            "ops": ops_token,
                        },
                        "active_tokens": active_tokens,
                        "token_history": token_history,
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
                    }
                    self.store.save()
                    return Response(status=204)
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

        @app.get("/_test/export")
        def test_export():
            with self.store.locked():
                exported = {
                    "format": EXPORT_FORMAT,
                    "state": copy.deepcopy(self.store.state),
                }
                return self._json_response(exported, 200)

        @app.post("/_test/import")
        def test_import():
            with self.store.locked():
                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"format", "state"})
                    if body["format"] != EXPORT_FORMAT:
                        raise ValidationError("invalid export format")
                    imported_state = body["state"]
                    if not isinstance(imported_state, dict):
                        raise ValidationError("imported state must be an object")
                    if imported_state.get("format") != STATE_FORMAT:
                        raise ValidationError("invalid state format")

                    # Validate required top-level structure and known field names.
                    self._require_exact_fields(
                        imported_state,
                        {
                            "format",
                            "highest_day",
                            "reset",
                            "teams",
                            "deployments",
                            "roles",
                            "active_tokens",
                            "token_history",
                            "token_events",
                            "releases",
                            "release_events",
                            "advisories",
                            "advisory_events",
                            "scan_events",
                            "plans",
                            "plan_events",
                            "exposures_open",
                            "exposures_history",
                            "idempotency",
                        },
                    )

                    if not is_int(imported_state["highest_day"]) or imported_state["highest_day"] < 0:
                        raise ValidationError("invalid highest_day")

                    # Minimal deep shape checks to reject foreign documents.
                    if not isinstance(imported_state["teams"], dict):
                        raise ValidationError("invalid teams")
                    if not isinstance(imported_state["deployments"], dict):
                        raise ValidationError("invalid deployments")
                    if not isinstance(imported_state["roles"], dict):
                        raise ValidationError("invalid roles")
                    if not isinstance(imported_state["active_tokens"], dict):
                        raise ValidationError("invalid active_tokens")
                    if not isinstance(imported_state["token_history"], dict):
                        raise ValidationError("invalid token_history")
                    if not isinstance(imported_state["releases"], dict):
                        raise ValidationError("invalid releases")
                    if not isinstance(imported_state["advisories"], dict):
                        raise ValidationError("invalid advisories")
                    if not isinstance(imported_state["plans"], dict):
                        raise ValidationError("invalid plans")
                    if not isinstance(imported_state["exposures_open"], dict):
                        raise ValidationError("invalid exposures_open")
                    if not isinstance(imported_state["idempotency"], dict):
                        raise ValidationError("invalid idempotency")

                    # Verify current tokens are all in token history.
                    for token in imported_state["roles"].values():
                        if token is not None and token not in imported_state["token_history"]:
                            raise ValidationError("role token missing from token history")
                    for team in imported_state["teams"].values():
                        token = team.get("token")
                        if token not in imported_state["token_history"]:
                            raise ValidationError("team token missing from token history")

                    self.store.state = imported_state
                    self.store.save()
                    return Response(status=204)
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

        @app.post("/releases")
        def post_releases():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"feed"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"package", "version", "day"})
                    package = self._validate_package(body["package"])
                    version = self._validate_version(body["version"])
                    day = self._validate_day(body["day"])
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                released_versions = state["releases"].setdefault(package, [])
                if version in released_versions:
                    payload = error_obj("already_released", "release already exists")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                released_versions.append(version)
                released_versions.sort(key=parse_version)
                release_event = {"package": package, "version": version, "day": day}
                state["release_events"].append(release_event)
                payload = {"release": release_event}

                self._finalize_day_on_success(state, 201, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 201, payload
                )
                self.store.save()
                return self._json_response(payload, 201)

        @app.post("/advisories")
        def post_advisories():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"feed"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(
                        body,
                        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
                    )
                    advisory_id = self._validate_id(body["advisory_id"])
                    package = self._validate_package(body["package"])
                    day = self._validate_day(body["day"])

                    ranges = body["ranges"]
                    if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
                        raise ValidationError("ranges must contain 1 to 10 entries")
                    normalized_ranges = [self._validate_range(item) for item in ranges]

                    severity = body["severity"]
                    if not is_int(severity) or severity < 0 or severity > 100:
                        raise ValidationError("severity must be between 0 and 100")

                    likelihood = body["likelihood"]
                    if not is_int(likelihood) or likelihood < 0 or likelihood > 1000:
                        raise ValidationError("likelihood must be between 0 and 1000")

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                if advisory_id in state["advisories"]:
                    payload = error_obj("already_exists", "advisory already exists")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                advisory = {
                    "advisory_id": advisory_id,
                    "package": package,
                    "ranges": normalized_ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": day,
                    "exploited_day": None,
                }
                state["advisories"][advisory_id] = advisory
                state["advisory_events"].append(
                    {
                        "event": "published",
                        "advisory": self._advisory_payload(advisory),
                    }
                )

                self._open_exposures_for_new_advisory(state, advisory_id, day)

                payload = {"advisory": self._advisory_payload(advisory)}
                self._finalize_day_on_success(state, 201, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 201, payload
                )
                self.store.save()
                return self._json_response(payload, 201)

        @app.post("/advisories/<advisory_id>/exploited")
        def post_advisory_exploited(advisory_id):
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"feed"})
                if auth_error is not None:
                    return auth_error

                advisory = state["advisories"].get(advisory_id)
                if advisory is None or not ID_RE.fullmatch(advisory_id):
                    return self._error(404, "not_found", "advisory not found")

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"day"})
                    day = self._validate_day(body["day"])
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                if advisory["exploited_day"] is not None:
                    payload = error_obj("already_exploited", "advisory already flagged exploited")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                advisory["exploited_day"] = day
                state["advisory_events"].append(
                    {
                        "event": "exploited",
                        "advisory_id": advisory_id,
                        "day": day,
                    }
                )
                payload = {"advisory": self._advisory_payload(advisory)}

                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)

        @app.get("/advisories/<advisory_id>")
        def get_advisory(advisory_id):
            with self.store.locked():
                state = self.store.state
                _, auth_error = self._require_caller(state, {"ops"})
                if auth_error is not None:
                    return auth_error

                advisory = state["advisories"].get(advisory_id)
                if advisory is None or not ID_RE.fullmatch(advisory_id):
                    return self._error(404, "not_found", "advisory not found")
                return self._json_response({"advisory": self._advisory_payload(advisory)}, 200)

        @app.post("/deployments/<deployment_id>/scans")
        def post_scan(deployment_id):
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"scanner"})
                if auth_error is not None:
                    return auth_error

                dep = self._lookup_deployment_for_caller(state, caller, deployment_id)
                if dep is None:
                    return self._error(404, "not_found", "deployment not found")

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"day", "packages"})
                    day = self._validate_day(body["day"])
                    packages = body["packages"]
                    if not isinstance(packages, list):
                        raise ValidationError("packages must be a list")

                    normalized_packages = []
                    seen_packages = set()
                    for package_item in packages:
                        self._require_exact_fields(package_item, {"package", "version"})
                        package_name = self._validate_package(package_item["package"])
                        version = self._validate_version(package_item["version"])
                        if package_name in seen_packages:
                            raise ValidationError("package listed multiple times")
                        seen_packages.add(package_name)
                        normalized_packages.append(
                            {"package": package_name, "version": version}
                        )

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                for item in normalized_packages:
                    released_versions = state["releases"].get(item["package"], [])
                    if item["version"] not in released_versions:
                        payload = error_obj("unknown_release", "package version has not been released")
                        self._record_idempotency_response(
                            state, scope, key, path, body_canonical, 409, payload
                        )
                        self.store.save()
                        return self._json_response(payload, 409)

                normalized_packages.sort(key=lambda item: item["package"])
                dep["packages"] = normalized_packages
                dep["last_scan_day"] = day
                state["scan_events"].append(
                    {
                        "deployment_id": deployment_id,
                        "day": day,
                        "packages": copy.deepcopy(normalized_packages),
                    }
                )

                self._refresh_exposures_for_deployment(state, deployment_id, day)

                payload = {"deployment": self._deployment_payload(dep)}
                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)

        @app.get("/deployments/<deployment_id>")
        def get_deployment(deployment_id):
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"team", "ops"})
                if auth_error is not None:
                    return auth_error

                dep = self._lookup_deployment_for_caller(state, caller, deployment_id)
                if dep is None:
                    return self._error(404, "not_found", "deployment not found")
                return self._json_response({"deployment": self._deployment_payload(dep)}, 200)

        @app.post("/deployments/<deployment_id>/changes")
        def post_deployment_change(deployment_id):
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"ops"})
                if auth_error is not None:
                    return auth_error

                dep = self._lookup_deployment_for_caller(state, caller, deployment_id)
                if dep is None:
                    return self._error(404, "not_found", "deployment not found")

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"day"}, {"criticality", "windows"})
                    day = self._validate_day(body["day"])

                    if "criticality" not in body and "windows" not in body:
                        raise ValidationError("at least one of criticality or windows is required")

                    new_criticality = None
                    new_windows = None
                    if "criticality" in body:
                        new_criticality = self._validate_criticality(body["criticality"])
                    if "windows" in body:
                        new_windows = self._validate_windows(body["windows"])

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                change_record = {"day": day}
                if new_criticality is not None:
                    dep["criticality"] = new_criticality
                    change_record["criticality"] = new_criticality
                if new_windows is not None:
                    dep["windows"] = new_windows
                    change_record["windows"] = new_windows
                dep["changes"].append(change_record)

                payload = {"deployment": self._deployment_payload(dep)}
                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)

        @app.get("/exposures")
        def get_exposures():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"team", "ops"})
                if auth_error is not None:
                    return auth_error

                deployment_filter = request.args.get("deployment_id")
                if deployment_filter is not None:
                    if not ID_RE.fullmatch(deployment_filter):
                        return self._error(422, "validation_failed", "invalid deployment_id")
                    dep = state["deployments"].get(deployment_filter)
                    if dep is None:
                        return self._error(404, "not_found", "deployment not found")
                    if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
                        return self._error(404, "not_found", "deployment not found")

                limit_raw = request.args.get("limit")
                limit = 100
                if limit_raw is not None:
                    if not limit_raw.isdigit():
                        return self._error(422, "validation_failed", "invalid limit")
                    limit = int(limit_raw)
                    if limit < 1 or limit > 500:
                        return self._error(422, "validation_failed", "invalid limit")

                after_raw = request.args.get("after")
                after_pair = None
                if after_raw is not None:
                    parts = after_raw.split("/")
                    if len(parts) != 2:
                        return self._error(422, "validation_failed", "invalid after cursor")
                    if not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                        return self._error(422, "validation_failed", "invalid after cursor")
                    after_pair = (parts[0], parts[1])

                exposures = []
                for exposure in state["exposures_open"].values():
                    dep = state["deployments"].get(exposure["deployment_id"])
                    if dep is None:
                        continue
                    if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
                        continue
                    if (
                        deployment_filter is not None
                        and exposure["deployment_id"] != deployment_filter
                    ):
                        continue
                    exposures.append(exposure)

                exposures.sort(key=lambda item: (item["deployment_id"], item["advisory_id"]))

                if after_pair is not None:
                    exposures = [
                        item
                        for item in exposures
                        if (item["deployment_id"], item["advisory_id"]) > after_pair
                    ]

                selected = exposures[:limit]
                has_more = len(exposures) > len(selected)

                payload = {
                    "exposures": [self._exposure_payload(state, item) for item in selected],
                    "has_more": has_more,
                }
                return self._json_response(payload, 200)

        @app.post("/plans")
        def post_plan():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"ops"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"day", "slots"})
                    day = self._validate_day(body["day"])
                    slots = body["slots"]
                    if not is_int(slots) or slots < 0 or slots > 1000:
                        raise ValidationError("slots must be between 0 and 1000")
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                if str(day) in state["plans"]:
                    payload = error_obj("already_planned", "plan already exists for day")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                ranked = []
                for exposure in state["exposures_open"].values():
                    dep = state["deployments"].get(exposure["deployment_id"])
                    if dep is None:
                        continue
                    if (day % 7) not in dep["windows"]:
                        continue
                    candidate_version = self._candidate_upgrade_for_exposure(state, exposure)
                    if candidate_version is None:
                        continue
                    weight = self._exposure_weight(state, exposure, day)
                    ranked.append(
                        {
                            "exposure": exposure,
                            "candidate_version": candidate_version,
                            "weight": weight,
                        }
                    )

                ranked.sort(
                    key=lambda item: (
                        -item["weight"],
                        item["exposure"]["deployment_id"],
                        item["exposure"]["advisory_id"],
                    )
                )

                upgrades = []
                chosen_pairs = set()
                for item in ranked:
                    if len(upgrades) >= slots:
                        break
                    dep_id = item["exposure"]["deployment_id"]
                    package = item["exposure"]["package"]
                    pair = (dep_id, package)
                    if pair in chosen_pairs:
                        continue
                    chosen_pairs.add(pair)
                    upgrades.append(
                        {
                            "deployment_id": dep_id,
                            "package": package,
                            "version": item["candidate_version"],
                        }
                    )

                plan = {"day": day, "slots": slots, "upgrades": upgrades}
                state["plans"][str(day)] = copy.deepcopy(plan)
                state["plan_events"].append(copy.deepcopy(plan))

                payload = {"plan": plan}
                self._finalize_day_on_success(state, 201, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 201, payload
                )
                self.store.save()
                return self._json_response(payload, 201)

        @app.get("/summary")
        def get_summary():
            with self.store.locked():
                state = self.store.state
                _, auth_error = self._require_caller(state, {"ops"})
                if auth_error is not None:
                    return auth_error

                day = state["highest_day"]
                open_exposures = list(state["exposures_open"].values())
                overdue = 0
                exploited_open = 0
                risk = 0

                for exposure in open_exposures:
                    advisory = state["advisories"][exposure["advisory_id"]]
                    if day > exposure["fix_by"]:
                        overdue += 1
                    if advisory["exploited_day"] is not None:
                        exploited_open += 1
                    risk += self._exposure_weight(state, exposure, day)

                payload = {
                    "day": day,
                    "open_exposures": len(open_exposures),
                    "overdue": overdue,
                    "exploited_open": exploited_open,
                    "risk": risk,
                }
                return self._json_response(payload, 200)

        @app.post("/tokens")
        def post_tokens():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"ops"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"token", "day"}, {"team_id", "role"})
                    day = self._validate_day(body["day"])
                    token = self._validate_token(body["token"])

                    has_team = "team_id" in body
                    has_role = "role" in body
                    if has_team == has_role:
                        raise ValidationError("exactly one of team_id or role is required")

                    target = None
                    if has_team:
                        team_id = self._validate_id(body["team_id"])
                        target = {"team_id": team_id}
                    else:
                        role = body["role"]
                        if role not in ("feed", "scanner"):
                            raise ValidationError("role must be feed or scanner")
                        target = {"role": role}

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                body_canonical = canonical_json(body)
                path = self._canonical_path()
                scope = self._caller_scope(caller)
                repeat = self._idempotency_lookup(state, scope, key, path, body_canonical)
                if repeat == "reuse_conflict":
                    return self._error(409, "idempotency_key_reuse", "idempotency key already used")
                if repeat is not None:
                    return self._json_response(copy.deepcopy(repeat["payload"]), repeat["status"])

                if self._check_stale_time(state, day):
                    payload = error_obj("stale_time", "request day is stale")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                if token in state["token_history"]:
                    payload = error_obj("token_taken", "token has already been used")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                if "team_id" in target:
                    team_id = target["team_id"]
                    team = state["teams"].get(team_id)
                    if team is None:
                        payload = error_obj("not_found", "team not found")
                        self._record_idempotency_response(
                            state, scope, key, path, body_canonical, 404, payload
                        )
                        self.store.save()
                        return self._json_response(payload, 404)

                    old_token = team["token"]
                    if old_token in state["active_tokens"]:
                        del state["active_tokens"][old_token]
                    team["token"] = token
                    state["active_tokens"][token] = {"type": "team", "team_id": team_id}
                    state["token_history"][token] = True
                    state["token_events"].append(
                        {"day": day, "team_id": team_id, "token": token}
                    )
                    payload = {"token": {"team_id": team_id, "day": day}}
                else:
                    role = target["role"]
                    old_token = state["roles"][role]
                    if old_token in state["active_tokens"]:
                        del state["active_tokens"][old_token]
                    state["roles"][role] = token
                    state["active_tokens"][token] = {"type": role}
                    state["token_history"][token] = True
                    state["token_events"].append({"day": day, "role": role, "token": token})
                    payload = {"token": {"role": role, "day": day}}

                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)


def create_app(state_path=None):
    if state_path is None:
        state_path = os.environ.get("EXPOSURE_STATE_FILE", "./data/state.json")
    store = StateStore(state_path)
    service = ExposureService(store)
    return service.app


app = create_app()


if __name__ == "__main__":
    port_value = os.environ.get("PORT", "8080")
    try:
        port = int(port_value)
    except ValueError:
        port = 8080
    app.run(host="0.0.0.0", port=port, threaded=True)
