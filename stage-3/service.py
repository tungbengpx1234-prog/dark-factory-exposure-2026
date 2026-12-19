import copy
import hmac
import hashlib
import json
import os
import re
import secrets
import threading
from contextlib import contextmanager
from functools import cmp_to_key

from flask import Flask, Response, jsonify, request

from versioning import ECOSYSTEMS, compare_versions, parse_version


PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

STAGE1_STATE_FORMAT = "exposure-stage1-state-v1"
STAGE1_EXPORT_FORMAT = "exposure-stage1-export-v1"
STAGE2_STATE_FORMAT = "exposure-stage2-state-v1"
STAGE2_EXPORT_FORMAT = "exposure-stage2-export-v1"

STATE_FORMAT = "exposure-stage3-state-v1"
EXPORT_FORMAT = "exposure-stage3-export-v1"
SIGNATURE_FORMAT = "exposure-stage3-export-signature-v1"

IDEMPOTENT_PATHS = {
    "/releases",
    "/advisories",
    "/advisories/{advisory_id}/exploited",
    "/deployments/{deployment_id}/scans",
    "/deployments/{deployment_id}/changes",
    "/tokens",
    "/plans",
    "/yanks",
    "/freezes",
}


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def error_obj(code, message):
    return {"error": {"code": code, "message": message}}


def fix_by_for_severity(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def package_key(ecosystem, package):
    return f"{ecosystem}|{package}"


def parse_package_key(value):
    if not isinstance(value, str) or "|" not in value:
        raise ValueError("invalid package key")
    ecosystem, package = value.split("|", 1)
    if ecosystem not in ECOSYSTEMS:
        raise ValueError("invalid ecosystem in package key")
    if PACKAGE_RE.fullmatch(package) is None:
        raise ValueError("invalid package in package key")
    return ecosystem, package


def migration_signature(payload, secret):
    if isinstance(secret, str):
        secret_bytes = secret.encode("utf-8")
    else:
        secret_bytes = secret
    raw = canonical_json(payload)
    return hmac.new(
        secret_bytes,
        (SIGNATURE_FORMAT + "|" + raw).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def version_in_range(ecosystem, version, range_obj):
    introduced = range_obj["introduced"]
    fixed = range_obj["fixed"]
    if introduced is not None and compare_versions(ecosystem, version, introduced) < 0:
        return False
    if fixed is not None and compare_versions(ecosystem, version, fixed) >= 0:
        return False
    return True


def version_in_ranges(ecosystem, version, ranges):
    for range_obj in ranges:
        if version_in_range(ecosystem, version, range_obj):
            return True
    return False


def migrate_stage1_state_to_stage3(stage1_state):
    migrated = {
        "format": STATE_FORMAT,
        "highest_day": stage1_state["highest_day"],
        "as_of_floor": 0,
        "reset": copy.deepcopy(stage1_state["reset"]),
        "teams": copy.deepcopy(stage1_state["teams"]),
        "deployments": {},
        "roles": copy.deepcopy(stage1_state["roles"]),
        "active_tokens": copy.deepcopy(stage1_state["active_tokens"]),
        "token_history": copy.deepcopy(stage1_state["token_history"]),
        "token_events": copy.deepcopy(stage1_state["token_events"]),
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
        "idempotency": copy.deepcopy(stage1_state["idempotency"]),
    }

    for deployment_id, deployment in stage1_state["deployments"].items():
        packages = [
            {
                "ecosystem": "plain",
                "package": item["package"],
                "version": item["version"],
            }
            for item in deployment["packages"]
        ]
        packages.sort(key=lambda item: (item["ecosystem"], item["package"]))
        migrated["deployments"][deployment_id] = {
            "deployment_id": deployment["deployment_id"],
            "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": packages,
            "last_scan_day": deployment["last_scan_day"],
            "changes": copy.deepcopy(deployment["changes"]),
        }

    for package, versions in stage1_state["releases"].items():
        key = package_key("plain", package)
        migrated["releases"][key] = [
            {"version": version, "yanked_day": None, "requires": []} for version in versions
        ]

    for event in stage1_state["release_events"]:
        migrated["release_events"].append(
            {
                "ecosystem": "plain",
                "package": event["package"],
                "version": event["version"],
                "day": event["day"],
                "requires": [],
            }
        )

    for advisory_id, advisory in stage1_state["advisories"].items():
        migrated["advisories"][advisory_id] = {
            "advisory_id": advisory["advisory_id"],
            "ecosystem": "plain",
            "package": advisory["package"],
            "ranges": copy.deepcopy(advisory["ranges"]),
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    for event in stage1_state["advisory_events"]:
        item = copy.deepcopy(event)
        if item.get("event") == "published":
            item["advisory"]["ecosystem"] = "plain"
        migrated["advisory_events"].append(item)

    for scan_event in stage1_state["scan_events"]:
        migrated["scan_events"].append(
            {
                "deployment_id": scan_event["deployment_id"],
                "day": scan_event["day"],
                "packages": [
                    {
                        "ecosystem": "plain",
                        "package": item["package"],
                        "version": item["version"],
                    }
                    for item in scan_event["packages"]
                ],
            }
        )

    for day_key, plan in stage1_state["plans"].items():
        migrated["plans"][day_key] = {
            "day": plan["day"],
            "slots": plan["slots"],
            "upgrades": [
                {
                    "deployment_id": item["deployment_id"],
                    "ecosystem": "plain",
                    "package": item["package"],
                    "version": item["version"],
                }
                for item in plan["upgrades"]
            ],
        }

    for event in stage1_state["plan_events"]:
        migrated["plan_events"].append(
            {
                "day": event["day"],
                "slots": event["slots"],
                "upgrades": [
                    {
                        "deployment_id": item["deployment_id"],
                        "ecosystem": "plain",
                        "package": item["package"],
                        "version": item["version"],
                    }
                    for item in event["upgrades"]
                ],
            }
        )

    for exposure_key, exposure in stage1_state["exposures_open"].items():
        migrated["exposures_open"][exposure_key] = {
            "deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"],
            "ecosystem": "plain",
            "package": exposure["package"],
            "version": exposure["version"],
            "via": [exposure["package"]],
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
        }

    for history in stage1_state["exposures_history"]:
        migrated["exposures_history"].append(
            {
                "deployment_id": history["deployment_id"],
                "advisory_id": history["advisory_id"],
                "ecosystem": "plain",
                "package": history["package"],
                "version": history["version"],
                "via": [history["package"]],
                "opened_day": history["opened_day"],
                "fix_by": history["fix_by"],
                "closed_day": history["closed_day"],
            }
        )

    return migrated


def migrate_stage2_state_to_stage3(stage2_state):
    migrated = copy.deepcopy(stage2_state)
    migrated["format"] = STATE_FORMAT
    migrated["as_of_floor"] = stage2_state["highest_day"]

    for release_list in migrated.get("releases", {}).values():
        for release in release_list:
            if "requires" not in release:
                release["requires"] = []

    for release_event in migrated.get("release_events", []):
        if "requires" not in release_event:
            release_event["requires"] = []

    for exposure in migrated.get("exposures_open", {}).values():
        if "via" not in exposure:
            exposure["via"] = [exposure["package"]]

    for history in migrated.get("exposures_history", []):
        if "via" not in history:
            history["via"] = [history["package"]]

    return migrated


class ValidationError(Exception):
    pass


class StateStore:
    def __init__(self, state_path):
        self.state_path = state_path
        self.state_dir = os.path.dirname(state_path)
        self.signature_secret_path = f"{state_path}.signature_secret"
        self.lock = threading.RLock()
        os.makedirs(self.state_dir, exist_ok=True)
        self.export_signature_secret = self._load_or_create_signature_secret()
        self.state = self._load_state()

    def _load_or_create_signature_secret(self):
        if os.path.exists(self.signature_secret_path):
            with open(self.signature_secret_path, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
            if token != "":
                return token

        token = secrets.token_hex(32)
        temp_path = f"{self.signature_secret_path}.tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            handle.write(token)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, self.signature_secret_path)

        dir_fd = os.open(self.state_dir, os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        return token

    def _default_state(self):
        return {
            "format": STATE_FORMAT,
            "highest_day": 0,
            "as_of_floor": 0,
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
            "yanks_events": [],
            "freezes": [],
            "freeze_events": [],
            "exposures_open": {},
            "exposures_history": [],
            "idempotency": {},
        }

    def _load_state(self):
        if not os.path.exists(self.state_path):
            return self._default_state()

        with open(self.state_path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)

        if not isinstance(loaded, dict):
            raise ValueError("state must be object")

        state_format = loaded.get("format")
        if state_format == STATE_FORMAT:
            if "as_of_floor" not in loaded:
                loaded["as_of_floor"] = 0
            return loaded
        if state_format == STAGE1_STATE_FORMAT:
            return migrate_stage1_state_to_stage3(loaded)
        if state_format == STAGE2_STATE_FORMAT:
            return migrate_stage2_state_to_stage3(loaded)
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
        if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
            raise ValidationError("invalid id")
        return value

    def _validate_package(self, value):
        if not isinstance(value, str) or PACKAGE_RE.fullmatch(value) is None:
            raise ValidationError("invalid package")
        return value

    def _validate_ecosystem(self, value, *, optional=False):
        if value is None and optional:
            return "plain"
        if not isinstance(value, str) or value not in ECOSYSTEMS:
            raise ValidationError("invalid ecosystem")
        return value

    def _validate_version(self, ecosystem, value):
        try:
            parse_version(ecosystem, value)
        except ValueError as exc:
            raise ValidationError("invalid version") from exc
        return value

    def _validate_windows(self, value):
        if not isinstance(value, list) or len(value) == 0:
            raise ValidationError("windows must be a non-empty list")
        windows = []
        seen = set()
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

    def _validate_range(self, ecosystem, value):
        self._require_exact_fields(value, {"introduced", "fixed"})
        introduced = value["introduced"]
        fixed = value["fixed"]
        if introduced is not None:
            self._validate_version(ecosystem, introduced)
        if fixed is not None:
            self._validate_version(ecosystem, fixed)
        if introduced is not None and fixed is not None:
            if compare_versions(ecosystem, introduced, fixed) >= 0:
                raise ValidationError("introduced must be older than fixed")
        return {"introduced": introduced, "fixed": fixed}

    def _validate_requires(self, ecosystem, package, value):
        if not isinstance(value, list):
            raise ValidationError("requires must be a list")
        if len(value) > 10:
            raise ValidationError("requires must contain at most 10 entries")

        normalized = []
        seen = set()
        for item in value:
            self._require_exact_fields(item, {"package", "range"})
            req_package = self._validate_package(item["package"])
            if req_package == package:
                raise ValidationError("requires may not name the release package")
            if req_package in seen:
                raise ValidationError("requires package listed multiple times")
            seen.add(req_package)
            normalized.append(
                {
                    "package": req_package,
                    "range": self._validate_range(ecosystem, item["range"]),
                }
            )
        return normalized

    def _validate_as_of(self, state, raw_value):
        if raw_value is None:
            return state["highest_day"]
        if not raw_value.isdigit():
            raise ValidationError("invalid as_of")
        as_of = int(raw_value)
        floor = state.get("as_of_floor", 0)
        if as_of < floor or as_of > state["highest_day"]:
            raise ValidationError("invalid as_of")
        return as_of

    def _validate_idempotency_key(self):
        key = request.headers.get("Idempotency-Key")
        if key is None:
            raise ValidationError("missing idempotency key")
        if not isinstance(key, str) or len(key) < 1 or len(key) > 200:
            raise ValidationError("invalid idempotency key")
        return key

    def _canonical_path(self):
        return request.path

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

    def _require_caller(self, state, allowed):
        caller = self._authenticate(state)
        if caller is None:
            return None, self._error(401, "unauthenticated", "missing or unknown token")
        if caller["type"] not in allowed:
            return None, self._error(403, "forbidden", "caller may not perform this operation")
        return caller, None

    def _idempotency_lookup(self, state, caller_scope, key, path, body_canonical):
        caller_records = state["idempotency"].setdefault(caller_scope, {})
        if key not in caller_records:
            return None
        record = caller_records[key]
        if record["path"] != path or record["body"] != body_canonical:
            return "reuse_conflict"
        return record

    def _record_idempotency_response(
        self, state, caller_scope, key, path, body_canonical, status, payload
    ):
        state["idempotency"].setdefault(caller_scope, {})[key] = {
            "path": path,
            "body": body_canonical,
            "status": status,
            "payload": payload,
        }

    def _check_stale_time(self, state, day):
        return day < state["highest_day"]

    def _finalize_day_on_success(self, state, status, day):
        if status in (200, 201) and day > state["highest_day"]:
            state["highest_day"] = day

    def _deployment_payload(self, dep):
        packages = sorted(dep["packages"], key=lambda item: (item["ecosystem"], item["package"]))
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": copy.deepcopy(packages),
            "last_scan_day": dep["last_scan_day"],
        }

    def _advisory_payload(self, advisory):
        return {
            "advisory_id": advisory["advisory_id"],
            "ecosystem": advisory["ecosystem"],
            "package": advisory["package"],
            "ranges": copy.deepcopy(advisory["ranges"]),
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def _exposure_payload(self, state, exposure, *, as_of=None):
        if as_of is None:
            as_of = state["highest_day"]
        advisory = state["advisories"][exposure["advisory_id"]]
        return {
            "deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"],
            "ecosystem": exposure["ecosystem"],
            "package": exposure["package"],
            "version": exposure["version"],
            "via": list(exposure.get("via", [])),
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None and advisory["exploited_day"] <= as_of,
            "overdue": as_of > exposure["fix_by"],
        }

    def _lookup_deployment_for_caller(self, state, caller, deployment_id):
        if not isinstance(deployment_id, str) or ID_RE.fullmatch(deployment_id) is None:
            return None
        dep = state["deployments"].get(deployment_id)
        if dep is None:
            return None
        if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
            return None
        return dep

    def _release_list(self, state, ecosystem, package):
        return state["releases"].setdefault(package_key(ecosystem, package), [])

    def _find_release_entry(self, release_list, ecosystem, version):
        for entry in release_list:
            if compare_versions(ecosystem, entry["version"], version) == 0:
                return entry
        return None

    def _sort_release_list(self, release_list, ecosystem):
        release_list.sort(
            key=cmp_to_key(
                lambda a, b: compare_versions(ecosystem, a["version"], b["version"])
            )
        )

    def _upsert_open_exposure(
        self, state, deployment_id, advisory_id, ecosystem, package, version, via, opened_day
    ):
        key = f"{deployment_id}|{advisory_id}"
        existing = state["exposures_open"].get(key)
        if existing is not None:
            existing["version"] = version
            existing["via"] = list(via)
            return

        advisory = state["advisories"][advisory_id]
        exposure = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "via": list(via),
            "opened_day": opened_day,
            "fix_by": fix_by_for_severity(opened_day, advisory["severity"]),
        }
        state["exposures_open"][key] = exposure
        history = copy.deepcopy(exposure)
        history["closed_day"] = None
        state["exposures_history"].append(history)

    def _close_exposure(self, state, deployment_id, advisory_id, closed_day):
        key = f"{deployment_id}|{advisory_id}"
        removed = state["exposures_open"].pop(key, None)
        if removed is None:
            return
        for history in reversed(state["exposures_history"]):
            if (
                history["deployment_id"] == deployment_id
                and history["advisory_id"] == advisory_id
                and history["closed_day"] is None
            ):
                history["closed_day"] = closed_day
                return

    def _refresh_exposures_for_deployment(self, state, deployment_id, day):
        dep = state["deployments"][deployment_id]
        package_versions = {
            package_key(item["ecosystem"], item["package"]): item["version"]
            for item in dep["packages"]
        }

        for advisory_id, advisory in state["advisories"].items():
            pkey = package_key(advisory["ecosystem"], advisory["package"])
            version = package_versions.get(pkey)
            exposed = (
                version is not None
                and version_in_ranges(advisory["ecosystem"], version, advisory["ranges"])
            )
            if exposed:
                via = self._compute_via(
                    state,
                    {"packages": dep["packages"]},
                    advisory["ecosystem"],
                    advisory["package"],
                )
                self._upsert_open_exposure(
                    state,
                    deployment_id,
                    advisory_id,
                    advisory["ecosystem"],
                    advisory["package"],
                    version,
                    via,
                    day,
                )
            else:
                self._close_exposure(state, deployment_id, advisory_id, day)

    def _open_exposures_for_new_advisory(self, state, advisory_id, day):
        advisory = state["advisories"][advisory_id]
        pkey = package_key(advisory["ecosystem"], advisory["package"])

        for deployment_id, dep in state["deployments"].items():
            package_versions = {
                package_key(item["ecosystem"], item["package"]): item["version"]
                for item in dep["packages"]
            }
            version = package_versions.get(pkey)
            if version is None:
                continue
            if version_in_ranges(advisory["ecosystem"], version, advisory["ranges"]):
                via = self._compute_via(
                    state,
                    {"packages": dep["packages"]},
                    advisory["ecosystem"],
                    advisory["package"],
                )
                self._upsert_open_exposure(
                    state,
                    deployment_id,
                    advisory_id,
                    advisory["ecosystem"],
                    advisory["package"],
                    version,
                    via,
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

    def _released_versions_newer_than(self, state, ecosystem, package, current_version, day):
        releases = self._release_list(state, ecosystem, package)
        out = []
        for entry in releases:
            if entry["yanked_day"] is not None and entry["yanked_day"] <= day:
                continue
            if compare_versions(ecosystem, entry["version"], current_version) > 0:
                out.append(entry)
        return out

    def _deployment_is_frozen(self, state, deployment_id, day):
        for freeze in state["freezes"]:
            if (
                freeze["deployment_id"] == deployment_id
                and freeze["from"] <= day <= freeze["until"]
            ):
                return True
        return False

    def _slot_count(self, upgrades):
        plain_slots = 0
        grouped = set()
        for upgrade in upgrades:
            if upgrade["ecosystem"] == "plain":
                plain_slots += 1
            else:
                grouped.add(
                    (
                        upgrade["ecosystem"],
                        upgrade["package"],
                        upgrade["version"],
                    )
                )
        return plain_slots + len(grouped)

    def _release_requires(self, state, ecosystem, package, version):
        releases = self._release_list(state, ecosystem, package)
        entry = self._find_release_entry(releases, ecosystem, version)
        if entry is None:
            return None
        return entry.get("requires", [])

    def _deployment_package_map(self, deployment):
        return {
            package_key(item["ecosystem"], item["package"]): item["version"]
            for item in deployment["packages"]
        }

    def _compute_via(self, state, deployment, ecosystem, package):
        deployment_map = self._deployment_package_map(deployment)
        target_key = package_key(ecosystem, package)
        if target_key not in deployment_map:
            return []

        edges = {pkey: set() for pkey in deployment_map.keys()}
        reverse = {pkey: set() for pkey in deployment_map.keys()}

        for source_key, source_version in deployment_map.items():
            source_ecosystem, source_package = parse_package_key(source_key)
            requires = self._release_requires(
                state,
                source_ecosystem,
                source_package,
                source_version,
            )
            if requires is None:
                continue
            for req in requires:
                target = package_key(source_ecosystem, req["package"])
                if target in deployment_map:
                    edges[source_key].add(target)
                    reverse[target].add(source_key)

        top_level = [key for key in deployment_map.keys() if len(reverse[key]) == 0]
        top_level.sort()

        via_names = set()
        for root in top_level:
            stack = [root]
            visited = set()
            reaches_target = False
            while stack:
                current = stack.pop()
                if current in visited:
                    continue
                visited.add(current)
                if current == target_key:
                    reaches_target = True
                    break
                for nxt in edges.get(current, set()):
                    if nxt not in visited:
                        stack.append(nxt)
            if reaches_target:
                _, package_name = parse_package_key(root)
                via_names.add(package_name)

        return sorted(via_names)

    def _compose_final_versions(self, deployment, upgrades_by_key):
        final_versions = self._deployment_package_map(deployment)
        for pkey, version in upgrades_by_key.items():
            final_versions[pkey] = version
        return final_versions

    def _available_upgrade_versions(self, state, ecosystem, package, current_version, day):
        available = []
        for entry in self._release_list(state, ecosystem, package):
            if entry["yanked_day"] is not None and entry["yanked_day"] <= day:
                continue
            if compare_versions(ecosystem, entry["version"], current_version) > 0:
                available.append(entry["version"])
        return available

    def _rule3_holds(self, state, deployment, upgrades_by_key, day):
        current_versions = self._deployment_package_map(deployment)
        final_versions = self._compose_final_versions(deployment, upgrades_by_key)

        for pkey, upgraded_version in upgrades_by_key.items():
            if pkey not in current_versions:
                return False
            ecosystem, package = parse_package_key(pkey)
            if compare_versions(ecosystem, upgraded_version, current_versions[pkey]) <= 0:
                return False

            release_entry = self._find_release_entry(
                self._release_list(state, ecosystem, package), ecosystem, upgraded_version
            )
            if release_entry is None:
                return False
            if release_entry["yanked_day"] is not None and release_entry["yanked_day"] <= day:
                return False

        for pkey in upgrades_by_key.keys():
            ecosystem, package = parse_package_key(pkey)
            final_version = final_versions[pkey]
            requires = self._release_requires(state, ecosystem, package, final_version)
            if requires is None:
                return False
            for req in requires:
                req_key = package_key(ecosystem, req["package"])
                req_version = final_versions.get(req_key)
                if req_version is None:
                    return False
                if not version_in_range(ecosystem, req_version, req["range"]):
                    return False

        for source_key, source_version in final_versions.items():
            source_ecosystem, source_package = parse_package_key(source_key)
            requires = self._release_requires(
                state, source_ecosystem, source_package, source_version
            )
            if requires is None:
                return False
            for req in requires:
                target_key = package_key(source_ecosystem, req["package"])
                if target_key not in upgrades_by_key:
                    continue
                target_version = final_versions.get(target_key)
                if target_version is None:
                    return False
                if not version_in_range(source_ecosystem, target_version, req["range"]):
                    return False

        return True

    def _build_dependency_feasible_set(
        self,
        state,
        deployment,
        day,
        base_upgrades,
    ):
        current_versions = self._deployment_package_map(deployment)
        upgrades = dict(base_upgrades)

        for _ in range(128):
            changed = False
            final_versions = self._compose_final_versions(deployment, upgrades)

            for pkey in list(upgrades.keys()):
                ecosystem, package = parse_package_key(pkey)
                current_version = current_versions[pkey]
                target_version = final_versions[pkey]

                release_entry = self._find_release_entry(
                    self._release_list(state, ecosystem, package), ecosystem, target_version
                )
                if release_entry is None:
                    return None
                if release_entry["yanked_day"] is not None and release_entry["yanked_day"] <= day:
                    return None
                if compare_versions(ecosystem, target_version, current_version) <= 0:
                    return None

                for req in release_entry.get("requires", []):
                    req_key = package_key(ecosystem, req["package"])
                    if req_key not in final_versions:
                        return None
                    req_version = final_versions[req_key]
                    if version_in_range(ecosystem, req_version, req["range"]):
                        continue

                    base_version = upgrades.get(req_key, current_versions[req_key])
                    candidates = self._available_upgrade_versions(
                        state,
                        ecosystem,
                        req["package"],
                        current_versions[req_key],
                        day,
                    )
                    selected = None
                    for candidate in candidates:
                        if compare_versions(ecosystem, candidate, base_version) <= 0:
                            continue
                        if version_in_range(ecosystem, candidate, req["range"]):
                            selected = candidate
                            break
                    if selected is None:
                        return None
                    upgrades[req_key] = selected
                    changed = True

            final_versions = self._compose_final_versions(deployment, upgrades)
            for target_key in list(upgrades.keys()):
                target_ecosystem, target_package = parse_package_key(target_key)
                target_version = final_versions[target_key]
                for source_key, source_version in final_versions.items():
                    source_ecosystem, source_package = parse_package_key(source_key)
                    if source_ecosystem != target_ecosystem:
                        continue
                    release_entry = self._find_release_entry(
                        self._release_list(state, source_ecosystem, source_package),
                        source_ecosystem,
                        source_version,
                    )
                    if release_entry is None:
                        return None
                    req_on_target = None
                    for req in release_entry.get("requires", []):
                        if req["package"] == target_package:
                            req_on_target = req
                            break
                    if req_on_target is None:
                        continue
                    if version_in_range(target_ecosystem, target_version, req_on_target["range"]):
                        continue

                    base_version = upgrades.get(source_key, current_versions[source_key])
                    candidates = self._available_upgrade_versions(
                        state,
                        source_ecosystem,
                        source_package,
                        current_versions[source_key],
                        day,
                    )
                    selected = None
                    for candidate in candidates:
                        if compare_versions(source_ecosystem, candidate, base_version) <= 0:
                            continue
                        candidate_entry = self._find_release_entry(
                            self._release_list(state, source_ecosystem, source_package),
                            source_ecosystem,
                            candidate,
                        )
                        if candidate_entry is None:
                            continue
                        req = None
                        for req_item in candidate_entry.get("requires", []):
                            if req_item["package"] == target_package:
                                req = req_item
                                break
                        if req is None or version_in_range(target_ecosystem, target_version, req["range"]):
                            selected = candidate
                            break
                    if selected is None:
                        return None
                    upgrades[source_key] = selected
                    changed = True

            if not changed:
                break
        else:
            return None

        if not self._rule3_holds(state, deployment, upgrades, day):
            return None
        return upgrades

    def _build_feasible_set_for_exposure(self, state, deployment, exposure, day, existing_upgrades):
        current_versions = self._deployment_package_map(deployment)
        final_versions = self._compose_final_versions(deployment, existing_upgrades)

        pkey = package_key(exposure["ecosystem"], exposure["package"])
        current_version = final_versions.get(pkey)
        if current_version is None:
            return None

        advisory = state["advisories"][exposure["advisory_id"]]
        if not version_in_ranges(exposure["ecosystem"], current_version, advisory["ranges"]):
            return dict(existing_upgrades)

        available = self._available_upgrade_versions(
            state,
            exposure["ecosystem"],
            exposure["package"],
            current_versions[pkey],
            day,
        )
        best = None
        best_added = None
        for candidate in available:
            if version_in_ranges(exposure["ecosystem"], candidate, advisory["ranges"]):
                continue

            candidate_upgrades = dict(existing_upgrades)
            previous = candidate_upgrades.get(pkey)
            if previous is not None and compare_versions(exposure["ecosystem"], previous, candidate) != 0:
                continue
            candidate_upgrades[pkey] = candidate

            resolved = self._build_dependency_feasible_set(
                state,
                deployment,
                day,
                candidate_upgrades,
            )
            if resolved is None:
                continue

            preserves_existing = True
            for key, version in existing_upgrades.items():
                if resolved.get(key) != version:
                    preserves_existing = False
                    break
            if not preserves_existing:
                continue

            resolved_final = self._compose_final_versions(deployment, resolved)
            if not version_in_ranges(
                exposure["ecosystem"],
                resolved_final[pkey],
                advisory["ranges"],
            ):
                added_count = len([key for key in resolved.keys() if key not in existing_upgrades])
                if best is None or added_count < best_added:
                    best = resolved
                    best_added = added_count
        return best

    def _deployments_as_of(self, state, as_of):
        reset_deployments = {}
        if state["reset"] is not None:
            for item in state["reset"]["deployments"]:
                reset_deployments[item["deployment_id"]] = item

        scans_by_deployment = {}
        for event in state["scan_events"]:
            if event["day"] > as_of:
                continue
            scans_by_deployment.setdefault(event["deployment_id"], []).append(event)

        as_of_map = {}
        for dep_id, current_dep in state["deployments"].items():
            baseline = reset_deployments.get(dep_id)
            if baseline is None:
                criticality = current_dep["criticality"]
                windows = list(current_dep["windows"])
            else:
                criticality = baseline["criticality"]
                windows = list(baseline["windows"])

            for change in current_dep["changes"]:
                if change["day"] > as_of:
                    continue
                if "criticality" in change:
                    criticality = change["criticality"]
                if "windows" in change:
                    windows = list(change["windows"])

            latest_scan = None
            for scan in scans_by_deployment.get(dep_id, []):
                if latest_scan is None or scan["day"] >= latest_scan["day"]:
                    latest_scan = scan

            packages = []
            last_scan_day = None
            if latest_scan is not None:
                packages = copy.deepcopy(latest_scan["packages"])
                packages.sort(key=lambda item: (item["ecosystem"], item["package"]))
                last_scan_day = latest_scan["day"]

            as_of_map[dep_id] = {
                "deployment_id": dep_id,
                "team_id": current_dep["team_id"],
                "criticality": criticality,
                "windows": windows,
                "packages": packages,
                "last_scan_day": last_scan_day,
            }

        return as_of_map

    def _build_exposures_as_of(self, state, as_of):
        advisories = {
            advisory_id: advisory
            for advisory_id, advisory in state["advisories"].items()
            if advisory["published_day"] <= as_of
        }

        active_history = {}
        for history in state["exposures_history"]:
            if history["opened_day"] > as_of:
                continue
            closed_day = history.get("closed_day")
            if closed_day is not None and closed_day <= as_of:
                continue
            key = f"{history['deployment_id']}|{history['advisory_id']}"
            previous = active_history.get(key)
            if previous is None or history["opened_day"] >= previous["opened_day"]:
                active_history[key] = history

        deployments = self._deployments_as_of(state, as_of)
        open_exposures = {}

        for dep_id, dep in deployments.items():
            dep_packages = {
                package_key(item["ecosystem"], item["package"]): item["version"]
                for item in dep["packages"]
            }

            for advisory_id, advisory in advisories.items():
                pkey = package_key(advisory["ecosystem"], advisory["package"])
                version = dep_packages.get(pkey)
                key = f"{dep_id}|{advisory_id}"
                if version is None or not version_in_ranges(advisory["ecosystem"], version, advisory["ranges"]):
                    open_exposures.pop(key, None)
                    continue

                via = self._compute_via(
                    state,
                    {
                        "packages": dep["packages"],
                    },
                    advisory["ecosystem"],
                    advisory["package"],
                )

                if key in open_exposures:
                    open_exposures[key]["version"] = version
                    open_exposures[key]["via"] = via
                else:
                    history = active_history.get(key)
                    opened_day = as_of
                    fix_by = fix_by_for_severity(as_of, advisory["severity"])
                    if history is not None:
                        opened_day = history["opened_day"]
                        fix_by = history["fix_by"]
                    open_exposures[key] = {
                        "deployment_id": dep_id,
                        "advisory_id": advisory_id,
                        "ecosystem": advisory["ecosystem"],
                        "package": advisory["package"],
                        "version": version,
                        "via": via,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                    }

        return open_exposures, deployments

    def _validate_stage1_state_for_import(self, imported_state):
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

        if imported_state.get("format") != STAGE1_STATE_FORMAT:
            raise ValidationError("invalid stage-1 state format")
        if not is_int(imported_state["highest_day"]) or imported_state["highest_day"] < 0:
            raise ValidationError("invalid highest_day")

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

        roles = imported_state["roles"]
        self._require_exact_fields(roles, {"feed", "scanner", "ops"})
        expected_tokens = {}

        for role_name in ("feed", "scanner", "ops"):
            token = self._validate_token(roles[role_name])
            expected_tokens[token] = {"type": role_name}
            if token not in imported_state["token_history"]:
                raise ValidationError("role token missing from token_history")

        for team_id, team in imported_state["teams"].items():
            self._validate_id(team_id)
            if not isinstance(team, dict):
                raise ValidationError("invalid team")
            self._require_exact_fields(team, {"team_id", "token"})
            if team["team_id"] != team_id:
                raise ValidationError("team key mismatch")
            token = self._validate_token(team["token"])
            expected_tokens[token] = {"type": "team", "team_id": team_id}
            if token not in imported_state["token_history"]:
                raise ValidationError("team token missing from token_history")

        active_tokens = imported_state["active_tokens"]
        if set(active_tokens.keys()) != set(expected_tokens.keys()):
            raise ValidationError("active_tokens does not match current callers")
        for token, expected in expected_tokens.items():
            if active_tokens.get(token) != expected:
                raise ValidationError("active token caller mismatch")

    def _validate_stage2_state_structure(self, imported_state):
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
                "yanks_events",
                "freezes",
                "freeze_events",
                "exposures_open",
                "exposures_history",
                "idempotency",
            },
        )
        if imported_state.get("format") != STAGE2_STATE_FORMAT:
            raise ValidationError("invalid stage-2 state format")
        if not is_int(imported_state["highest_day"]) or imported_state["highest_day"] < 0:
            raise ValidationError("invalid highest_day")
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

    def _validate_stage3_state_structure(self, imported_state):
        self._validate_stage2_state_structure(
            {
                "format": STAGE2_STATE_FORMAT,
                "highest_day": imported_state.get("highest_day"),
                "reset": imported_state.get("reset"),
                "teams": imported_state.get("teams"),
                "deployments": imported_state.get("deployments"),
                "roles": imported_state.get("roles"),
                "active_tokens": imported_state.get("active_tokens"),
                "token_history": imported_state.get("token_history"),
                "token_events": imported_state.get("token_events"),
                "releases": imported_state.get("releases"),
                "release_events": imported_state.get("release_events"),
                "advisories": imported_state.get("advisories"),
                "advisory_events": imported_state.get("advisory_events"),
                "scan_events": imported_state.get("scan_events"),
                "plans": imported_state.get("plans"),
                "plan_events": imported_state.get("plan_events"),
                "yanks_events": imported_state.get("yanks_events"),
                "freezes": imported_state.get("freezes"),
                "freeze_events": imported_state.get("freeze_events"),
                "exposures_open": imported_state.get("exposures_open"),
                "exposures_history": imported_state.get("exposures_history"),
                "idempotency": imported_state.get("idempotency"),
            }
        )
        self._require_exact_fields(
            imported_state,
            {
                "format",
                "highest_day",
                "as_of_floor",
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
                "yanks_events",
                "freezes",
                "freeze_events",
                "exposures_open",
                "exposures_history",
                "idempotency",
            },
        )
        if imported_state.get("format") != STATE_FORMAT:
            raise ValidationError("invalid state format")
        if not is_int(imported_state.get("as_of_floor")) or imported_state["as_of_floor"] < 0:
            raise ValidationError("invalid as_of_floor")
        if imported_state["as_of_floor"] > imported_state["highest_day"]:
            raise ValidationError("invalid as_of_floor")

    def _dashboard_html(self):
        return """<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
  <title>Exposure Dashboard</title>
  <style>
    :root { color-scheme: light; }
    body { margin: 0; font-family: Georgia, 'Times New Roman', serif; background: linear-gradient(160deg,#f5f3ec,#e8ecea); color:#1f2d2a; }
    .page { max-width: 980px; margin: 0 auto; padding: 24px; }
    .card { background: rgba(255,255,255,0.86); border: 1px solid #c8d1cb; border-radius: 14px; padding: 16px; box-shadow: 0 8px 24px rgba(35,58,49,0.08); }
    .controls { display:flex; flex-wrap:wrap; gap:10px; align-items:center; }
    input, select, button { font: inherit; padding: 8px 10px; border-radius: 8px; border: 1px solid #8aa397; }
    button { background:#245946; color:#fff; cursor:pointer; border-color:#1e4a3a; }
    button:hover { background:#1e4a3a; }
    #dashboard-error { color:#7b1f29; margin-top:12px; font-weight:600; }
    .hidden { display:none !important; }
    .summary-grid { display:grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap: 10px; margin-top: 16px; }
    .summary-item { background:#f7faf8; border:1px solid #d2ddd8; border-radius:8px; padding:10px; }
    #exposures { margin-top:14px; display:grid; gap:8px; }
    .exposure-row { background:#fcfdfc; border:1px solid #d5dfda; border-radius:8px; padding:10px; display:grid; grid-template-columns: 2fr 1fr 1fr; gap:10px; }
    .label { font-size: 12px; opacity: .75; text-transform: uppercase; letter-spacing:.03em; }
  </style>
</head>
<body>
  <main class=\"page\">
    <section class=\"card\">
      <h1>Operations Dashboard</h1>
      <div class=\"controls\">
        <input data-testid=\"dashboard-token\" id=\"dashboard-token\" type=\"text\" autocomplete=\"off\" placeholder=\"ops token\">
        <button data-testid=\"dashboard-open\" id=\"dashboard-open\" type=\"button\">Open</button>
        <button data-testid=\"dashboard-refresh\" id=\"dashboard-refresh\" type=\"button\">Refresh</button>
        <label>
          Ecosystem
          <select data-testid=\"exposures-ecosystem\" id=\"exposures-ecosystem\">
            <option value=\"\">all</option>
            <option value=\"plain\">plain</option>
            <option value=\"wren\">wren</option>
            <option value=\"heron\">heron</option>
            <option value=\"crane\">crane</option>
          </select>
        </label>
      </div>

      <div data-testid=\"dashboard-error\" id=\"dashboard-error\" class=\"hidden\"></div>

      <section id=\"summary\" class=\"hidden\">
        <div class=\"summary-grid\">
          <div class=\"summary-item\"><div class=\"label\">Day</div><div data-testid=\"summary-day\" id=\"summary-day\"></div></div>
          <div class=\"summary-item\"><div class=\"label\">Open Exposures</div><div data-testid=\"summary-open-exposures\" id=\"summary-open-exposures\"></div></div>
          <div class=\"summary-item\"><div class=\"label\">Overdue</div><div data-testid=\"summary-overdue\" id=\"summary-overdue\"></div></div>
          <div class=\"summary-item\"><div class=\"label\">Exploited Open</div><div data-testid=\"summary-exploited-open\" id=\"summary-exploited-open\"></div></div>
          <div class=\"summary-item\"><div class=\"label\">Risk</div><div data-testid=\"summary-risk\" id=\"summary-risk\"></div></div>
        </div>
      </section>

      <div data-testid=\"exposures\" id=\"exposures\" class=\"hidden\"></div>
    </section>
  </main>

  <script>
    (() => {
      const tokenInput = document.getElementById('dashboard-token');
      const openBtn = document.getElementById('dashboard-open');
      const refreshBtn = document.getElementById('dashboard-refresh');
      const ecosystemSelect = document.getElementById('exposures-ecosystem');
      const err = document.getElementById('dashboard-error');
      const summaryWrap = document.getElementById('summary');
      const exposuresWrap = document.getElementById('exposures');
      let opened = false;

      function showError(message) {
        err.textContent = message;
        err.classList.remove('hidden');
        summaryWrap.classList.add('hidden');
        exposuresWrap.classList.add('hidden');
        exposuresWrap.textContent = '';
      }

      function hideError() {
        err.textContent = '';
        err.classList.add('hidden');
      }

      function authHeaders() {
        return { Authorization: 'Bearer ' + tokenInput.value };
      }

      async function readJson(url) {
        const response = await fetch(url, { headers: authHeaders() });
        const body = await response.json().catch(() => ({}));
        return { status: response.status, body };
      }

      function writeText(id, value) {
        document.getElementById(id).textContent = String(value);
      }

      function renderExposures(items) {
        exposuresWrap.textContent = '';
        for (const item of items) {
          const key = item.deployment_id + '/' + item.advisory_id;

          const row = document.createElement('div');
          row.className = 'exposure-row';
          row.setAttribute('data-testid', 'exposure-' + key);

          const pkg = document.createElement('div');
          pkg.setAttribute('data-testid', 'exposure-' + key + '-package');
          pkg.textContent = item.ecosystem + ' ' + item.package;

          const version = document.createElement('div');
          version.setAttribute('data-testid', 'exposure-' + key + '-version');
          version.textContent = item.version;

          const due = document.createElement('div');
          due.setAttribute('data-testid', 'exposure-' + key + '-due');
          due.textContent = String(item.fix_by);

          const state = document.createElement('div');
          state.setAttribute('data-testid', 'exposure-' + key + '-state');
          if (item.exploited) {
            state.textContent = 'exploited';
          } else if (item.overdue) {
            state.textContent = 'overdue';
          } else {
            state.textContent = 'open';
          }

          row.appendChild(pkg);
          row.appendChild(version);
          row.appendChild(due);
          row.appendChild(state);
          exposuresWrap.appendChild(row);
        }
      }

      async function loadFleet() {
        const summary = await readJson('/summary');
        if (summary.status !== 200) {
          showError('Invalid operations token.');
          opened = false;
          return;
        }

        const params = new URLSearchParams();
        params.set('limit', '50');
        if (ecosystemSelect.value !== '') {
          params.set('ecosystem', ecosystemSelect.value);
        }

        const exposures = await readJson('/exposures?' + params.toString());
        if (exposures.status !== 200) {
          showError('Unable to load exposures.');
          opened = false;
          return;
        }

        hideError();
        writeText('summary-day', summary.body.day);
        writeText('summary-open-exposures', summary.body.open_exposures);
        writeText('summary-overdue', summary.body.overdue);
        writeText('summary-exploited-open', summary.body.exploited_open);
        writeText('summary-risk', summary.body.risk);
        renderExposures(exposures.body.exposures || []);

        summaryWrap.classList.remove('hidden');
        exposuresWrap.classList.remove('hidden');
        opened = true;
      }

      openBtn.addEventListener('click', () => { loadFleet(); });
      refreshBtn.addEventListener('click', () => {
        if (!opened) {
          loadFleet();
          return;
        }
        loadFleet();
      });
      ecosystemSelect.addEventListener('change', () => {
        if (opened) {
          loadFleet();
        }
      });
    })();
  </script>
</body>
</html>
"""

    def _register_routes(self):
        app = self.app

        @app.get("/health")
        def health():
            return self._json_response({"status": "ok"}, 200)

        @app.get("/dashboard")
        def dashboard():
            return Response(self._dashboard_html(), status=200, mimetype="text/html")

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

                    for item in teams:
                        self._require_exact_fields(item, {"team_id", "token"})
                        team_id = self._validate_id(item["team_id"])
                        token = self._validate_token(item["token"])
                        if team_id in team_map:
                            raise ValidationError("duplicate team")
                        team_map[team_id] = {"team_id": team_id, "token": token}
                        add_token(token, {"type": "team", "team_id": team_id})

                    for item in deployments:
                        self._require_exact_fields(
                            item,
                            {"deployment_id", "team_id", "criticality", "windows"},
                        )
                        deployment_id = self._validate_id(item["deployment_id"])
                        team_id = self._validate_id(item["team_id"])
                        criticality = self._validate_criticality(item["criticality"])
                        windows = self._validate_windows(item["windows"])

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
                        "as_of_floor": 0,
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
                        "yanks_events": [],
                        "freezes": [],
                        "freeze_events": [],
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
                payload = {
                    "format": EXPORT_FORMAT,
                    "state": copy.deepcopy(self.store.state),
                }
                payload["signature"] = migration_signature(
                    payload, self.store.export_signature_secret
                )
                return self._json_response(payload, 200)

        @app.post("/_test/import")
        def test_import():
            with self.store.locked():
                try:
                    body = self._parse_json_body()

                    if body.get("format") == STAGE1_EXPORT_FORMAT:
                        self._require_exact_fields(body, {"format", "state"})
                        imported_state = body["state"]
                        if not isinstance(imported_state, dict):
                            raise ValidationError("imported state must be an object")
                        self._validate_stage1_state_for_import(imported_state)
                        self.store.state = migrate_stage1_state_to_stage3(imported_state)
                        self.store.save()
                        return Response(status=204)

                    if body.get("format") == STAGE2_EXPORT_FORMAT:
                        self._require_exact_fields(body, {"format", "state"}, {"signature"})
                        imported_state = body["state"]
                        if not isinstance(imported_state, dict):
                            raise ValidationError("imported state must be an object")
                        self._validate_stage2_state_structure(imported_state)
                        self.store.state = migrate_stage2_state_to_stage3(imported_state)
                        self.store.save()
                        return Response(status=204)

                    self._require_exact_fields(body, {"format", "state", "signature"})
                    if body["format"] != EXPORT_FORMAT:
                        raise ValidationError("invalid export format")
                    if not isinstance(body["signature"], str) or body["signature"] == "":
                        raise ValidationError("invalid export signature")

                    payload = {"format": body["format"], "state": body["state"]}
                    if (
                        migration_signature(payload, self.store.export_signature_secret)
                        != body["signature"]
                    ):
                        raise ValidationError("invalid export signature")

                    imported_state = body["state"]
                    if not isinstance(imported_state, dict):
                        raise ValidationError("imported state must be an object")
                    self._validate_stage3_state_structure(imported_state)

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
                    self._require_exact_fields(
                        body,
                        {"package", "version", "day"},
                        {"ecosystem", "requires"},
                    )
                    ecosystem = self._validate_ecosystem(body.get("ecosystem"), optional=True)
                    package = self._validate_package(body["package"])
                    version = self._validate_version(ecosystem, body["version"])
                    requires = self._validate_requires(
                        ecosystem,
                        package,
                        body.get("requires", []),
                    )
                    day = self._validate_day(body["day"])
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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

                release_list = self._release_list(state, ecosystem, package)
                if self._find_release_entry(release_list, ecosystem, version) is not None:
                    payload = error_obj("already_released", "release already exists")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                release_list.append(
                    {
                        "version": version,
                        "yanked_day": None,
                        "requires": copy.deepcopy(requires),
                    }
                )
                self._sort_release_list(release_list, ecosystem)

                release_event = {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                    "day": day,
                    "requires": copy.deepcopy(requires),
                }
                state["release_events"].append(copy.deepcopy(release_event))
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
                        {"ecosystem"},
                    )
                    advisory_id = self._validate_id(body["advisory_id"])
                    ecosystem = self._validate_ecosystem(body.get("ecosystem"), optional=True)
                    package = self._validate_package(body["package"])
                    day = self._validate_day(body["day"])

                    ranges = body["ranges"]
                    if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
                        raise ValidationError("ranges must contain 1 to 10 entries")
                    normalized_ranges = [self._validate_range(ecosystem, item) for item in ranges]

                    severity = body["severity"]
                    if not is_int(severity) or severity < 0 or severity > 100:
                        raise ValidationError("severity must be between 0 and 100")

                    likelihood = body["likelihood"]
                    if not is_int(likelihood) or likelihood < 0 or likelihood > 1000:
                        raise ValidationError("likelihood must be between 0 and 1000")

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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
                    "ecosystem": ecosystem,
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
                if advisory is None or ID_RE.fullmatch(advisory_id) is None:
                    return self._error(404, "not_found", "advisory not found")

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"day"})
                    day = self._validate_day(body["day"])
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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
                    {"event": "exploited", "advisory_id": advisory_id, "day": day}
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
                if advisory is None or ID_RE.fullmatch(advisory_id) is None:
                    return self._error(404, "not_found", "advisory not found")
                return self._json_response({"advisory": self._advisory_payload(advisory)}, 200)

        @app.post("/yanks")
        def post_yanks():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"feed"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"package", "version", "day"}, {"ecosystem"})
                    ecosystem = self._validate_ecosystem(body.get("ecosystem"), optional=True)
                    package = self._validate_package(body["package"])
                    version = self._validate_version(ecosystem, body["version"])
                    day = self._validate_day(body["day"])
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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

                release_list = self._release_list(state, ecosystem, package)
                release_entry = self._find_release_entry(release_list, ecosystem, version)
                if release_entry is None:
                    payload = error_obj("unknown_release", "package version has not been released")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)
                if release_entry["yanked_day"] is not None:
                    payload = error_obj("already_yanked", "release already yanked")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 409, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 409)

                release_entry["yanked_day"] = day
                yank = {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": release_entry["version"],
                    "day": day,
                }
                state["yanks_events"].append(copy.deepcopy(yank))
                payload = {"yank": yank}

                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)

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

                    normalized = []
                    seen = set()
                    for item in packages:
                        self._require_exact_fields(item, {"package", "version"}, {"ecosystem"})
                        ecosystem = self._validate_ecosystem(item.get("ecosystem"), optional=True)
                        package = self._validate_package(item["package"])
                        version = self._validate_version(ecosystem, item["version"])
                        pkey = package_key(ecosystem, package)
                        if pkey in seen:
                            raise ValidationError("package listed multiple times")
                        seen.add(pkey)
                        normalized.append(
                            {
                                "ecosystem": ecosystem,
                                "package": package,
                                "version": version,
                            }
                        )

                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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

                for item in normalized:
                    releases = self._release_list(state, item["ecosystem"], item["package"])
                    if self._find_release_entry(releases, item["ecosystem"], item["version"]) is None:
                        payload = error_obj("unknown_release", "package version has not been released")
                        self._record_idempotency_response(
                            state, scope, key, path, body_canonical, 409, payload
                        )
                        self.store.save()
                        return self._json_response(payload, 409)

                normalized.sort(key=lambda item: (item["ecosystem"], item["package"]))
                dep["packages"] = normalized
                dep["last_scan_day"] = day
                state["scan_events"].append(
                    {
                        "deployment_id": deployment_id,
                        "day": day,
                        "packages": copy.deepcopy(normalized),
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

                try:
                    as_of = self._validate_as_of(state, request.args.get("as_of"))
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                dep_as_of = self._deployments_as_of(state, as_of)[deployment_id]
                return self._json_response({"deployment": self._deployment_payload(dep_as_of)}, 200)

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
                    new_criticality = (
                        self._validate_criticality(body["criticality"])
                        if "criticality" in body
                        else None
                    )
                    new_windows = (
                        self._validate_windows(body["windows"]) if "windows" in body else None
                    )
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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

                change = {"day": day}
                if new_criticality is not None:
                    dep["criticality"] = new_criticality
                    change["criticality"] = new_criticality
                if new_windows is not None:
                    dep["windows"] = new_windows
                    change["windows"] = new_windows
                dep["changes"].append(change)

                payload = {"deployment": self._deployment_payload(dep)}
                self._finalize_day_on_success(state, 200, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 200, payload
                )
                self.store.save()
                return self._json_response(payload, 200)

        @app.post("/freezes")
        def post_freezes():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"team", "ops"})
                if auth_error is not None:
                    return auth_error

                try:
                    body = self._parse_json_body()
                    self._require_exact_fields(body, {"deployment_id", "from", "until", "day"})
                    deployment_id = self._validate_id(body["deployment_id"])
                    from_day = self._validate_day(body["from"])
                    until_day = self._validate_day(body["until"])
                    day = self._validate_day(body["day"])
                    if from_day < day:
                        raise ValidationError("from must be at least day")
                    if until_day < from_day:
                        raise ValidationError("until must be at least from")
                    key = self._validate_idempotency_key()
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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

                dep = state["deployments"].get(deployment_id)
                if dep is None:
                    payload = error_obj("not_found", "deployment not found")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 404, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 404)

                if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
                    payload = error_obj("not_found", "deployment not found")
                    self._record_idempotency_response(
                        state, scope, key, path, body_canonical, 404, payload
                    )
                    self.store.save()
                    return self._json_response(payload, 404)

                freeze = {
                    "deployment_id": deployment_id,
                    "from": from_day,
                    "until": until_day,
                    "day": day,
                }
                state["freezes"].append(copy.deepcopy(freeze))
                state["freeze_events"].append(copy.deepcopy(freeze))
                payload = {"freeze": freeze}

                self._finalize_day_on_success(state, 201, day)
                self._record_idempotency_response(
                    state, scope, key, path, body_canonical, 201, payload
                )
                self.store.save()
                return self._json_response(payload, 201)

        @app.get("/exposures")
        def get_exposures():
            with self.store.locked():
                state = self.store.state
                caller, auth_error = self._require_caller(state, {"team", "ops"})
                if auth_error is not None:
                    return auth_error

                deployment_filter = request.args.get("deployment_id")
                if deployment_filter is not None:
                    if ID_RE.fullmatch(deployment_filter) is None:
                        return self._error(422, "validation_failed", "invalid deployment_id")
                    dep = state["deployments"].get(deployment_filter)
                    if dep is None:
                        return self._error(404, "not_found", "deployment not found")
                    if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
                        return self._error(404, "not_found", "deployment not found")

                ecosystem_filter = request.args.get("ecosystem")
                if ecosystem_filter is not None and ecosystem_filter not in ECOSYSTEMS:
                    return self._error(422, "validation_failed", "invalid ecosystem")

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
                    if ID_RE.fullmatch(parts[0]) is None or ID_RE.fullmatch(parts[1]) is None:
                        return self._error(422, "validation_failed", "invalid after cursor")
                    after_pair = (parts[0], parts[1])

                try:
                    as_of = self._validate_as_of(state, request.args.get("as_of"))
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                open_exposures, deployments_as_of = self._build_exposures_as_of(state, as_of)

                exposures = []
                for exposure in open_exposures.values():
                    dep = deployments_as_of.get(exposure["deployment_id"])
                    if dep is None:
                        continue
                    if caller["type"] == "team" and dep["team_id"] != caller["team_id"]:
                        continue
                    if (
                        deployment_filter is not None
                        and exposure["deployment_id"] != deployment_filter
                    ):
                        continue
                    if ecosystem_filter is not None and exposure["ecosystem"] != ecosystem_filter:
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
                    "exposures": [
                        self._exposure_payload(state, item, as_of=as_of) for item in selected
                    ],
                    "has_more": has_more,
                }
                return self._json_response(payload, 200)

        @app.post("/plans")
        def post_plans():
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

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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
                    if self._deployment_is_frozen(state, exposure["deployment_id"], day):
                        continue
                    ranked.append(
                        {
                            "exposure": exposure,
                            "weight": self._exposure_weight(state, exposure, day),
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

                def deployment_upgrade_map(deployment_id):
                    out = {}
                    for upgrade in upgrades:
                        if upgrade["deployment_id"] != deployment_id:
                            continue
                        out[package_key(upgrade["ecosystem"], upgrade["package"])] = upgrade["version"]
                    return out

                while True:
                    added = False

                    for item in ranked:
                        exposure = item["exposure"]
                        deployment_id = exposure["deployment_id"]
                        dep = state["deployments"].get(deployment_id)
                        if dep is None:
                            continue

                        dep_upgrades = deployment_upgrade_map(deployment_id)
                        target_key = package_key(exposure["ecosystem"], exposure["package"])
                        if target_key in dep_upgrades:
                            continue

                        package_versions = self._deployment_package_map(dep)
                        current_version = package_versions.get(target_key)
                        if current_version is None:
                            continue

                        advisory = state["advisories"][exposure["advisory_id"]]

                        for release in self._released_versions_newer_than(
                            state,
                            exposure["ecosystem"],
                            exposure["package"],
                            current_version,
                            day,
                        ):
                            candidate = release["version"]
                            if version_in_ranges(exposure["ecosystem"], candidate, advisory["ranges"]):
                                continue

                            candidate_record = {
                                "deployment_id": deployment_id,
                                "ecosystem": exposure["ecosystem"],
                                "package": exposure["package"],
                                "version": candidate,
                            }
                            if self._slot_count(upgrades + [candidate_record]) > slots:
                                continue

                            next_dep_upgrades = dict(dep_upgrades)
                            next_dep_upgrades[target_key] = candidate
                            if not self._rule3_holds(state, dep, next_dep_upgrades, day):
                                continue

                            upgrades.append(candidate_record)
                            added = True
                            break

                        if added:
                            break

                    if added:
                        continue

                    expanded = False
                    for item in ranked:
                        exposure = item["exposure"]
                        deployment_id = exposure["deployment_id"]
                        dep = state["deployments"].get(deployment_id)
                        if dep is None:
                            continue

                        dep_upgrades = deployment_upgrade_map(deployment_id)
                        target_key = package_key(exposure["ecosystem"], exposure["package"])

                        feasible = self._build_feasible_set_for_exposure(
                            state,
                            dep,
                            exposure,
                            day,
                            dep_upgrades,
                        )
                        if feasible is None:
                            continue

                        delta = {}
                        for pkey, version in feasible.items():
                            if pkey in dep_upgrades:
                                continue
                            delta[pkey] = version
                        if target_key not in feasible or len(delta) == 0:
                            continue

                        next_upgrades = list(upgrades)
                        for pkey, version in sorted(delta.items()):
                            ecosystem, package = parse_package_key(pkey)
                            next_upgrades.append(
                                {
                                    "deployment_id": deployment_id,
                                    "ecosystem": ecosystem,
                                    "package": package,
                                    "version": version,
                                }
                            )

                        if self._slot_count(next_upgrades) > slots:
                            continue

                        upgrades = next_upgrades
                        expanded = True
                        break

                    if expanded:
                        continue

                    break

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

                try:
                    day = self._validate_as_of(state, request.args.get("as_of"))
                except ValidationError as exc:
                    return self._error(422, "validation_failed", str(exc))

                open_exposures_map, deployments_as_of = self._build_exposures_as_of(state, day)
                open_exposures = list(open_exposures_map.values())

                overdue = 0
                exploited_open = 0
                risk = 0
                for exposure in open_exposures:
                    advisory = state["advisories"][exposure["advisory_id"]]
                    if day > exposure["fix_by"]:
                        overdue += 1
                    if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
                        exploited_open += 1
                    dep = deployments_as_of[exposure["deployment_id"]]
                    weight = dep["criticality"] * advisory["severity"]
                    if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
                        weight *= 10
                    if day > exposure["fix_by"]:
                        weight *= 5
                    risk += weight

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

                path = self._canonical_path()
                scope = self._caller_scope(caller)
                body_canonical = canonical_json(body)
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
                    team = state["teams"].get(target["team_id"])
                    if team is None:
                        payload = error_obj("not_found", "team not found")
                        self._record_idempotency_response(
                            state, scope, key, path, body_canonical, 404, payload
                        )
                        self.store.save()
                        return self._json_response(payload, 404)

                    old_token = team["token"]
                    state["active_tokens"].pop(old_token, None)
                    team["token"] = token
                    state["active_tokens"][token] = {
                        "type": "team",
                        "team_id": target["team_id"],
                    }
                    state["token_history"][token] = True
                    state["token_events"].append(
                        {"day": day, "team_id": target["team_id"], "token": token}
                    )
                    payload = {"token": {"team_id": target["team_id"], "day": day}}
                else:
                    role = target["role"]
                    old_token = state["roles"][role]
                    state["active_tokens"].pop(old_token, None)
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
