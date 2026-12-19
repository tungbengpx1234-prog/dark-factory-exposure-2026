import re
from functools import cmp_to_key


ECOSYSTEMS = {"plain", "wren", "heron", "crane"}


NUMBER_RE = re.compile(r"^(0|[1-9]\d{0,8})$")
PLAIN_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
IDENT_RE = re.compile(r"^[0-9A-Za-z-]+$")


def _is_number_token(text):
    return NUMBER_RE.fullmatch(text) is not None


def _parse_plain(version):
    match = PLAIN_RE.fullmatch(version)
    if match is None:
        raise ValueError("invalid plain version")
    return tuple(int(part) for part in match.groups())


def _parse_wren(version):
    build = None
    main = version
    if "+" in main:
        main, build = main.split("+", 1)
        if build == "":
            raise ValueError("invalid wren build metadata")

    prerelease = None
    if "-" in main:
        core, prerelease = main.split("-", 1)
        if prerelease == "":
            raise ValueError("invalid wren pre-release")
    else:
        core = main

    core_match = PLAIN_RE.fullmatch(core)
    if core_match is None:
        raise ValueError("invalid wren core version")
    core_parts = tuple(int(part) for part in core_match.groups())

    prerelease_parts = None
    if prerelease is not None:
        identifiers = prerelease.split(".")
        parsed = []
        for ident in identifiers:
            if ident == "" or IDENT_RE.fullmatch(ident) is None:
                raise ValueError("invalid wren pre-release identifier")
            if ident.isdigit():
                if not _is_number_token(ident):
                    raise ValueError("invalid numeric pre-release identifier")
                parsed.append(("num", int(ident)))
            else:
                parsed.append(("str", ident))
        prerelease_parts = parsed

    if build is not None:
        for ident in build.split("."):
            if ident == "" or IDENT_RE.fullmatch(ident) is None:
                raise ValueError("invalid wren build identifier")

    return {
        "core": core_parts,
        "prerelease": prerelease_parts,
    }


HERON_RE = re.compile(
    r"^(?:(?P<epoch>0|[1-9]\d{0,8})!)?"
    r"(?P<release>(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){0,4})"
    r"(?:(?P<suffix>a|b|rc|\.post|\.dev)(?P<suffix_num>0|[1-9]\d{0,8}))?$"
)


def _parse_heron(version):
    match = HERON_RE.fullmatch(version)
    if match is None:
        raise ValueError("invalid heron version")

    epoch_text = match.group("epoch")
    epoch = int(epoch_text) if epoch_text is not None else 0

    release_parts = [int(part) for part in match.group("release").split(".")]
    suffix_kind = match.group("suffix")
    suffix_num = match.group("suffix_num")

    if suffix_kind is None:
        suffix = ("none", 0)
    elif suffix_kind == ".dev":
        suffix = ("dev", int(suffix_num))
    elif suffix_kind == ".post":
        suffix = ("post", int(suffix_num))
    else:
        suffix = (suffix_kind, int(suffix_num))

    return {
        "epoch": epoch,
        "release": release_parts,
        "suffix": suffix,
    }


CRANE_RE = re.compile(
    r"^(?:(?P<epoch>0|[1-9]\d{0,8}):)?"
    r"(?P<upstream>[0-9A-Za-z.+~]+)"
    r"(?:-(?P<revision>[0-9A-Za-z.+~]+))?$"
)


def _validate_crane_part(part):
    if part == "":
        raise ValueError("invalid crane part")
    i = 0
    while i < len(part):
        if part[i].isdigit():
            j = i
            while j < len(part) and part[j].isdigit():
                j += 1
            if j - i > 9:
                raise ValueError("crane numeric run too long")
            i = j
        else:
            i += 1


def _parse_crane(version):
    match = CRANE_RE.fullmatch(version)
    if match is None:
        raise ValueError("invalid crane version")

    epoch_text = match.group("epoch")
    epoch = int(epoch_text) if epoch_text is not None else 0

    upstream = match.group("upstream")
    if not upstream[0].isdigit():
        raise ValueError("crane upstream must start with digit")
    revision = match.group("revision") or "0"

    _validate_crane_part(upstream)
    _validate_crane_part(revision)

    return {
        "epoch": epoch,
        "upstream": upstream,
        "revision": revision,
    }


def parse_version(ecosystem, version):
    if ecosystem not in ECOSYSTEMS:
        raise ValueError("unknown ecosystem")
    if not isinstance(version, str):
        raise ValueError("version must be string")
    if len(version) > 64:
        raise ValueError("version too long")

    if ecosystem == "plain":
        return _parse_plain(version)
    if ecosystem == "wren":
        return _parse_wren(version)
    if ecosystem == "heron":
        return _parse_heron(version)
    return _parse_crane(version)


def _cmp(a, b):
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def _compare_wren(a, b):
    core_cmp = _cmp(a["core"], b["core"])
    if core_cmp != 0:
        return core_cmp

    a_pre = a["prerelease"]
    b_pre = b["prerelease"]

    if a_pre is None and b_pre is None:
        return 0
    if a_pre is None:
        return 1
    if b_pre is None:
        return -1

    common = min(len(a_pre), len(b_pre))
    for idx in range(common):
        ai = a_pre[idx]
        bi = b_pre[idx]
        if ai == bi:
            continue
        if ai[0] == "num" and bi[0] == "num":
            return _cmp(ai[1], bi[1])
        if ai[0] == "str" and bi[0] == "str":
            return _cmp(ai[1], bi[1])
        # Stage-2 rule: numeric identifier is newer than alphanumeric.
        return 1 if ai[0] == "num" else -1

    return _cmp(len(a_pre), len(b_pre))


HERON_SUFFIX_ORDER = {
    "dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    "none": 4,
    "post": 5,
}


def _compare_heron(a, b):
    epoch_cmp = _cmp(a["epoch"], b["epoch"])
    if epoch_cmp != 0:
        return epoch_cmp

    max_len = max(len(a["release"]), len(b["release"]))
    for idx in range(max_len):
        av = a["release"][idx] if idx < len(a["release"]) else 0
        bv = b["release"][idx] if idx < len(b["release"]) else 0
        piece_cmp = _cmp(av, bv)
        if piece_cmp != 0:
            return piece_cmp

    a_kind, a_num = a["suffix"]
    b_kind, b_num = b["suffix"]
    kind_cmp = _cmp(HERON_SUFFIX_ORDER[a_kind], HERON_SUFFIX_ORDER[b_kind])
    if kind_cmp != 0:
        return kind_cmp
    return _cmp(a_num, b_num)


def _crane_char_key(ch):
    if ch is None:
        return (1, "")
    if ch == "~":
        return (0, "")
    if ch.isalpha():
        return (2, ch)
    if ch == ".":
        return (3, "")
    if ch == "+":
        return (4, "")
    raise ValueError("invalid crane non-digit character")


def _compare_crane_non_digit_runs(a_run, b_run):
    limit = max(len(a_run), len(b_run))
    for idx in range(limit):
        a_ch = a_run[idx] if idx < len(a_run) else None
        b_ch = b_run[idx] if idx < len(b_run) else None
        if a_ch == b_ch:
            continue
        a_key = _crane_char_key(a_ch)
        b_key = _crane_char_key(b_ch)
        return _cmp(a_key, b_key)
    return 0


def _compare_crane_parts(a_part, b_part):
    a_i = 0
    b_i = 0

    while a_i < len(a_part) or b_i < len(b_part):
        a_j = a_i
        while a_j < len(a_part) and not a_part[a_j].isdigit():
            a_j += 1
        b_j = b_i
        while b_j < len(b_part) and not b_part[b_j].isdigit():
            b_j += 1

        non_digit_cmp = _compare_crane_non_digit_runs(a_part[a_i:a_j], b_part[b_i:b_j])
        if non_digit_cmp != 0:
            return non_digit_cmp

        a_i = a_j
        b_i = b_j

        a_j = a_i
        while a_j < len(a_part) and a_part[a_j].isdigit():
            a_j += 1
        b_j = b_i
        while b_j < len(b_part) and b_part[b_j].isdigit():
            b_j += 1

        a_digits = a_part[a_i:a_j]
        b_digits = b_part[b_i:b_j]
        a_num = int(a_digits) if a_digits != "" else 0
        b_num = int(b_digits) if b_digits != "" else 0
        digit_cmp = _cmp(a_num, b_num)
        if digit_cmp != 0:
            return digit_cmp

        a_i = a_j
        b_i = b_j

    return 0


def _compare_crane(a, b):
    epoch_cmp = _cmp(a["epoch"], b["epoch"])
    if epoch_cmp != 0:
        return epoch_cmp

    upstream_cmp = _compare_crane_parts(a["upstream"], b["upstream"])
    if upstream_cmp != 0:
        return upstream_cmp

    return _compare_crane_parts(a["revision"], b["revision"])


def compare_versions(ecosystem, version_a, version_b):
    parsed_a = parse_version(ecosystem, version_a)
    parsed_b = parse_version(ecosystem, version_b)

    if ecosystem == "plain":
        return _cmp(parsed_a, parsed_b)
    if ecosystem == "wren":
        return _compare_wren(parsed_a, parsed_b)
    if ecosystem == "heron":
        return _compare_heron(parsed_a, parsed_b)
    return _compare_crane(parsed_a, parsed_b)


def sort_versions(ecosystem, versions):
    return sorted(versions, key=cmp_to_key(lambda a, b: compare_versions(ecosystem, a, b)))
