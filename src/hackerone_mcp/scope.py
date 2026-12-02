# src/hackerone_mcp/scope.py
"""Decide whether a target is inside a program's structured scope.

This is the piece a scope gate relies on, so every ambiguous case is resolved
toward "not in scope":

  * Default deny: a target is in scope only if an asset that is eligible for
    submission matches it.
  * Out-of-scope assets win over in-scope ones (e.g. `*.example.com` in scope
    and `blog.example.com` out of scope => blog.example.com is denied).
  * `*.example.com` covers subdomains, not the apex `example.com`.
  * A plain host entry (`app.example.com`) covers exactly that host.
  * Only network asset types (URL, WILDCARD, DOMAIN, CIDR, IP_ADDRESS, API)
    can put a target in scope. Free-text types such as OTHER can only take a
    target out of scope.
  * Wildcards in the registrable part of a name (`example.*`) are never
    auto-approved; they are reported for a human to decide.
  * Hostnames are never resolved. An IP address is in scope only if the
    program lists that IP or a range containing it.
  * Targets that URL parsers disagree about (backslashes, whitespace, control
    or non-ASCII characters) are rejected.

No network access happens here; callers pass in the scope data.
"""
import ipaddress
import re
from typing import Any, Optional
from urllib.parse import urlsplit

NETWORK_ASSET_TYPES = frozenset(
    {"URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS", "API"})
_ALLOWED_SCHEMES = frozenset({"", "http", "https", "ws", "wss"})

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_HOST_PATTERN_RE = re.compile(r"^[a-z0-9*]([a-z0-9*.-]*[a-z0-9*])?$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_BAD_TARGET_CHARS = re.compile(r"[\s\\\x00-\x1f\x7f]")
# Common second-level public suffixes under two-letter country TLDs.
_SECOND_LEVEL_SUFFIXES = frozenset(
    {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "mil"})


class TargetError(ValueError):
    pass


# --------------------------------------------------------------------- target
def parse_target(target: Any) -> dict:
    """Normalize a host, host:port, URL, IP or CIDR into a comparable form."""
    raw = str(target or "").strip()
    if not raw:
        raise TargetError("Empty target.")
    if _BAD_TARGET_CHARS.search(raw):
        raise TargetError(
            "Target contains whitespace, a backslash or a control character.")
    if not raw.isascii():
        raise TargetError(
            "Target contains non-ASCII characters; use the punycode form.")
    if "*" in raw:
        raise TargetError("Target must be a concrete host, URL, IP or CIDR.")

    # Bare IP or CIDR.
    try:
        if "/" in raw and "://" not in raw:
            net = ipaddress.ip_network(raw, strict=False)
            return {"kind": "network", "network": net, "normalized": str(net)}
        addr = ipaddress.ip_address(raw.strip("[]"))
        return {"kind": "ip", "ip": addr, "normalized": str(addr)}
    except ValueError:
        pass

    parts = urlsplit(raw if "://" in raw else "//" + raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise TargetError(f"Unsupported scheme '{scheme}'.")
    if parts.username is not None or parts.password is not None:
        raise TargetError("Target must not contain user info ('user@host').")
    try:
        host = (parts.hostname or "").lower().rstrip(".")
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise TargetError(f"Malformed target: {exc}") from exc
    if not host:
        raise TargetError("Could not find a host in the target.")

    try:
        addr = ipaddress.ip_address(host)
        return {"kind": "ip", "ip": addr, "normalized": str(addr)}
    except ValueError:
        pass

    if not _HOST_RE.match(host) or ".." in host:
        raise TargetError(f"'{host}' is not a valid hostname.")
    explicit_path = parts.path not in ("", "/")
    return {"kind": "host", "host": host, "path": parts.path or "/",
            "explicit_path": explicit_path, "normalized": host}


# ------------------------------------------------------------------- patterns
def _host_regex(pattern: str) -> re.Pattern:
    """Compile a scope host pattern. A leading `*.` (or a leading `*` glued to
    the name) means one or more whole subdomain labels; any other `*` matches
    within a single label only, so it can never cross a dot."""
    if pattern.startswith("*."):
        prefix, rest = r"(?:[a-z0-9-]+\.)+", pattern[2:]
    elif pattern.startswith("*"):
        # `*example.com` is a common typo for `*.example.com`. Treat it as
        # whole-label subdomains (plus the apex), never as a partial label,
        # so it cannot match `evilexample.com`.
        prefix, rest = r"(?:[a-z0-9-]+\.)*", pattern[1:].lstrip(".")
    else:
        prefix, rest = "", pattern
    body = "".join(r"[a-z0-9-]+" if ch == "*" else re.escape(ch) for ch in rest)
    return re.compile(f"^{prefix}{body}$")


def _is_broad(pattern: str) -> bool:
    """True when a wildcard could span registrable domains: a `*` in the last
    two labels (`example.*`), or a subdomain wildcard whose fixed part is only
    a public suffix (`*.com`, `*.co.uk`)."""
    if "*" not in pattern:
        return False
    rest = pattern[1:].lstrip(".") if pattern.startswith("*") else pattern
    labels = rest.split(".")
    if any("*" in label for label in labels[-2:]):
        return True
    if len(labels) < 2:
        return True
    return (len(labels) == 2 and len(labels[1]) == 2
            and labels[0] in _SECOND_LEVEL_SUFFIXES)


def parse_asset(identifier: Any) -> list:
    """Turn an asset identifier into zero or more match patterns.

    Identifiers are free text in practice (`*.a.com`, `https://a.com/app/*`,
    `10.0.0.0/8`, `a.com, b.com`), so tokens that do not look like a host
    pattern or a network are ignored rather than guessed at."""
    patterns = []
    for token in re.split(r"[,\s]+", str(identifier or "").strip()):
        token = token.strip("'\"()[]<>;")
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
            patterns.append({"kind": "net", "network": net, "raw": token})
            continue
        except ValueError:
            pass
        rest = _SCHEME_RE.sub("", token)
        cut = len(rest)
        for sep in "/?#":
            idx = rest.find(sep)
            if idx != -1:
                cut = min(cut, idx)
        host, tail = rest[:cut], rest[cut:]
        host = re.sub(r":(\d+|\*)$", "", host).lower().rstrip(".")
        if (not host or "." not in host or ".." in host
                or not _HOST_PATTERN_RE.match(host)
                or not re.search(r"[a-z0-9]", host)):
            continue
        path_prefix: Optional[str] = None
        if tail.startswith("/"):
            path = tail.split("?", 1)[0].split("#", 1)[0].rstrip("*")
            if path not in ("", "/"):
                path_prefix = path
        patterns.append({"kind": "host", "regex": _host_regex(host),
                         "host": host, "path_prefix": path_prefix,
                         "broad": _is_broad(host), "raw": token})
    return patterns


def _matches(target: dict, pattern: dict, blocking: bool) -> bool:
    """`blocking` is True when testing an out-of-scope entry, where the wider
    reading (overlap) is the safe one."""
    if target["kind"] == "host":
        if pattern["kind"] != "host" or not pattern["regex"].match(target["host"]):
            return False
        prefix = pattern["path_prefix"]
        if prefix is None:
            return True
        if not target["explicit_path"]:
            # Bare host vs. a path-limited entry: the entry does not cover the
            # whole host, so it neither approves nor blocks it.
            return False
        return target["path"].startswith(prefix)
    if pattern["kind"] != "net":
        return False
    net = pattern["network"]
    if target["kind"] == "ip":
        return target["ip"].version == net.version and target["ip"] in net
    tnet = target["network"]
    if tnet.version != net.version:
        return False
    return tnet.overlaps(net) if blocking else tnet.subnet_of(net)


def _entry(scope: dict) -> dict:
    return {
        "structured_scope_id": scope.get("id"),
        "asset_identifier": scope.get("asset_identifier"),
        "asset_type": scope.get("asset_type"),
        "eligible_for_bounty": scope.get("eligible_for_bounty"),
        "max_severity": scope.get("max_severity"),
        "instruction": scope.get("instruction"),
    }


def most_specific(matches: list) -> Optional[dict]:
    """The entry that governs a target matched by several: a concrete host or
    address beats a wildcard or range, and on a tie the stricter entry (not
    bounty eligible) wins, so the answer never overstates what applies."""
    if not matches:
        return None
    def rank(entry: dict) -> tuple:
        identifier = str(entry.get("asset_identifier") or "")
        general = "*" in identifier or "/" in identifier.split("://")[-1].rstrip("/*")
        return (general, bool(entry.get("eligible_for_bounty")))
    return sorted(matches, key=rank)[0]


# ------------------------------------------------------------------- decision
def check_target(target: Any, scopes: list, program: Optional[dict] = None) -> dict:
    """Return a decision dict. `in_scope` is True only for an unambiguous match
    against an asset that is eligible for submission, on a program that is
    open for submissions."""
    result = {"in_scope": False, "decision": "", "reason": "",
              "target": str(target or ""), "normalized": None,
              "matched_in_scope": [], "matched_out_of_scope": [], "notes": []}
    try:
        parsed = parse_target(target)
    except TargetError as exc:
        result.update(decision="invalid_target", reason=str(exc))
        return result
    result["normalized"] = parsed["normalized"]

    if program is not None:
        state = program.get("submission_state")
        if state != "open":
            result.update(
                decision="program_not_open",
                reason=(f"Program submission_state is '{state}', not 'open'. "
                        "Do not test."))
            return result

    needs_review, path_limited, apex_hint = [], [], []
    for scope in scopes or []:
        eligible = bool(scope.get("eligible_for_submission"))
        asset_type = str(scope.get("asset_type") or "").upper()
        if eligible and asset_type not in NETWORK_ASSET_TYPES:
            continue
        for pattern in parse_asset(scope.get("asset_identifier")):
            if _matches(parsed, pattern, blocking=not eligible):
                if not eligible:
                    result["matched_out_of_scope"].append(_entry(scope))
                elif pattern.get("broad"):
                    needs_review.append(_entry(scope))
                else:
                    result["matched_in_scope"].append(_entry(scope))
                break
            if not eligible or pattern["kind"] != "host" or parsed["kind"] != "host":
                continue
            if (pattern["path_prefix"] and not parsed["explicit_path"]
                    and pattern["regex"].match(parsed["host"])):
                path_limited.append(pattern["raw"])
            if pattern["host"].startswith("*.") and pattern["host"][2:] == parsed["host"]:
                apex_hint.append(pattern["raw"])

    if result["matched_out_of_scope"]:
        result.update(decision="out_of_scope",
                      reason="Target matches an asset the program lists as out of scope.")
    elif result["matched_in_scope"]:
        result.update(in_scope=True, decision="in_scope",
                      reason="Target matches an in-scope asset.")
        governing = most_specific(result["matched_in_scope"])
        result["governing_asset"] = governing
        if not governing.get("eligible_for_bounty"):
            result["notes"].append(
                "In scope for submission, but not marked eligible for bounty.")
    elif needs_review:
        result.update(
            decision="needs_human_review",
            reason=("Target only matches a very broad wildcard. Not approved "
                    "automatically; a person must confirm ownership."))
        result["notes"].append(
            "Broad wildcard entries: "
            + ", ".join(str(m["asset_identifier"]) for m in needs_review))
    else:
        result.update(decision="no_match",
                      reason="No in-scope asset matches this target (default deny).")

    if not result["in_scope"]:
        if path_limited:
            result["notes"].append(
                "Only specific paths on this host are in scope: "
                + ", ".join(sorted(set(path_limited)))
                + ". Check a full URL instead of the bare host.")
        if apex_hint:
            result["notes"].append(
                "A wildcard covers subdomains of this name but not the name "
                "itself: " + ", ".join(sorted(set(apex_hint))))
    if parsed["kind"] in ("ip", "network"):
        result["notes"].append(
            "IP targets are matched only against IPs and ranges the program "
            "lists; hostnames are never resolved.")
    return result
