from typing import Optional

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

# Small fields kept for a compact program listing (drops the large `policy` blob
# so the full list fits well under the MCP response size cap).
COMPACT_PROGRAM_FIELDS = (
    "handle", "name", "offers_bounties", "submission_state", "state",
)


def summarize_programs(programs: list) -> dict:
    """Aggregate counts over the program list — a tiny payload that answers
    'how many programs / VDPs / bounty programs' without dumping every record."""
    total = len(programs)
    bounty = sum(1 for p in programs if p.get("offers_bounties"))
    by_submission_state: dict = {}
    for p in programs:
        st = p.get("submission_state") or "unknown"
        by_submission_state[st] = by_submission_state.get(st, 0) + 1
    return {
        "total": total,
        "bounty_programs": bounty,
        "vdp_programs": total - bounty,
        "by_submission_state": by_submission_state,
    }


def compact_programs(programs: list) -> list:
    """Project each program down to a few small fields for listing."""
    return [{f: p.get(f) for f in COMPACT_PROGRAM_FIELDS} for p in programs]


COMPACT_REPORT_FIELDS = (
    "id", "title", "state", "created_at", "triaged_at", "closed_at", "disclosed_at",
)


def filter_programs(programs: list, offers_bounties=None,
                    submission_state=None, bookmarked=None) -> list:
    """Return a compact listing of programs matching every non-None filter.
    A None filter is ignored."""
    filters = (
        ("offers_bounties", offers_bounties),
        ("submission_state", submission_state),
        ("bookmarked", bookmarked),
    )
    matched = []
    for p in programs:
        if all(value is None or p.get(field) == value
               for field, value in filters):
            matched.append(p)
    return compact_programs(matched)


def compact_reports(reports: list) -> list:
    """Project each (flattened) report dict to a few summary fields."""
    return [{f: r.get(f) for f in COMPACT_REPORT_FIELDS} for r in reports]


def summarize_scope(scopes: list) -> dict:
    in_scope = [s for s in scopes if s.get("eligible_for_submission")]
    out_of_scope = [s for s in scopes if not s.get("eligible_for_submission")]
    by_asset_type: dict = {}
    for s in in_scope:
        by_asset_type.setdefault(s.get("asset_type", "unknown"), []).append(
            s.get("asset_identifier"))
    return {
        "total": len(scopes),
        "in_scope_count": len(in_scope),
        "out_of_scope_count": len(out_of_scope),
        "bounty_eligible_count": sum(1 for s in in_scope if s.get("eligible_for_bounty")),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "by_asset_type": by_asset_type,
    }


def search_scopes(program_scopes: list, query: str,
                  asset_type: Optional[str] = None,
                  include_out_of_scope: bool = False) -> list:
    """Find assets by keyword. Out-of-scope assets are left out unless asked
    for, and every hit says whether it is in scope, so an asset a program has
    excluded can never be mistaken for a target."""
    q = (query or "").lower()
    results = []
    for entry in program_scopes:
        handle = entry.get("handle")
        for s in entry.get("scopes", []):
            if asset_type and s.get("asset_type") != asset_type:
                continue
            in_scope = bool(s.get("eligible_for_submission"))
            if not in_scope and not include_out_of_scope:
                continue
            identifier = str(s.get("asset_identifier") or "")
            instruction = str(s.get("instruction") or "")
            if q and q not in identifier.lower() and q not in instruction.lower():
                continue
            results.append({
                "handle": handle,
                "asset_identifier": s.get("asset_identifier"),
                "asset_type": s.get("asset_type"),
                "in_scope": in_scope,
                "eligible_for_bounty": s.get("eligible_for_bounty"),
                "max_severity": s.get("max_severity"),
            })
    return results


def rank_programs(programs: list) -> list:
    ranked = []
    for p in programs:
        offers = bool(p.get("offers_bounties"))
        scope_count = int(p.get("scope_count") or 0)
        severity = SEVERITY_WEIGHT.get(str(p.get("max_severity", "")).lower(), 0)
        score = (4 if offers else 0) + min(scope_count, 10) + severity
        ranked.append({**p, "score": score})
    ranked.sort(key=lambda x: x.get("handle", ""))
    ranked.sort(key=lambda x: x["score"], reverse=True)
    return ranked


def format_report(title: str, asset: str, weakness: str,
                  summary: str, steps: str, impact: str) -> str:
    return (
        f"# {title}\n\n"
        f"**Asset:** {asset}\n\n"
        f"**Weakness:** {weakness}\n\n"
        f"## Summary\n{summary}\n\n"
        f"## Steps to Reproduce\n{steps}\n\n"
        f"## Impact\n{impact}\n"
    )
