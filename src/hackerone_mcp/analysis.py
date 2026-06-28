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
                  asset_type: Optional[str] = None) -> list:
    q = (query or "").lower()
    results = []
    for entry in program_scopes:
        handle = entry.get("handle")
        for s in entry.get("scopes", []):
            if asset_type and s.get("asset_type") != asset_type:
                continue
            identifier = str(s.get("asset_identifier") or "")
            instruction = str(s.get("instruction") or "")
            if q and q not in identifier.lower() and q not in instruction.lower():
                continue
            results.append({
                "handle": handle,
                "asset_identifier": s.get("asset_identifier"),
                "asset_type": s.get("asset_type"),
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
