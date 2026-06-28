from typing import Optional


def build_query_string(query: Optional[str] = None, severity: Optional[str] = None,
                       cwe: Optional[str] = None, cve: Optional[str] = None,
                       program: Optional[str] = None, disclosed: bool = True,
                       since: Optional[str] = None, until: Optional[str] = None) -> str:
    clauses = []
    if disclosed:
        clauses.append("disclosed:true")
    if severity:
        clauses.append(f"severity_rating:{severity}")
    if cwe:
        clauses.append(f'cwe:"{cwe}"')
    if cve:
        clauses.append(f"cve_ids:{cve}")
    if program:
        clauses.append(f"team:{program}")
    if since or until:
        lower = since or "*"
        upper = until or "*"
        clauses.append(f"latest_disclosable_activity_at:[{lower} TO {upper}]")
    if query:
        clauses.append(query)
    return " AND ".join(clauses) if clauses else "disclosed:true"


_SORT_RELEVANCE = {"field": "_score", "direction": "DESC"}
_SORT_RECENT = {"field": "latest_disclosable_activity_at", "direction": "DESC"}


def choose_sort(sort: Optional[str] = None, has_query: bool = False) -> dict:
    if sort == "relevance":
        return dict(_SORT_RELEVANCE)
    if sort == "recent":
        return dict(_SORT_RECENT)
    # default / unknown: relevance only when there is a free-text query
    return dict(_SORT_RELEVANCE) if has_query else dict(_SORT_RECENT)


def compact_hacktivity(nodes: list) -> list:
    out = []
    for n in nodes:
        report = n.get("report") or {}
        team = n.get("team") or {}
        reporter = n.get("reporter") or {}
        rgc = report.get("report_generated_content") or {}
        out.append({
            "title": report.get("title"),
            "url": report.get("url"),
            "substate": report.get("substate"),
            "severity": n.get("severity_rating"),
            "cwe": n.get("cwe"),
            "cve_ids": n.get("cve_ids"),
            "program": team.get("handle"),
            "bounty": n.get("total_awarded_amount"),
            "disclosed_at": report.get("disclosed_at"),
            "summary": rgc.get("hacktivity_summary"),
            "reporter": reporter.get("username"),
            "votes": n.get("votes"),
        })
    return out
