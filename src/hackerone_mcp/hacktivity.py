from typing import Optional


def build_query_string(query: Optional[str] = None, severity: Optional[str] = None,
                       cwe: Optional[str] = None, cve: Optional[str] = None,
                       program: Optional[str] = None, disclosed: bool = True) -> str:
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
    if query:
        clauses.append(query)
    return " AND ".join(clauses) if clauses else "disclosed:true"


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
