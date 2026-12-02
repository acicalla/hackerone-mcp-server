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
