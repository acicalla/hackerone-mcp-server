from hackerone_mcp.hacktivity import build_query_string, compact_hacktivity


def test_build_query_string_defaults_to_disclosed():
    assert build_query_string() == "disclosed:true"


def test_build_query_string_combines_filters():
    qs = build_query_string(severity="critical", cwe="Cross-site Scripting (XSS)",
                            cve="CVE-2024-1", program="curl", query="login")
    assert qs == ('disclosed:true AND severity_rating:critical AND '
                  'cwe:"Cross-site Scripting (XSS)" AND cve_ids:CVE-2024-1 AND '
                  'team:curl AND login')


def test_build_query_string_quotes_cwe():
    assert 'cwe:"SQL Injection"' in build_query_string(cwe="SQL Injection")


def test_build_query_string_omits_none_filters():
    assert build_query_string(severity="high") == "disclosed:true AND severity_rating:high"


def test_compact_hacktivity_projects_nested_fields():
    nodes = [{
        "severity_rating": "high", "cwe": "XSS", "cve_ids": ["CVE-2024-1"],
        "votes": 5, "total_awarded_amount": 500,
        "reporter": {"username": "alice"},
        "team": {"handle": "curl", "name": "curl"},
        "report": {"title": "Stored XSS", "url": "https://h1/reports/1",
                   "substate": "resolved", "disclosed_at": "2024-01-01",
                   "report_generated_content": {"hacktivity_summary": "a summary"}},
    }]
    out = compact_hacktivity(nodes)
    assert out == [{
        "title": "Stored XSS", "url": "https://h1/reports/1", "substate": "resolved",
        "severity": "high", "cwe": "XSS", "cve_ids": ["CVE-2024-1"],
        "program": "curl", "bounty": 500, "disclosed_at": "2024-01-01",
        "summary": "a summary", "reporter": "alice", "votes": 5,
    }]


def test_compact_hacktivity_handles_missing_nested():
    out = compact_hacktivity([{"severity_rating": "low"}])
    assert out[0]["title"] is None
    assert out[0]["program"] is None
    assert out[0]["severity"] == "low"
