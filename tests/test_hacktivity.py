from hackerone_mcp.hacktivity import build_query_string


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


def test_build_query_string_since_adds_open_ended_range():
    qs = build_query_string(since="2025-01-01")
    assert qs == "disclosed:true AND latest_disclosable_activity_at:[2025-01-01 TO *]"


def test_build_query_string_until_only_uses_star_lower_bound():
    qs = build_query_string(until="2025-06-01")
    assert qs == "disclosed:true AND latest_disclosable_activity_at:[* TO 2025-06-01]"


def test_build_query_string_since_and_until_range():
    qs = build_query_string(since="2025-01-01", until="2025-06-01")
    assert ("latest_disclosable_activity_at:[2025-01-01 TO 2025-06-01]") in qs


def test_build_query_string_no_dates_has_no_date_clause():
    assert "latest_disclosable_activity_at" not in build_query_string(severity="high")


SORT_RELEVANCE = {"field": "_score", "direction": "DESC"}
SORT_RECENT = {"field": "latest_disclosable_activity_at", "direction": "DESC"}
