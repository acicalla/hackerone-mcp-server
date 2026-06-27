# tests/test_analysis.py
from hackerone_mcp.analysis import (
    summarize_scope, search_scopes, rank_programs, format_report,
)

SCOPES = [
    {"asset_type": "URL", "asset_identifier": "app.acme.com",
     "eligible_for_submission": True, "eligible_for_bounty": True,
     "max_severity": "critical", "instruction": "main app"},
    {"asset_type": "URL", "asset_identifier": "old.acme.com",
     "eligible_for_submission": False, "eligible_for_bounty": False,
     "max_severity": "none", "instruction": "legacy"},
    {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.acme.app",
     "eligible_for_submission": True, "eligible_for_bounty": False,
     "max_severity": "high", "instruction": "android"},
]

def test_summarize_scope_counts():
    s = summarize_scope(SCOPES)
    assert s["total"] == 3
    assert s["in_scope_count"] == 2
    assert s["out_of_scope_count"] == 1
    assert s["bounty_eligible_count"] == 1
    assert set(s["by_asset_type"]) == {"URL", "GOOGLE_PLAY_APP_ID"}

def test_search_scopes_by_query():
    entries = [{"handle": "acme", "scopes": SCOPES}]
    results = search_scopes(entries, "app.acme")
    assert len(results) == 1
    assert results[0]["handle"] == "acme"
    assert results[0]["asset_identifier"] == "app.acme.com"

def test_search_scopes_filters_by_asset_type():
    entries = [{"handle": "acme", "scopes": SCOPES}]
    results = search_scopes(entries, "", asset_type="GOOGLE_PLAY_APP_ID")
    assert [r["asset_identifier"] for r in results] == ["com.acme.app"]


def test_search_scopes_matches_instruction_field():
    entries = [{"handle": "acme", "scopes": SCOPES}]
    results = search_scopes(entries, "legacy")
    assert len(results) == 1
    assert results[0]["asset_identifier"] == "old.acme.com"


def test_rank_programs_tie_break_by_handle():
    programs = [
        {"handle": "beta", "offers_bounties": True, "scope_count": 5, "max_severity": "medium"},
        {"handle": "alpha", "offers_bounties": True, "scope_count": 5, "max_severity": "medium"},
    ]
    ranked = rank_programs(programs)
    assert ranked[0]["score"] == ranked[1]["score"]
    assert ranked[0]["handle"] == "alpha"
    assert ranked[1]["handle"] == "beta"


def test_rank_programs_orders_by_score():
    programs = [
        {"handle": "low", "offers_bounties": False, "scope_count": 1, "max_severity": "low"},
        {"handle": "high", "offers_bounties": True, "scope_count": 8, "max_severity": "critical"},
    ]
    ranked = rank_programs(programs)
    assert ranked[0]["handle"] == "high"
    assert ranked[0]["score"] > ranked[1]["score"]

def test_format_report_contains_sections():
    md = format_report("XSS", "app.acme.com", "Reflected XSS",
                       "summary text", "1. do x", "account takeover")
    assert "# XSS" in md
    assert "## Steps to Reproduce" in md
    assert "account takeover" in md
