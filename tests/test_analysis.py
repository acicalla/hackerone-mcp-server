# tests/test_analysis.py
from hackerone_mcp.analysis import (
    summarize_scope, search_scopes, rank_programs, format_report,
    summarize_programs, compact_programs, filter_programs, compact_reports,
)

PROGRAMS = [
    {"handle": "a", "name": "A", "offers_bounties": True, "submission_state": "open",
     "state": "public_mode", "policy": "x" * 5000},
    {"handle": "b", "name": "B", "offers_bounties": False, "submission_state": "open",
     "state": "public_mode", "policy": "y" * 5000},
    {"handle": "c", "name": "C", "offers_bounties": False, "submission_state": "paused",
     "state": "public_mode", "policy": "z" * 5000},
]


def test_summarize_programs_counts_vdps():
    s = summarize_programs(PROGRAMS)
    assert s["total"] == 3
    assert s["bounty_programs"] == 1
    assert s["vdp_programs"] == 2
    assert s["by_submission_state"] == {"open": 2, "paused": 1}


def test_compact_programs_drops_policy():
    compact = compact_programs(PROGRAMS)
    assert compact[0] == {"handle": "a", "name": "A", "offers_bounties": True,
                          "submission_state": "open", "state": "public_mode"}
    assert all("policy" not in p for p in compact)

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
    assert search_scopes(entries, "legacy") == []  # out of scope: hidden
    results = search_scopes(entries, "legacy", include_out_of_scope=True)
    assert len(results) == 1
    assert results[0]["asset_identifier"] == "old.acme.com"
    assert results[0]["in_scope"] is False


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


def test_filter_programs_offers_bounties_false_returns_vdps():
    programs = [
        {"handle": "a", "name": "A", "offers_bounties": True,
         "submission_state": "open", "state": "public_mode"},
        {"handle": "b", "name": "B", "offers_bounties": False,
         "submission_state": "open", "state": "public_mode"},
    ]
    out = filter_programs(programs, offers_bounties=False)
    assert [p["handle"] for p in out] == ["b"]
    assert "policy" not in out[0]  # compact projection


def test_filter_programs_combined_filters():
    programs = [
        {"handle": "a", "offers_bounties": False, "submission_state": "open"},
        {"handle": "b", "offers_bounties": False, "submission_state": "paused"},
        {"handle": "c", "offers_bounties": True, "submission_state": "open"},
    ]
    out = filter_programs(programs, offers_bounties=False, submission_state="open")
    assert [p["handle"] for p in out] == ["a"]


def test_filter_programs_no_filters_returns_all_compact():
    programs = [{"handle": "a", "name": "A", "offers_bounties": True,
                 "submission_state": "open", "state": "public_mode", "policy": "X"}]
    out = filter_programs(programs)
    assert len(out) == 1
    assert "policy" not in out[0]


def test_filter_programs_bookmarked():
    programs = [
        {"handle": "a", "bookmarked": True}, {"handle": "b", "bookmarked": False},
    ]
    out = filter_programs(programs, bookmarked=True)
    assert [p["handle"] for p in out] == ["a"]


def test_compact_reports_projects_fields():
    reports = [{"id": "1", "type": "report", "title": "XSS", "state": "triaged",
                "created_at": "2024-01-01", "triaged_at": "2024-01-02",
                "closed_at": None, "disclosed_at": None,
                "vulnerability_information": "HUGE BLOB"}]
    out = compact_reports(reports)
    assert out == [{"id": "1", "title": "XSS", "state": "triaged",
                    "created_at": "2024-01-01", "triaged_at": "2024-01-02",
                    "closed_at": None, "disclosed_at": None}]
    assert "vulnerability_information" not in out[0]
