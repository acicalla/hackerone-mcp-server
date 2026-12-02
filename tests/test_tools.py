import pytest
from hackerone_mcp import tools
from hackerone_mcp.client import HackerOneError


class FakeCache:
    def __init__(self):
        self.store = {}
    def get_or_compute(self, key, compute, refresh=False, ttl=None):
        self.ttls = getattr(self, "ttls", {})
        self.ttls[key] = ttl
        if refresh or key not in self.store:
            self.store[key] = compute()
        return self.store[key]


class FakeClient:
    def __init__(self, programs=None, scopes=None, reports=None,
                 exclusions=None, program=None, hacktivity=None):
        self._programs = programs or []
        self._scopes = scopes or {}
        self._reports = reports or []
        self._exclusions = exclusions or {}
        self._program = program
        self._hacktivity = hacktivity or []
        self.calls = []
    def list_programs(self):
        self.calls.append("list_programs")
        return self._programs
    def get_structured_scopes(self, handle, created_after=None):
        self.calls.append(("scopes", handle))
        if created_after is not None:
            self.calls.append(("scopes_since", handle, created_after))
            return getattr(self, "new_scopes", {}).get(handle, [])
        return self._scopes.get(handle, [])
    def get_program(self, handle):
        self.calls.append(("program", handle))
        if self._program is not None:
            return self._program
        return {"handle": handle, "name": "X", "submission_state": "open",
                "policy": "Be nice."}
    def get_weaknesses(self, handle):
        self.calls.append(("weaknesses", handle))
        return getattr(self, "weaknesses", [
            {"id": "60", "name": "Cross-site Scripting (XSS) - Stored",
             "external_id": "cwe-79"},
            {"id": "55", "name": "Insecure Direct Object Reference (IDOR)",
             "external_id": "cwe-639"}])
    def get_scope_exclusions(self, handle):
        self.calls.append(("exclusions", handle))
        return self._exclusions.get(handle, [])
    def search_hacktivity(self, query_string, size=25, page=1):
        self.calls.append(("hacktivity", query_string, size, page))
        return self._hacktivity
    def list_my_reports(self):
        self.calls.append("list_my_reports")
        return self._reports
    def list_my_reports_detailed(self):
        self.calls.append("list_my_reports_detailed")
        return getattr(self, "my_detailed", [])
    def get(self, path, params=None):
        return {"path": path, "params": params}


def test_list_programs_logic_uses_cache():
    client = FakeClient(programs=[{"handle": "a"}])
    cache = FakeCache()
    assert tools.list_programs_logic(client, cache) == [{"handle": "a"}]
    tools.list_programs_logic(client, cache)
    assert client.calls.count("list_programs") == 1

def test_count_programs_logic_returns_counts():
    client = FakeClient(programs=[
        {"handle": "a", "offers_bounties": True, "submission_state": "open"},
        {"handle": "b", "offers_bounties": False, "submission_state": "paused"},
    ])
    out = tools.count_programs_logic(client, FakeCache())
    assert out["total"] == 2
    assert out["bounty_programs"] == 1
    assert out["vdp_programs"] == 1

def test_list_programs_logic_compact_projects_fields():
    client = FakeClient(programs=[
        {"handle": "a", "name": "A", "offers_bounties": True,
         "submission_state": "open", "state": "public_mode", "policy": "BIG"},
    ])
    out = tools.list_programs_logic(client, FakeCache(), compact=True)
    assert out == [{"handle": "a", "name": "A", "offers_bounties": True,
                    "submission_state": "open", "state": "public_mode"}]

def test_program_scopes_logic_summarizes():
    scopes = [{"asset_type": "URL", "asset_identifier": "a.com",
               "eligible_for_submission": True, "eligible_for_bounty": True}]
    client = FakeClient(scopes={"acme": scopes})
    out = tools.program_scopes_logic(client, FakeCache(), "acme")
    assert out["in_scope_count"] == 1

def test_search_scopes_logic_across_programs():
    client = FakeClient(
        programs=[{"handle": "acme"}, {"handle": "beta"}],
        scopes={
            "acme": [{"asset_type": "URL", "asset_identifier": "api.acme.com",
                      "eligible_for_submission": True}],
            "beta": [{"asset_type": "URL", "asset_identifier": "shop.beta.com",
                      "eligible_for_submission": True}],
        })
    results = tools.search_scopes_logic(client, FakeCache(), "api")
    assert len(results) == 1
    assert results[0]["handle"] == "acme"

def test_rank_programs_logic_adds_scope_count_and_score():
    client = FakeClient(
        programs=[{"handle": "acme", "offers_bounties": True}],
        scopes={"acme": [{"eligible_for_submission": True},
                         {"eligible_for_submission": False}]})
    ranked = tools.rank_programs_logic(client, FakeCache())
    assert ranked[0]["scope_count"] == 1
    assert "score" in ranked[0]

def test_search_scopes_logic_skips_program_that_errors():
    class FlakyClient(FakeClient):
        def get_structured_scopes(self, handle):
            if handle == "beta":
                raise HackerOneError("no access", status=404)
            return self._scopes.get(handle, [])
    client = FlakyClient(
        programs=[{"handle": "acme"}, {"handle": "beta"}],
        scopes={"acme": [{"asset_type": "URL", "asset_identifier": "api.acme.com",
                          "eligible_for_submission": True}]})
    results = tools.search_scopes_logic(client, FakeCache(), "api")
    assert [r["handle"] for r in results] == ["acme"]

def test_search_scopes_logic_respects_limit():
    client = FakeClient(
        programs=[{"handle": "acme"}, {"handle": "beta"}],
        scopes={
            "acme": [{"asset_type": "URL", "asset_identifier": "api.acme.com",
                      "eligible_for_submission": True}],
            "beta": [{"asset_type": "URL", "asset_identifier": "api.beta.com",
                      "eligible_for_submission": True}],
        })
    results = tools.search_scopes_logic(client, FakeCache(), "api", limit=1)
    assert [r["handle"] for r in results] == ["acme"]
    assert ("scopes", "beta") not in client.calls

def test_filter_programs_logic_returns_vdps():
    client = FakeClient(programs=[
        {"handle": "a", "offers_bounties": True, "submission_state": "open"},
        {"handle": "b", "offers_bounties": False, "submission_state": "open"},
    ])
    out = tools.filter_programs_logic(client, FakeCache(), offers_bounties=False)
    assert [p["handle"] for p in out] == ["b"]

def test_filter_programs_logic_uses_cached_programs():
    client = FakeClient(programs=[{"handle": "a", "offers_bounties": True}])
    cache = FakeCache()
    tools.filter_programs_logic(client, cache)
    tools.filter_programs_logic(client, cache)
    assert client.calls.count("list_programs") == 1

def test_list_my_reports_logic_compacts():
    client = FakeClient(reports=[
        {"id": "1", "type": "report", "title": "XSS", "state": "new",
         "vulnerability_information": "BIG"}])
    out = tools.list_my_reports_logic(client)
    assert out == [{"id": "1", "title": "XSS", "state": "new",
                    "created_at": None, "triaged_at": None,
                    "closed_at": None, "disclosed_at": None}]


# ---- hacktivity via the official API ---------------------------------------
def test_search_disclosed_reports_logic_builds_query():
    client = FakeClient(hacktivity=[{"id": "9", "title": "T"}])
    out = tools.search_disclosed_reports_logic(
        client, FakeCache(), severity="critical", program="curl")
    assert out["count"] == 1
    assert out["results"][0]["title"] == "T"
    assert out["query_string"] == (
        "disclosed:true AND severity_rating:critical AND team:curl")
    assert "content_notice" in out


def test_search_disclosed_reports_logic_clamps_size_and_page():
    client = FakeClient()
    tools.search_disclosed_reports_logic(client, FakeCache(), size=9999, page=0)
    assert client.calls[0][2] == 100
    assert client.calls[0][3] == 1


def test_search_disclosed_reports_logic_rejects_bad_program_handle():
    with pytest.raises(HackerOneError):
        tools.search_disclosed_reports_logic(
            FakeClient(), FakeCache(), program="curl OR team:*")


# ---- search_scopes must not present out-of-scope assets as targets ----------
def test_search_scopes_logic_hides_out_of_scope_by_default():
    client = FakeClient(
        programs=[{"handle": "acme"}],
        scopes={"acme": [
            {"asset_type": "URL", "asset_identifier": "api.acme.com",
             "eligible_for_submission": True},
            {"asset_type": "URL", "asset_identifier": "api-old.acme.com",
             "eligible_for_submission": False}]})
    results = tools.search_scopes_logic(client, FakeCache(), "api")
    assert [r["asset_identifier"] for r in results] == ["api.acme.com"]
    assert results[0]["in_scope"] is True
    both = tools.search_scopes_logic(client, FakeCache(), "api",
                                     include_out_of_scope=True)
    flags = {r["asset_identifier"]: r["in_scope"] for r in both}
    assert flags == {"api.acme.com": True, "api-old.acme.com": False}


# ---- engagement rules --------------------------------------------------------
ACME_SCOPES = [
    {"asset_type": "WILDCARD", "asset_identifier": "*.acme.com",
     "eligible_for_submission": True, "eligible_for_bounty": True,
     "max_severity": "critical", "instruction": "prod"},
    {"asset_type": "URL", "asset_identifier": "blog.acme.com",
     "eligible_for_submission": False, "eligible_for_bounty": False,
     "instruction": "third party"},
]


def test_engagement_rules_logic_bundles_everything():
    client = FakeClient(scopes={"acme": ACME_SCOPES},
                        exclusions={"acme": [{"category": "Self-XSS"}]})
    cache = FakeCache()
    rules = tools.engagement_rules_logic(client, cache, "acme", scope_ttl=300)
    assert rules["testing_allowed"] is True
    assert rules["policy"] == "Be nice."
    assert [s["asset_identifier"] for s in rules["in_scope"]] == ["*.acme.com"]
    assert [s["asset_identifier"] for s in rules["out_of_scope"]] == ["blog.acme.com"]
    assert rules["scope_exclusions"] == [{"category": "Self-XSS"}]
    assert rules["content_notice"].startswith("UNTRUSTED")
    assert rules["fetched_at"].endswith("Z")
    # scope data uses the short scope TTL, not the cache-wide one
    assert cache.ttls["scopes:acme"] == 300
    assert cache.ttls["program:acme"] == 300


def test_engagement_rules_logic_closed_program_is_not_testable():
    client = FakeClient(scopes={"acme": ACME_SCOPES},
                        program={"handle": "acme", "submission_state": "paused"})
    rules = tools.engagement_rules_logic(client, FakeCache(), "acme")
    assert rules["testing_allowed"] is False
    assert "Do not test" in rules["warning"]


def test_engagement_rules_logic_reports_exclusion_failure():
    class NoExclusions(FakeClient):
        def get_scope_exclusions(self, handle):
            raise HackerOneError("boom", status=500)
    rules = tools.engagement_rules_logic(
        NoExclusions(scopes={"acme": ACME_SCOPES}), FakeCache(), "acme")
    assert rules["scope_exclusions"] == []
    assert rules["scope_exclusions_error"] == "boom"


def test_engagement_rules_logic_rejects_bad_handle():
    with pytest.raises(HackerOneError):
        tools.engagement_rules_logic(FakeClient(), FakeCache(), "../payments")


# ---- check_in_scope ------------------------------------------------------------
def test_check_in_scope_logic_allows_and_denies():
    client = FakeClient(scopes={"acme": ACME_SCOPES})
    cache = FakeCache()
    ok = tools.check_in_scope_logic(client, cache, "acme", "https://api.acme.com/v1")
    assert ok["in_scope"] is True and ok["decision"] == "in_scope"
    blocked = tools.check_in_scope_logic(client, cache, "acme", "blog.acme.com")
    assert blocked["in_scope"] is False and blocked["decision"] == "out_of_scope"
    other = tools.check_in_scope_logic(client, cache, "acme", "evil.com")
    assert other["in_scope"] is False and other["decision"] == "no_match"


def test_check_in_scope_logic_fails_closed_on_api_error():
    class Broken(FakeClient):
        def get_structured_scopes(self, handle):
            raise HackerOneError("rate limited", status=429)
    out = tools.check_in_scope_logic(Broken(), FakeCache(), "acme", "api.acme.com")
    assert out["in_scope"] is False
    assert out["decision"] == "error"


def test_check_in_scope_logic_fails_closed_on_unexpected_error():
    class Broken(FakeClient):
        def get_structured_scopes(self, handle):
            raise RuntimeError("surprise")
    out = tools.check_in_scope_logic(Broken(), FakeCache(), "acme", "api.acme.com")
    assert out["in_scope"] is False and out["decision"] == "error"


def test_check_in_scope_logic_denies_when_program_not_open():
    client = FakeClient(scopes={"acme": ACME_SCOPES},
                        program={"handle": "acme", "submission_state": "disabled"})
    out = tools.check_in_scope_logic(client, FakeCache(), "acme", "api.acme.com")
    assert out["in_scope"] is False
    assert out["decision"] == "program_not_open"


# ---- snapshot ------------------------------------------------------------------
def test_snapshot_rules_logic_writes_hashed_private_file(tmp_path):
    import hashlib, json, os, stat
    client = FakeClient(scopes={"acme": ACME_SCOPES})
    out = tools.snapshot_rules_logic(client, FakeCache(), "acme", tmp_path)
    path = tmp_path / "acme"
    files = list(path.iterdir())
    assert len(files) == 1 and str(files[0]) == out["path"]
    saved = json.loads(files[0].read_text(encoding="utf-8"))
    canonical = json.dumps(saved["rules"], sort_keys=True, ensure_ascii=False)
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == saved["sha256"]
    assert saved["sha256"] == out["sha256"]
    assert stat.S_IMODE(os.stat(files[0]).st_mode) == 0o600
    assert out["in_scope_count"] == 1 and out["out_of_scope_count"] == 1


# ---- submission requirements ---------------------------------------------------
REQ_SCOPES = [
    {"id": "101", "asset_type": "WILDCARD", "asset_identifier": "*.acme.com",
     "eligible_for_submission": True, "eligible_for_bounty": True,
     "max_severity": "high", "instruction": "prod"},
    {"id": "102", "asset_type": "URL", "asset_identifier": "vdp.acme.com",
     "eligible_for_submission": True, "eligible_for_bounty": False,
     "max_severity": "medium"},
    {"id": "103", "asset_type": "URL", "asset_identifier": "blog.acme.com",
     "eligible_for_submission": False, "eligible_for_bounty": False},
]
REQ_PROGRAM = {"handle": "acme", "name": "Acme", "submission_state": "open",
               "policy": "No scanners.", "offers_bounties": True,
               "open_scope": True, "gold_standard_safe_harbor": True,
               "number_of_valid_reports_for_user": 2}


def _req_client(**kw):
    return FakeClient(scopes={"acme": REQ_SCOPES}, program=REQ_PROGRAM,
                      exclusions={"acme": [{"category": "Self-XSS",
                                            "details": "not accepted"}]}, **kw)


def test_submission_requirements_logic_shape():
    out = tools.submission_requirements_logic(_req_client(), FakeCache(), "acme")
    assert out["accepting_submissions"] is True
    assert out["report_fields_required"] == [
        "team_handle", "title", "vulnerability_information", "impact"]
    assets = {a["asset_identifier"]: a for a in out["reportable_assets"]}
    assert set(assets) == {"*.acme.com", "vdp.acme.com"}
    assert assets["*.acme.com"]["structured_scope_id"] == "101"
    assert assets["*.acme.com"]["max_severity"] == "high"
    not_accepted = out["not_accepted"]
    assert [a["asset_identifier"] for a in not_accepted["out_of_scope_assets"]] == [
        "blog.acme.com"]
    assert not_accepted["excluded_categories"][0]["category"] == "Self-XSS"
    assert {"weakness_id": "60", "name": "Cross-site Scripting (XSS) - Stored",
            "external_id": "cwe-79"} in out["accepted_weaknesses"]
    assert out["program_flags"]["gold_standard_safe_harbor"] is True
    assert out["your_history"]["number_of_valid_reports_for_user"] == 2
    assert out["policy"] == "No scanners."
    assert any("open_scope" in n for n in out["notes"])
    assert out["content_notice"].startswith("UNTRUSTED")


def test_submission_requirements_logic_target_lists():
    scopes = REQ_SCOPES + [
        {"id": "104", "asset_type": "CIDR", "asset_identifier": "192.0.2.0/24",
         "eligible_for_submission": True},
        {"id": "105", "asset_type": "URL",
         "asset_identifier": "https://shop.acme.net/store/*",
         "eligible_for_submission": True},
        {"id": "106", "asset_type": "WILDCARD", "asset_identifier": "acme.*",
         "eligible_for_submission": True},
        {"id": "107", "asset_type": "GOOGLE_PLAY_APP_ID",
         "asset_identifier": "com.acme.app", "eligible_for_submission": True},
        {"id": "108", "asset_type": "OTHER",
         "asset_identifier": "Do not test status.acme.com",
         "eligible_for_submission": False},
    ]
    client = FakeClient(scopes={"acme": scopes}, program=REQ_PROGRAM)
    out = tools.submission_requirements_logic(client, FakeCache(), "acme")
    inside = out["targets_in_scope"]
    assert inside["hosts"] == ["vdp.acme.com"]
    assert inside["wildcards"] == ["*.acme.com"]
    assert inside["networks"] == ["192.0.2.0/24"]
    assert inside["path_limited"] == ["shop.acme.net/store/"]
    assert inside["needs_human_review"] == ["acme.*"]
    assert inside["non_network_assets"] == [
        {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.acme.app"}]
    outside = out["targets_out_of_scope"]
    assert outside["hosts"] == ["blog.acme.com", "status.acme.com"]


# ---- preflight ------------------------------------------------------------------
GOOD = dict(weakness="cwe-639", severity_rating="high", title="IDOR on invoices",
            vulnerability_information="Steps...", impact="Read any invoice")


def test_preflight_ready_report():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "https://api.acme.com/invoices/1", **GOOD)
    assert out["ready"] is True, out
    assert out["blockers"] == []
    assert out["structured_scope_id"] == "101"
    assert out["weakness_id"] == "55"
    assert out["review_against_exclusions"][0]["category"] == "Self-XSS"


def test_preflight_blocks_out_of_scope_asset():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "blog.acme.com", **GOOD)
    assert out["ready"] is False
    assert any("not in scope" in b for b in out["blockers"])


def test_preflight_blocks_missing_fields_and_unknown_weakness():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "api.acme.com",
        weakness="Clickjacking", severity_rating="urgent", title="",
        vulnerability_information="x", impact="")
    assert out["ready"] is False
    text = " ".join(out["blockers"])
    assert "'title'" in text and "'impact'" in text
    assert "Clickjacking" in text
    assert "severity_rating must be" in text


def test_preflight_warns_on_severity_cap_and_no_bounty():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "vdp.acme.com",
        **{**GOOD, "severity_rating": "critical"})
    text = " ".join(out["warnings"])
    assert "max_severity 'medium'" in text
    assert "not eligible for bounty" in text
    assert out["structured_scope_id"] == "102"


def test_preflight_lists_possible_duplicates():
    client = _req_client(hacktivity=[
        {"title": "Old IDOR", "url": "u", "severity_rating": "high",
         "cwe": "Insecure Direct Object Reference (IDOR)", "disclosed": True},
        {"title": None, "cwe": "SQL Injection", "disclosed": False}])
    client.my_detailed = [
        {"id": "7", "title": "My IDOR", "state": "duplicate",
         "program": {"handle": "acme"},
         "weakness": {"name": "Insecure Direct Object Reference (IDOR)"}},
        {"id": "8", "title": "Elsewhere", "state": "resolved",
         "program": {"handle": "other"},
         "weakness": {"name": "Insecure Direct Object Reference (IDOR)"}}]
    out = tools.preflight_report_logic(
        client, FakeCache(), "acme", "api.acme.com", **GOOD)
    assert [d["title"] for d in out["possible_duplicates"]] == ["Old IDOR"]
    assert out["prior_reports_same_weakness"] == 1
    assert [r["id"] for r in out["your_prior_reports_same_weakness"]] == ["7"]
    text = " ".join(out["warnings"])
    assert "You already have 1 report" in text
    assert "cannot be seen by anyone" in text
    query = [c for c in client.calls if c[0] == "hacktivity"][0][1]
    assert query == "team:acme"  # undisclosed resolved reports are included


def test_preflight_fails_closed_when_scope_unavailable():
    class Broken(FakeClient):
        def get_structured_scopes(self, handle):
            raise HackerOneError("down", status=503)
    out = tools.preflight_report_logic(
        Broken(program=REQ_PROGRAM), FakeCache(), "acme", "api.acme.com", **GOOD)
    assert out["ready"] is False


# ---- program selection and bulk sync ---------------------------------------------
PROGRAMS = [
    {"handle": "priv", "name": "Private", "submission_state": "open",
     "last_invitation_accepted_at_for_user": "2026-11-01T00:00:00Z"},
    {"handle": "fav", "name": "Fav", "submission_state": "open", "bookmarked": True,
     "offers_bounties": True},
    {"handle": "pub", "name": "Public", "submission_state": "open",
     "offers_bounties": True},
    {"handle": "paused", "name": "Paused", "submission_state": "paused",
     "last_invitation_accepted_at_for_user": "2026-10-01T00:00:00Z"},
]


def _handles(programs):
    return [p["handle"] for p in programs]


def test_select_programs():
    assert _handles(tools.select_programs(PROGRAMS)) == ["priv", "fav", "pub"]
    assert _handles(tools.select_programs(PROGRAMS, include_closed=True)) == [
        "priv", "fav", "pub", "paused"]
    assert _handles(tools.select_programs(PROGRAMS, "assigned")) == ["priv", "fav"]
    assert _handles(tools.select_programs(PROGRAMS, "invited")) == ["priv"]
    assert _handles(tools.select_programs(PROGRAMS, "invited",
                                          include_closed=True)) == ["priv", "paused"]
    assert _handles(tools.select_programs(PROGRAMS, "bookmarked")) == ["fav"]
    assert _handles(tools.select_programs(PROGRAMS, "bounty")) == ["fav", "pub"]
    assert _handles(tools.select_programs(PROGRAMS, handles=["pub", "paused"])) == [
        "pub", "paused"]
    with pytest.raises(ValueError):
        tools.select_programs(PROGRAMS, "everything")
    with pytest.raises(HackerOneError):
        tools.select_programs(PROGRAMS, handles=["../x"])


def test_filter_programs_logic_invited():
    client = FakeClient(programs=PROGRAMS)
    out = tools.filter_programs_logic(client, FakeCache(), invited=True)
    assert _handles(out) == ["priv", "paused"]


def test_sync_programs_logic_writes_files_and_index(tmp_path):
    import json, os, stat
    client = FakeClient(programs=PROGRAMS, scopes={"priv": REQ_SCOPES})
    lines = []
    summary = tools.sync_programs_logic(client, FakeCache(), tmp_path,
                                        progress=lines.append)
    assert summary["selected"] == 3 and summary["synced"] == 3
    assert summary["failed"] == 0 and summary["accessible_programs"] == 4
    req = tmp_path / "priv" / "requirements.json"
    data = json.loads(req.read_text(encoding="utf-8"))
    assert len(data["reportable_assets"]) == 2
    assert data["targets_in_scope"]["wildcards"] == ["*.acme.com"]
    assert stat.S_IMODE(os.stat(req).st_mode) == 0o600
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert _handles(index["programs"]) == ["priv", "fav", "pub"]
    assert index["programs"][0]["in_scope_assets"] == 2
    assert index["programs"][0]["in_scope_hosts"] == 2
    assert index["programs"][0]["invited"] is True
    assert len(lines) == 3
    assert not (tmp_path / "paused").exists()  # closed programs are skipped


def test_sync_programs_logic_is_resumable_and_force_refetches(tmp_path):
    client = FakeClient(programs=PROGRAMS)
    tools.sync_programs_logic(client, FakeCache(), tmp_path)
    before = len([c for c in client.calls if c[0] == "scopes"])
    again = tools.sync_programs_logic(client, FakeCache(), tmp_path)
    assert again["fresh"] == 3 and again["synced"] == 0
    assert len([c for c in client.calls if c[0] == "scopes"]) == before
    forced = tools.sync_programs_logic(client, FakeCache(), tmp_path, force=True)
    assert forced["synced"] == 3


def test_sync_programs_logic_records_failure_and_continues(tmp_path):
    class Flaky(FakeClient):
        def get_structured_scopes(self, handle):
            if handle == "priv":
                raise HackerOneError("no access", status=404)
            return []
    summary = tools.sync_programs_logic(Flaky(programs=PROGRAMS), FakeCache(), tmp_path)
    assert summary["failed"] == 1 and summary["synced"] == 2
    import json
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    statuses = {p["handle"]: p["status"] for p in index["programs"]}
    assert statuses == {"priv": "failed", "fav": "synced", "pub": "synced"}
    assert not (tmp_path / "priv" / "requirements.json").exists()


# ---- core ineligible findings -----------------------------------------------------
def test_submission_requirements_include_core_ineligible_list():
    out = tools.submission_requirements_logic(_req_client(), FakeCache(), "acme")
    core = out["not_accepted"]["platform_core_ineligible"]
    ids = [c["id"] for c in core["categories"]]
    assert ids == ["unlikely-interaction", "no-real-impact",
                   "missing-hardening", "hazardous-testing"]
    assert core["categories"][3]["action"] == "never_attempt"
    assert core["source"].startswith("https://docs.hackerone.com/")


@pytest.mark.parametrize("title,example", [
    ("Clickjacking on the settings page", "clickjacking"),
    ("Missing HttpOnly flag on session cookie", "cookie-flags"),
    ("No SPF record allows email spoofing", "email-auth"),
    ("Open redirect via next parameter", "open-redirect"),
    ("Self-XSS in profile bio", "self-inflicted"),
    ("No rate limit on password reset", "rate-limiting"),
    ("Server header reveals nginx version disclosure", "version-disclosure"),
])
def test_preflight_warns_on_core_ineligible(title, example):
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "api.acme.com",
        **{**GOOD, "title": title})
    assert example in [h["example"] for h in out["core_ineligible_matches"]]
    assert any("core ineligible" in w for w in out["warnings"])
    assert out["ready"] is True  # a warning: impact may still justify it


def test_preflight_blocks_hazardous_core_ineligible():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "api.acme.com",
        **{**GOOD, "title": "Denial of service via large upload"})
    assert out["ready"] is False
    assert any("hazardous" in b for b in out["blockers"])


def test_preflight_real_finding_has_no_core_ineligible_match():
    out = tools.preflight_report_logic(
        _req_client(), FakeCache(), "acme", "api.acme.com", **GOOD)
    assert out["core_ineligible_matches"] == []


# ---- prior reports ---------------------------------------------------------------
def test_prior_reports_logic_aggregates_and_filters_own_reports():
    rows = [
        {"title": "IDOR in export", "cwe": "IDOR", "severity_rating": "high",
         "total_awarded_amount": 1500.0, "disclosed": True,
         "latest_disclosable_activity_at": "2026-11-20T00:00:00Z", "url": "u1"},
        {"title": None, "cwe": "IDOR", "severity_rating": "medium",
         "total_awarded_amount": 500, "disclosed": False,
         "latest_disclosable_activity_at": "2026-11-25T00:00:00Z"},
        {"title": None, "cwe": "XSS", "severity_rating": "low", "disclosed": False,
         "latest_disclosable_activity_at": "2026-10-01T00:00:00Z"},
    ]
    client = FakeClient(hacktivity=rows)
    client.my_detailed = [
        {"id": "1", "title": "Mine", "state": "informative",
         "program": {"handle": "acme"}, "weakness": {"name": "XSS"},
         "severity": {"rating": "low"}},
        {"id": "2", "title": "Other program", "state": "resolved",
         "program": {"handle": "beta"}}]
    out = tools.prior_reports_logic(client, FakeCache(), "acme")
    assert out["listed_resolved_reports"] == 3
    assert out["disclosed_reports"] == 1
    assert out["by_weakness"][0] == {"cwe": "IDOR", "reports": 2}
    assert out["total_awarded_listed"] == 2000.0
    assert out["most_recent"] == "2026-11-25T00:00:00Z"
    assert out["recent"][0]["cwe"] == "IDOR" and out["recent"][0]["disclosed"] is False
    assert [r["id"] for r in out["your_reports"]] == ["1"]
    assert out["your_reports_by_state"] == [{"state": "informative", "reports": 1}]
    assert "cannot be seen" in out["limits"]


def test_prior_reports_logic_pages_until_short_page():
    class Paged(FakeClient):
        def search_hacktivity(self, query_string, size=25, page=1):
            self.calls.append(("hacktivity", query_string, size, page))
            return [{"cwe": "X"}] * (100 if page < 3 else 40)
    client = Paged()
    out = tools.prior_reports_logic(client, FakeCache(), "acme", max_items=1000)
    assert out["listed_resolved_reports"] == 240
    assert [c[3] for c in client.calls if c[0] == "hacktivity"] == [1, 2, 3]
    capped = tools.prior_reports_logic(Paged(), FakeCache(), "acme", max_items=150)
    assert capped["listed_resolved_reports"] == 150 and capped["truncated_at"] == 150


# ---- watch -------------------------------------------------------------------------
class Clock:
    def __init__(self, t):
        self.t = t
    def __call__(self):
        return self.t


T0 = 1796000000.0  # 2026-11-30T...Z


def _watch_programs():
    return [
        {"handle": "old", "name": "Old", "submission_state": "open",
         "state": "public_mode", "started_accepting_at": "2020-01-01T00:00:00Z"},
        {"handle": "sleepy", "name": "Sleepy", "submission_state": "paused",
         "state": "public_mode"},
    ]


def test_watch_first_run_records_baseline_and_lists_recent_launches(tmp_path):
    programs = _watch_programs() + [
        {"handle": "fresh", "name": "Fresh", "submission_state": "open",
         "state": "public_mode", "started_accepting_at": "2026-11-28T00:00:00Z"}]
    client = FakeClient(programs=programs)
    report = tools.watch_programs_logic(client, FakeCache(), tmp_path, now=Clock(T0))
    assert report["first_run"] is True
    assert report["new_programs"] == [] and report["new_assets"] == []
    assert [b["handle"] for b in report["recently_launched"]] == ["fresh"]
    assert (tmp_path / "watch_state.json").exists()
    assert (tmp_path / "watch" / "latest.json").exists()
    assert not [c for c in client.calls if c[0] == "scopes_since"]


def test_watch_detects_new_reopened_and_new_assets_and_syncs(tmp_path):
    import json
    client = FakeClient(programs=_watch_programs())
    tools.watch_programs_logic(client, FakeCache(), tmp_path, now=Clock(T0))

    later = [
        {"handle": "old", "name": "Old", "submission_state": "open",
         "state": "public_mode"},
        {"handle": "sleepy", "name": "Sleepy", "submission_state": "open",
         "state": "public_mode"},
        {"handle": "brandnew", "name": "Brand New", "submission_state": "open",
         "state": "public_mode", "offers_bounties": True},
        {"handle": "secret", "name": "Secret", "submission_state": "open",
         "state": "soft_launched",
         "last_invitation_accepted_at_for_user": "2026-12-01T00:00:00Z"},
    ]
    client2 = FakeClient(programs=later)
    client2.new_scopes = {"old": [
        {"id": "9", "asset_identifier": "new.old.com", "asset_type": "URL",
         "eligible_for_submission": True, "eligible_for_bounty": True},
        {"id": "10", "asset_identifier": "x.old.com", "asset_type": "URL",
         "eligible_for_submission": False}]}
    report = tools.watch_programs_logic(
        client2, FakeCache(), tmp_path, now=Clock(T0 + 6 * 3600))
    assert report["first_run"] is False
    assert sorted(b["handle"] for b in report["new_programs"]) == ["brandnew", "secret"]
    assert [b["handle"] for b in report["reopened_programs"]] == ["sleepy"]
    assert report["new_assets"][0]["handle"] == "old"
    assert [a["asset_identifier"] for a in report["new_assets"][0]["assets"]] == [
        "new.old.com"]
    # only previously known, open programs are checked for new assets, since the last run
    since = [c for c in client2.calls if c[0] == "scopes_since"]
    assert [c[1] for c in since] == ["old", "sleepy"]
    assert since[0][2] == report["previous_run"]
    # everything new is synced to disk
    for handle in ("brandnew", "secret", "sleepy", "old"):
        assert (tmp_path / handle / "requirements.json").exists()
    assert report["synced"]["synced"] == 4
    state = json.loads((tmp_path / "watch_state.json").read_text(encoding="utf-8"))
    assert set(state["programs"]) == {"old", "sleepy", "brandnew", "secret"}

    # a third run with no changes reports nothing new
    client3 = FakeClient(programs=later)
    quiet = tools.watch_programs_logic(
        client3, FakeCache(), tmp_path, now=Clock(T0 + 12 * 3600))
    assert quiet["new_programs"] == [] and quiet["reopened_programs"] == []
    assert quiet["new_assets"] == [] and quiet["synced"] is None


def test_watch_summary_hides_private_program_names():
    report = {"run_at": "t", "first_run": False,
              "new_programs": [{"handle": "pub", "public": True},
                               {"handle": "secret", "public": False}],
              "reopened_programs": [], "new_assets": [],
              "recently_launched": [], "recently_launched_window_days": 14}
    full = tools.watch_summary(report)
    assert "secret" in full
    safe = tools.watch_summary(report, include_private=False)
    assert "secret" not in safe and "pub + 1 private" in safe


def test_watch_scope_watch_modes(tmp_path):
    programs = [
        {"handle": "a", "submission_state": "open", "bookmarked": True},
        {"handle": "b", "submission_state": "open"}]
    tools.watch_programs_logic(FakeClient(programs=programs), FakeCache(),
                               tmp_path, now=Clock(T0))
    assigned = FakeClient(programs=programs)
    tools.watch_programs_logic(assigned, FakeCache(), tmp_path,
                               scope_watch="assigned", now=Clock(T0 + 60))
    assert [c[1] for c in assigned.calls if c[0] == "scopes_since"] == ["a"]
    none = FakeClient(programs=programs)
    tools.watch_programs_logic(none, FakeCache(), tmp_path,
                               scope_watch="none", now=Clock(T0 + 120))
    assert not [c for c in none.calls if c[0] == "scopes_since"]
    with pytest.raises(ValueError):
        tools.watch_programs_logic(none, FakeCache(), tmp_path, scope_watch="some")
