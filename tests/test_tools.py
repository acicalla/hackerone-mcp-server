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
    def get_structured_scopes(self, handle):
        self.calls.append(("scopes", handle))
        return self._scopes.get(handle, [])
    def get_program(self, handle):
        self.calls.append(("program", handle))
        if self._program is not None:
            return self._program
        return {"handle": handle, "name": "X", "submission_state": "open",
                "policy": "Be nice."}
    def get_scope_exclusions(self, handle):
        self.calls.append(("exclusions", handle))
        return self._exclusions.get(handle, [])
    def search_hacktivity(self, query_string, size=25, page=1):
        self.calls.append(("hacktivity", query_string, size, page))
        return self._hacktivity
    def list_my_reports(self):
        self.calls.append("list_my_reports")
        return self._reports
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
