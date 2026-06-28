import pytest
from hackerone_mcp import tools
from hackerone_mcp.client import HackerOneError


class FakeCache:
    def __init__(self):
        self.store = {}
    def get_or_compute(self, key, compute, refresh=False):
        if refresh or key not in self.store:
            self.store[key] = compute()
        return self.store[key]


class FakeClient:
    def __init__(self, programs=None, scopes=None, reports=None):
        self._programs = programs or []
        self._scopes = scopes or {}
        self._reports = reports or []
        self.calls = []
    def list_programs(self):
        self.calls.append("list_programs")
        return self._programs
    def get_structured_scopes(self, handle):
        self.calls.append(("scopes", handle))
        return self._scopes.get(handle, [])
    def get_program(self, handle):
        return {"handle": handle, "name": "X"}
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

def test_raw_get_logic_rejects_full_url():
    with pytest.raises(ValueError):
        tools.raw_get_logic(FakeClient(), "https://api.hackerone.com/v1/hackers/programs")

def test_raw_get_logic_passes_relative_path():
    out = tools.raw_get_logic(FakeClient(), "hackers/programs")
    assert out["path"] == "hackers/programs"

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
