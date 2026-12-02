# tests/test_client.py
import httpx
import pytest
import respx
from hackerone_mcp.client import HackerOneClient, HackerOneError

BASE = "https://api.hackerone.com/v1"

@respx.mock
def test_get_program_flattens_single_resource():
    respx.get(f"{BASE}/hackers/programs/acme").mock(return_value=httpx.Response(
        200, json={"data": {"id": "1", "type": "program",
                            "attributes": {"handle": "acme", "name": "Acme"}}}))
    client = HackerOneClient("user", "token")
    prog = client.get_program("acme")
    assert prog["id"] == "1"
    assert prog["handle"] == "acme"
    assert prog["name"] == "Acme"

@respx.mock
def test_get_program_flattens_bare_resource():
    # A single program is returned bare (no {"data": ...} wrapper) by the live API.
    respx.get(f"{BASE}/hackers/programs/acme").mock(return_value=httpx.Response(
        200, json={"id": "1", "type": "program",
                   "attributes": {"handle": "acme", "name": "Acme"}}))
    prog = HackerOneClient("user", "token").get_program("acme")
    assert prog["id"] == "1"
    assert prog["handle"] == "acme"
    assert prog["name"] == "Acme"

@respx.mock
def test_list_programs_sends_basic_auth():
    route = respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        200, json={"data": [], "links": {}}))
    HackerOneClient("user", "token").list_programs()
    auth = route.calls.last.request.headers["Authorization"]
    assert auth.startswith("Basic ")

@respx.mock
def test_get_collection_follows_pagination():
    # respx 0.23.x: a route with no params pattern matches ANY params (including page 2),
    # so register the more-specific route first so it wins for the second request.
    respx.get(f"{BASE}/hackers/programs", params={"page[number]": "2"}).mock(
        return_value=httpx.Response(
            200, json={"data": [{"id": "2", "type": "program",
                                 "attributes": {"handle": "b"}}], "links": {}}))
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "1", "type": "program",
                             "attributes": {"handle": "a"}}],
                   "links": {"next": f"{BASE}/hackers/programs?page%5Bnumber%5D=2"}}))
    handles = [p["handle"] for p in HackerOneClient("u", "t").list_programs()]
    assert handles == ["a", "b"]

@respx.mock
def test_401_raises_hackerone_error():
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert e.value.status == 401
    assert "H1_API_TOKEN" in e.value.message

@respx.mock
def test_429_retries_then_raises_after_exhausting():
    waits = []
    route = respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        429, headers={"Retry-After": "30"}, json={}))
    client = HackerOneClient("u", "t", max_retries=2, max_retry_wait=30.0,
                             sleep=waits.append, min_interval=0)
    with pytest.raises(HackerOneError) as e:
        client.list_programs()
    assert e.value.status == 429
    assert "30" in e.value.message
    assert route.call_count == 3  # initial + 2 retries
    assert waits == [30.0, 30.0]  # honored Retry-After, capped at max_retry_wait

@respx.mock
def test_429_then_success_retries_transparently():
    responses = [
        httpx.Response(429, headers={"Retry-After": "1"}, json={}),
        httpx.Response(200, json={"data": [{"id": "1", "type": "program",
                                            "attributes": {"handle": "a"}}],
                                  "links": {}}),
    ]
    respx.get(f"{BASE}/hackers/programs").mock(side_effect=responses)
    client = HackerOneClient("u", "t", sleep=lambda _w: None)
    handles = [p["handle"] for p in client.list_programs()]
    assert handles == ["a"]

@respx.mock
def test_network_error_raises_hackerone_error():
    respx.get(f"{BASE}/hackers/programs").mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert e.value.status is None

@respx.mock
def test_list_my_reports_hits_endpoint_and_flattens():
    respx.get(f"{BASE}/hackers/me/reports").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "7", "type": "report",
                             "attributes": {"title": "XSS", "state": "new"}}],
                   "links": {}}))
    reports = HackerOneClient("u", "t").list_my_reports()
    assert reports == [{"id": "7", "type": "report", "title": "XSS", "state": "new"}]

@respx.mock
def test_get_weaknesses_hits_endpoint_and_flattens():
    respx.get(f"{BASE}/hackers/programs/acme/weaknesses").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "3", "type": "weakness",
                             "attributes": {"name": "XSS", "external_id": "CWE-79"}}],
                   "links": {}}))
    weaknesses = HackerOneClient("u", "t").get_weaknesses("acme")
    assert weaknesses == [{"id": "3", "type": "weakness",
                           "name": "XSS", "external_id": "CWE-79"}]


# ---- hardening --------------------------------------------------------------
@respx.mock
def test_pagination_link_to_other_host_is_refused():
    evil = respx.get("https://evil.example/steal").mock(
        return_value=httpx.Response(200, json={"data": [], "links": {}}))
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        200, json={"data": [], "links": {"next": "https://evil.example/steal"}}))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert "unexpected host" in e.value.message
    assert evil.call_count == 0  # credentials never left the API origin


@respx.mock
def test_pagination_link_downgraded_to_http_is_refused():
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        200, json={"data": [], "links": {
            "next": "http://api.hackerone.com/v1/hackers/programs?page=2"}}))
    with pytest.raises(HackerOneError):
        HackerOneClient("u", "t").list_programs()


@respx.mock
def test_redirect_is_not_followed():
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        302, headers={"Location": "https://evil.example/"}))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert e.value.status == 302


@pytest.mark.parametrize("handle", [
    "../payments/balance", "acme/../../x", "acme?x=1", "acme#frag",
    "https://evil.example", "", "a b", "acme%2f..", ".", "..", "-acme"])
def test_bad_handles_are_rejected_before_any_request(handle):
    client = HackerOneClient("u", "t")
    for call in (client.get_program, client.get_structured_scopes,
                 client.get_scope_exclusions, client.get_weaknesses):
        with pytest.raises(HackerOneError):
            call(handle)


@pytest.mark.parametrize("report_id", ["1/../../me", "abc", "", "12 34"])
def test_bad_report_ids_are_rejected(report_id):
    with pytest.raises(HackerOneError):
        HackerOneClient("u", "t").get_report(report_id)


@respx.mock
def test_get_scope_exclusions_hits_endpoint():
    respx.get(f"{BASE}/hackers/programs/acme/scope_exclusions").mock(
        return_value=httpx.Response(200, json={"data": [
            {"id": "1", "type": "scope-exclusion",
             "attributes": {"category": "Self-XSS"}}], "links": {}}))
    out = HackerOneClient("u", "t").get_scope_exclusions("acme")
    assert out == [{"id": "1", "type": "scope-exclusion", "category": "Self-XSS"}]


@respx.mock
def test_search_hacktivity_uses_official_endpoint_and_clamps():
    route = respx.get(f"{BASE}/hackers/hacktivity").mock(
        return_value=httpx.Response(200, json={"data": [
            {"id": "5", "type": "hacktivity-item",
             "attributes": {"title": "IDOR"}}]}))
    out = HackerOneClient("u", "t").search_hacktivity("disclosed:true", size=500)
    assert out == [{"id": "5", "type": "hacktivity-item", "title": "IDOR"}]
    params = route.calls.last.request.url.params
    assert params["queryString"] == "disclosed:true"
    assert params["page[size]"] == "100"


def test_client_has_no_write_or_payment_methods():
    names = dir(HackerOneClient)
    for forbidden in ("post", "put", "patch", "delete", "get_balance",
                      "list_earnings"):
        assert forbidden not in names


# ---- rate limiting -----------------------------------------------------------
class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.sleeps = []
    def __call__(self):
        return self.now
    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 3))
        self.now += seconds


@respx.mock
def test_requests_are_spaced_to_stay_under_read_limit():
    respx.get(f"{BASE}/hackers/programs/acme").mock(return_value=httpx.Response(
        200, json={"id": "1", "type": "program", "attributes": {"handle": "acme"}}))
    clock = FakeClock()
    client = HackerOneClient("u", "t", sleep=clock.sleep, clock=clock)
    client.get_program("acme")
    client.get_program("acme")
    client.get_program("acme")
    assert clock.sleeps == [0.11, 0.11]  # no wait before the first request


@respx.mock
def test_structured_scopes_are_spaced_to_50_per_minute():
    respx.get(f"{BASE}/hackers/programs/acme/structured_scopes").mock(
        return_value=httpx.Response(200, json={"data": [], "links": {}}))
    clock = FakeClock()
    client = HackerOneClient("u", "t", sleep=clock.sleep, clock=clock)
    for _ in range(3):
        client.get_structured_scopes("acme")
    assert clock.sleeps == [1.25, 1.25]
    assert 60 / 1.25 <= 50


@respx.mock
def test_get_report_includes_relationships():
    respx.get(f"{BASE}/hackers/reports/42").mock(return_value=httpx.Response(
        200, json={"data": {"id": "42", "type": "report",
                            "attributes": {"title": "IDOR", "state": "triaged"},
                            "relationships": {
                                "severity": {"data": {"id": "9", "type": "severity",
                                                      "attributes": {"rating": "high"}}},
                                "bounties": {"data": [{"id": "3", "type": "bounty",
                                                       "attributes": {"amount": "500"}}]}}}}))
    report = HackerOneClient("u", "t").get_report("42")
    assert report["title"] == "IDOR"
    assert report["severity"]["rating"] == "high"
    assert report["bounties"][0]["amount"] == "500"


@respx.mock
def test_hacktivity_includes_program_and_summary():
    respx.get(f"{BASE}/hackers/hacktivity").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "5", "type": "hacktivity-item",
                             "attributes": {"title": "IDOR"},
                             "relationships": {
                                 "program": {"data": {"id": "1", "type": "program",
                                                      "attributes": {"handle": "acme"}}}}}]}))
    out = HackerOneClient("u", "t").search_hacktivity("disclosed:true")
    assert out[0]["program"]["handle"] == "acme"


@respx.mock
def test_structured_scopes_created_after_filter():
    route = respx.get(f"{BASE}/hackers/programs/acme/structured_scopes").mock(
        return_value=httpx.Response(200, json={"data": [], "links": {}}))
    HackerOneClient("u", "t").get_structured_scopes(
        "acme", created_after="2026-12-01T00:00:00Z")
    assert route.calls.last.request.url.params["filter[created_at__gt]"] == (
        "2026-12-01T00:00:00Z")


@respx.mock
def test_list_my_reports_detailed_includes_program():
    respx.get(f"{BASE}/hackers/me/reports").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "7", "type": "report",
                             "attributes": {"title": "XSS", "state": "duplicate"},
                             "relationships": {"program": {"data": {
                                 "id": "1", "type": "program",
                                 "attributes": {"handle": "acme"}}}}}],
                   "links": {}}))
    reports = HackerOneClient("u", "t").list_my_reports_detailed()
    assert reports[0]["program"]["handle"] == "acme"
    assert reports[0]["state"] == "duplicate"
