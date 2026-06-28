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
                             sleep=waits.append)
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
