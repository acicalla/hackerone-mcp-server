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
def test_429_includes_retry_after():
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        429, headers={"Retry-After": "30"}, json={}))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert e.value.status == 429
    assert "30" in e.value.message

@respx.mock
def test_network_error_raises_hackerone_error():
    respx.get(f"{BASE}/hackers/programs").mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(HackerOneError) as e:
        HackerOneClient("u", "t").list_programs()
    assert e.value.status is None
