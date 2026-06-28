# tests/test_graphql_client.py
import httpx
import pytest
import respx
from hackerone_mcp.graphql_client import HackerOneGraphQLClient, GRAPHQL_URL
from hackerone_mcp.client import HackerOneError


@respx.mock
def test_search_hacktivity_returns_total_and_nodes():
    respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "data": {"search": {"total_count": 42, "nodes": [{"id": "1"}]}}}))
    out = HackerOneGraphQLClient().search_hacktivity("disclosed:true")
    assert out == {"total_count": 42, "nodes": [{"id": "1"}]}


@respx.mock
def test_search_hacktivity_sends_query_string_variable():
    route = respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "data": {"search": {"total_count": 0, "nodes": []}}}))
    HackerOneGraphQLClient().search_hacktivity("disclosed:true AND team:curl", size=5, from_=10)
    import json as _json
    body = _json.loads(route.calls.last.request.content)
    assert body["operationName"] == "HacktivitySearchQuery"
    assert body["variables"]["queryString"] == "disclosed:true AND team:curl"
    assert body["variables"]["size"] == 5
    assert body["variables"]["from"] == 10


@respx.mock
def test_list_cwe_types_returns_nodes():
    respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "data": {"weaknesses": {"nodes": [{"name": "XSS", "external_id": "cwe-79"}]}}}))
    out = HackerOneGraphQLClient().list_cwe_types()
    assert out == [{"name": "XSS", "external_id": "cwe-79"}]


@respx.mock
def test_search_directory_unwraps_edges_and_wraps_term():
    route = respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "data": {"teams": {"edges": [{"node": {"name": "Curl", "handle": "curl"}}]}}}))
    out = HackerOneGraphQLClient().search_directory("cur")
    assert out == [{"name": "Curl", "handle": "curl"}]
    import json as _json
    body = _json.loads(route.calls.last.request.content)
    assert body["variables"]["team_search"] == "%cur%"


@respx.mock
def test_403_raises_hackerone_error():
    respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(403, text="<html>blocked</html>"))
    with pytest.raises(HackerOneError) as e:
        HackerOneGraphQLClient().search_hacktivity("disclosed:true")
    assert e.value.status == 403


@respx.mock
def test_graphql_errors_raise_when_no_data():
    respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "errors": [{"message": "bad field"}]}))
    with pytest.raises(HackerOneError) as e:
        HackerOneGraphQLClient().list_cwe_types()
    assert "bad field" in e.value.message


@respx.mock
def test_request_carries_no_credentials():
    route = respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(200, json={
        "data": {"search": {"total_count": 0, "nodes": []}}}))
    HackerOneGraphQLClient().search_hacktivity("disclosed:true")
    request = route.calls.last.request
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers


@respx.mock
def test_429_raises_hackerone_error():
    respx.post(GRAPHQL_URL).mock(return_value=httpx.Response(429, text="Too Many Requests"))
    with pytest.raises(HackerOneError) as e:
        HackerOneGraphQLClient().search_hacktivity("disclosed:true")
    assert e.value.status == 429


@respx.mock
def test_network_error_raises_hackerone_error():
    respx.post(GRAPHQL_URL).mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(HackerOneError) as e:
        HackerOneGraphQLClient().search_hacktivity("disclosed:true")
    assert e.value.status is None
