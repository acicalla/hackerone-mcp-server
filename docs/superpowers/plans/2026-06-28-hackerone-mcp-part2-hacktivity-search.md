# HackerOne MCP — Part 2: Public Hacktivity Search — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add read-only search of HackerOne's public disclosed reports (hacktivity) plus CWE-list and directory helpers, via the unauthenticated public GraphQL endpoint.

**Architecture:** A new `graphql_client.py` (unauthenticated POST to `hackerone.com/graphql` with baked-in captured queries) and a pure `hacktivity.py` (query-string builder + result projection) plug into the existing `tools.py`/`server.py` layers and reuse `DiskCache`. No credentials involved.

**Tech Stack:** Python 3.10+, `mcp` (FastMCP), `httpx`; dev: `pytest`, `respx`.

## Global Constraints

- Read-only: **no mutating requests**. The GraphQL client uses HTTP POST (GraphQL requires it) but sends ONLY the three captured read queries — never a mutation.
- The GraphQL endpoint is **unauthenticated**: no `.env`, no token, no cookie on these requests.
- Base GraphQL URL: `https://hackerone.com/graphql`; requests send a browser-like `User-Agent`.
- Reuse the existing `HackerOneError(message, status)` for errors so the server's `_safe` handles them uniformly.
- Python `>=3.10`; `src/` layout; package `hackerone_mcp`.
- No live network calls in the test suite (`respx`/fakes).
- New client-backed tools are wrapped in the existing module-level `_safe`.

---

## File Structure

- `src/hackerone_mcp/hacktivity.py` — NEW: pure `build_query_string`, `compact_hacktivity`.
- `src/hackerone_mcp/graphql_client.py` — NEW: `HackerOneGraphQLClient` + baked query constants.
- `src/hackerone_mcp/tools.py` — add `search_disclosed_reports_logic`, `list_cwe_types_logic`, `search_directory_logic`.
- `src/hackerone_mcp/server.py` — construct the GraphQL client in `build_server`; register 3 tools.
- Tests: `tests/test_hacktivity.py` (new), `tests/test_graphql_client.py` (new), `tests/test_tools.py` (extend).
- `README.md` — document the new tools + re-capture note.

---

## Task 1: Pure hacktivity helpers

**Files:**
- Create: `src/hackerone_mcp/hacktivity.py`
- Test: `tests/test_hacktivity.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `build_query_string(query=None, severity=None, cwe=None, cve=None, program=None, disclosed=True) -> str` — joins non-None clauses with ` AND `: `disclosed:true`, `severity_rating:<severity>`, `cwe:"<cwe>"` (quoted), `cve_ids:<cve>`, `team:<program>`, then free-text `query`. If no clause is produced, returns `"disclosed:true"`.
  - `compact_hacktivity(nodes: list) -> list` — projects each node to `{title, url, substate, severity, cwe, cve_ids, program, bounty, disclosed_at, summary, reporter, votes}`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_hacktivity.py
from hackerone_mcp.hacktivity import build_query_string, compact_hacktivity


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


def test_compact_hacktivity_projects_nested_fields():
    nodes = [{
        "severity_rating": "high", "cwe": "XSS", "cve_ids": ["CVE-2024-1"],
        "votes": 5, "total_awarded_amount": 500,
        "reporter": {"username": "alice"},
        "team": {"handle": "curl", "name": "curl"},
        "report": {"title": "Stored XSS", "url": "https://h1/reports/1",
                   "substate": "resolved", "disclosed_at": "2024-01-01",
                   "report_generated_content": {"hacktivity_summary": "a summary"}},
    }]
    out = compact_hacktivity(nodes)
    assert out == [{
        "title": "Stored XSS", "url": "https://h1/reports/1", "substate": "resolved",
        "severity": "high", "cwe": "XSS", "cve_ids": ["CVE-2024-1"],
        "program": "curl", "bounty": 500, "disclosed_at": "2024-01-01",
        "summary": "a summary", "reporter": "alice", "votes": 5,
    }]


def test_compact_hacktivity_handles_missing_nested():
    out = compact_hacktivity([{"severity_rating": "low"}])
    assert out[0]["title"] is None
    assert out[0]["program"] is None
    assert out[0]["severity"] == "low"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_hacktivity.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.hacktivity'`

- [ ] **Step 3: Implement the module**

```python
# src/hackerone_mcp/hacktivity.py
from typing import Optional


def build_query_string(query: Optional[str] = None, severity: Optional[str] = None,
                       cwe: Optional[str] = None, cve: Optional[str] = None,
                       program: Optional[str] = None, disclosed: bool = True) -> str:
    clauses = []
    if disclosed:
        clauses.append("disclosed:true")
    if severity:
        clauses.append(f"severity_rating:{severity}")
    if cwe:
        clauses.append(f'cwe:"{cwe}"')
    if cve:
        clauses.append(f"cve_ids:{cve}")
    if program:
        clauses.append(f"team:{program}")
    if query:
        clauses.append(query)
    return " AND ".join(clauses) if clauses else "disclosed:true"


def compact_hacktivity(nodes: list) -> list:
    out = []
    for n in nodes:
        report = n.get("report") or {}
        team = n.get("team") or {}
        reporter = n.get("reporter") or {}
        rgc = report.get("report_generated_content") or {}
        out.append({
            "title": report.get("title"),
            "url": report.get("url"),
            "substate": report.get("substate"),
            "severity": n.get("severity_rating"),
            "cwe": n.get("cwe"),
            "cve_ids": n.get("cve_ids"),
            "program": team.get("handle"),
            "bounty": n.get("total_awarded_amount"),
            "disclosed_at": report.get("disclosed_at"),
            "summary": rgc.get("hacktivity_summary"),
            "reporter": reporter.get("username"),
            "votes": n.get("votes"),
        })
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_hacktivity.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/hacktivity.py tests/test_hacktivity.py
git commit -m "feat: add pure hacktivity query-string builder and projection"
```

---

## Task 2: Unauthenticated GraphQL client

**Files:**
- Create: `src/hackerone_mcp/graphql_client.py`
- Test: `tests/test_graphql_client.py`

**Interfaces:**
- Consumes: `HackerOneError` from `client.py`.
- Produces:
  - `GRAPHQL_URL = "https://hackerone.com/graphql"`
  - `class HackerOneGraphQLClient(url=GRAPHQL_URL, http_client=None)` with:
    - `search_hacktivity(query_string, size=25, from_=0, sort=None) -> dict` → `{"total_count", "nodes"}`
    - `list_cwe_types() -> list` (weakness nodes)
    - `search_directory(term="") -> list` (team nodes)
    - `close() -> None`
  - Errors → `HackerOneError`: HTTP `403` (WAF), `429`, other `>=400`, GraphQL `errors` (when no `data`), and network errors.

- [ ] **Step 1: Write the failing tests**

```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_graphql_client.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.graphql_client'`

- [ ] **Step 3: Implement the client**

The three query constants are the exact text captured live on 2026-06-28
(verified unauthenticated). If HackerOne changes the schema, re-capture from a
browser (see `docs/superpowers/reference/hackerone-graphql-captures-2026-06-28.json`).

```python
# src/hackerone_mcp/graphql_client.py
import json
from typing import Optional

import httpx

from .client import HackerOneError

GRAPHQL_URL = "https://hackerone.com/graphql"
_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# Captured live 2026-06-28 (unauthenticated). Re-capture if the schema changes.
HACKTIVITY_SEARCH_QUERY = """query HacktivitySearchQuery($queryString: String!, $from: Int, $size: Int, $sort: SortInput!) {
  search(
    index: CompleteHacktivityReportIndex
    query_string: $queryString
    from: $from
    size: $size
    sort: $sort
  ) {
    total_count
    nodes {
      ... on HacktivityDocument {
        cve_ids
        cwe
        severity_rating
        report {
          title
          substate
          url
          disclosed_at
          report_generated_content { hacktivity_summary }
        }
        votes
        team { handle name }
        total_awarded_amount
        reporter { username name }
      }
    }
  }
}"""

CWE_LIST_QUERY = """query GetCweQuery {
  weaknesses { nodes { name external_id } }
}"""

TEAMS_QUERY = """query GetTeamsQuery($team_search: String, $after: String) {
  teams(first: 10, after: $after, where: {_or: [{handle: {_ilike: $team_search}}, {name: {_ilike: $team_search}}]}) {
    edges { node { name handle } }
  }
}"""


class HackerOneGraphQLClient:
    def __init__(self, url: str = GRAPHQL_URL, http_client: Optional[httpx.Client] = None):
        self._url = url
        self._client = http_client or httpx.Client(
            timeout=40.0,
            headers={"Accept": "application/json", "Content-Type": "application/json",
                     "User-Agent": _USER_AGENT},
        )

    def _post(self, operation: str, query: str, variables: dict) -> dict:
        try:
            resp = self._client.post(
                self._url,
                json={"operationName": operation, "query": query, "variables": variables})
        except httpx.RequestError as exc:
            raise HackerOneError(
                f"Network error contacting HackerOne GraphQL: {exc}") from exc
        if resp.status_code == 403:
            raise HackerOneError(
                "HackerOne GraphQL blocked the request (403). This public endpoint "
                "is unofficial and may be rate-limited.", status=403)
        if resp.status_code == 429:
            raise HackerOneError("Rate limited by HackerOne GraphQL (429).", status=429)
        if resp.status_code >= 400:
            raise HackerOneError(
                f"HackerOne GraphQL error {resp.status_code}: {resp.text[:200]}",
                status=resp.status_code)
        body = resp.json()
        if body.get("errors") and not body.get("data"):
            raise HackerOneError(
                f"GraphQL errors: {json.dumps(body['errors'])[:200]}")
        return body.get("data") or {}

    def search_hacktivity(self, query_string: str, size: int = 25,
                          from_: int = 0, sort: Optional[dict] = None) -> dict:
        sort = sort or {"field": "latest_disclosable_activity_at", "direction": "DESC"}
        data = self._post("HacktivitySearchQuery", HACKTIVITY_SEARCH_QUERY,
                          {"queryString": query_string, "size": size,
                           "from": from_, "sort": sort})
        search = data.get("search") or {}
        return {"total_count": search.get("total_count"),
                "nodes": search.get("nodes") or []}

    def list_cwe_types(self) -> list:
        data = self._post("GetCweQuery", CWE_LIST_QUERY, {})
        return ((data.get("weaknesses") or {}).get("nodes")) or []

    def search_directory(self, term: str = "") -> list:
        like = f"%{term}%" if term else "%%"
        data = self._post("GetTeamsQuery", TEAMS_QUERY, {"team_search": like})
        edges = ((data.get("teams") or {}).get("edges")) or []
        return [e.get("node") or {} for e in edges]

    def close(self) -> None:
        self._client.close()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_graphql_client.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/graphql_client.py tests/test_graphql_client.py
git commit -m "feat: add unauthenticated HackerOne GraphQL client for hacktivity"
```

---

## Task 3: Tool logic for hacktivity tools

**Files:**
- Modify: `src/hackerone_mcp/tools.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Consumes: `hacktivity.build_query_string`, `hacktivity.compact_hacktivity`; a GraphQL client (duck-typed: `search_hacktivity`, `list_cwe_types`, `search_directory`); `cache.get_or_compute`.
- Produces:
  - `search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None, cve=None, program=None, size=25, from_=0, refresh=False) -> dict` → `{"total_count", "results"}` where results = `compact_hacktivity(nodes)`. `size` clamped to 1..100.
  - `list_cwe_types_logic(gql, cache, refresh=False) -> list` of `{name, external_id}`.
  - `search_directory_logic(gql, cache, term="", refresh=False) -> list`.

- [ ] **Step 1: Write the failing tests**

Add a `FakeGQL` and tests to `tests/test_tools.py`:

```python
class FakeGQL:
    def __init__(self, search=None, cwe=None, directory=None):
        self._search = search or {"total_count": 0, "nodes": []}
        self._cwe = cwe or []
        self._directory = directory or []
        self.calls = []
    def search_hacktivity(self, query_string, size=25, from_=0, sort=None):
        self.calls.append(("search", query_string, size, from_))
        return self._search
    def list_cwe_types(self):
        self.calls.append("cwe")
        return self._cwe
    def search_directory(self, term=""):
        self.calls.append(("dir", term))
        return self._directory


def test_search_disclosed_reports_logic_builds_query_and_compacts():
    node = {"severity_rating": "critical", "cwe": "XSS", "cve_ids": [],
            "report": {"title": "T", "url": "U"}, "team": {"handle": "curl"}}
    gql = FakeGQL(search={"total_count": 1, "nodes": [node]})
    out = tools.search_disclosed_reports_logic(gql, FakeCache(), severity="critical",
                                               program="curl")
    assert out["total_count"] == 1
    assert out["results"][0]["title"] == "T"
    assert out["results"][0]["program"] == "curl"
    # query string passed to the client includes both filters
    assert gql.calls[0][1] == "disclosed:true AND severity_rating:critical AND team:curl"


def test_search_disclosed_reports_logic_clamps_size():
    gql = FakeGQL()
    tools.search_disclosed_reports_logic(gql, FakeCache(), size=9999)
    assert gql.calls[0][2] == 100  # clamped to max
    gql2 = FakeGQL()
    tools.search_disclosed_reports_logic(gql2, FakeCache(), size=0)
    assert gql2.calls[0][2] == 1  # clamped to min


def test_list_cwe_types_logic_projects_name_and_id():
    gql = FakeGQL(cwe=[{"name": "XSS", "external_id": "cwe-79", "extra": "drop"}])
    out = tools.list_cwe_types_logic(gql, FakeCache())
    assert out == [{"name": "XSS", "external_id": "cwe-79"}]


def test_search_directory_logic_returns_nodes():
    gql = FakeGQL(directory=[{"name": "Curl", "handle": "curl"}])
    out = tools.search_directory_logic(gql, FakeCache(), term="cur")
    assert out == [{"name": "Curl", "handle": "curl"}]
    assert gql.calls[0] == ("dir", "cur")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_tools.py -v`
Expected: FAIL with `AttributeError: module 'hackerone_mcp.tools' has no attribute 'search_disclosed_reports_logic'`

- [ ] **Step 3: Implement the tool logic**

In `src/hackerone_mcp/tools.py`, add the import near the top (with the existing `from . import analysis`):

```python
from . import hacktivity
```

Then add these functions (place after `list_my_reports_logic`):

```python
def search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None,
                                   cve=None, program=None, size: int = 25,
                                   from_: int = 0, refresh: bool = False) -> dict:
    query_string = hacktivity.build_query_string(
        query=query, severity=severity, cwe=cwe, cve=cve, program=program)
    size = max(1, min(int(size), 100))
    key = f"hacktivity:{query_string}:{from_}:{size}"
    result = cache.get_or_compute(
        key, lambda: gql.search_hacktivity(query_string, size=size, from_=from_),
        refresh=refresh)
    return {"total_count": result.get("total_count"),
            "results": hacktivity.compact_hacktivity(result.get("nodes") or [])}


def list_cwe_types_logic(gql, cache, refresh: bool = False) -> list:
    nodes = cache.get_or_compute("cwe_types", gql.list_cwe_types, refresh=refresh)
    return [{"name": n.get("name"), "external_id": n.get("external_id")} for n in nodes]


def search_directory_logic(gql, cache, term: str = "", refresh: bool = False) -> list:
    return cache.get_or_compute(
        f"directory:{term}", lambda: gql.search_directory(term), refresh=refresh)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_tools.py -v`
Expected: PASS (all existing + 4 new tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/tools.py tests/test_tools.py
git commit -m "feat: add hacktivity search / cwe / directory tool logic"
```

---

## Task 4: Register the GraphQL tools in the server

**Files:**
- Modify: `src/hackerone_mcp/server.py`
- Test: `tests/test_server.py` (full-suite verification)

**Interfaces:**
- Consumes: `HackerOneGraphQLClient`, `tools.search_disclosed_reports_logic`, `tools.list_cwe_types_logic`, `tools.search_directory_logic`, existing `_safe`.
- Produces: `build_server` gains an optional `gql=None` parameter (defaults to a new `HackerOneGraphQLClient()`); three new MCP tools. Existing tools unchanged. (Passthrough tools follow the untested-at-server pattern of the other tools; logic covered by Tasks 1–3.)

- [ ] **Step 1: Add the import and constructor wiring**

In `src/hackerone_mcp/server.py`, add to the imports:

```python
from .graphql_client import HackerOneGraphQLClient
```

Change the `build_server` signature and add the client construction:

```python
def build_server(config=None, client=None, cache=None, gql=None) -> FastMCP:
    config = config or load_config()
    client = client or HackerOneClient(config.username, config.api_token)
    cache = cache or DiskCache(config.cache_dir, config.cache_ttl)
    gql = gql or HackerOneGraphQLClient()
    mcp = FastMCP("hackerone")
```

- [ ] **Step 2: Register the three tools**

In `src/hackerone_mcp/server.py`, inside `build_server`, add after the `list_my_reports` tool:

```python
    @mcp.tool()
    def search_disclosed_reports(query: Optional[str] = None,
                                 severity: Optional[str] = None,
                                 cwe: Optional[str] = None,
                                 cve: Optional[str] = None,
                                 program: Optional[str] = None,
                                 size: int = 25, from_: int = 0,
                                 refresh: bool = False):
        """Search HackerOne's PUBLIC disclosed reports (hacktivity). Filters:
        free-text `query`; `severity` (critical/high/medium/low); `cwe`
        (vuln-class name, e.g. "Cross-site Scripting (XSS)"); `cve`
        (e.g. CVE-2024-1234); `program` (a team handle, e.g. "curl"). Use
        `size`/`from_` to page. Returns {total_count, results[...]}."""
        return _safe(lambda: tools.search_disclosed_reports_logic(
            gql, cache, query, severity, cwe, cve, program, size, from_, refresh))

    @mcp.tool()
    def list_cwe_types(refresh: bool = False):
        """List valid CWE/weakness names usable as the `cwe` filter in
        search_disclosed_reports."""
        return _safe(lambda: tools.list_cwe_types_logic(gql, cache, refresh))

    @mcp.tool()
    def search_directory(term: str = "", refresh: bool = False):
        """Search HackerOne's public program directory by name/handle term.
        Returns up to 10 matches (name, handle)."""
        return _safe(lambda: tools.search_directory_logic(gql, cache, term, refresh))
```

- [ ] **Step 3: Run the full suite**

Run: `python -m pytest -v`
Expected: all tests PASS (existing + Tasks 1–3). The existing `test_build_server_returns_fastmcp` confirms `build_server` still constructs (it now also builds a `HackerOneGraphQLClient`, which makes no network call at construction).

- [ ] **Step 4: Commit**

```bash
git add src/hackerone_mcp/server.py
git commit -m "feat: register search_disclosed_reports, list_cwe_types, search_directory tools"
```

---

## Task 5: README documentation

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: the finished tools. Produces: user docs. No code/tests.

- [ ] **Step 1: Add a Hacktivity section and tool entries**

In `README.md`, add these entries to the `## Tools` list (after `raw_get`):

```markdown
- `search_disclosed_reports` — search PUBLIC disclosed reports by keyword / severity / CWE / CVE / program
- `list_cwe_types` — valid CWE names for the `cwe` filter
- `search_directory` — search the public program directory by name
```

Then add this section after the `## Security` section:

```markdown
## Public hacktivity search (Part 2)

`search_disclosed_reports`, `list_cwe_types`, and `search_directory` read
HackerOne's **public** disclosed-report data through its undocumented GraphQL
endpoint, **unauthenticated** — no token or cookie is sent, so these calls carry
no risk to your account. They are read-only (the server never sends mutations).

Because the endpoint is undocumented, the baked-in queries can break if HackerOne
changes its schema. The exact queries were captured on 2026-06-28 and saved to
`docs/superpowers/reference/hackerone-graphql-captures-2026-06-28.json`; re-capture
from a browser and update `graphql_client.py` if a hacktivity tool stops working.
```

- [ ] **Step 2: Verify the dev workflow**

Run: `python -m pytest -v`
Expected: all tests PASS.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: document public hacktivity search tools"
```

---

## Manual verification (after all tasks, no token needed — public data)

1. `python -c "from hackerone_mcp.graphql_client import HackerOneGraphQLClient as G; print(G().search_hacktivity('disclosed:true AND severity_rating:critical', size=2))"` → prints a dict with `total_count` ~990 and 2 nodes.
2. In a client (after restart): "search disclosed XSS reports" → `search_disclosed_reports(cwe="Cross-site Scripting (XSS)")`.
3. "disclosed reports for CVE-2026-34916" → `search_disclosed_reports(cve="CVE-2026-34916")`.
4. "critical disclosed reports for curl" → `search_disclosed_reports(severity="critical", program="curl")`.

---

## Self-Review

**Spec coverage:**
- `graphql_client.py` (unauth POST, 3 queries, error mapping) → Task 2 ✓
- `hacktivity.py` (build_query_string, compact_hacktivity) → Task 1 ✓
- 3 tool logics → Task 3 ✓
- 3 server tools + `gql` wiring → Task 4 ✓
- Read-only/no-mutation, unauthenticated, `_safe`, no live tests → all tasks ✓
- Caching (search by query key; cwe/directory) → Task 3 ✓
- Dropped `GetRankedCveEntriesQuery` (CVE via filter) → reflected (not implemented) ✓
- README + re-capture note → Task 5 ✓

**Placeholder scan:** none — every step has concrete code/commands.

**Type consistency:** `build_query_string`/`compact_hacktivity` signatures match between `hacktivity` (Task 1) and `tools` (Task 3). GraphQL client methods (`search_hacktivity(query_string, size, from_, sort)`, `list_cwe_types`, `search_directory(term)`) match between Task 2, the `FakeGQL` and tool logic (Task 3), and the server wiring (Task 4). `search_disclosed_reports_logic(gql, cache, query, severity, cwe, cve, program, size, from_, refresh)` order matches the server tool's call (Task 4).
