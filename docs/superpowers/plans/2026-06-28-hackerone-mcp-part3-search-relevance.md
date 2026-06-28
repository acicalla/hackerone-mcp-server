# HackerOne MCP — Part 3: Search Relevance & Date Filtering — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `search_disclosed_reports` rank free-text results by relevance (not just recency) and support `since`/`until` date bounds, and lock in redaction-safe projection.

**Architecture:** Extend the pure `hacktivity.py` (date clause + a `choose_sort` helper), thread `sort`/`since`/`until` through `tools.search_disclosed_reports_logic` and the `server.py` tool. The GraphQL client already accepts a `sort` dict, so no client change is needed. TDD; no live network in tests.

**Tech Stack:** Python 3.10+, `mcp` (FastMCP), `httpx`; dev: `pytest`, `respx`.

## Global Constraints

- Read-only; the GraphQL path stays unauthenticated (no token/cookie).
- Python `>=3.10`; `src/` layout; package `hackerone_mcp`.
- No live network calls in the test suite.
- New tool params are optional and backward compatible — EXCEPT free-text queries now default to relevance sort (the intended fix).
- Relevance sort field is `_score`; recency sort field is `latest_disclosable_activity_at` (both with `direction: "DESC"`). Date clause field is `latest_disclosable_activity_at`, Lucene range `[<since or *> TO <until or *>]`.

---

## File Structure

- `src/hackerone_mcp/hacktivity.py` — add `since`/`until` to `build_query_string`; add `choose_sort`.
- `src/hackerone_mcp/tools.py` — thread `sort`/`since`/`until` through `search_disclosed_reports_logic`.
- `src/hackerone_mcp/server.py` — expose `sort`/`since`/`until` on the `search_disclosed_reports` tool.
- `README.md` — document the new params.
- Tests: `tests/test_hacktivity.py`, `tests/test_tools.py`.

---

## Task 1: Pure helpers — date clause, sort selection, redaction test

**Files:**
- Modify: `src/hackerone_mcp/hacktivity.py`
- Test: `tests/test_hacktivity.py`

**Interfaces:**
- Consumes: existing `build_query_string`, `compact_hacktivity`.
- Produces:
  - `build_query_string(query=None, severity=None, cwe=None, cve=None, program=None, disclosed=True, since=None, until=None) -> str` — when `since` or `until` is set, appends exactly one clause `latest_disclosable_activity_at:[<S> TO <U>]` where `<S>` = `since or "*"` and `<U>` = `until or "*"`.
  - `choose_sort(sort=None, has_query=False) -> dict` — `"relevance"` → `{"field": "_score", "direction": "DESC"}`; `"recent"` → `{"field": "latest_disclosable_activity_at", "direction": "DESC"}`; `None`/unknown → relevance when `has_query` else recent.

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_hacktivity.py` (and extend the import line to include `choose_sort`):

```python
from hackerone_mcp.hacktivity import build_query_string, compact_hacktivity, choose_sort


def test_build_query_string_since_adds_open_ended_range():
    qs = build_query_string(since="2025-01-01")
    assert qs == "disclosed:true AND latest_disclosable_activity_at:[2025-01-01 TO *]"


def test_build_query_string_until_only_uses_star_lower_bound():
    qs = build_query_string(until="2025-06-01")
    assert qs == "disclosed:true AND latest_disclosable_activity_at:[* TO 2025-06-01]"


def test_build_query_string_since_and_until_range():
    qs = build_query_string(since="2025-01-01", until="2025-06-01")
    assert ("latest_disclosable_activity_at:[2025-01-01 TO 2025-06-01]") in qs


def test_build_query_string_no_dates_has_no_date_clause():
    assert "latest_disclosable_activity_at" not in build_query_string(severity="high")


SORT_RELEVANCE = {"field": "_score", "direction": "DESC"}
SORT_RECENT = {"field": "latest_disclosable_activity_at", "direction": "DESC"}


def test_choose_sort_explicit_relevance():
    assert choose_sort("relevance", has_query=False) == SORT_RELEVANCE


def test_choose_sort_explicit_recent():
    assert choose_sort("recent", has_query=True) == SORT_RECENT


def test_choose_sort_default_relevance_when_query():
    assert choose_sort(None, has_query=True) == SORT_RELEVANCE


def test_choose_sort_default_recent_when_no_query():
    assert choose_sort(None, has_query=False) == SORT_RECENT


def test_choose_sort_unknown_falls_back_to_default():
    assert choose_sort("bogus", has_query=False) == SORT_RECENT


def test_compact_hacktivity_passes_through_redacted_title():
    redacted = "██████"
    out = compact_hacktivity([{"report": {"title": redacted}}])
    assert out[0]["title"] == redacted
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_hacktivity.py -v`
Expected: FAIL with `ImportError: cannot import name 'choose_sort'`

- [ ] **Step 3: Implement the changes**

In `src/hackerone_mcp/hacktivity.py`, replace the `build_query_string` signature/body
to add the two date params and the date clause, and add `choose_sort`:

```python
def build_query_string(query: Optional[str] = None, severity: Optional[str] = None,
                       cwe: Optional[str] = None, cve: Optional[str] = None,
                       program: Optional[str] = None, disclosed: bool = True,
                       since: Optional[str] = None, until: Optional[str] = None) -> str:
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
    if since or until:
        lower = since or "*"
        upper = until or "*"
        clauses.append(f"latest_disclosable_activity_at:[{lower} TO {upper}]")
    if query:
        clauses.append(query)
    return " AND ".join(clauses) if clauses else "disclosed:true"


_SORT_RELEVANCE = {"field": "_score", "direction": "DESC"}
_SORT_RECENT = {"field": "latest_disclosable_activity_at", "direction": "DESC"}


def choose_sort(sort: Optional[str] = None, has_query: bool = False) -> dict:
    if sort == "relevance":
        return dict(_SORT_RELEVANCE)
    if sort == "recent":
        return dict(_SORT_RECENT)
    # default / unknown: relevance only when there is a free-text query
    return dict(_SORT_RELEVANCE) if has_query else dict(_SORT_RECENT)
```

(Leave `compact_hacktivity` unchanged — the redaction test verifies its existing behavior.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_hacktivity.py -v`
Expected: PASS (existing + 10 new tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/hacktivity.py tests/test_hacktivity.py
git commit -m "feat: add date-range clause and relevance sort selection to hacktivity"
```

---

## Task 2: Thread sort/since/until through tool logic

**Files:**
- Modify: `src/hackerone_mcp/tools.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Consumes: `hacktivity.build_query_string(..., since=, until=)`, `hacktivity.choose_sort(sort, has_query)`, the existing `FakeGQL` (whose `search_hacktivity(query_string, size, from_, sort)` records `("search", query_string, size, from_)` in `.calls`).
- Produces:
  - `search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None, cve=None, program=None, size=25, from_=0, refresh=False, sort=None, since=None, until=None) -> dict` — builds the query string with `since`/`until`, computes `sort_obj = hacktivity.choose_sort(sort, has_query=bool(query))`, passes `sort=sort_obj` to `gql.search_hacktivity`, and includes `sort`/`since`/`until` in the cache key.

- [ ] **Step 1: Write the failing tests**

The existing `FakeGQL.search_hacktivity` records `("search", query_string, size, from_)` but ignores `sort`. To assert sort, extend `FakeGQL` in `tests/test_tools.py` to capture the sort, and add tests. Update the `search_hacktivity` method of `FakeGQL` to record sort:

```python
    def search_hacktivity(self, query_string, size=25, from_=0, sort=None):
        self.calls.append(("search", query_string, size, from_))
        self.last_sort = sort
        return self._search
```

Add these tests:

```python
def test_search_disclosed_reports_logic_defaults_to_relevance_for_freetext():
    gql = FakeGQL()
    tools.search_disclosed_reports_logic(gql, FakeCache(), query="idor")
    assert gql.last_sort == {"field": "_score", "direction": "DESC"}


def test_search_disclosed_reports_logic_defaults_to_recent_without_query():
    gql = FakeGQL()
    tools.search_disclosed_reports_logic(gql, FakeCache(), severity="critical")
    assert gql.last_sort == {"field": "latest_disclosable_activity_at",
                             "direction": "DESC"}


def test_search_disclosed_reports_logic_explicit_recent_overrides():
    gql = FakeGQL()
    tools.search_disclosed_reports_logic(gql, FakeCache(), query="idor", sort="recent")
    assert gql.last_sort == {"field": "latest_disclosable_activity_at",
                             "direction": "DESC"}


def test_search_disclosed_reports_logic_passes_date_range_into_query():
    gql = FakeGQL()
    tools.search_disclosed_reports_logic(gql, FakeCache(), since="2025-01-01")
    # calls[0] = ("search", query_string, size, from_)
    assert "latest_disclosable_activity_at:[2025-01-01 TO *]" in gql.calls[0][1]


def test_search_disclosed_reports_logic_caches_distinct_sorts_separately():
    gql = FakeGQL()
    cache = FakeCache()
    tools.search_disclosed_reports_logic(gql, cache, query="idor", sort="relevance")
    tools.search_disclosed_reports_logic(gql, cache, query="idor", sort="recent")
    # different sorts must not collide on one cache entry → two backend calls
    assert sum(1 for c in gql.calls if c[0] == "search") == 2
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_tools.py -v`
Expected: FAIL (e.g. `AssertionError` on `last_sort`, or `TypeError` for unexpected `sort=` kwarg before implementation).

- [ ] **Step 3: Implement the change**

In `src/hackerone_mcp/tools.py`, replace `search_disclosed_reports_logic` with:

```python
def search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None,
                                   cve=None, program=None, size: int = 25,
                                   from_: int = 0, refresh: bool = False,
                                   sort=None, since=None, until=None) -> dict:
    query_string = hacktivity.build_query_string(
        query=query, severity=severity, cwe=cwe, cve=cve, program=program,
        since=since, until=until)
    sort_obj = hacktivity.choose_sort(sort, has_query=bool(query))
    size = max(1, min(int(size), 100))
    key = f"hacktivity:{query_string}:{from_}:{size}:{sort_obj['field']}"
    result = cache.get_or_compute(
        key,
        lambda: gql.search_hacktivity(query_string, size=size, from_=from_,
                                      sort=sort_obj),
        refresh=refresh)
    return {"total_count": result.get("total_count"),
            "results": hacktivity.compact_hacktivity(result.get("nodes") or [])}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_tools.py -v`
Expected: PASS (all existing + 5 new tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/tools.py tests/test_tools.py
git commit -m "feat: thread sort/since/until through search_disclosed_reports_logic"
```

---

## Task 3: Expose params on the server tool + README

**Files:**
- Modify: `src/hackerone_mcp/server.py`
- Modify: `README.md`
- Test: full suite

**Interfaces:**
- Consumes: `tools.search_disclosed_reports_logic(..., sort=, since=, until=)`.
- Produces: `search_disclosed_reports` MCP tool with `sort`/`since`/`until` params.

- [ ] **Step 1: Update the tool**

In `src/hackerone_mcp/server.py`, replace the `search_disclosed_reports` tool with:

```python
    @mcp.tool()
    def search_disclosed_reports(query: Optional[str] = None,
                                 severity: Optional[str] = None,
                                 cwe: Optional[str] = None,
                                 cve: Optional[str] = None,
                                 program: Optional[str] = None,
                                 size: int = 25, from_: int = 0,
                                 sort: Optional[str] = None,
                                 since: Optional[str] = None,
                                 until: Optional[str] = None,
                                 refresh: bool = False):
        """Search HackerOne's PUBLIC disclosed reports (hacktivity). Filters:
        free-text `query`; `severity` (critical/high/medium/low); `cwe`
        (vuln-class name, e.g. "Cross-site Scripting (XSS)"); `cve`
        (e.g. CVE-2024-1234); `program` (a team handle, e.g. "curl").
        `sort` is "relevance" or "recent" (default: relevance when a free-text
        `query` is given, else recent). `since`/`until` bound results by
        disclosable-activity date as YYYY-MM-DD. Use `size`/`from_` to page.
        Returns {total_count, results[...]}."""
        return _safe(lambda: tools.search_disclosed_reports_logic(
            gql, cache, query, severity, cwe, cve, program, size, from_, refresh,
            sort, since, until))
```

- [ ] **Step 2: Update the README tool entry**

In `README.md`, replace the `search_disclosed_reports` bullet in the `## Tools` list with:

```markdown
- `search_disclosed_reports` — search PUBLIC disclosed reports by keyword / severity / CWE / CVE / program; `sort` ("relevance"/"recent", default relevance for keyword searches) and `since`/`until` (YYYY-MM-DD) date bounds
```

- [ ] **Step 3: Run the full suite**

Run: `python -m pytest -v`
Expected: all tests PASS.

- [ ] **Step 4: Commit**

```bash
git add src/hackerone_mcp/server.py README.md
git commit -m "feat: expose sort/since/until on search_disclosed_reports + docs"
```

---

## Manual verification (after all tasks, public data, no token)

1. `python -c "from hackerone_mcp.graphql_client import HackerOneGraphQLClient as G; from hackerone_mcp.cache import DiskCache; from hackerone_mcp import tools; import tempfile; print([r['title'] for r in tools.search_disclosed_reports_logic(G(), DiskCache(tempfile.mkdtemp()), query='idor', size=3)['results']])"` → titles are IDOR-relevant (relevance sort), not arbitrary recent reports.
2. In a client (after restart): "search disclosed IDOR reports since 2025-01-01" → uses `query="idor"`, `since="2025-01-01"`.

---

## Self-Review

**Spec coverage:**
- Relevance sort + `choose_sort` default → Task 1, threaded Task 2, exposed Task 3 ✓
- `since`/`until` date clause → Task 1, threaded Task 2, exposed Task 3 ✓
- Redaction round-trip test → Task 1 ✓
- Cache key includes sort/dates (dates already inside query_string; sort field appended) → Task 2 ✓
- Backward compatible except free-text default sort → reflected in tests (Task 2) ✓
- README → Task 3 ✓

**Placeholder scan:** none — every step has concrete code/commands.

**Type consistency:** `build_query_string(..., since, until)` and `choose_sort(sort, has_query)` signatures match between Task 1 (definition), Task 2 (calls), and Task 3 (tool params). `search_disclosed_reports_logic(..., refresh, sort, since, until)` positional order matches the server tool's call in Task 3 (`..., size, from_, refresh, sort, since, until`). `FakeGQL.search_hacktivity` gains `sort=` and records `last_sort`, consistent with Task 2 assertions.
