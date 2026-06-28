# HackerOne MCP — Part 1: Official API Max-Out — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add four read-only capabilities so the server flexibly answers official-API questions: filtered program listings (e.g. all VDPs), per-program CWE/weakness lists, the user's own reports, and a richer `raw_get` catalog.

**Architecture:** Extend the existing modules (`analysis.py` pure functions, `client.py` HTTP, `tools.py` orchestration, `server.py` FastMCP wiring) following established patterns. No new files. All read-only; tests use fakes/respx with no live network.

**Tech Stack:** Python 3.10+, `mcp` (FastMCP), `httpx`; dev: `pytest`, `respx`.

## Global Constraints

- Read-only only: GET requests exclusively; no write/mutating calls.
- Base URL `https://api.hackerone.com/v1`; HTTP Basic auth from `.env`/env vars.
- Python `>=3.10`; `src/` layout; package importable as `hackerone_mcp`.
- No live network calls in the test suite (mock with `respx` or fakes).
- Client-backed MCP tools are wrapped in the existing module-level `_safe` helper.
- Flattened API items have shape `{"id", "type", **attributes}`.

---

## File Structure

- `src/hackerone_mcp/analysis.py` — add `COMPACT_REPORT_FIELDS`, `filter_programs`, `compact_reports` (pure).
- `src/hackerone_mcp/client.py` — add `list_my_reports`.
- `src/hackerone_mcp/tools.py` — add `filter_programs_logic`, `list_my_reports_logic`.
- `src/hackerone_mcp/server.py` — register `get_program_weaknesses`, `filter_programs`, `list_my_reports`; enrich `raw_get` docstring.
- Tests: `tests/test_analysis.py`, `tests/test_client.py`, `tests/test_tools.py` (extend `FakeClient`).

---

## Task 1: Pure analysis helpers (filter_programs, compact_reports)

**Files:**
- Modify: `src/hackerone_mcp/analysis.py`
- Test: `tests/test_analysis.py`

**Interfaces:**
- Consumes: existing `compact_programs(programs) -> list` and `COMPACT_PROGRAM_FIELDS`.
- Produces:
  - `COMPACT_REPORT_FIELDS = ("id", "title", "state", "created_at", "triaged_at", "closed_at", "disclosed_at")`
  - `filter_programs(programs, offers_bounties=None, submission_state=None, bookmarked=None) -> list` — returns `compact_programs(...)` of programs matching every non-`None` filter; a `None` filter is not applied.
  - `compact_reports(reports) -> list` — projects each (already-flattened) report dict to `COMPACT_REPORT_FIELDS` via `.get()`.

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_analysis.py`:

```python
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
```

Update the import at the top of `tests/test_analysis.py` to include the new names:

```python
from hackerone_mcp.analysis import (
    summarize_scope, search_scopes, rank_programs, format_report,
    summarize_programs, compact_programs, filter_programs, compact_reports,
)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_analysis.py -v`
Expected: FAIL with `ImportError: cannot import name 'filter_programs'`

- [ ] **Step 3: Implement the helpers**

In `src/hackerone_mcp/analysis.py`, add after the existing `compact_programs` function:

```python
COMPACT_REPORT_FIELDS = (
    "id", "title", "state", "created_at", "triaged_at", "closed_at", "disclosed_at",
)


def filter_programs(programs: list, offers_bounties=None,
                    submission_state=None, bookmarked=None) -> list:
    """Return a compact listing of programs matching every non-None filter.
    A None filter is ignored."""
    filters = (
        ("offers_bounties", offers_bounties),
        ("submission_state", submission_state),
        ("bookmarked", bookmarked),
    )
    matched = []
    for p in programs:
        if all(value is None or p.get(field) == value
               for field, value in filters):
            matched.append(p)
    return compact_programs(matched)


def compact_reports(reports: list) -> list:
    """Project each (flattened) report dict to a few summary fields."""
    return [{f: r.get(f) for f in COMPACT_REPORT_FIELDS} for r in reports]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_analysis.py -v`
Expected: PASS (all existing + 5 new tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/analysis.py tests/test_analysis.py
git commit -m "feat: add filter_programs and compact_reports analysis helpers"
```

---

## Task 2: Client method `list_my_reports`

**Files:**
- Modify: `src/hackerone_mcp/client.py`
- Test: `tests/test_client.py`

**Interfaces:**
- Consumes: existing `get_collection(path) -> list` (follows pagination, flattens).
- Produces: `HackerOneClient.list_my_reports() -> list` calling
  `get_collection("hackers/me/reports")`.

- [ ] **Step 1: Write the failing test**

Add to `tests/test_client.py`:

```python
@respx.mock
def test_list_my_reports_hits_endpoint_and_flattens():
    respx.get(f"{BASE}/hackers/me/reports").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "7", "type": "report",
                             "attributes": {"title": "XSS", "state": "new"}}],
                   "links": {}}))
    reports = HackerOneClient("u", "t").list_my_reports()
    assert reports == [{"id": "7", "type": "report", "title": "XSS", "state": "new"}]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_client.py::test_list_my_reports_hits_endpoint_and_flattens -v`
Expected: FAIL with `AttributeError: 'HackerOneClient' object has no attribute 'list_my_reports'`

- [ ] **Step 3: Implement the method**

In `src/hackerone_mcp/client.py`, add a method to `HackerOneClient` (place it next to `get_report`):

```python
    def list_my_reports(self) -> list:
        return self.get_collection("hackers/me/reports")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_client.py -v`
Expected: PASS (all existing + 1 new test).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/client.py tests/test_client.py
git commit -m "feat: add client.list_my_reports for /hackers/me/reports"
```

---

## Task 3: Tool logic (filter_programs_logic, list_my_reports_logic)

**Files:**
- Modify: `src/hackerone_mcp/tools.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Consumes: `analysis.filter_programs`, `analysis.compact_reports`,
  `client.list_programs` (via cache key `"programs"`), `client.list_my_reports`.
- Produces:
  - `filter_programs_logic(client, cache, offers_bounties=None, submission_state=None, bookmarked=None, refresh=False) -> list`
  - `list_my_reports_logic(client) -> list`

- [ ] **Step 1: Write the failing tests**

First, extend `FakeClient` in `tests/test_tools.py` so it can serve reports.
Change its `__init__` and add a method:

```python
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
```

Then add these tests to `tests/test_tools.py`:

```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_tools.py -v`
Expected: FAIL with `AttributeError: module 'hackerone_mcp.tools' has no attribute 'filter_programs_logic'`

- [ ] **Step 3: Implement the tool logic**

In `src/hackerone_mcp/tools.py`, add after `count_programs_logic`:

```python
def filter_programs_logic(client, cache, offers_bounties=None,
                          submission_state=None, bookmarked=None,
                          refresh: bool = False) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    return analysis.filter_programs(
        programs, offers_bounties=offers_bounties,
        submission_state=submission_state, bookmarked=bookmarked)


def list_my_reports_logic(client) -> list:
    return analysis.compact_reports(client.list_my_reports())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_tools.py -v`
Expected: PASS (all existing + 3 new tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/tools.py tests/test_tools.py
git commit -m "feat: add filter_programs_logic and list_my_reports_logic"
```

---

## Task 4: Register MCP tools and enrich raw_get docs

**Files:**
- Modify: `src/hackerone_mcp/server.py`
- Test: `tests/test_server.py` (full-suite verification)

**Interfaces:**
- Consumes: `client.get_weaknesses(handle)`, `tools.filter_programs_logic`,
  `tools.list_my_reports_logic`, existing module-level `_safe`.
- Produces: three new MCP tools (`get_program_weaknesses`, `filter_programs`,
  `list_my_reports`) and an updated `raw_get` docstring. No signature changes to
  existing tools. (These passthrough tools follow the same untested-at-server
  pattern as `get_balance`/`count_programs`; their logic is covered by Tasks 1–3.)

- [ ] **Step 1: Add the new tools**

In `src/hackerone_mcp/server.py`, inside `build_server`, add after the existing
`get_program_scopes` tool:

```python
    @mcp.tool()
    def get_program_weaknesses(handle: str):
        """List the weaknesses (CWE types) a program tracks: name,
        external_id (e.g. CWE-79), and description."""
        return _safe(lambda: client.get_weaknesses(handle))

    @mcp.tool()
    def filter_programs(offers_bounties: Optional[bool] = None,
                        submission_state: Optional[str] = None,
                        bookmarked: Optional[bool] = None,
                        refresh: bool = False):
        """List programs matching filters, compactly. Examples: all VDPs
        (offers_bounties=false), all bounty programs (offers_bounties=true),
        only open programs (submission_state="open"), your bookmarked programs
        (bookmarked=true). Omitted filters are not applied."""
        return _safe(lambda: tools.filter_programs_logic(
            client, cache, offers_bounties, submission_state, bookmarked, refresh))

    @mcp.tool()
    def list_my_reports():
        """List your own submitted reports (compact: id, title, state, dates).
        Use get_report(id) for the full detail of one report."""
        return _safe(lambda: tools.list_my_reports_logic(client))
```

- [ ] **Step 2: Enrich the `raw_get` docstring**

In `src/hackerone_mcp/server.py`, replace the existing `raw_get` docstring line
with this catalog (keep the function body unchanged):

```python
    @mcp.tool()
    def raw_get(path: str, params: Optional[dict] = None):
        """Authenticated read-only GET against any HackerOne v1 path, for reads
        not covered by a dedicated tool. Pass a RELATIVE path (no host).

        Known read endpoints:
          hackers/programs
          hackers/programs/{handle}
          hackers/programs/{handle}/structured_scopes
          hackers/programs/{handle}/weaknesses
          hackers/me/reports
          hackers/reports/{id}
          hackers/payments/balance
          hackers/payments/earnings
        """
        return _safe(lambda: tools.raw_get_logic(client, path, params))
```

- [ ] **Step 3: Verify the build and run the full suite**

Run: `python -m pytest -v`
Expected: all tests PASS (existing + the tests added in Tasks 1–3).

Also confirm the server still constructs cleanly (existing test
`test_build_server_returns_fastmcp` exercises `build_server`).

- [ ] **Step 4: Commit**

```bash
git add src/hackerone_mcp/server.py
git commit -m "feat: expose get_program_weaknesses, filter_programs, list_my_reports; enrich raw_get docs"
```

---

## Task 5: Update README tool list

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: the finished tools. Produces: user-facing docs. No code/tests.

- [ ] **Step 1: Update the Tools section**

In `README.md`, in the `## Tools` list, add these entries (after `get_program_scopes`):

```markdown
- `get_program_weaknesses` — the CWE/weakness types a program tracks
- `filter_programs` — compact list filtered by offers_bounties / submission_state / bookmarked (e.g. all VDPs)
- `list_my_reports` — your own submitted reports (compact; use `get_report` for full detail)
```

- [ ] **Step 2: Verify the documented dev workflow**

Run: `python -m pytest -v`
Expected: all tests PASS.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: list new official-API tools"
```

---

## Manual verification (after all tasks, needs the real token)

Not part of the automated suite:

1. `filter_programs(offers_bounties=False)` → returns ~301 VDP programs (compact).
2. `get_program_weaknesses("security")` → ~125 CWE entries.
3. `list_my_reports()` → `[]` on this account (no reports yet); real data once reports exist.
4. Restart clients to load the new tools (`claude mcp get hackerone`; restart Claude Desktop).

---

## Self-Review

**Spec coverage:**
- `get_program_weaknesses` tool → Task 4 ✓
- `filter_programs` (pure + logic + tool) → Tasks 1, 3, 4 ✓
- `list_my_reports` (client + logic + tool, compact projection) → Tasks 2, 3, 4 ✓
- Richer `raw_get` docs → Task 4 ✓
- Read-only, no live tests, `_safe` wrapping → all tasks ✓
- README → Task 5 ✓

**Placeholder scan:** none — every step has concrete code/commands.

**Type consistency:** `filter_programs(programs, offers_bounties, submission_state, bookmarked)` signature matches between `analysis` (Task 1), `tools.filter_programs_logic` (Task 3), and the `filter_programs` tool (Task 4). `compact_reports`/`COMPACT_REPORT_FIELDS` consistent between Task 1 and `list_my_reports_logic` (Task 3). `client.list_my_reports` name consistent across Tasks 2, 3, and the `FakeClient` fake (Task 3).
