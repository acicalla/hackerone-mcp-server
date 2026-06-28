# HackerOne MCP — Part 2: Public Hacktivity / Disclosed-Report Search — Design

**Date:** 2026-06-28
**Status:** Approved (design phase)
**Builds on:** the existing read-only HackerOne MCP server (base + Part 1).

## Purpose

Add read-only search over HackerOne's **public disclosed reports** (hacktivity)
plus two discovery helpers (CWE type list, program directory), so the user can
ask: "show disclosed XSS reports", "reports about CVE-2024-XXXX", "critical
disclosed reports for `curl`", "search disclosed reports for SQL injection".

This data lives only in HackerOne's **undocumented public GraphQL endpoint**, not
the official API. It is reached **unauthenticated** — no login, no session
cookie, no API token on these requests — so it carries **no risk to the user's
account** (this is option "B" chosen during brainstorming; authenticated/private
access "C" was explicitly declined).

## Spike findings (verified live, unauthenticated)

- Endpoint: `POST https://hackerone.com/graphql`, no auth, browser-like
  `User-Agent` required. `{ __typename }` and the queries below all return 200
  with no credentials.
- **Workhorse query — `HacktivitySearchQuery`:** `search(index:
  CompleteHacktivityReportIndex, query_string: $queryString, from: $from, size:
  $size, sort: $sort)`. Returns `total_count` and `nodes` (HacktivityDocument).
- **`query_string` filter syntax (verified by comparing total_count):**
  - `disclosed:true` (base; all disclosed)
  - `severity_rating:critical` (also high/medium/low) → 990 for critical
  - `cwe:"Cross-site Scripting (XSS)"` (vuln-class by human name) → 1854
  - `cve_ids:CVE-2026-34916` (CVE search) → 2
  - `team:<handle>` (program filter, e.g. `team:curl`) → 513
  - free text, e.g. `SQL injection` → 1512
  - combine with ` AND `
  - `sort`: `{field: "latest_disclosable_activity_at", direction: "DESC"}`;
    pagination via `from` + `size`; `total_count` caps at 10000.
- **Result node fields available:** `report.title`, `report.url`,
  `report.substate`, `report.disclosed_at`,
  `report.report_generated_content.hacktivity_summary` (AI summary),
  `severity_rating`, `cwe`, `cve_ids`, `team.handle`/`name`,
  `total_awarded_amount`, `reporter.username`, `votes`.
- **`GetCweQuery`** → 200, 1631 weakness types (`name`, `external_id`) — feeds
  valid values for the `cwe:` filter.
- **`GetTeamsQuery`** → 200, public program directory (team `name`/`handle`,
  paginated `edges`, `team_search` accepts a LIKE term, `%%` = all).
- **`GetRankedCveEntriesQuery`** → 403 (WAF-blocked) unauthenticated — **dropped**
  from scope; CVE discovery is covered by the `cve_ids:` filter on the main tool.

The exact verbatim GraphQL query text for the three used operations
(HacktivitySearchQuery, GetCweQuery, GetTeamsQuery) is captured and will be
embedded verbatim in the implementation plan as the source of the baked-in
templates.

## Read-only reconciliation

GraphQL requires HTTP **POST**, which differs from the official client's
GET-only rule. Part 2 sends **only** the three captured **read** queries and
**never** any mutation. The read-only guarantee holds at the semantic level;
the spec's "GET only" rule is relaxed to "no mutating requests" for this module,
documented explicitly.

## Architecture (isolated from the official-API code)

```
server.py (new tools) → tools.py (new logic) → graphql_client.py (POST, no auth)
                                              → hacktivity.py (pure: build query / project)
                                              → cache.py (reused)
```

### `graphql_client.py` — `HackerOneGraphQLClient`
- Unauthenticated `httpx.Client` (browser-like `User-Agent`, JSON headers) POSTing
  to `https://hackerone.com/graphql`. Injectable `http_client` for tests.
- Baked-in query template constants (commented with the capture date and a
  "re-capture if schema changes" note): `HACKTIVITY_SEARCH_QUERY`,
  `CWE_LIST_QUERY`, `TEAMS_QUERY`.
- Methods:
  - `search_hacktivity(query_string: str, size: int = 25, from_: int = 0, sort: dict | None = None) -> dict` → returns `{total_count, nodes}`.
  - `list_cwe_types() -> list` → flattened weakness nodes (`name`, `external_id`).
  - `search_directory(term: str = "") -> list` → directory team nodes (`name`, `handle`).
- Error mapping → raises the existing `HackerOneError(message, status)` for:
  HTTP `>=400` (incl. `403` WAF / `429`), GraphQL `errors` arrays, and network
  errors. (Reusing `HackerOneError` lets the server's `_safe` handle these
  uniformly.) A `403`/`429` message notes the endpoint is unofficial and may be
  rate-limited.

### `hacktivity.py` — pure functions (no I/O)
- `build_query_string(query=None, severity=None, cwe=None, cve=None, program=None, disclosed=True) -> str`
  — assembles the `query_string` joining non-None clauses with ` AND `:
  `disclosed:true`, `severity_rating:<v>`, `cwe:"<v>"` (quoted), `cve_ids:<v>`,
  `team:<v>`, and free-text `query` appended. Omitted filters are not added.
- `compact_hacktivity(nodes: list) -> list` — projects each node to a small dict:
  `{title, url, substate, severity, cwe, cve_ids, program, bounty, disclosed_at, summary, reporter, votes}`, reading from the nested node shape safely with `.get()`.

### `tools.py` — orchestration
- `search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None, cve=None, program=None, sort_by="latest", size=25, from_=0, refresh=False) -> dict`
  → builds query_string, calls `gql.search_hacktivity`, returns
  `{total_count, results: compact_hacktivity(nodes)}`. Cached by a key derived
  from the effective query_string + paging.
- `list_cwe_types_logic(gql, cache, refresh=False) -> list` (long-TTL cache).
- `search_directory_logic(gql, cache, term="", refresh=False) -> list`.

### `server.py` — new MCP tools (wrapped in `_safe`)
- `search_disclosed_reports(query=None, severity=None, cwe=None, cve=None, program=None, size=25, from_=0, refresh=False)` — docstring explains the filters and that results are public disclosed reports.
- `list_cwe_types(refresh=False)` — valid CWE names for the `cwe` filter.
- `search_directory(term="", refresh=False)` — search the public program directory.

### Wiring
`build_server` constructs a `HackerOneGraphQLClient` (no credentials needed)
alongside the existing official client, and passes it to the three new tools.
The GraphQL client needs no `.env`/token.

## Caching & politeness

Reuse `DiskCache`. `list_cwe_types`/`search_directory` use a long effective TTL
(rarely changes); searches cache under a key built from the query_string + paging
using the normal TTL. Browser-like UA + caching keeps request volume low and
polite. Default `size=25`; cap at 100 to bound payloads; compact projection by
default to avoid the response-size limit.

## Error handling

All three tools wrapped in `_safe`. `HackerOneError` (HTTP/GraphQL/403/429/network)
returns a structured `{error, status}` dict; the server never crashes. A WAF
`403` returns a clear message that the unofficial endpoint blocked the request.

## Testing

- `hacktivity.build_query_string`: filter combinations, quoting of `cwe`,
  free-text append, `None` omission.
- `hacktivity.compact_hacktivity`: projection from the nested node shape; missing
  fields → safe defaults.
- `graphql_client`: `respx` tests — success returns `{total_count, nodes}`;
  GraphQL `errors` → `HackerOneError`; `403` → `HackerOneError(status=403)`. No
  live network.
- `tools` logic: fakes for the GraphQL client + cache.
- No live network calls in the suite (project constraint).

## Out of scope (YAGNI)

- `GetRankedCveEntriesQuery` (403-blocked; CVE covered by `cve_ids:` filter).
- Authenticated / private data (declined option C).
- Any write/mutation.
- A generic GraphQL passthrough (chosen scope was "search + helpers", not the
  passthrough option).

## Global constraints (inherited, with one relaxation)

- Read-only: **no mutating requests** (Part 2 uses POST for GraphQL reads only).
- Python `>=3.10`; `src/` layout; package `hackerone_mcp`.
- No live network calls in tests (`respx`/fakes).
- New client-backed tools wrapped in `_safe`.
- GraphQL endpoint is unauthenticated — no `.env`/token on these requests.
