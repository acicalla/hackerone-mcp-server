# HackerOne MCP — Part 3: Search Relevance & Date Filtering — Design

**Date:** 2026-06-28
**Status:** Approved (design phase)
**Builds on:** Part 2 (public hacktivity search).
**Origin:** improvements identified in a Claude Desktop review of the live server,
each verified against the live endpoint before this design.

## Purpose

Improve `search_disclosed_reports` so free-text queries return relevant results
(not just recent ones) and can be bounded by date. Three changes:

1. **Relevance sort** — default free-text queries to relevance ranking.
2. **Date filtering** — `since`/`until` bound results by disclosable-activity date.
3. **Redaction regression test** — lock in that redacted (`██████`) content passes
   through projection cleanly (already works; no code change, just a test).

## Verified facts (live, unauthenticated)

- The hacktivity `search` accepts `sort.field = "_score"` for relevance ranking
  (verified: `_score` sort of `"idor"` returns IDOR-titled reports up top, vs the
  recency sort which interleaves unrelated recent reports). `relevance`/`_rank`
  error out; `_score` is the correct field.
- The `query_string` accepts a Lucene date range on
  `latest_disclosable_activity_at`, e.g.
  `latest_disclosable_activity_at:[2025-01-01 TO *]` (verified: 1045 vs 10000
  unfiltered). `[<since> TO <until>]`, with `*` for an open bound.
- Redacted titles arrive as ordinary Unicode strings (`██████`); the existing
  `compact_hacktivity` projection passes them through unchanged. The only place
  this ever caused trouble was a local console's text encoding — not the server,
  which returns proper UTF-8 JSON.

## Changes

### `hacktivity.py` (pure)
- `build_query_string(...)` gains `since: str | None = None`,
  `until: str | None = None`. When `since` or `until` is set, append one clause:
  `latest_disclosable_activity_at:[<since or *> TO <until or *>]`. Omitted when
  both are None.
- New `choose_sort(sort: str | None, has_query: bool) -> dict`:
  - `"relevance"` → `{"field": "_score", "direction": "DESC"}`
  - `"recent"` → `{"field": "latest_disclosable_activity_at", "direction": "DESC"}`
  - `None` (default): relevance when `has_query` is True, else recent.
  - Unknown value: treat as default (no crash).

### `tools.py`
- `search_disclosed_reports_logic(...)` gains `sort=None, since=None, until=None`.
  It builds the query string (passing `since`/`until`), computes the sort via
  `choose_sort(sort, has_query=bool(query))`, passes the sort to
  `gql.search_hacktivity(...)`, and includes sort/since/until in the cache key so
  different sorts/date windows cache separately.

### `server.py`
- `search_disclosed_reports` tool gains `sort: str | None = None`,
  `since: str | None = None`, `until: str | None = None`, documented:
  `sort` is `"relevance"` or `"recent"` (default: relevance for free-text, else
  recent); `since`/`until` are `YYYY-MM-DD` bounds on disclosable activity.

### Redaction test
- A `compact_hacktivity` test asserting a node whose `report.title` is `"██████"`
  round-trips to `title == "██████"` with no error.

## Out of scope (YAGNI)

- Exposing arbitrary sort fields (only the two useful modes).
- Date filtering on the official-API tools (this is hacktivity-only).
- Changing the default result `size` or projection shape.

## Global constraints (inherited)

- Read-only; the GraphQL path stays unauthenticated (no token/cookie).
- Python `>=3.10`; `src/` layout; no live network in tests; tools wrapped in `_safe`.
- Backward compatible: all new parameters are optional; existing calls behave as
  before **except** free-text queries now default to relevance sort (the intended
  fix).
