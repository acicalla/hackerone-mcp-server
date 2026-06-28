# HackerOne MCP — Part 1: Official API Max-Out — Design

**Date:** 2026-06-28
**Status:** Approved (design phase)
**Builds on:** the existing read-only HackerOne MCP server
(`docs/superpowers/specs/2026-06-28-hackerone-mcp-design.md`).

## Purpose

Make the server flexibly answer any question the **official HackerOne Hacker API**
can support, so the user can ask broad, open-ended prompts ("fetch all VDP
programs", "the CWE list for {program}", "my reports") and Claude can compose an
answer. Everything stays **read-only** and **100% within the official API** —
zero account-ban risk, stable lifetime token.

This is **Part 1** of a two-part expansion. Part 2 (public hacktivity /
disclosed-report / directory search via HackerOne's undocumented GraphQL) is a
separate spec and is explicitly out of scope here.

## Context: what already exists

Tools already implemented: `list_programs` (+`compact`), `count_programs`,
`get_program`, `get_program_scopes`, `search_scopes` (+`limit`), `rank_programs`
(+`limit`), `get_balance`, `list_earnings`, `get_report`, `draft_report`,
`raw_get`. Client method `get_weaknesses(handle)` exists but is **not** exposed
as a tool.

## Confirmed API facts (verified live against the account)

- `GET /hackers/programs/{handle}/weaknesses` → list; each item flattens to
  `{id, type, name, external_id, description, created_at}` where `external_id`
  is the CWE identifier (e.g. `CWE-79`). (Verified: 125 items for `security`.)
- `GET /hackers/me/reports` → paginated `{data, links}`; returns the user's own
  submitted reports. (Verified: 200 OK, empty on this account — no reports yet.)
- Program records already include `offers_bounties`, `submission_state`,
  `state`, `bookmarked`, `handle`, `name` (used for filtering).

## Scope: four additions

All read-only. All follow existing module patterns and the `.env`/`H1_ENV_FILE`
credential flow. No new files; extend `client.py`, `analysis.py`, `tools.py`,
`server.py`, and their test modules.

### 1. `get_program_weaknesses(handle)` tool
Expose the existing `client.get_weaknesses(handle)` as an MCP tool.
- Returns the flattened weakness list (`name`, `external_id` = CWE id,
  `description`, `type`, `created_at`).
- Answers: "give me the CWE list / weakness types this program tracks."
- Wrapped in the `_safe` error handler like other client-backed tools.

### 2. `filter_programs(...)` tool
A compact, **filtered** program listing computed purely from the cached program
list (no per-program API calls).
- New pure function `analysis.filter_programs(programs, offers_bounties=None,
  submission_state=None, bookmarked=None) -> list` — returns the
  `compact_programs(...)` projection of programs matching every non-None filter.
  A `None` filter is ignored (not applied).
- New `tools.filter_programs_logic(client, cache, offers_bounties=None,
  submission_state=None, bookmarked=None, refresh=False) -> list` — pulls the
  cached programs and delegates to the pure function.
- New `filter_programs` MCP tool exposing those parameters.
- Answers: "fetch all VDP programs" (`offers_bounties=false`), "all bounty
  programs" (`offers_bounties=true`), "only open programs"
  (`submission_state="open"`), "my bookmarked programs" (`bookmarked=true`).

### 3. `list_my_reports()` tool
List the user's own submitted reports.
- New `client.list_my_reports() -> list` = `get_collection("hackers/me/reports")`
  (follows pagination, flattens — consistent with other collection methods).
- New `tools.list_my_reports_logic(client) -> list` returning a **compact
  projection** of each report to keep payloads small:
  `{id, title, state, created_at, triaged_at, closed_at, disclosed_at}` via
  `.get()` (missing fields → `None`, so it is robust to attribute variations).
  The projection field list lives in `analysis.COMPACT_REPORT_FIELDS`.
- New `list_my_reports` MCP tool (wrapped in `_safe`). Pairs with the existing
  `get_report(id)` for full per-report detail.
- Answers: "show my submitted reports and their status."

### 4. Richer `raw_get` description
Expand the `raw_get` tool docstring with a catalog of known official read
endpoints (programs, structured_scopes, weaknesses, me/reports, reports/{id},
payments/balance, payments/earnings) so Claude can discover and compose any
official read it needs. No behavior change — documentation only. This is the
"ask anything within the official API" lever.

## Architecture & data flow

Unchanged from the base server: Claude calls a tool → `server.py` → `tools.py`
(checks `cache.py`) → `client.py` (read-only GET, Basic auth, 429 retry) →
`analysis.py` shapes/filters → result returned. New tools slot into this exact
flow.

- `filter_programs` and `list_my_reports` reuse the cached `"programs"` entry /
  standard pagination; `filter_programs` adds no new network calls.
- `get_program_weaknesses` is a direct passthrough to the existing client method
  (no caching needed for v1).

## Error handling

Identical to existing tools: client-backed tools wrapped in `_safe`, so
`HackerOneError` (401/404/429/network) and unexpected errors return a structured
`{"error", "status"}` dict instead of crashing the server.

## Testing

- `analysis.filter_programs`: pure-function unit tests (each filter, combined
  filters, `None` = ignored).
- `tools.filter_programs_logic` / `list_my_reports_logic`: tests with the
  existing `FakeClient`/`FakeCache` (no network).
- `client.list_my_reports`: respx test asserting it hits `hackers/me/reports`,
  follows pagination, and flattens.
- `get_program_weaknesses` logic: FakeClient test.
- No live API calls in the suite (consistent with the project constraint).

## Out of scope (YAGNI)

- Hacktivity / disclosed-report / directory search (Part 2).
- Any write/mutating actions.
- Report activities/comments stream (revisit only if needed after Part 1).
- Caching of weaknesses / my-reports (add later only if rate becomes an issue).

## Global constraints (inherited)

- Read-only only: GET requests exclusively.
- Base URL `https://api.hackerone.com/v1`; Basic auth from `.env`/env vars.
- Python `>=3.10`; `src/` layout; package `hackerone_mcp`.
- No live network calls in tests.
