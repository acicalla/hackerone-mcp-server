# HackerOne MCP Server — Design

**Date:** 2026-06-28
**Status:** Approved (design phase)

## Purpose

A local Model Context Protocol (MCP) server that connects a HackerOne researcher
account to Claude Desktop and Claude Code as a persistent ("lifetime") local
integration. It gives Claude **read-only** access to the user's HackerOne account
so Claude can:

- Analyze programs and their scopes to recommend the best targets for bug bounty hunting.
- Read the user's account data (programs, scopes, reports, earnings) to provide context.
- Help draft bug reports as markdown for the user to submit themselves.

The server performs **no write actions** on the HackerOne account. Report drafting
produces text only; submission is done by the user on hackerone.com.

## Scope decisions (from brainstorming)

- **Permissions:** Read-only. No report submission, comments, or updates via API.
- **Runtime:** Python 3.10+ (target machine has Python 3.13). Official `mcp` SDK (`FastMCP`).
- **Clients:** Claude Desktop and Claude Code, both via stdio transport.
- **Priority capability:** Program & scope analysis for target finding.
- **Bonus read capabilities:** report history, earnings/balance, activity.
- **Architecture choice:** "Rich analysis server" — client layer + disk cache + analysis
  layer + tests (approach C).

## HackerOne API facts

- **Base URL:** `https://api.hackerone.com/v1/`
- **Auth:** HTTP Basic — username = HackerOne username, password = API token
  (generated at hackerone.com → Settings → API Token). Token permissions can be
  scoped on HackerOne's side; recommend the narrowest read scope.
- **Known hacker endpoints (to verify live during implementation):**
  - `GET /hackers/programs` — programs the account can access (paginated).
  - `GET /hackers/programs/{handle}` — program policy/details.
  - `GET /hackers/programs/{handle}/structured_scopes` — structured scopes
    (asset type, identifier, eligible_for_bounty, eligible_for_submission,
    max_severity, instruction).
  - `GET /hackers/programs/{handle}/weaknesses` — program weaknesses (CWE).
  - `GET /hackers/payments/balance` — balance.
  - `GET /hackers/payments/earnings` — earnings (paginated).
  - `GET /hackers/reports/{id}` — a single report.
- **Note:** Exact paths for report listing and payments will be verified against the
  live API with the user's token. The generic `raw_get` tool is the safety net for any
  endpoint whose path differs from the above.

## Architecture

A single local Python package launched as `python -m hackerone_mcp`, communicating
with the Claude client over stdio. Credentials are supplied as environment variables
in the client config, which is what makes the connection persistent.

```
Claude (Desktop/Code)
   │  stdio (MCP)
   ▼
server.py  (FastMCP tools)
   │
   ├─ cache.py   (disk JSON cache, TTL)
   ├─ analysis.py (pure ranking/search functions)
   └─ client.py  (httpx wrapper, Basic auth, pagination, errors)
          │  HTTPS
          ▼
   https://api.hackerone.com/v1/
```

## Components

Each unit has one purpose, a clear interface, and is independently testable.

### `config.py`
- Reads `H1_USERNAME` and `H1_API_TOKEN` from the environment.
- Validates presence; raises a clear, actionable error if missing.
- Exposes cache directory location (default under the user's cache dir) and cache TTL
  (default 3600 seconds).

### `client.py` — `HackerOneClient`
- `httpx`-based wrapper around the H1 API.
- Handles Basic auth, pagination (follows `links.next` / page params), and errors:
  - `401` → credentials message.
  - `404` → not found / no access.
  - `429` → respects `Retry-After`, signals back-off.
  - network/timeouts → readable error, never crashes the process.
- Methods: `list_programs`, `get_program(handle)`, `get_structured_scopes(handle)`,
  `get_weaknesses(handle)`, `get_balance`, `list_earnings`, `get_report(id)`,
  and generic `get(path, params)`.
- Returns normalized Python dicts/lists (JSON:API attributes flattened where helpful).

### `cache.py`
- Simple on-disk JSON cache keyed by request identity, with TTL (default 1 hour).
- `refresh=True` bypasses and overwrites the cached entry.
- Used for programs and scopes (the data most reused during target finding).

### `analysis.py`
- Pure functions, no I/O:
  - `rank_programs(programs, scopes, criteria)` — rank by bounty eligibility, scope
    breadth, whether bounties are offered, max severity, etc.
  - `summarize_scope(scopes)` — split in-scope vs out-of-scope, group by asset type.
  - `search_scopes(all_scopes, query, asset_type)` — match assets across all programs.

### `server.py`
- `FastMCP` app wiring client + cache + analysis into tools (below).
- Supports a `--check-auth` CLI flag for a one-shot live credential smoke test.

### `tests/`
- pytest, HTTP fully mocked (no live calls): client behavior (auth header, pagination,
  error mapping), analysis logic, cache TTL/refresh.

### Packaging / docs
- `pyproject.toml` (deps: `mcp`, `httpx`; dev: `pytest`, HTTP mocking lib).
- `.env.example` — sample credentials.
- `README.md` — setup, token generation, and client-config snippets for both clients.

## Tools exposed (all read-only)

Program & scope (priority):
- `list_programs(refresh=False)` — programs the account can access.
- `get_program(handle)` — full policy/details.
- `get_program_scopes(handle)` — structured scopes with bounty eligibility & max severity.
- `search_scopes(query, asset_type=None)` — search assets across all the user's programs.
- `rank_programs(criteria)` — rank programs to suggest where to hunt.

Bonus:
- `get_balance()`, `list_earnings()` — payments.
- `get_report(id)` — read a specific report.
- `draft_report(title, asset, weakness, summary, steps, impact)` — formats a clean
  HackerOne-style markdown report for the user to submit themselves (no API submission).
- `raw_get(path, params)` — generic authenticated GET against any documented read
  endpoint; safety net for endpoint paths.

## Data flow

Claude calls a tool → `server.py` checks `cache.py` → on miss, `client.py` calls the
H1 API with Basic auth → response normalized → cached (where applicable) →
`analysis.py` shapes/ranks if needed → result returned to Claude.

## Error handling

- `401` → "Check H1_USERNAME / H1_API_TOKEN."
- `429` → respect `Retry-After`; tell Claude to back off.
- `404` → clear "not found / no access."
- Network/timeout → readable tool error; server stays alive.

## Connection & credentials

- **Claude Desktop:** `mcpServers` entry in `claude_desktop_config.json` —
  `command: python`, `args: ["-m", "hackerone_mcp"]`, `env` with `H1_USERNAME` /
  `H1_API_TOKEN`.
- **Claude Code:** `claude mcp add` or a `.mcp.json` entry with the same command/env.
- **Security:** the API token is stored in plaintext in the client config file.
  README will document protecting that file and using the narrowest token scope.

## Testing strategy

- Unit tests with mocked HTTP — no live API calls in the test suite.
- Manual smoke test: `python -m hackerone_mcp --check-auth` confirms the real token
  works after setup.

## Out of scope (YAGNI)

- Any write/mutating HackerOne actions (submit, comment, update).
- Public program discovery beyond what the authenticated account can access.
- Multi-account support.
- A hosted/remote transport (local stdio only).
