# HackerOne MCP Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local, read-only HackerOne MCP server in Python that connects a researcher's HackerOne account to Claude Desktop and Claude Code for target finding, scope analysis, and report drafting.

**Architecture:** A Python package (`hackerone_mcp`) launched as a stdio MCP server via the official `mcp` SDK (`FastMCP`). A thin `httpx` client wraps the HackerOne hacker API (Basic auth), a disk cache (TTL) speeds up repeated scope reads, pure analysis functions rank programs and search scopes, and a `tools` layer holds the tool logic so it is testable without a live API. The `server` module is thin wiring; `__main__` adds a `--check-auth` smoke command.

**Tech Stack:** Python 3.10+ (target 3.13), `mcp`, `httpx`; dev: `pytest`, `respx`.

## Global Constraints

- Read-only only: no write/mutating HackerOne API calls anywhere.
- Base URL: `https://api.hackerone.com/v1`.
- Auth: HTTP Basic, username = `H1_USERNAME`, password = `H1_API_TOKEN`.
- Credentials come from environment variables only; never hard-code or commit them.
- Python `>=3.10`.
- Source uses a `src/` layout; package importable as `hackerone_mcp` after `pip install -e ".[dev]"`.
- No live network calls in the test suite (mock with `respx` or fakes).
- Default cache TTL: 3600 seconds.

---

## File Structure

- `pyproject.toml` — packaging, deps, console script.
- `.env.example` — sample credentials.
- `README.md` — setup + client config (Task 8).
- `src/hackerone_mcp/__init__.py` — package marker / version.
- `src/hackerone_mcp/config.py` — env loading + `Config`.
- `src/hackerone_mcp/client.py` — `HackerOneClient`, `HackerOneError`.
- `src/hackerone_mcp/cache.py` — `DiskCache`.
- `src/hackerone_mcp/analysis.py` — pure functions (summarize/search/rank/format).
- `src/hackerone_mcp/tools.py` — tool logic functions (client+cache wiring, testable).
- `src/hackerone_mcp/server.py` — `FastMCP` app + `build_server` + `main`.
- `src/hackerone_mcp/__main__.py` — entry point.
- `tests/test_smoke.py`, `test_config.py`, `test_cache.py`, `test_client.py`, `test_analysis.py`, `test_tools.py`, `test_server.py`.

---

## Task 1: Project scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `.env.example`
- Create: `src/hackerone_mcp/__init__.py`
- Test: `tests/test_smoke.py`

**Interfaces:**
- Consumes: nothing.
- Produces: importable package `hackerone_mcp` with `__version__: str`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_smoke.py
def test_package_imports():
    import hackerone_mcp
    assert isinstance(hackerone_mcp.__version__, str)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_smoke.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp'`

- [ ] **Step 3: Create package files**

```toml
# pyproject.toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "hackerone-mcp"
version = "0.1.0"
description = "Read-only HackerOne MCP server for Claude Desktop and Claude Code"
requires-python = ">=3.10"
dependencies = ["mcp>=1.2.0", "httpx>=0.27"]

[project.optional-dependencies]
dev = ["pytest>=8", "respx>=0.21"]

[project.scripts]
hackerone-mcp = "hackerone_mcp.__main__:main"

[tool.setuptools.packages.find]
where = ["src"]
```

```python
# src/hackerone_mcp/__init__.py
__version__ = "0.1.0"
```

```bash
# .env.example
H1_USERNAME=your_hackerone_username
H1_API_TOKEN=your_api_token_from_settings_api_token
# Optional:
# H1_CACHE_DIR=
# H1_CACHE_TTL=3600
```

- [ ] **Step 4: Install the package (editable) and run the test**

Run: `python -m pip install -e ".[dev]" && python -m pytest tests/test_smoke.py -v`
Expected: install succeeds; test PASSES.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml .env.example src/hackerone_mcp/__init__.py tests/test_smoke.py
git commit -m "chore: scaffold hackerone_mcp package"
```

---

## Task 2: Configuration loading

**Files:**
- Create: `src/hackerone_mcp/config.py`
- Test: `tests/test_config.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `class ConfigError(Exception)`
  - `@dataclass Config(username: str, api_token: str, cache_dir: pathlib.Path, cache_ttl: int)`
  - `load_config(env: Mapping[str, str] | None = None) -> Config`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_config.py
import pytest
from pathlib import Path
from hackerone_mcp.config import load_config, Config, ConfigError

def test_load_config_reads_env():
    cfg = load_config({"H1_USERNAME": "alice", "H1_API_TOKEN": "tok"})
    assert isinstance(cfg, Config)
    assert cfg.username == "alice"
    assert cfg.api_token == "tok"
    assert cfg.cache_ttl == 3600
    assert isinstance(cfg.cache_dir, Path)

def test_load_config_custom_ttl_and_dir():
    cfg = load_config({
        "H1_USERNAME": "a", "H1_API_TOKEN": "t",
        "H1_CACHE_TTL": "60", "H1_CACHE_DIR": "/tmp/h1",
    })
    assert cfg.cache_ttl == 60
    assert str(cfg.cache_dir) == str(Path("/tmp/h1"))

def test_load_config_missing_raises():
    with pytest.raises(ConfigError) as e:
        load_config({"H1_USERNAME": "alice"})
    assert "H1_API_TOKEN" in str(e.value)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_config.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.config'`

- [ ] **Step 3: Implement config**

```python
# src/hackerone_mcp/config.py
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional


class ConfigError(Exception):
    pass


@dataclass
class Config:
    username: str
    api_token: str
    cache_dir: Path
    cache_ttl: int


def load_config(env: Optional[Mapping[str, str]] = None) -> Config:
    env = env if env is not None else os.environ
    username = env.get("H1_USERNAME")
    api_token = env.get("H1_API_TOKEN")
    missing = [name for name, val in
               (("H1_USERNAME", username), ("H1_API_TOKEN", api_token)) if not val]
    if missing:
        raise ConfigError(
            "Missing required environment variable(s): "
            + ", ".join(missing)
            + ". Set them in your MCP client config."
        )
    cache_dir = Path(env.get("H1_CACHE_DIR") or (Path.home() / ".cache" / "hackerone-mcp"))
    cache_ttl = int(env.get("H1_CACHE_TTL") or 3600)
    return Config(username=username, api_token=api_token,
                  cache_dir=cache_dir, cache_ttl=cache_ttl)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_config.py -v`
Expected: PASS (3 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/config.py tests/test_config.py
git commit -m "feat: add config loading from environment"
```

---

## Task 3: Disk cache

**Files:**
- Create: `src/hackerone_mcp/cache.py`
- Test: `tests/test_cache.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `class DiskCache(cache_dir, ttl: int = 3600)` with:
    - `get(key: str) -> Any | None`
    - `set(key: str, value: Any) -> None`
    - `get_or_compute(key: str, compute: Callable[[], Any], refresh: bool = False) -> Any`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_cache.py
from hackerone_mcp.cache import DiskCache

def test_set_and_get_returns_value(tmp_path):
    c = DiskCache(tmp_path, ttl=3600)
    c.set("k", {"a": 1})
    assert c.get("k") == {"a": 1}

def test_get_missing_returns_none(tmp_path):
    c = DiskCache(tmp_path, ttl=3600)
    assert c.get("nope") is None

def test_expired_entry_returns_none(tmp_path):
    DiskCache(tmp_path, ttl=3600).set("k", 123)
    expired = DiskCache(tmp_path, ttl=-1)
    assert expired.get("k") is None

def test_get_or_compute_caches(tmp_path):
    c = DiskCache(tmp_path, ttl=3600)
    calls = []
    def compute():
        calls.append(1)
        return "v"
    assert c.get_or_compute("k", compute) == "v"
    assert c.get_or_compute("k", compute) == "v"
    assert len(calls) == 1

def test_get_or_compute_refresh_recomputes(tmp_path):
    c = DiskCache(tmp_path, ttl=3600)
    calls = []
    def compute():
        calls.append(1)
        return len(calls)
    c.get_or_compute("k", compute)
    assert c.get_or_compute("k", compute, refresh=True) == 2
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_cache.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.cache'`

- [ ] **Step 3: Implement cache**

```python
# src/hackerone_mcp/cache.py
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Callable, Optional


class DiskCache:
    def __init__(self, cache_dir, ttl: int = 3600):
        self.cache_dir = Path(cache_dir)
        self.ttl = ttl
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key: str) -> Optional[Any]:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        if time.time() - payload.get("ts", 0) > self.ttl:
            return None
        return payload.get("value")

    def set(self, key: str, value: Any) -> None:
        self._path(key).write_text(
            json.dumps({"ts": time.time(), "value": value}),
            encoding="utf-8",
        )

    def get_or_compute(self, key: str, compute: Callable[[], Any],
                       refresh: bool = False) -> Any:
        if not refresh:
            cached = self.get(key)
            if cached is not None:
                return cached
        value = compute()
        self.set(key, value)
        return value
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_cache.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/cache.py tests/test_cache.py
git commit -m "feat: add disk cache with TTL"
```

---

## Task 4: HackerOne API client

**Files:**
- Create: `src/hackerone_mcp/client.py`
- Test: `tests/test_client.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `class HackerOneError(Exception)` with attributes `message: str`, `status: int | None`.
  - `class HackerOneClient(username, api_token, base_url="https://api.hackerone.com/v1", http_client=None)` with:
    - `get(path: str, params: dict | None = None) -> dict`
    - `get_resource(path, params=None) -> dict | None` (flattened single resource)
    - `get_collection(path, params=None) -> list[dict]` (flattened, follows pagination)
    - `list_programs() -> list[dict]`
    - `get_program(handle: str) -> dict`
    - `get_structured_scopes(handle: str) -> list[dict]`
    - `get_weaknesses(handle: str) -> list[dict]`
    - `get_balance() -> dict`
    - `list_earnings() -> list[dict]`
    - `get_report(report_id) -> dict`
    - `close() -> None`
  - Flattened dicts have shape `{"id": ..., "type": ..., **attributes}`.

- [ ] **Step 1: Write the failing tests**

```python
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
    respx.get(f"{BASE}/hackers/programs").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "1", "type": "program",
                             "attributes": {"handle": "a"}}],
                   "links": {"next": f"{BASE}/hackers/programs?page%5Bnumber%5D=2"}}))
    respx.get(f"{BASE}/hackers/programs?page%5Bnumber%5D=2").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "2", "type": "program",
                             "attributes": {"handle": "b"}}], "links": {}}))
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_client.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.client'`

- [ ] **Step 3: Implement client**

```python
# src/hackerone_mcp/client.py
from typing import Any, Optional

import httpx

BASE_URL = "https://api.hackerone.com/v1"


class HackerOneError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.status = status


class HackerOneClient:
    def __init__(self, username: str, api_token: str,
                 base_url: str = BASE_URL, http_client: Optional[httpx.Client] = None):
        self.base_url = base_url.rstrip("/")
        self._client = http_client or httpx.Client(
            auth=(username, api_token),
            timeout=30.0,
            headers={"Accept": "application/json"},
        )

    def _url(self, path: str) -> str:
        if path.startswith("http"):
            return path
        return f"{self.base_url}/{path.lstrip('/')}"

    def _request(self, url: str, params: Optional[dict] = None) -> dict:
        try:
            resp = self._client.get(url, params=params)
        except httpx.RequestError as exc:
            raise HackerOneError(f"Network error contacting HackerOne: {exc}") from exc
        if resp.status_code == 401:
            raise HackerOneError(
                "Authentication failed. Check H1_USERNAME / H1_API_TOKEN.", status=401)
        if resp.status_code == 404:
            raise HackerOneError("Not found or no access to this resource.", status=404)
        if resp.status_code == 429:
            retry = resp.headers.get("Retry-After", "?")
            raise HackerOneError(
                f"Rate limited by HackerOne. Retry after {retry}s.", status=429)
        if resp.status_code >= 400:
            raise HackerOneError(
                f"HackerOne API error {resp.status_code}: {resp.text[:200]}",
                status=resp.status_code)
        return resp.json()

    @staticmethod
    def _flatten(item: Any) -> Any:
        if not isinstance(item, dict):
            return item
        attrs = item.get("attributes") or {}
        return {"id": item.get("id"), "type": item.get("type"), **attrs}

    def get(self, path: str, params: Optional[dict] = None) -> dict:
        return self._request(self._url(path), params)

    def get_resource(self, path: str, params: Optional[dict] = None) -> Any:
        data = self.get(path, params).get("data")
        return self._flatten(data) if isinstance(data, dict) else data

    def get_collection(self, path: str, params: Optional[dict] = None) -> list:
        items: list = []
        next_url: Optional[str] = self._url(path)
        next_params = params
        while next_url:
            body = self._request(next_url, next_params)
            for item in (body.get("data") or []):
                items.append(self._flatten(item))
            next_url = (body.get("links") or {}).get("next")
            next_params = None
        return items

    def list_programs(self) -> list:
        return self.get_collection("hackers/programs")

    def get_program(self, handle: str) -> Any:
        return self.get_resource(f"hackers/programs/{handle}")

    def get_structured_scopes(self, handle: str) -> list:
        return self.get_collection(f"hackers/programs/{handle}/structured_scopes")

    def get_weaknesses(self, handle: str) -> list:
        return self.get_collection(f"hackers/programs/{handle}/weaknesses")

    def get_balance(self) -> Any:
        return self.get_resource("hackers/payments/balance")

    def list_earnings(self) -> list:
        return self.get_collection("hackers/payments/earnings")

    def get_report(self, report_id) -> Any:
        return self.get_resource(f"hackers/reports/{report_id}")

    def close(self) -> None:
        self._client.close()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_client.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/client.py tests/test_client.py
git commit -m "feat: add HackerOne API client with pagination and error mapping"
```

---

## Task 5: Analysis functions

**Files:**
- Create: `src/hackerone_mcp/analysis.py`
- Test: `tests/test_analysis.py`

**Interfaces:**
- Consumes: nothing (pure functions over plain dicts/lists).
- Produces:
  - `summarize_scope(scopes: list[dict]) -> dict` with keys `total`, `in_scope_count`, `out_of_scope_count`, `bounty_eligible_count`, `in_scope`, `out_of_scope`, `by_asset_type`.
  - `search_scopes(program_scopes: list[dict], query: str, asset_type: str | None = None) -> list[dict]` where each input entry is `{"handle": str, "scopes": list[dict]}`; each result is `{"handle", "asset_identifier", "asset_type", "eligible_for_bounty", "max_severity"}`.
  - `rank_programs(programs: list[dict]) -> list[dict]` returns input dicts each with an added `score: int`, sorted by score desc then handle asc.
  - `format_report(title, asset, weakness, summary, steps, impact) -> str`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_analysis.py
from hackerone_mcp.analysis import (
    summarize_scope, search_scopes, rank_programs, format_report,
)

SCOPES = [
    {"asset_type": "URL", "asset_identifier": "app.acme.com",
     "eligible_for_submission": True, "eligible_for_bounty": True,
     "max_severity": "critical", "instruction": "main app"},
    {"asset_type": "URL", "asset_identifier": "old.acme.com",
     "eligible_for_submission": False, "eligible_for_bounty": False,
     "max_severity": "none", "instruction": "legacy"},
    {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.acme.app",
     "eligible_for_submission": True, "eligible_for_bounty": False,
     "max_severity": "high", "instruction": "android"},
]

def test_summarize_scope_counts():
    s = summarize_scope(SCOPES)
    assert s["total"] == 3
    assert s["in_scope_count"] == 2
    assert s["out_of_scope_count"] == 1
    assert s["bounty_eligible_count"] == 1
    assert set(s["by_asset_type"]) == {"URL", "GOOGLE_PLAY_APP_ID"}

def test_search_scopes_by_query():
    entries = [{"handle": "acme", "scopes": SCOPES}]
    results = search_scopes(entries, "app.acme")
    assert len(results) == 1
    assert results[0]["handle"] == "acme"
    assert results[0]["asset_identifier"] == "app.acme.com"

def test_search_scopes_filters_by_asset_type():
    entries = [{"handle": "acme", "scopes": SCOPES}]
    results = search_scopes(entries, "", asset_type="GOOGLE_PLAY_APP_ID")
    assert [r["asset_identifier"] for r in results] == ["com.acme.app"]

def test_rank_programs_orders_by_score():
    programs = [
        {"handle": "low", "offers_bounties": False, "scope_count": 1, "max_severity": "low"},
        {"handle": "high", "offers_bounties": True, "scope_count": 8, "max_severity": "critical"},
    ]
    ranked = rank_programs(programs)
    assert ranked[0]["handle"] == "high"
    assert ranked[0]["score"] > ranked[1]["score"]

def test_format_report_contains_sections():
    md = format_report("XSS", "app.acme.com", "Reflected XSS",
                       "summary text", "1. do x", "account takeover")
    assert "# XSS" in md
    assert "## Steps to Reproduce" in md
    assert "account takeover" in md
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_analysis.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.analysis'`

- [ ] **Step 3: Implement analysis**

```python
# src/hackerone_mcp/analysis.py
from typing import Optional

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def summarize_scope(scopes: list) -> dict:
    in_scope = [s for s in scopes if s.get("eligible_for_submission")]
    out_of_scope = [s for s in scopes if not s.get("eligible_for_submission")]
    by_asset_type: dict = {}
    for s in in_scope:
        by_asset_type.setdefault(s.get("asset_type", "unknown"), []).append(
            s.get("asset_identifier"))
    return {
        "total": len(scopes),
        "in_scope_count": len(in_scope),
        "out_of_scope_count": len(out_of_scope),
        "bounty_eligible_count": sum(1 for s in in_scope if s.get("eligible_for_bounty")),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "by_asset_type": by_asset_type,
    }


def search_scopes(program_scopes: list, query: str,
                  asset_type: Optional[str] = None) -> list:
    q = (query or "").lower()
    results = []
    for entry in program_scopes:
        handle = entry.get("handle")
        for s in entry.get("scopes", []):
            if asset_type and s.get("asset_type") != asset_type:
                continue
            identifier = str(s.get("asset_identifier") or "")
            instruction = str(s.get("instruction") or "")
            if q and q not in identifier.lower() and q not in instruction.lower():
                continue
            results.append({
                "handle": handle,
                "asset_identifier": s.get("asset_identifier"),
                "asset_type": s.get("asset_type"),
                "eligible_for_bounty": s.get("eligible_for_bounty"),
                "max_severity": s.get("max_severity"),
            })
    return results


def rank_programs(programs: list) -> list:
    ranked = []
    for p in programs:
        offers = bool(p.get("offers_bounties"))
        scope_count = int(p.get("scope_count") or 0)
        severity = SEVERITY_WEIGHT.get(str(p.get("max_severity", "")).lower(), 0)
        score = (4 if offers else 0) + min(scope_count, 10) + severity
        ranked.append({**p, "score": score})
    ranked.sort(key=lambda x: x.get("handle", ""))
    ranked.sort(key=lambda x: x["score"], reverse=True)
    return ranked


def format_report(title: str, asset: str, weakness: str,
                  summary: str, steps: str, impact: str) -> str:
    return (
        f"# {title}\n\n"
        f"**Asset:** {asset}\n\n"
        f"**Weakness:** {weakness}\n\n"
        f"## Summary\n{summary}\n\n"
        f"## Steps to Reproduce\n{steps}\n\n"
        f"## Impact\n{impact}\n"
    )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_analysis.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/analysis.py tests/test_analysis.py
git commit -m "feat: add scope summary, search, ranking, and report formatting"
```

---

## Task 6: Tool logic layer

**Files:**
- Create: `src/hackerone_mcp/tools.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Consumes: `HackerOneClient` (or any object with the same methods), `DiskCache` (or any object with `get_or_compute`), and `hackerone_mcp.analysis`.
- Produces:
  - `list_programs_logic(client, cache, refresh=False) -> list`
  - `get_program_logic(client, handle) -> dict`
  - `program_scopes_logic(client, cache, handle, refresh=False) -> dict`
  - `search_scopes_logic(client, cache, query, asset_type=None, refresh=False) -> list`
  - `rank_programs_logic(client, cache, refresh=False) -> list`
  - `raw_get_logic(client, path, params=None) -> dict` (raises `ValueError` on full URLs)

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_tools.py
import pytest
from hackerone_mcp import tools


class FakeCache:
    def __init__(self):
        self.store = {}
    def get_or_compute(self, key, compute, refresh=False):
        if refresh or key not in self.store:
            self.store[key] = compute()
        return self.store[key]


class FakeClient:
    def __init__(self, programs=None, scopes=None):
        self._programs = programs or []
        self._scopes = scopes or {}
        self.calls = []
    def list_programs(self):
        self.calls.append("list_programs")
        return self._programs
    def get_structured_scopes(self, handle):
        self.calls.append(("scopes", handle))
        return self._scopes.get(handle, [])
    def get_program(self, handle):
        return {"handle": handle, "name": "X"}
    def get(self, path, params=None):
        return {"path": path, "params": params}


def test_list_programs_logic_uses_cache():
    client = FakeClient(programs=[{"handle": "a"}])
    cache = FakeCache()
    assert tools.list_programs_logic(client, cache) == [{"handle": "a"}]
    tools.list_programs_logic(client, cache)
    assert client.calls.count("list_programs") == 1

def test_program_scopes_logic_summarizes():
    scopes = [{"asset_type": "URL", "asset_identifier": "a.com",
               "eligible_for_submission": True, "eligible_for_bounty": True}]
    client = FakeClient(scopes={"acme": scopes})
    out = tools.program_scopes_logic(client, FakeCache(), "acme")
    assert out["in_scope_count"] == 1

def test_search_scopes_logic_across_programs():
    client = FakeClient(
        programs=[{"handle": "acme"}, {"handle": "beta"}],
        scopes={
            "acme": [{"asset_type": "URL", "asset_identifier": "api.acme.com",
                      "eligible_for_submission": True}],
            "beta": [{"asset_type": "URL", "asset_identifier": "shop.beta.com",
                      "eligible_for_submission": True}],
        })
    results = tools.search_scopes_logic(client, FakeCache(), "api")
    assert len(results) == 1
    assert results[0]["handle"] == "acme"

def test_rank_programs_logic_adds_scope_count_and_score():
    client = FakeClient(
        programs=[{"handle": "acme", "offers_bounties": True}],
        scopes={"acme": [{"eligible_for_submission": True},
                         {"eligible_for_submission": False}]})
    ranked = tools.rank_programs_logic(client, FakeCache())
    assert ranked[0]["scope_count"] == 1
    assert "score" in ranked[0]

def test_raw_get_logic_rejects_full_url():
    with pytest.raises(ValueError):
        tools.raw_get_logic(FakeClient(), "https://api.hackerone.com/v1/hackers/programs")

def test_raw_get_logic_passes_relative_path():
    out = tools.raw_get_logic(FakeClient(), "hackers/programs")
    assert out["path"] == "hackers/programs"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_tools.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.tools'`

- [ ] **Step 3: Implement tools**

```python
# src/hackerone_mcp/tools.py
from typing import Optional

from . import analysis


def list_programs_logic(client, cache, refresh: bool = False) -> list:
    return cache.get_or_compute("programs", client.list_programs, refresh=refresh)


def get_program_logic(client, handle: str) -> dict:
    return client.get_program(handle)


def program_scopes_logic(client, cache, handle: str, refresh: bool = False) -> dict:
    scopes = cache.get_or_compute(
        f"scopes:{handle}",
        lambda: client.get_structured_scopes(handle),
        refresh=refresh,
    )
    return analysis.summarize_scope(scopes)


def _all_program_scopes(client, cache, refresh: bool = False) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    entries = []
    for program in programs:
        handle = program.get("handle")
        if not handle:
            continue
        scopes = cache.get_or_compute(
            f"scopes:{handle}",
            lambda h=handle: client.get_structured_scopes(h),
            refresh=refresh,
        )
        entries.append({"handle": handle, "scopes": scopes, "program": program})
    return entries


def search_scopes_logic(client, cache, query: str,
                        asset_type: Optional[str] = None,
                        refresh: bool = False) -> list:
    entries = [{"handle": e["handle"], "scopes": e["scopes"]}
               for e in _all_program_scopes(client, cache, refresh)]
    return analysis.search_scopes(entries, query, asset_type)


def rank_programs_logic(client, cache, refresh: bool = False) -> list:
    enriched = []
    for entry in _all_program_scopes(client, cache, refresh):
        program = entry["program"]
        scope_count = sum(1 for s in entry["scopes"]
                          if s.get("eligible_for_submission"))
        enriched.append({**program, "scope_count": scope_count})
    return analysis.rank_programs(enriched)


def raw_get_logic(client, path: str, params: Optional[dict] = None) -> dict:
    if str(path).startswith("http"):
        raise ValueError(
            "Provide a relative API path like 'hackers/programs', not a full URL.")
    return client.get(path, params)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_tools.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add src/hackerone_mcp/tools.py tests/test_tools.py
git commit -m "feat: add testable tool logic layer"
```

---

## Task 7: MCP server wiring and entry point

**Files:**
- Create: `src/hackerone_mcp/server.py`
- Create: `src/hackerone_mcp/__main__.py`
- Test: `tests/test_server.py`

**Interfaces:**
- Consumes: `config.load_config`, `client.HackerOneClient`, `client.HackerOneError`, `cache.DiskCache`, `tools.*`, `analysis.format_report`, `mcp.server.fastmcp.FastMCP`.
- Produces:
  - `build_server(config=None, client=None, cache=None) -> FastMCP`
  - `main(argv: list[str] | None = None) -> int`
  - `__main__.main` re-exported for the console script.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_server.py
from mcp.server.fastmcp import FastMCP
from hackerone_mcp.config import Config
from hackerone_mcp.server import build_server, main


class FakeCache:
    def get_or_compute(self, key, compute, refresh=False):
        return compute()


class FakeClient:
    def list_programs(self):
        return [{"handle": "acme"}]


def _config(tmp_path):
    return Config(username="u", api_token="t", cache_dir=tmp_path, cache_ttl=3600)

def test_build_server_returns_fastmcp(tmp_path):
    server = build_server(config=_config(tmp_path),
                          client=FakeClient(), cache=FakeCache())
    assert isinstance(server, FastMCP)

def test_check_auth_success(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("H1_USERNAME", "u")
    monkeypatch.setenv("H1_API_TOKEN", "t")
    monkeypatch.setattr("hackerone_mcp.server.HackerOneClient",
                        lambda *a, **k: FakeClient())
    rc = main(["--check-auth"])
    assert rc == 0
    assert "OK" in capsys.readouterr().out

def test_check_auth_missing_config(monkeypatch, capsys):
    monkeypatch.delenv("H1_USERNAME", raising=False)
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    rc = main(["--check-auth"])
    assert rc == 1
    assert "Config error" in capsys.readouterr().out
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_server.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'hackerone_mcp.server'`

- [ ] **Step 3: Implement server and entry point**

```python
# src/hackerone_mcp/server.py
import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import analysis, tools
from .cache import DiskCache
from .client import HackerOneClient, HackerOneError
from .config import ConfigError, load_config


def build_server(config=None, client=None, cache=None) -> FastMCP:
    config = config or load_config()
    client = client or HackerOneClient(config.username, config.api_token)
    cache = cache or DiskCache(config.cache_dir, config.cache_ttl)
    mcp = FastMCP("hackerone")

    def safe(fn):
        try:
            return fn()
        except HackerOneError as exc:
            return {"error": exc.message, "status": exc.status}

    @mcp.tool()
    def list_programs(refresh: bool = False):
        """List all HackerOne programs your account can access."""
        return safe(lambda: tools.list_programs_logic(client, cache, refresh))

    @mcp.tool()
    def get_program(handle: str):
        """Get full policy/details for a program by its handle."""
        return safe(lambda: tools.get_program_logic(client, handle))

    @mcp.tool()
    def get_program_scopes(handle: str, refresh: bool = False):
        """Get structured scopes for a program, summarized in/out of scope."""
        return safe(lambda: tools.program_scopes_logic(client, cache, handle, refresh))

    @mcp.tool()
    def search_scopes(query: str, asset_type: Optional[str] = None,
                      refresh: bool = False):
        """Search assets across ALL your programs by keyword and optional asset_type."""
        return safe(lambda: tools.search_scopes_logic(
            client, cache, query, asset_type, refresh))

    @mcp.tool()
    def rank_programs(refresh: bool = False):
        """Rank your programs by attractiveness (bounties, scope breadth, severity)."""
        return safe(lambda: tools.rank_programs_logic(client, cache, refresh))

    @mcp.tool()
    def get_balance():
        """Read your current HackerOne balance."""
        return safe(client.get_balance)

    @mcp.tool()
    def list_earnings():
        """List your HackerOne earnings."""
        return safe(client.list_earnings)

    @mcp.tool()
    def get_report(report_id: str):
        """Read a specific report by its id."""
        return safe(lambda: client.get_report(report_id))

    @mcp.tool()
    def draft_report(title: str, asset: str, weakness: str,
                     summary: str, steps: str, impact: str):
        """Format a HackerOne-style report in markdown for you to submit yourself."""
        return analysis.format_report(title, asset, weakness, summary, steps, impact)

    @mcp.tool()
    def raw_get(path: str, params: Optional[dict] = None):
        """Authenticated read-only GET against any HackerOne v1 path (e.g. 'hackers/programs')."""
        try:
            return tools.raw_get_logic(client, path, params)
        except ValueError as exc:
            return {"error": str(exc)}
        except HackerOneError as exc:
            return {"error": exc.message, "status": exc.status}

    return mcp


def main(argv: Optional[list] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if "--check-auth" in argv:
        try:
            config = load_config()
        except ConfigError as exc:
            print(f"Config error: {exc}")
            return 1
        client = HackerOneClient(config.username, config.api_token)
        try:
            programs = client.list_programs()
        except HackerOneError as exc:
            print(f"Auth check failed: {exc.message}")
            return 1
        print(f"OK: authenticated as {config.username}. "
              f"{len(programs)} program(s) accessible.")
        return 0
    build_server().run()
    return 0
```

```python
# src/hackerone_mcp/__main__.py
import sys

from .server import main

if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_server.py -v`
Expected: PASS (3 tests).

- [ ] **Step 5: Run the full suite**

Run: `python -m pytest -v`
Expected: all tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/hackerone_mcp/server.py src/hackerone_mcp/__main__.py tests/test_server.py
git commit -m "feat: wire FastMCP server, tools, and check-auth entry point"
```

---

## Task 8: README and client configuration docs

**Files:**
- Create: `README.md`

**Interfaces:**
- Consumes: the finished package and console script `hackerone-mcp`.
- Produces: user-facing setup documentation. No code/tests.

- [ ] **Step 1: Write the README**

````markdown
# hackerone-mcp

A local, **read-only** MCP server that connects your HackerOne researcher account
to Claude Desktop and Claude Code. It helps you find the best targets, analyze
program scopes, review your reports/earnings, and draft bug reports (which you
submit yourself — the server never writes to your account).

## Requirements
- Python 3.10+ (tested on 3.13)
- A HackerOne API token: hackerone.com → Settings → **API Token**. Use the
  narrowest read scope available.

## Install
```bash
git clone <this repo> hackerone-mcp
cd hackerone-mcp
python -m pip install -e .
```

## Configure credentials
Set two environment variables (these go in your MCP client config below):
- `H1_USERNAME` — your HackerOne username
- `H1_API_TOKEN` — the API token you generated

Optional: `H1_CACHE_DIR`, `H1_CACHE_TTL` (seconds, default 3600).

Verify your token works:
```bash
H1_USERNAME=you H1_API_TOKEN=xxxx python -m hackerone_mcp --check-auth
```
Expected: `OK: authenticated as you. N program(s) accessible.`

## Connect to Claude Desktop
Edit `claude_desktop_config.json`
(Windows: `%APPDATA%\Claude\claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "hackerone": {
      "command": "python",
      "args": ["-m", "hackerone_mcp"],
      "env": {
        "H1_USERNAME": "your_username",
        "H1_API_TOKEN": "your_api_token"
      }
    }
  }
}
```
Restart Claude Desktop.

## Connect to Claude Code
```bash
claude mcp add hackerone --env H1_USERNAME=your_username --env H1_API_TOKEN=your_api_token -- python -m hackerone_mcp
```
Or add an `.mcp.json` entry with the same `command`/`args`/`env`.

## Tools
- `list_programs` — programs your account can access
- `get_program` — full policy/details for a handle
- `get_program_scopes` — structured scopes, summarized in/out of scope
- `search_scopes` — search assets across all your programs
- `rank_programs` — rank programs for hunting (bounties, scope, severity)
- `get_balance`, `list_earnings` — your payments
- `get_report` — read a report by id
- `draft_report` — format a report in markdown (you submit it yourself)
- `raw_get` — authenticated read-only GET against any v1 API path

## Security
Your API token is stored in plaintext in the client config file. Protect that
file (restrict permissions), use a narrow-scope token, and revoke/rotate it from
HackerOne if it is ever exposed. This server makes **only GET requests** — it
cannot submit, edit, or delete anything on your account.

## Development
```bash
python -m pip install -e ".[dev]"
python -m pytest -v
```
````

- [ ] **Step 2: Verify the documented commands**

Run: `python -m pytest -v`
Expected: all tests PASS (confirms the documented dev workflow works).

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: add setup, client config, and security README"
```

---

## Manual verification (after all tasks)

These require the user's real HackerOne token and are NOT part of the automated suite:

1. `H1_USERNAME=... H1_API_TOKEN=... python -m hackerone_mcp --check-auth` → prints `OK`.
2. Add to Claude Code via the documented `claude mcp add` command; run `/mcp` (or list tools) and confirm `hackerone` tools appear.
3. Ask Claude: "list my HackerOne programs" and "rank my programs" → confirm real data returns.
4. If any endpoint returns 404, use `raw_get` to probe the correct path and update `client.py` method paths accordingly.

---

## Self-Review

**Spec coverage:**
- Read-only boundary → enforced (only GET; no write methods) ✓
- Python 3.10+/FastMCP/stdio → Task 1, 7 ✓
- Both clients → Task 8 docs ✓
- config.py / client.py / cache.py / analysis.py / server.py → Tasks 2–7 ✓
- Program & scope priority tools (list/get/scopes/search/rank) → Tasks 4–7 ✓
- Bonus tools (balance, earnings, report, draft_report, raw_get) → Tasks 4, 7 ✓
- Error handling 401/404/429/network → Task 4 ✓
- Disk cache TTL 1h + refresh → Task 3 ✓
- Tests with mocked HTTP, no live calls → Tasks 1–7 ✓
- `--check-auth` smoke command → Task 7 ✓
- Security note on plaintext token → Task 8 ✓

**Placeholder scan:** none — every step has concrete code/commands.

**Type consistency:** `*_logic` signatures in Task 6 match calls in Task 7; client method names in Task 4 match usage in Tasks 6–7; `Config` fields in Task 2 match usage in Task 7; cache `get_or_compute(key, compute, refresh)` consistent across Tasks 3, 6.
