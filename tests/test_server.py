# tests/test_server.py
from mcp.server.fastmcp import FastMCP
from hackerone_mcp.client import HackerOneError
from hackerone_mcp.config import Config
from hackerone_mcp.server import _safe, build_server, main


class FakeCache:
    def get_or_compute(self, key, compute, refresh=False, ttl=None):
        return compute()


class FakeClient:
    def __init__(self, state="open"):
        self.state = state

    def list_programs(self):
        return [{"handle": "acme", "submission_state": "open", "bookmarked": True}]

    def get_program(self, handle):
        return {"handle": handle, "name": "Acme", "submission_state": self.state,
                "policy": "p"}

    def get_structured_scopes(self, handle, created_after=None):
        if created_after is not None:
            return []
        return [{"asset_type": "WILDCARD", "asset_identifier": "*.acme.com",
                 "eligible_for_submission": True, "eligible_for_bounty": True}]

    def list_my_reports_detailed(self):
        return []

    def get_scope_exclusions(self, handle):
        return []

    def get_weaknesses(self, handle):
        return []

    def search_hacktivity(self, query_string, size=25, page=1):
        return []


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

def test_check_auth_missing_config(tmp_path, monkeypatch, capsys):
    # Isolate from any real .env: run in an empty dir with no H1_ENV_FILE.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("H1_ENV_FILE", raising=False)
    monkeypatch.setattr("hackerone_mcp.config.DEFAULT_ENV_FILE",
                        tmp_path / "no-such-env")
    monkeypatch.delenv("H1_USERNAME", raising=False)
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    rc = main(["--check-auth"])
    assert rc == 1
    assert "Config error" in capsys.readouterr().out


def test_safe_converts_hackerone_error():
    result = _safe(lambda: (_ for _ in ()).throw(HackerOneError("boom", status=429)))
    assert result == {"error": "boom", "status": 429}


def test_safe_converts_unexpected_error():
    result = _safe(lambda: (_ for _ in ()).throw(ValueError("nope")))
    assert result == {"error": "nope", "status": None}


# ---- tool surface -----------------------------------------------------------
def _tool_names(server):
    import asyncio
    return {t.name for t in asyncio.run(server.list_tools())}


def test_tool_surface_is_read_only_and_minimal(tmp_path):
    server = build_server(config=_config(tmp_path),
                          client=FakeClient(), cache=FakeCache())
    names = _tool_names(server)
    for removed in ("raw_get", "get_balance", "list_earnings",
                    "list_cwe_types", "search_directory"):
        assert removed not in names
    for required in ("get_engagement_rules", "check_in_scope",
                     "snapshot_engagement_rules", "get_scope_exclusions",
                     "get_submission_requirements", "preflight_report",
                     "get_core_ineligible_findings", "get_prior_reports",
                     "get_new_programs"):
        assert required in names
    # nothing that could write to the account
    assert not any(word in name for name in names
                   for word in ("submit", "create", "delete", "update", "comment"))


# ---- CLI scope gate ----------------------------------------------------------
def _patch_runtime(monkeypatch, tmp_path, client):
    monkeypatch.setattr("hackerone_mcp.server._runtime",
                        lambda: (_config(tmp_path), client, FakeCache()))


def test_cli_check_exit_0_when_in_scope(tmp_path, monkeypatch, capsys):
    _patch_runtime(monkeypatch, tmp_path, FakeClient())
    assert main(["check", "acme", "https://api.acme.com/login"]) == 0
    assert '"in_scope": true' in capsys.readouterr().out


def test_cli_check_exit_1_when_not_in_scope(tmp_path, monkeypatch, capsys):
    _patch_runtime(monkeypatch, tmp_path, FakeClient())
    assert main(["check", "acme", "evil.example.org"]) == 1
    assert main(["check", "acme", "acme.com", "--quiet"]) == 1  # apex not covered


def test_cli_check_exit_1_when_program_closed(tmp_path, monkeypatch):
    _patch_runtime(monkeypatch, tmp_path, FakeClient(state="paused"))
    assert main(["check", "acme", "api.acme.com", "--quiet"]) == 1


def test_cli_check_exit_2_on_error(tmp_path, monkeypatch, capsys):
    class Broken(FakeClient):
        def get_structured_scopes(self, handle):
            raise HackerOneError("down", status=503)
    _patch_runtime(monkeypatch, tmp_path, Broken())
    assert main(["check", "acme", "api.acme.com"]) == 2


def test_cli_check_exit_2_on_missing_config(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("H1_ENV_FILE", raising=False)
    monkeypatch.delenv("H1_USERNAME", raising=False)
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    monkeypatch.setattr("hackerone_mcp.config.DEFAULT_ENV_FILE",
                        tmp_path / "no-such-env")
    assert main(["check", "acme", "api.acme.com"]) == 2


def test_cli_rules_snapshot_writes_file(tmp_path, monkeypatch, capsys):
    _patch_runtime(monkeypatch, tmp_path, FakeClient())
    cfg = _config(tmp_path)
    cfg.evidence_dir = tmp_path / "ev"
    monkeypatch.setattr("hackerone_mcp.server._runtime",
                        lambda: (cfg, FakeClient(), FakeCache()))
    assert main(["rules", "acme", "--snapshot"]) == 0
    assert len(list((tmp_path / "ev" / "acme").iterdir())) == 1


def test_cli_sync_writes_requirements(tmp_path, monkeypatch, capsys):
    _patch_runtime(monkeypatch, tmp_path, FakeClient())
    out = tmp_path / "programs"
    assert main(["sync", "--out", str(out)]) == 0
    assert (out / "acme" / "requirements.json").exists()
    assert (out / "index.json").exists()
    assert '"synced": 1' in capsys.readouterr().out


def test_cli_watch_runs_twice_and_writes_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("H1_NOTIFY_WEBHOOK", raising=False)
    _patch_runtime(monkeypatch, tmp_path, FakeClient())
    out = tmp_path / "programs"
    assert main(["watch", "--out", str(out)]) == 0
    assert "First run: baseline recorded." in capsys.readouterr().out
    assert main(["watch", "--out", str(out), "--quiet"]) == 0
    assert capsys.readouterr().out == ""  # nothing new, quiet
    assert (out / "watch" / "latest.json").exists()


def test_cli_watch_notifies_without_private_names(tmp_path, monkeypatch, capsys):
    sent = []
    monkeypatch.setenv("H1_NOTIFY_WEBHOOK", "https://hooks.example/abc")
    monkeypatch.setattr("hackerone_mcp.server._notify",
                        lambda url, text: sent.append((url, text)))

    class Growing(FakeClient):
        extra = []
        def list_programs(self):
            return super().list_programs() + self.extra
    client = Growing()
    _patch_runtime(monkeypatch, tmp_path, client)
    out = tmp_path / "programs"
    main(["watch", "--out", str(out)])
    assert sent == []  # baseline run: nothing new to announce
    Growing.extra = [{"handle": "hidden", "submission_state": "open",
                      "state": "soft_launched"}]
    main(["watch", "--out", str(out)])
    assert len(sent) == 1
    assert "hidden" not in sent[0][1] and "1 private" in sent[0][1]


def test_notify_requires_https():
    from hackerone_mcp.server import _notify
    import pytest
    with pytest.raises(ValueError):
        _notify("http://hooks.example/abc", "x")
