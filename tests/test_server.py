# tests/test_server.py
from mcp.server.fastmcp import FastMCP
from hackerone_mcp.client import HackerOneError
from hackerone_mcp.config import Config
from hackerone_mcp.server import _safe, build_server, main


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

def test_check_auth_missing_config(tmp_path, monkeypatch, capsys):
    # Isolate from any real .env: run in an empty dir with no H1_ENV_FILE.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("H1_ENV_FILE", raising=False)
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
