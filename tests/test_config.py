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

def test_load_config_reads_env_file_via_h1_env_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("H1_USERNAME=fromfile\nH1_API_TOKEN=tokfile\n", encoding="utf-8")
    for var in ("H1_USERNAME", "H1_API_TOKEN", "H1_CACHE_DIR", "H1_CACHE_TTL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("H1_ENV_FILE", str(env_file))
    cfg = load_config()
    assert cfg.username == "fromfile"
    assert cfg.api_token == "tokfile"

def test_real_env_var_overrides_env_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("H1_USERNAME=fromfile\nH1_API_TOKEN=tokfile\n", encoding="utf-8")
    monkeypatch.setenv("H1_ENV_FILE", str(env_file))
    monkeypatch.setenv("H1_USERNAME", "fromenv")
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    cfg = load_config()
    assert cfg.username == "fromenv"  # real env wins
    assert cfg.api_token == "tokfile"  # filled from file
