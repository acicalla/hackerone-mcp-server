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
