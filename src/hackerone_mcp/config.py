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


def _load_env_file(path: Path, target: dict) -> None:
    """Load KEY=VALUE lines from a .env file into `target`, without overriding
    values already present (real environment variables win over the file)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key and key not in target:
            target[key] = value.strip()


def load_config(env: Optional[Mapping[str, str]] = None) -> Config:
    if env is None:
        # Production path: optionally hydrate from a .env file so the API token
        # lives in one gitignored place instead of every client config.
        env_file = os.environ.get("H1_ENV_FILE")
        path = Path(env_file) if env_file else Path.cwd() / ".env"
        _load_env_file(path, os.environ)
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
