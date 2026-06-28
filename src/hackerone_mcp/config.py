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
