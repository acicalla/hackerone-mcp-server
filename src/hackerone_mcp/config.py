import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional


class ConfigError(Exception):
    pass


DEFAULT_ENV_FILE = Path.home() / ".config" / "hackerone-mcp" / "env"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "hackerone-mcp"
DEFAULT_EVIDENCE_DIR = Path.home() / ".local" / "share" / "hackerone-mcp" / "evidence"
DEFAULT_PROGRAMS_DIR = Path.home() / ".local" / "share" / "hackerone-mcp" / "programs"


@dataclass
class Config:
    username: str
    api_token: str
    cache_dir: Path
    cache_ttl: int
    # Scope, exclusions and program state are authorization data: they get
    # their own, much shorter, freshness window than the program list.
    scope_ttl: int = 300
    evidence_dir: Path = field(default_factory=lambda: DEFAULT_EVIDENCE_DIR)
    programs_dir: Path = field(default_factory=lambda: DEFAULT_PROGRAMS_DIR)


def _load_env_file(path: Path, target: dict) -> None:
    """Load KEY=VALUE lines from an env file into `target`, without overriding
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
        # Credentials come from H1_ENV_FILE, or the per-user default location.
        # The current working directory is deliberately NOT searched: an agent
        # is often started inside a directory it does not control (a cloned
        # target repo, a scratch folder), and a stray .env there must not be
        # able to supply credentials or redirect the cache/evidence folders.
        env_file = os.environ.get("H1_ENV_FILE")
        path = Path(env_file) if env_file else DEFAULT_ENV_FILE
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
            + ". Set them in the file named by H1_ENV_FILE (default "
            + str(DEFAULT_ENV_FILE) + ") or in your MCP client config."
        )
    cache_dir = Path(env.get("H1_CACHE_DIR") or DEFAULT_CACHE_DIR)
    cache_ttl = int(env.get("H1_CACHE_TTL") or 3600)
    scope_ttl = int(env.get("H1_SCOPE_TTL") or 300)
    evidence_dir = Path(env.get("H1_EVIDENCE_DIR") or DEFAULT_EVIDENCE_DIR)
    programs_dir = Path(env.get("H1_PROGRAMS_DIR") or DEFAULT_PROGRAMS_DIR)
    return Config(username=username, api_token=api_token,
                  cache_dir=cache_dir, cache_ttl=cache_ttl,
                  scope_ttl=scope_ttl, evidence_dir=evidence_dir,
                  programs_dir=programs_dir)
