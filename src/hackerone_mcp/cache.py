import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Optional


class DiskCache:
    """Small on-disk JSON cache. Files are private to the user (0600) because
    they can contain private-program names, scope and your own report titles."""

    def __init__(self, cache_dir, ttl: int = 3600):
        self.cache_dir = Path(cache_dir)
        self.ttl = ttl
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.cache_dir, 0o700)
        except OSError:
            pass

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key: str, ttl: Optional[int] = None) -> Optional[Any]:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        max_age = self.ttl if ttl is None else ttl
        if time.time() - payload.get("ts", 0) > max_age:
            return None
        return payload.get("value")

    def set(self, key: str, value: Any) -> None:
        path = self._path(key)
        data = json.dumps({"ts": time.time(), "value": value})
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)

    def get_or_compute(self, key: str, compute: Callable[[], Any],
                       refresh: bool = False, ttl: Optional[int] = None) -> Any:
        """Return the cached value, or compute and store it. `ttl` overrides
        the cache-wide freshness window for this lookup (used for scope data,
        which must be fresher than the program list)."""
        if not refresh:
            cached = self.get(key, ttl=ttl)
            if cached is not None:
                return cached
        value = compute()
        self.set(key, value)
        return value
