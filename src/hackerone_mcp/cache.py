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
