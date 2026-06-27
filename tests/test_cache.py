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
