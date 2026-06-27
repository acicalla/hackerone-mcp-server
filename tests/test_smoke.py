def test_package_imports():
    import hackerone_mcp
    assert isinstance(hackerone_mcp.__version__, str)
