# src/hackerone_mcp/server.py
import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import analysis, tools
from .cache import DiskCache
from .client import HackerOneClient, HackerOneError
from .config import ConfigError, load_config


def build_server(config=None, client=None, cache=None) -> FastMCP:
    config = config or load_config()
    client = client or HackerOneClient(config.username, config.api_token)
    cache = cache or DiskCache(config.cache_dir, config.cache_ttl)
    mcp = FastMCP("hackerone")

    def safe(fn):
        try:
            return fn()
        except HackerOneError as exc:
            return {"error": exc.message, "status": exc.status}

    @mcp.tool()
    def list_programs(refresh: bool = False):
        """List all HackerOne programs your account can access."""
        return safe(lambda: tools.list_programs_logic(client, cache, refresh))

    @mcp.tool()
    def get_program(handle: str):
        """Get full policy/details for a program by its handle."""
        return safe(lambda: tools.get_program_logic(client, handle))

    @mcp.tool()
    def get_program_scopes(handle: str, refresh: bool = False):
        """Get structured scopes for a program, summarized in/out of scope."""
        return safe(lambda: tools.program_scopes_logic(client, cache, handle, refresh))

    @mcp.tool()
    def search_scopes(query: str, asset_type: Optional[str] = None,
                      refresh: bool = False):
        """Search assets across ALL your programs by keyword and optional asset_type."""
        return safe(lambda: tools.search_scopes_logic(
            client, cache, query, asset_type, refresh))

    @mcp.tool()
    def rank_programs(refresh: bool = False):
        """Rank your programs by attractiveness (bounties, scope breadth, severity)."""
        return safe(lambda: tools.rank_programs_logic(client, cache, refresh))

    @mcp.tool()
    def get_balance():
        """Read your current HackerOne balance."""
        return safe(client.get_balance)

    @mcp.tool()
    def list_earnings():
        """List your HackerOne earnings."""
        return safe(client.list_earnings)

    @mcp.tool()
    def get_report(report_id: str):
        """Read a specific report by its id."""
        return safe(lambda: client.get_report(report_id))

    @mcp.tool()
    def draft_report(title: str, asset: str, weakness: str,
                     summary: str, steps: str, impact: str):
        """Format a HackerOne-style report in markdown for you to submit yourself."""
        return analysis.format_report(title, asset, weakness, summary, steps, impact)

    @mcp.tool()
    def raw_get(path: str, params: Optional[dict] = None):
        """Authenticated read-only GET against any HackerOne v1 path (e.g. 'hackers/programs')."""
        try:
            return tools.raw_get_logic(client, path, params)
        except ValueError as exc:
            return {"error": str(exc)}
        except HackerOneError as exc:
            return {"error": exc.message, "status": exc.status}

    return mcp


def main(argv: Optional[list] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if "--check-auth" in argv:
        try:
            config = load_config()
        except ConfigError as exc:
            print(f"Config error: {exc}")
            return 1
        client = HackerOneClient(config.username, config.api_token)
        try:
            programs = client.list_programs()
        except HackerOneError as exc:
            print(f"Auth check failed: {exc.message}")
            return 1
        print(f"OK: authenticated as {config.username}. "
              f"{len(programs)} program(s) accessible.")
        return 0
    build_server().run()
    return 0
