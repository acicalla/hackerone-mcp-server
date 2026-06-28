# src/hackerone_mcp/server.py
import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import analysis, tools
from .cache import DiskCache
from .client import HackerOneClient, HackerOneError
from .config import ConfigError, load_config
from .graphql_client import HackerOneGraphQLClient


def _safe(fn):
    try:
        return fn()
    except HackerOneError as exc:
        return {"error": exc.message, "status": exc.status}
    except Exception as exc:
        return {"error": str(exc), "status": None}


def build_server(config=None, client=None, cache=None, gql=None) -> FastMCP:
    config = config or load_config()
    client = client or HackerOneClient(config.username, config.api_token)
    cache = cache or DiskCache(config.cache_dir, config.cache_ttl)
    gql = gql or HackerOneGraphQLClient()
    mcp = FastMCP("hackerone")

    @mcp.tool()
    def list_programs(refresh: bool = False, compact: bool = False):
        """List all HackerOne programs your account can access.

        The full list is large; pass `compact=true` to get just
        handle/name/offers_bounties/submission_state/state per program, which
        stays well under the response size limit. For just totals, use
        `count_programs` instead."""
        return _safe(lambda: tools.list_programs_logic(client, cache, refresh, compact))

    @mcp.tool()
    def count_programs(refresh: bool = False):
        """Count programs without listing them: total, bounty programs, VDPs
        (offers_bounties=false), and a breakdown by submission_state. One cheap
        API call, tiny response — use this for 'how many ...' questions."""
        return _safe(lambda: tools.count_programs_logic(client, cache, refresh))

    @mcp.tool()
    def get_program(handle: str):
        """Get full policy/details for a program by its handle."""
        return _safe(lambda: tools.get_program_logic(client, handle))

    @mcp.tool()
    def get_program_scopes(handle: str, refresh: bool = False):
        """Get structured scopes for a program, summarized in/out of scope."""
        return _safe(lambda: tools.program_scopes_logic(client, cache, handle, refresh))

    @mcp.tool()
    def get_program_weaknesses(handle: str):
        """List the weaknesses (CWE types) a program tracks: name,
        external_id (e.g. CWE-79), and description."""
        return _safe(lambda: client.get_weaknesses(handle))

    @mcp.tool()
    def filter_programs(offers_bounties: Optional[bool] = None,
                        submission_state: Optional[str] = None,
                        bookmarked: Optional[bool] = None,
                        refresh: bool = False):
        """List programs matching filters, compactly. Examples: all VDPs
        (offers_bounties=false), all bounty programs (offers_bounties=true),
        only open programs (submission_state="open"), your bookmarked programs
        (bookmarked=true). Omitted filters are not applied."""
        return _safe(lambda: tools.filter_programs_logic(
            client, cache, offers_bounties, submission_state, bookmarked, refresh))

    @mcp.tool()
    def list_my_reports():
        """List your own submitted reports (compact: id, title, state, dates).
        Use get_report(id) for the full detail of one report."""
        return _safe(lambda: tools.list_my_reports_logic(client))

    @mcp.tool()
    def search_disclosed_reports(query: Optional[str] = None,
                                 severity: Optional[str] = None,
                                 cwe: Optional[str] = None,
                                 cve: Optional[str] = None,
                                 program: Optional[str] = None,
                                 size: int = 25, from_: int = 0,
                                 sort: Optional[str] = None,
                                 since: Optional[str] = None,
                                 until: Optional[str] = None,
                                 refresh: bool = False):
        """Search HackerOne's PUBLIC disclosed reports (hacktivity). Filters:
        free-text `query`; `severity` (critical/high/medium/low); `cwe`
        (vuln-class name, e.g. "Cross-site Scripting (XSS)"); `cve`
        (e.g. CVE-2024-1234); `program` (a team handle, e.g. "curl").
        `sort` is "relevance" or "recent" (default: relevance when a free-text
        `query` is given, else recent). `since`/`until` bound results by
        disclosable-activity date as YYYY-MM-DD. Use `size`/`from_` to page.
        Returns {total_count, results[...]}."""
        return _safe(lambda: tools.search_disclosed_reports_logic(
            gql, cache, query, severity, cwe, cve, program, size, from_, refresh,
            sort, since, until))

    @mcp.tool()
    def list_cwe_types(refresh: bool = False):
        """List valid CWE/weakness names usable as the `cwe` filter in
        search_disclosed_reports."""
        return _safe(lambda: tools.list_cwe_types_logic(gql, cache, refresh))

    @mcp.tool()
    def search_directory(term: str = "", refresh: bool = False):
        """Search HackerOne's public program directory by name/handle term.
        Returns up to 10 matches (name, handle)."""
        return _safe(lambda: tools.search_directory_logic(gql, cache, term, refresh))

    @mcp.tool()
    def search_scopes(query: str, asset_type: Optional[str] = None,
                      refresh: bool = False, limit: Optional[int] = None):
        """Search assets across your programs by keyword and optional asset_type.

        Scans every program you can access, which on a cold cache means one API
        call per program and can be slow/rate-limited. Pass `limit` (e.g. 50) to
        scan only the first N programs for a quick result."""
        return _safe(lambda: tools.search_scopes_logic(
            client, cache, query, asset_type, refresh, limit))

    @mcp.tool()
    def rank_programs(refresh: bool = False, limit: Optional[int] = None):
        """Rank your programs by attractiveness (bounties, scope breadth, severity).

        Scans every program you can access, which on a cold cache means one API
        call per program and can be slow/rate-limited. Pass `limit` (e.g. 50) to
        rank only the first N programs for a quick result."""
        return _safe(lambda: tools.rank_programs_logic(client, cache, refresh, limit))

    @mcp.tool()
    def get_balance():
        """Read your current HackerOne balance."""
        return _safe(client.get_balance)

    @mcp.tool()
    def list_earnings():
        """List your HackerOne earnings."""
        return _safe(client.list_earnings)

    @mcp.tool()
    def get_report(report_id: str):
        """Read a specific report by its id."""
        return _safe(lambda: client.get_report(report_id))

    @mcp.tool()
    def draft_report(title: str, asset: str, weakness: str,
                     summary: str, steps: str, impact: str):
        """Format a HackerOne-style report in markdown for you to submit yourself."""
        return analysis.format_report(title, asset, weakness, summary, steps, impact)

    @mcp.tool()
    def raw_get(path: str, params: Optional[dict] = None):
        """Authenticated read-only GET against any HackerOne v1 path, for reads
        not covered by a dedicated tool. Pass a RELATIVE path (no host).

        Known read endpoints:
          hackers/programs
          hackers/programs/{handle}
          hackers/programs/{handle}/structured_scopes
          hackers/programs/{handle}/weaknesses
          hackers/me/reports
          hackers/reports/{id}
          hackers/payments/balance
          hackers/payments/earnings
        """
        return _safe(lambda: tools.raw_get_logic(client, path, params))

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
