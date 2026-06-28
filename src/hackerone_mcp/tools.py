from typing import Optional

from . import analysis
from . import hacktivity
from .client import HackerOneError


def list_programs_logic(client, cache, refresh: bool = False,
                        compact: bool = False) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    return analysis.compact_programs(programs) if compact else programs


def count_programs_logic(client, cache, refresh: bool = False) -> dict:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    return analysis.summarize_programs(programs)


def filter_programs_logic(client, cache, offers_bounties=None,
                          submission_state=None, bookmarked=None,
                          refresh: bool = False) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    return analysis.filter_programs(
        programs, offers_bounties=offers_bounties,
        submission_state=submission_state, bookmarked=bookmarked)


def list_my_reports_logic(client) -> list:
    return analysis.compact_reports(client.list_my_reports())


def search_disclosed_reports_logic(gql, cache, query=None, severity=None, cwe=None,
                                   cve=None, program=None, size: int = 25,
                                   from_: int = 0, refresh: bool = False,
                                   sort=None, since=None, until=None) -> dict:
    query_string = hacktivity.build_query_string(
        query=query, severity=severity, cwe=cwe, cve=cve, program=program,
        since=since, until=until)
    sort_obj = hacktivity.choose_sort(sort, has_query=bool(query))
    size = max(1, min(int(size), 100))
    key = (f"hacktivity:{query_string}:{from_}:{size}:"
           f"{sort_obj['field']}:{sort_obj['direction']}")
    result = cache.get_or_compute(
        key,
        lambda: gql.search_hacktivity(query_string, size=size, from_=from_,
                                      sort=sort_obj),
        refresh=refresh)
    return {"total_count": result.get("total_count"),
            "results": hacktivity.compact_hacktivity(result.get("nodes") or [])}


def list_cwe_types_logic(gql, cache, refresh: bool = False) -> list:
    nodes = cache.get_or_compute("cwe_types", gql.list_cwe_types, refresh=refresh)
    return [{"name": n.get("name"), "external_id": n.get("external_id")} for n in nodes]


def search_directory_logic(gql, cache, term: str = "", refresh: bool = False) -> list:
    return cache.get_or_compute(
        f"directory:{term}", lambda: gql.search_directory(term), refresh=refresh)


def get_program_logic(client, handle: str) -> dict:
    return client.get_program(handle)


def program_scopes_logic(client, cache, handle: str, refresh: bool = False) -> dict:
    scopes = cache.get_or_compute(
        f"scopes:{handle}",
        lambda: client.get_structured_scopes(handle),
        refresh=refresh,
    )
    return analysis.summarize_scope(scopes)


def _all_program_scopes(client, cache, refresh: bool = False,
                        limit: Optional[int] = None) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    if limit is not None:
        programs = programs[:limit]
    entries = []
    for program in programs:
        handle = program.get("handle")
        if not handle:
            continue
        try:
            scopes = cache.get_or_compute(
                f"scopes:{handle}",
                lambda h=handle: client.get_structured_scopes(h),
                refresh=refresh,
            )
        except HackerOneError:
            # One program being unavailable (no access, 404, rate limit after
            # retries) must not abort scanning the rest.
            continue
        entries.append({"handle": handle, "scopes": scopes, "program": program})
    return entries


def search_scopes_logic(client, cache, query: str,
                        asset_type: Optional[str] = None,
                        refresh: bool = False,
                        limit: Optional[int] = None) -> list:
    entries = [{"handle": e["handle"], "scopes": e["scopes"]}
               for e in _all_program_scopes(client, cache, refresh, limit)]
    return analysis.search_scopes(entries, query, asset_type)


def rank_programs_logic(client, cache, refresh: bool = False,
                        limit: Optional[int] = None) -> list:
    enriched = []
    for entry in _all_program_scopes(client, cache, refresh, limit):
        program = entry["program"]
        scope_count = sum(1 for s in entry["scopes"]
                          if s.get("eligible_for_submission"))
        enriched.append({**program, "scope_count": scope_count})
    return analysis.rank_programs(enriched)


def raw_get_logic(client, path: str, params: Optional[dict] = None) -> dict:
    if str(path).startswith("http"):
        raise ValueError(
            "Provide a relative API path like 'hackers/programs', not a full URL.")
    return client.get(path, params)
