from typing import Optional

from . import analysis


def list_programs_logic(client, cache, refresh: bool = False) -> list:
    return cache.get_or_compute("programs", client.list_programs, refresh=refresh)


def get_program_logic(client, handle: str) -> dict:
    return client.get_program(handle)


def program_scopes_logic(client, cache, handle: str, refresh: bool = False) -> dict:
    scopes = cache.get_or_compute(
        f"scopes:{handle}",
        lambda: client.get_structured_scopes(handle),
        refresh=refresh,
    )
    return analysis.summarize_scope(scopes)


def _all_program_scopes(client, cache, refresh: bool = False) -> list:
    programs = cache.get_or_compute("programs", client.list_programs, refresh=refresh)
    entries = []
    for program in programs:
        handle = program.get("handle")
        if not handle:
            continue
        scopes = cache.get_or_compute(
            f"scopes:{handle}",
            lambda h=handle: client.get_structured_scopes(h),
            refresh=refresh,
        )
        entries.append({"handle": handle, "scopes": scopes, "program": program})
    return entries


def search_scopes_logic(client, cache, query: str,
                        asset_type: Optional[str] = None,
                        refresh: bool = False) -> list:
    entries = [{"handle": e["handle"], "scopes": e["scopes"]}
               for e in _all_program_scopes(client, cache, refresh)]
    return analysis.search_scopes(entries, query, asset_type)


def rank_programs_logic(client, cache, refresh: bool = False) -> list:
    enriched = []
    for entry in _all_program_scopes(client, cache, refresh):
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
