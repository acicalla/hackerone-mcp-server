# src/hackerone_mcp/graphql_client.py
import json
from typing import Optional

import httpx

from .client import HackerOneError

GRAPHQL_URL = "https://hackerone.com/graphql"
_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# Captured live 2026-06-28 (unauthenticated). Re-capture if the schema changes.
HACKTIVITY_SEARCH_QUERY = """query HacktivitySearchQuery($queryString: String!, $from: Int, $size: Int, $sort: SortInput!) {
  search(
    index: CompleteHacktivityReportIndex
    query_string: $queryString
    from: $from
    size: $size
    sort: $sort
  ) {
    total_count
    nodes {
      ... on HacktivityDocument {
        cve_ids
        cwe
        severity_rating
        report {
          title
          substate
          url
          disclosed_at
          report_generated_content { hacktivity_summary }
        }
        votes
        team { handle name }
        total_awarded_amount
        reporter { username name }
      }
    }
  }
}"""

CWE_LIST_QUERY = """query GetCweQuery {
  weaknesses { nodes { name external_id } }
}"""

TEAMS_QUERY = """query GetTeamsQuery($team_search: String, $after: String) {
  teams(first: 10, after: $after, where: {_or: [{handle: {_ilike: $team_search}}, {name: {_ilike: $team_search}}]}) {
    edges { node { name handle } }
  }
}"""


class HackerOneGraphQLClient:
    def __init__(self, url: str = GRAPHQL_URL, http_client: Optional[httpx.Client] = None):
        self._url = url
        # Deliberately UNAUTHENTICATED: no auth=, Authorization, or cookie is ever
        # set — these are public reads, so no credential touches this endpoint and
        # the user's account is never at risk. Do not add credentials here.
        self._client = http_client or httpx.Client(
            timeout=40.0,
            headers={"Accept": "application/json", "Content-Type": "application/json",
                     "User-Agent": _USER_AGENT},
        )

    def _post(self, operation: str, query: str, variables: dict) -> dict:
        try:
            resp = self._client.post(
                self._url,
                json={"operationName": operation, "query": query, "variables": variables})
        except httpx.RequestError as exc:
            raise HackerOneError(
                f"Network error contacting HackerOne GraphQL: {exc}") from exc
        if resp.status_code == 403:
            raise HackerOneError(
                "HackerOne GraphQL blocked the request (403). This public endpoint "
                "is unofficial and may be rate-limited.", status=403)
        if resp.status_code == 429:
            raise HackerOneError("Rate limited by HackerOne GraphQL (429).", status=429)
        if resp.status_code >= 400:
            raise HackerOneError(
                f"HackerOne GraphQL error {resp.status_code}: {resp.text[:200]}",
                status=resp.status_code)
        body = resp.json()
        if body.get("errors") and not body.get("data"):
            raise HackerOneError(
                f"GraphQL errors: {json.dumps(body['errors'])[:200]}")
        return body.get("data") or {}

    def search_hacktivity(self, query_string: str, size: int = 25,
                          from_: int = 0, sort: Optional[dict] = None) -> dict:
        sort = sort or {"field": "latest_disclosable_activity_at", "direction": "DESC"}
        data = self._post("HacktivitySearchQuery", HACKTIVITY_SEARCH_QUERY,
                          {"queryString": query_string, "size": size,
                           "from": from_, "sort": sort})
        search = data.get("search") or {}
        return {"total_count": search.get("total_count"),
                "nodes": search.get("nodes") or []}

    def list_cwe_types(self) -> list:
        data = self._post("GetCweQuery", CWE_LIST_QUERY, {})
        return ((data.get("weaknesses") or {}).get("nodes")) or []

    def search_directory(self, term: str = "") -> list:
        like = f"%{term}%" if term else "%%"
        data = self._post("GetTeamsQuery", TEAMS_QUERY, {"team_search": like})
        edges = ((data.get("teams") or {}).get("edges")) or []
        return [e.get("node") or {} for e in edges]

    def close(self) -> None:
        self._client.close()
