# src/hackerone_mcp/client.py
"""Read-only client for the official HackerOne Hacker API (v1).

Security properties this module is responsible for:
  * GET only. There is no method that can write to the account.
  * Credentials are only ever sent to the configured API origin
    (https://api.hackerone.com). Pagination links pointing anywhere else are
    refused, and redirects are not followed.
  * Program handles and report ids are validated before they are placed in a
    URL path, so a caller cannot steer a request to a different endpoint.
"""
import re
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

BASE_URL = "https://api.hackerone.com/v1"

_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
_REPORT_ID_RE = re.compile(r"^[0-9]{1,12}$")


class HackerOneError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.status = status


def validate_handle(handle: Any) -> str:
    """Return the handle if it is a plausible HackerOne program handle."""
    text = str(handle or "").strip()
    if not _HANDLE_RE.match(text):
        raise HackerOneError(
            "Invalid program handle. Handles contain only letters, digits, "
            "'-' and '_' (e.g. 'acme' or 'acme-corp').")
    return text


def validate_report_id(report_id: Any) -> str:
    text = str(report_id or "").strip()
    if not _REPORT_ID_RE.match(text):
        raise HackerOneError("Invalid report id. Report ids are numeric.")
    return text


def _origin(url: str) -> tuple:
    parts = urlsplit(url)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port)


class HackerOneClient:
    def __init__(self, username: str, api_token: str,
                 base_url: str = BASE_URL, http_client: Optional[httpx.Client] = None,
                 max_retries: int = 3, max_retry_wait: float = 30.0,
                 sleep=time.sleep):
        self.base_url = base_url.rstrip("/")
        self._allowed_origin = _origin(self.base_url)
        self.max_retries = max_retries
        self.max_retry_wait = max_retry_wait
        self._sleep = sleep
        self._client = http_client or httpx.Client(
            auth=(username, api_token),
            timeout=30.0,
            headers={"Accept": "application/json"},
            follow_redirects=False,
        )

    @staticmethod
    def _parse_retry_after(value: Optional[str], default: float) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{str(path).lstrip('/')}"

    def _check_origin(self, url: str) -> None:
        """Refuse to send credentials anywhere but the configured API origin."""
        if _origin(url) != self._allowed_origin:
            raise HackerOneError(
                "Refusing to send credentials to an unexpected host. "
                "Only the HackerOne API origin is allowed.")

    def _request(self, url: str, params: Optional[dict] = None) -> dict:
        self._check_origin(url)
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._client.get(url, params=params)
            except httpx.RequestError as exc:
                raise HackerOneError(
                    f"Network error contacting HackerOne: {exc}") from exc
            if resp.status_code == 401:
                raise HackerOneError(
                    "Authentication failed. Check H1_USERNAME / H1_API_TOKEN.",
                    status=401)
            if resp.status_code == 404:
                raise HackerOneError(
                    "Not found or no access to this resource.", status=404)
            if resp.status_code == 429:
                retry_raw = resp.headers.get("Retry-After")
                if attempt < self.max_retries:
                    wait = min(self._parse_retry_after(retry_raw, 5.0),
                               self.max_retry_wait)
                    self._sleep(wait)
                    continue
                raise HackerOneError(
                    f"Rate limited by HackerOne. Retry after {retry_raw or '?'}s.",
                    status=429)
            if 300 <= resp.status_code < 400:
                raise HackerOneError(
                    f"Unexpected redirect ({resp.status_code}) from HackerOne; "
                    "not following it.", status=resp.status_code)
            if resp.status_code >= 400:
                raise HackerOneError(
                    f"HackerOne API error {resp.status_code}: {resp.text[:200]}",
                    status=resp.status_code)
            return resp.json()

    @staticmethod
    def _flatten(item: Any) -> Any:
        if not isinstance(item, dict):
            return item
        attrs = item.get("attributes") or {}
        return {"id": item.get("id"), "type": item.get("type"), **attrs}

    def get(self, path: str, params: Optional[dict] = None) -> dict:
        return self._request(self._url(path), params)

    def get_resource(self, path: str, params: Optional[dict] = None) -> Any:
        body = self.get(path, params)
        # Some endpoints wrap the resource in {"data": {...}}; others return it
        # bare as {"id", "type", "attributes"} (e.g. a single program).
        data = body.get("data") if "data" in body else body
        return self._flatten(data) if isinstance(data, dict) else data

    def get_collection(self, path: str, params: Optional[dict] = None) -> list:
        items: list = []
        next_url: Optional[str] = self._url(path)
        next_params = params
        while next_url:
            # _request re-checks the origin, so a `next` link that points off
            # the API host is refused instead of receiving our credentials.
            body = self._request(next_url, next_params)
            for item in (body.get("data") or []):
                items.append(self._flatten(item))
            next_url = (body.get("links") or {}).get("next")
            next_params = None
        return items

    # ---- programs -------------------------------------------------------
    def list_programs(self) -> list:
        return self.get_collection("hackers/programs")

    def get_program(self, handle: str) -> Any:
        return self.get_resource(f"hackers/programs/{validate_handle(handle)}")

    def get_structured_scopes(self, handle: str) -> list:
        return self.get_collection(
            f"hackers/programs/{validate_handle(handle)}/structured_scopes")

    def get_scope_exclusions(self, handle: str) -> list:
        return self.get_collection(
            f"hackers/programs/{validate_handle(handle)}/scope_exclusions")

    def get_weaknesses(self, handle: str) -> list:
        return self.get_collection(
            f"hackers/programs/{validate_handle(handle)}/weaknesses")

    # ---- reports --------------------------------------------------------
    def get_report(self, report_id) -> Any:
        return self.get_resource(f"hackers/reports/{validate_report_id(report_id)}")

    def list_my_reports(self) -> list:
        return self.get_collection("hackers/me/reports")

    # ---- hacktivity (public disclosed reports, official endpoint) --------
    def search_hacktivity(self, query_string: str, size: int = 25,
                          page: int = 1) -> list:
        """One page of public hacktivity matching a Lucene query string."""
        body = self.get("hackers/hacktivity", {
            "queryString": query_string,
            "page[size]": max(1, min(int(size), 100)),
            "page[number]": max(1, int(page)),
        })
        return [self._flatten(item) for item in (body.get("data") or [])]

    def close(self) -> None:
        self._client.close()
