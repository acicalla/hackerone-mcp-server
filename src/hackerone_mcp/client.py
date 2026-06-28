# src/hackerone_mcp/client.py
import time
from typing import Any, Optional

import httpx

BASE_URL = "https://api.hackerone.com/v1"


class HackerOneError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.status = status


class HackerOneClient:
    def __init__(self, username: str, api_token: str,
                 base_url: str = BASE_URL, http_client: Optional[httpx.Client] = None,
                 max_retries: int = 3, max_retry_wait: float = 30.0,
                 sleep=time.sleep):
        self.base_url = base_url.rstrip("/")
        self.max_retries = max_retries
        self.max_retry_wait = max_retry_wait
        self._sleep = sleep
        self._client = http_client or httpx.Client(
            auth=(username, api_token),
            timeout=30.0,
            headers={"Accept": "application/json"},
        )

    @staticmethod
    def _parse_retry_after(value: Optional[str], default: float) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def _url(self, path: str) -> str:
        if path.startswith("http"):
            return path
        return f"{self.base_url}/{path.lstrip('/')}"

    def _request(self, url: str, params: Optional[dict] = None) -> dict:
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
        # Some endpoints wrap the resource in {"data": {...}} (e.g. balance);
        # others return it bare as {"id", "type", "attributes"} (e.g. a single
        # program). Handle both.
        data = body.get("data") if "data" in body else body
        return self._flatten(data) if isinstance(data, dict) else data

    def get_collection(self, path: str, params: Optional[dict] = None) -> list:
        items: list = []
        next_url: Optional[str] = self._url(path)
        next_params = params
        while next_url:
            body = self._request(next_url, next_params)
            for item in (body.get("data") or []):
                items.append(self._flatten(item))
            next_url = (body.get("links") or {}).get("next")
            next_params = None
        return items

    def list_programs(self) -> list:
        return self.get_collection("hackers/programs")

    def get_program(self, handle: str) -> Any:
        return self.get_resource(f"hackers/programs/{handle}")

    def get_structured_scopes(self, handle: str) -> list:
        return self.get_collection(f"hackers/programs/{handle}/structured_scopes")

    def get_weaknesses(self, handle: str) -> list:
        return self.get_collection(f"hackers/programs/{handle}/weaknesses")

    def get_balance(self) -> Any:
        return self.get_resource("hackers/payments/balance")

    def list_earnings(self) -> list:
        return self.get_collection("hackers/payments/earnings")

    def get_report(self, report_id) -> Any:
        return self.get_resource(f"hackers/reports/{report_id}")

    def list_my_reports(self) -> list:
        return self.get_collection("hackers/me/reports")

    def close(self) -> None:
        self._client.close()
