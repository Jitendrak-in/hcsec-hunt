"""Read-only HTTP client shared by the REST collectors.

Every request is checked against an allow-list of (method, URL pattern) pairs before it is sent, so a
collector cannot issue a write even through a coding error. POST is allowed only for read APIs that
use it (Cloud Logging entries:list). Retries honour Retry-After and back off exponentially on 429 and
5xx; GitHub's secondary rate limit (403 with Retry-After or X-RateLimit-Remaining: 0) is treated the same.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from ..evidence import EvidenceStore


class ReadOnlyViolation(RuntimeError):
    pass


@dataclass(frozen=True)
class Allow:
    method: str
    pattern: str

    def permits(self, method: str, url: str) -> bool:
        parts = urlsplit(url)
        bare = f"{parts.scheme}://{parts.netloc}{parts.path}"
        return method.upper() == self.method and re.fullmatch(self.pattern, bare) is not None


class ReadOnlyClient:
    def __init__(self, name: str, allow: list[Allow], store: EvidenceStore | None = None,
                 token: Callable[[], str] | None = None, session: requests.Session | None = None,
                 min_interval: float = 0.0, max_retries: int = 5, timeout: float = 60.0,
                 sleep: Callable[[float], None] = time.sleep, extra_headers: dict[str, str] | None = None):
        self.name = name
        self.allow = allow
        self.store = store
        self.token = token
        self.session = session or requests.Session()
        self.min_interval = min_interval
        self.max_retries = max_retries
        self.timeout = timeout
        self.sleep = sleep
        self.extra_headers = extra_headers or {}
        self._last = 0.0
        self.calls = 0

    def check(self, method: str, url: str) -> None:
        if not any(a.permits(method, url) for a in self.allow):
            raise ReadOnlyViolation(f"{self.name}: {method} {urlsplit(url).path} is not on the read-only allow-list")

    def request(self, method: str, url: str, params: dict | None = None, json_body: Any = None) -> requests.Response:
        self.check(method, url)
        headers = dict(self.extra_headers)
        if self.token:
            headers["Authorization"] = f"Bearer {self.token()}"
        response = None
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                self.sleep(wait)
            started = time.monotonic()
            self._last = started
            response = self.session.request(method, url, params=params, json=json_body, headers=headers,
                                            timeout=self.timeout)
            self.calls += 1
            self._log(method, url, params, response, attempt, time.monotonic() - started)
            if not self._should_retry(response) or attempt == self.max_retries:
                break
            self.sleep(self._retry_after(response, attempt))
        return response

    def get(self, url: str, params: dict | None = None) -> requests.Response:
        return self.request("GET", url, params=params)

    @staticmethod
    def _should_retry(resp: requests.Response) -> bool:
        if resp.status_code in (429, 500, 502, 503, 504):
            return True
        if resp.status_code == 403:
            return "retry-after" in {k.lower() for k in resp.headers} or resp.headers.get("X-RateLimit-Remaining") == "0"
        return False

    @staticmethod
    def _retry_after(resp: requests.Response, attempt: int) -> float:
        value = resp.headers.get("Retry-After")
        if value:
            try:
                return min(float(value), 300.0)
            except ValueError:
                pass
        reset = resp.headers.get("X-RateLimit-Reset")
        if reset and resp.headers.get("X-RateLimit-Remaining") == "0":
            try:
                return max(1.0, min(float(reset) - time.time(), 900.0))
            except ValueError:
                pass
        return min(2.0 ** attempt, 60.0)

    def _log(self, method: str, url: str, params: dict | None, resp: requests.Response, attempt: int,
             seconds: float) -> None:
        if self.store is None:
            return
        safe_params = {k: v for k, v in (params or {}).items() if "token" not in k.lower() and "key" not in k.lower()}
        entry = {"type": "api_call", "action": f"{method} {urlsplit(url).path}", "target": urlsplit(url).netloc,
                 "params": safe_params, "status": resp.status_code, "attempt": attempt, "seconds": round(seconds, 3)}
        if resp.status_code >= 400:
            entry["type"] = "error"
            entry["error"] = resp.text[:300]
        self.store.log(entry)


def env_token(*names: str) -> Callable[[], str]:
    import os

    def _token() -> str:
        for name in names:
            if os.environ.get(name):
                return os.environ[name]
        raise RuntimeError(f"set one of {', '.join(names)}")
    return _token
