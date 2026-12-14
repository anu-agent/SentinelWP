"""Per-scan shared context.

Most passive scanners start by fetching the target's homepage (headers,
cookies, WAF fingerprint, theme, WordPress core). Without sharing, one scan
downloads the same page six or seven times. ScanContext keeps the homepage
response(s) for the duration of one scan so that the first scanner fetches it
and the others reuse it.

Only plain GETs of the target root are shared (no custom headers, params or
redirect options), so a scanner that needs a different request still makes it.
Failed fetches (None) are not cached: the next scanner retries, as before.

The cache is thread-safe: with parallel scanners, concurrent requests for the
same URL wait for the first fetch instead of all hitting the site.
"""
from __future__ import annotations

import threading
from typing import Callable, Dict, Optional
from urllib.parse import urlsplit, urlunsplit


def _normalize(url: str) -> str:
    parts = urlsplit((url or "").strip())
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


class ScanContext:
    """Response cache shared by the scanners of a single scan."""

    def __init__(self, target_url: str):
        self.target_url = (target_url or "").rstrip("/")
        self._shareable = {_normalize(self.target_url)} if self.target_url else set()
        self._responses: Dict[str, object] = {}
        self._locks: Dict[str, threading.Lock] = {}
        self._guard = threading.Lock()
        self.hits = 0
        self.fetches = 0

    def add_shareable(self, url: str) -> None:
        """Allow another root URL to be shared (e.g. the detected WordPress root)."""
        if url:
            with self._guard:
                self._shareable.add(_normalize(url))

    def is_shareable(self, url: str, kwargs: dict) -> bool:
        # Only the default request shape is shared: any extra option (headers,
        # params, allow_redirects=False, timeout, ...) means a different request.
        return not kwargs and _normalize(url) in self._shareable

    def get(self, url: str, fetch: Callable[[], Optional[object]]) -> Optional[object]:
        key = _normalize(url)
        with self._guard:
            if key in self._responses:
                self.hits += 1
                return self._responses[key]
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            with self._guard:
                if key in self._responses:
                    self.hits += 1
                    return self._responses[key]
            resp = fetch()
            with self._guard:
                self.fetches += 1
                if resp is not None:
                    self._responses[key] = resp
            return resp
