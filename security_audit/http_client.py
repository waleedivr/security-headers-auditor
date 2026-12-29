"""A small HTTP client that records what the server actually sent.

No requests, no httpx: the auditor has to run on a locked-down box with
nothing installed, so it speaks HTTP through ``http.client`` and keeps the
redirect chain, raw headers, cookies and TLS context itself.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional

USER_AGENT = "security-headers-auditor/1.0 (+https://github.com/waleedivr/security-headers-auditor)"
MAX_BODY_BYTES = 65536


class FetchError(RuntimeError):
    """The target could not be reached or answered with something unusable."""


@dataclass
class Hop:
    """One request in the redirect chain."""

    url: str
    status: int
    location: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {"url": self.url, "status": self.status, "location": self.location}


@dataclass
class Response:
    """The final response plus everything needed to judge it."""

    requested_url: str
    final_url: str
    status: int
    reason: str
    headers: Dict[str, str]
    set_cookies: List[str] = field(default_factory=list)
    body: str = ""
    elapsed_ms: float = 0.0
    hops: List[Hop] = field(default_factory=list)
    insecure_fallback: bool = False

    def header(self, name: str) -> Optional[str]:
        return self.headers.get(name.lower())

    @property
    def scheme(self) -> str:
        return urllib.parse.urlsplit(self.final_url).scheme

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.final_url).hostname or ""

    @property
    def port(self) -> int:
        parts = urllib.parse.urlsplit(self.final_url)
        if parts.port:
            return parts.port
        return 443 if parts.scheme == "https" else 80

    def to_dict(self) -> Dict[str, object]:
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status": self.status,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "redirects": [hop.to_dict() for hop in self.hops],
            "headers": self.headers,
            "set_cookies": self.set_cookies,
        }


def normalize_url(url: str) -> str:
    """Accept ``example.com`` and return ``https://example.com/``."""
    url = url.strip()
    if not url:
        raise FetchError("empty URL")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise FetchError(f"unsupported scheme '{parts.scheme}': only http and https are audited")
    if not parts.hostname:
        raise FetchError(f"'{url}' has no host name")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _context(verify_tls: bool) -> ssl.SSLContext:
    if verify_tls:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _request_once(url: str, timeout: float, verify_tls: bool, method: str = "GET") -> Response:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    started = time.perf_counter()
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=_context(verify_tls))
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        connection.request(
            method,
            path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                "Accept-Language": "en",
                "Connection": "close",
            },
        )
        raw = connection.getresponse()
        headers: Dict[str, str] = {}
        cookies: List[str] = []
        for key, value in raw.getheaders():
            lowered = key.lower()
            if lowered == "set-cookie":
                cookies.append(value)
            elif lowered in headers:
                headers[lowered] = headers[lowered] + ", " + value
            else:
                headers[lowered] = value
        body = ""
        try:
            body = raw.read(MAX_BODY_BYTES).decode("utf-8", "replace")
        except (socket.timeout, OSError):
            body = ""
        elapsed = (time.perf_counter() - started) * 1000
        return Response(
            requested_url=url,
            final_url=url,
            status=raw.status,
            reason=raw.reason or "",
            headers=headers,
            set_cookies=cookies,
            body=body,
            elapsed_ms=elapsed,
        )
    except ssl.SSLCertVerificationError as exc:
        raise FetchError(f"certificate verification failed: {exc.verify_message or exc}") from exc
    except ssl.SSLError as exc:
        raise FetchError(f"TLS error: {exc.reason or exc}") from exc
    except socket.timeout as exc:
        raise FetchError(f"timed out after {timeout:g}s") from exc
    except (socket.gaierror, ConnectionError) as exc:
        raise FetchError(f"connection failed: {exc}") from exc
    except http.client.HTTPException as exc:
        raise FetchError(f"invalid HTTP response: {exc}") from exc
    finally:
        connection.close()


def fetch(
    url: str,
    timeout: float = 10.0,
    max_redirects: int = 8,
    verify_tls: bool = True,
) -> Response:
    """GET ``url``, following redirects by hand and recording every hop."""
    current = normalize_url(url)
    hops: List[Hop] = []
    response: Optional[Response] = None

    for _ in range(max_redirects + 1):
        response = _request_once(current, timeout, verify_tls)
        location = response.header("location")
        if response.status in {301, 302, 303, 307, 308} and location:
            target = urllib.parse.urljoin(current, location)
            hops.append(Hop(current, response.status, target))
            current = target
            continue
        response.hops = hops
        response.final_url = current
        return response

    raise FetchError(f"more than {max_redirects} redirects starting at {url}")
