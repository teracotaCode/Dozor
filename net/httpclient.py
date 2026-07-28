from __future__ import annotations

import http.client
import re
import socket
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import NetworkError, tlsinfo

USER_AGENT = "Dozor/0.1"
REDIRECT_CODES = (301, 302, 303, 307, 308)

_META_CHARSET = re.compile(rb"""<meta[^>]+charset=["']?\s*([\w-]+)""", re.I)


class HttpError(NetworkError):
    pass


@dataclass(slots=True)
class Hop:
    url: str
    status: int
    location: str


@dataclass(slots=True)
class Response:
    url: str
    status: int
    reason: str
    headers: http.client.HTTPMessage
    body: bytes
    ip: str
    connect: float
    ttfb: float
    elapsed: float
    truncated: bool = False
    history: list[Hop] = field(default_factory=list)
    total: float = 0.0
    _text: str | None = None

    def header(self, name, default=None):
        return self.headers.get(name, default)

    @property
    def text(self):
        if self._text is None:
            self._text = self.body.decode(_charset(self.headers, self.body), "replace")
        return self._text


def _charset(headers, body):
    found = headers.get_content_charset()
    if found:
        return found
    inline = _META_CHARSET.search(body[:4096])
    if inline:
        return inline.group(1).decode("ascii", "replace")
    return "utf-8"


def _decompress(data, encoding):
    wbits = 16 + zlib.MAX_WBITS if encoding != "deflate" else zlib.MAX_WBITS
    try:
        return zlib.decompressobj(wbits).decompress(data)
    except zlib.error:
        if encoding == "deflate":
            try:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(data)
            except zlib.error:
                pass
        return data


def fetch(url, *, method="GET", timeout=10.0, headers=None, max_redirects=5, max_bytes=512 * 1024, verify=True):
    started = time.perf_counter()
    history, seen = [], {url}
    for _ in range(max_redirects + 1):
        resp = request(url, method=method, timeout=timeout, headers=headers, max_bytes=max_bytes, verify=verify)
        location = resp.header("location")
        if not (max_redirects and location and resp.status in REDIRECT_CODES):
            resp.history = history
            resp.total = time.perf_counter() - started
            return resp
        history.append(Hop(url, resp.status, location))
        url = urljoin(url, location)
        if url in seen:
            raise HttpError(f"цикл редиректов на {url}")
        seen.add(url)
        if resp.status == 303:
            method = "GET"
    raise HttpError(f"больше {max_redirects} редиректов подряд")


def request(url, *, method="GET", timeout=10.0, headers=None, max_bytes=512 * 1024, verify=True):
    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        raise HttpError(f"в адресе нет хоста: {url}")
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    sent = {
        "Host": host if port == (443 if secure else 80) else f"{host}:{port}",
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }
    sent.update(headers or {})

    started = time.perf_counter()
    try:
        raw = socket.create_connection((host, port), timeout)
    except OSError as exc:
        raise HttpError(f"нет соединения с {host}:{port}: {exc}") from exc

    sock = None
    try:
        ip = raw.getpeername()[0]
        sock = tlsinfo.context(verify).wrap_socket(raw, server_hostname=host) if secure else raw
        connected = time.perf_counter()

        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        conn.request(method, path, headers=sent)
        resp = conn.getresponse()
        answered = time.perf_counter()
        body = b"" if method == "HEAD" else resp.read(max_bytes + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise HttpError(f"{host}:{port} — {exc}") from exc
    finally:
        (sock or raw).close()

    truncated = len(body) > max_bytes
    body = body[:max_bytes]
    encoding = (resp.headers.get("Content-Encoding") or "").lower()
    if body and encoding in ("gzip", "x-gzip", "deflate"):
        body = _decompress(body, encoding)

    return Response(
        url=url,
        status=resp.status,
        reason=resp.reason,
        headers=resp.headers,
        body=body,
        ip=ip,
        connect=connected - started,
        ttfb=answered - started,
        elapsed=time.perf_counter() - started,
        truncated=truncated,
    )
