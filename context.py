from __future__ import annotations

import threading
import time
from concurrent.futures import Future
from urllib.parse import urlsplit, urlunsplit

from .net import httpclient, tcp_open, tlsinfo, whois


class Ctx:
    def __init__(self, target, settings, state):
        self.target = target
        self.settings = settings
        self.state = state
        self.now = time.time()
        self._cache = {}
        self._lock = threading.Lock()

    @property
    def url(self):
        return self.target.url

    @property
    def host(self):
        return self.target.host

    @property
    def port(self):
        return self.target.port

    @property
    def scheme(self):
        return self.target.scheme

    @property
    def domain(self):
        return self.target.domain

    def opt(self, key, default=None):
        return self.target.opt(key, default)

    def path_url(self, path, *, scheme=None, host=None):
        parts = urlsplit(self.url)
        netloc = host or parts.netloc
        return urlunsplit((scheme or parts.scheme, netloc, path, "", ""))

    def sibling_host(self):
        if self.host.startswith("www."):
            return self.host[4:]
        return "www." + self.host

    def get(self, url=None, *, method="GET", redirects=None, max_bytes=None):
        url = url or self.url
        redirects = self.settings.max_redirects if redirects is None else redirects
        max_bytes = self.settings.max_bytes if max_bytes is None else max_bytes
        key = ("http", url, method, redirects, max_bytes)
        return self._once(key, lambda: self._fetch(url, method, redirects, max_bytes))

    def dns(self, rtype, name=None, server=None):
        name = name or self.host
        return self._once(("dns", name, rtype, server), lambda: self.settings.resolver.query(name, rtype, server))

    def tls(self):
        return self._once(("tls",), lambda: tlsinfo.inspect(self.host, self.port, self.settings.timeout))

    def whois(self):
        return self._once(("whois",), lambda: whois.lookup(self.domain, self.settings.timeout))

    def port_open(self, port, host=None, timeout=None):
        host = host or self.host
        limit = timeout or self.settings.timeout
        return self._once(("tcp", host, port), lambda: tcp_open(host, port, limit))

    def recall(self, key, default=None):
        return self.state.get(key, default)

    def remember(self, key, value):
        self.state.set(key, value)

    def push(self, key, value, limit=20):
        return self.state.push(key, value, limit)

    def _fetch(self, url, method, redirects, max_bytes):
        for attempt in range(self.settings.retries + 1):
            try:
                return httpclient.fetch(
                    url,
                    method=method,
                    timeout=self.settings.timeout,
                    headers=self.settings.headers,
                    max_redirects=redirects,
                    max_bytes=max_bytes,
                    verify=False,
                )
            except httpclient.HttpError:
                if attempt == self.settings.retries:
                    raise
                time.sleep(0.5)

    def _once(self, key, produce):
        with self._lock:
            slot = self._cache.get(key)
            first = slot is None
            if first:
                slot = self._cache[key] = Future()
        if not first:
            return slot.result()
        try:
            value = produce()
        except BaseException as exc:
            slot.set_exception(exc)
            raise
        slot.set_result(value)
        return value
