from __future__ import annotations

import enum
import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import suffixes


class Status(enum.IntEnum):
    OK = 0
    SKIP = 1
    WARN = 2
    FAIL = 3
    ERROR = 4


@dataclass(slots=True)
class Outcome:
    status: Status
    summary: str
    detail: dict = field(default_factory=dict)


def ok(summary, **detail):
    return Outcome(Status.OK, summary, detail)


def warn(summary, **detail):
    return Outcome(Status.WARN, summary, detail)


def fail(summary, **detail):
    return Outcome(Status.FAIL, summary, detail)


def skip(summary, **detail):
    return Outcome(Status.SKIP, summary, detail)


def error(summary, **detail):
    return Outcome(Status.ERROR, summary, detail)


@dataclass(slots=True)
class CheckResult:
    name: str
    outcome: Outcome
    elapsed: float

    @property
    def status(self):
        return self.outcome.status


@dataclass(slots=True)
class Target:
    url: str
    name: str
    profile: str
    opts: dict
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    only: tuple[str, ...] = ()

    @property
    def parts(self):
        return urlsplit(self.url)

    @property
    def scheme(self):
        return self.parts.scheme

    @property
    def host(self):
        return self.parts.hostname or ""

    @property
    def port(self):
        return self.parts.port or (443 if self.scheme == "https" else 80)

    @property
    def is_ip(self):
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    @property
    def domain(self):
        return suffixes.registrable(self.host)

    def opt(self, key, default=None):
        value = self.opts.get(key)
        return default if value is None else value


@dataclass(slots=True)
class TargetReport:
    target: Target
    results: list[CheckResult]
    elapsed: float

    @property
    def status(self):
        return max((r.status for r in self.results), default=Status.OK)

    def tally(self):
        counts = dict.fromkeys(Status, 0)
        for r in self.results:
            counts[r.status] += 1
        return counts
