from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import NetworkError

IANA = "whois.iana.org"

_EXPIRY_KEYS = (
    "registry expiry date",
    "registrar registration expiration date",
    "expiration date",
    "expiration time",
    "expiry date",
    "expires",
    "paid-till",
    "renewal date",
    "free-date",
)
_STATUS_KEYS = ("domain status", "status", "state")
_NS_KEYS = ("name server", "nserver", "nameserver")
_REGISTRAR_KEYS = ("registrar whois server", "whois server")

_DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%Y.%m.%d",
    "%d-%b-%Y",
    "%d.%m.%Y",
    "%d %b %Y",
    "%Y/%m/%d",
    "%a %b %d %H:%M:%S %Y",
)


class WhoisError(NetworkError):
    pass


@dataclass(slots=True)
class WhoisRecord:
    domain: str
    server: str
    expires: datetime | None = None
    statuses: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    elapsed: float = 0.0


def lookup(domain, timeout=8.0):
    started = time.perf_counter()
    tld = domain.rsplit(".", 1)[-1]
    registry = _first(_fields(_ask(IANA, tld, timeout)), ("refer", "whois"))
    if not registry:
        raise WhoisError(f"IANA не знает whois-сервер для зоны .{tld}")

    text = _ask(registry, domain, timeout)
    fields = _fields(text)
    server = registry

    registrar = _first(fields, _REGISTRAR_KEYS)
    if registrar and registrar != registry and not _first(fields, _EXPIRY_KEYS):
        extra = _ask(registrar, domain, timeout)
        text, fields, server = extra, _fields(extra), registrar

    record = WhoisRecord(domain=domain, server=server, elapsed=time.perf_counter() - started)
    record.expires = _parse_date(_first(fields, _EXPIRY_KEYS))
    for key in _STATUS_KEYS:
        record.statuses += [v.split()[0] for v in fields.get(key, ()) if v]
    for key in _NS_KEYS:
        record.nameservers += [v.split()[0].lower().rstrip(".") for v in fields.get(key, ()) if v]
    return record


def _ask(server, query, timeout):
    try:
        with socket.create_connection((server, 43), timeout) as sock:
            sock.sendall(query.encode("ascii" if query.isascii() else "idna") + b"\r\n")
            chunks = []
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    return b"".join(chunks).decode("utf-8", "replace")
                chunks.append(chunk)
    except OSError as exc:
        raise WhoisError(f"{server}: {exc}") from exc


def _fields(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "%#>*" or ":" not in line:
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value:
            out.setdefault(key.strip().lower(), []).append(value)
    return out


def _first(fields, keys):
    for key in keys:
        if fields.get(key):
            return fields[key][0]
    return None


def _parse_date(value):
    if not value:
        return None
    text = value.strip().rstrip(".")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
        for fmt in _DATE_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
