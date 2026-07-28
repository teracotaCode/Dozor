from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass

from . import NetworkError

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
_NAMES = {v: k for k, v in TYPES.items()}
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class DnsError(NetworkError):
    pass


@dataclass(slots=True)
class Record:
    name: str
    type: str
    ttl: int
    data: object


@dataclass(slots=True)
class Answer:
    name: str
    type: str
    rcode: str
    records: list[Record]
    server: str
    elapsed: float

    @property
    def values(self):
        return [r.data for r in self.records]

    def __bool__(self):
        return bool(self.records)


def system_resolvers():
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as fh:
            found = [line.split()[1] for line in fh if line.startswith("nameserver") and len(line.split()) > 1]
    except OSError:
        found = []
    return found or list(PUBLIC_RESOLVERS)


def _encode_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii") if label.isascii() else label.encode("idna")
        if len(raw) > 63:
            raise DnsError(f"слишком длинная метка в {name}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _read_name(buf, pos):
    labels, jumps, end = [], 0, None
    while True:
        if pos >= len(buf):
            raise DnsError("обрезанный ответ")
        n = buf[pos]
        if n & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = struct.unpack_from("!H", buf, pos)[0] & 0x3FFF
            jumps += 1
            if jumps > 16:
                raise DnsError("цикл указателей в сжатии имён")
            continue
        pos += 1
        if not n:
            return ".".join(labels), end if end is not None else pos
        labels.append(buf[pos : pos + n].decode("ascii", "replace"))
        pos += n


def _read_rdata(rtype, buf, pos, length):
    if rtype == 1:
        return socket.inet_ntop(socket.AF_INET, buf[pos : pos + 4])
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, buf[pos : pos + 16])
    if rtype in (2, 5, 12):
        return _read_name(buf, pos)[0]
    if rtype == 15:
        return f"{struct.unpack_from('!H', buf, pos)[0]} {_read_name(buf, pos + 2)[0]}"
    if rtype == 16:
        chunks, end = [], pos + length
        while pos < end:
            n = buf[pos]
            chunks.append(buf[pos + 1 : pos + 1 + n].decode("utf-8", "replace"))
            pos += n + 1
        return "".join(chunks)
    if rtype == 6:
        mname, pos = _read_name(buf, pos)
        rname, pos = _read_name(buf, pos)
        serial, refresh, retry, expire, minimum = struct.unpack_from("!5I", buf, pos)
        return {
            "mname": mname,
            "rname": rname,
            "serial": serial,
            "refresh": refresh,
            "retry": retry,
            "expire": expire,
            "minimum": minimum,
        }
    if rtype == 257:
        flags, taglen = buf[pos], buf[pos + 1]
        tag = buf[pos + 2 : pos + 2 + taglen].decode("ascii", "replace")
        value = buf[pos + 2 + taglen : pos + length].decode("ascii", "replace")
        return f'{flags} {tag} "{value}"'
    return buf[pos : pos + length].hex()


def _build(name, qtype, qid):
    return struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!2H", qtype, 1)


def _parse(buf, qid):
    if len(buf) < 12:
        raise DnsError("ответ короче заголовка")
    rid, flags, qdcount, ancount = struct.unpack_from("!4H", buf, 0)
    if rid != qid:
        raise DnsError("id ответа не совпадает с запросом")
    pos = 12
    for _ in range(qdcount):
        _, pos = _read_name(buf, pos)
        pos += 4
    records = []
    for _ in range(ancount):
        rname, pos = _read_name(buf, pos)
        rtype, _, ttl, rdlen = struct.unpack_from("!2HIH", buf, pos)
        pos += 10
        records.append(Record(rname, _NAMES.get(rtype, str(rtype)), ttl, _read_rdata(rtype, buf, pos, rdlen)))
        pos += rdlen
    return flags & 0xF, records, bool(flags & 0x0200)


class Resolver:
    def __init__(self, servers=None, timeout=3.0, attempts=2):
        self.servers = tuple(servers) if servers else tuple(system_resolvers())
        self.timeout = timeout
        self.attempts = attempts

    def query(self, name, rtype, server=None):
        qtype = TYPES[rtype]
        problems = []
        for srv in (server,) if server else self.servers:
            for _ in range(self.attempts):
                try:
                    return self._ask(srv, name, rtype, qtype)
                except (OSError, DnsError) as exc:
                    problems.append(f"{srv}: {exc}")
                    break
        raise DnsError("; ".join(dict.fromkeys(problems)) or "нет резолверов")

    def _ask(self, server, name, rtype, qtype):
        qid = random.getrandbits(16)
        query = _build(name, qtype, qid)
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        started = time.perf_counter()
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(query, (server, 53))
            data, addr = sock.recvfrom(4096)
        if addr[0] != server:
            raise DnsError(f"ответ пришёл с {addr[0]}")
        rcode, records, truncated = _parse(data, qid)
        if truncated:
            rcode, records, _ = _parse(self._ask_tcp(server, query, family), qid)
        return Answer(name, rtype, _RCODES.get(rcode, str(rcode)), records, server, time.perf_counter() - started)

    def _ask_tcp(self, server, query, family):
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((server, 53))
            sock.sendall(struct.pack("!H", len(query)) + query)
            head = _recv_exactly(sock, 2)
            return _recv_exactly(sock, struct.unpack("!H", head)[0])


def _recv_exactly(sock, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise DnsError("соединение закрыто до конца ответа")
        buf += chunk
    return bytes(buf)
