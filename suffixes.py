"""Список зон качается отдельно, без него работает FALLBACK ниже:
curl -o dozor/data/public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat"""

from __future__ import annotations

import threading
from collections import namedtuple
from pathlib import Path

DATA = Path(__file__).parent / "data" / "public_suffix_list.dat"

FALLBACK = """
co.uk org.uk gov.uk ac.uk me.uk net.uk sch.uk
com.au net.au org.au edu.au gov.au
co.nz net.nz org.nz govt.nz
com.br net.br org.br gov.br
co.jp ne.jp or.jp ac.jp go.jp
co.kr or.kr
com.cn net.cn org.cn gov.cn
co.in net.in org.in
com.tr net.tr org.tr gov.tr
com.ua net.ua org.ua kiev.ua
com.pl net.pl org.pl
co.za org.za
com.mx com.ar com.co com.pe com.ve com.sg com.hk com.tw com.my com.ph
co.il org.il ac.il
com.ru net.ru org.ru pp.ru
"""

Rules = namedtuple("Rules", "exact exceptions")

_lock = threading.Lock()
_cached = None


def rules():
    global _cached
    with _lock:
        if _cached is None:
            _cached = parse(DATA.read_text(encoding="utf-8").splitlines() if DATA.exists() else FALLBACK.split())
        return _cached


def parse(lines):
    exact, exceptions = set(), set()
    for line in lines:
        rule = line.strip()
        if not rule or rule.startswith("//"):
            continue
        rule = rule.split()[0]
        target = exceptions if rule.startswith("!") else exact
        target.add(idna(rule.lstrip("!")))
    return Rules(exact, exceptions)


def registrable(host):
    labels = idna(host.strip(".").lower()).split(".")
    length = suffix_length(labels, rules())
    return ".".join(labels[-(length + 1) :]) if len(labels) > length else ".".join(labels)


def suffix_length(labels, known):
    for i in range(len(labels)):
        tail = labels[i:]
        joined = ".".join(tail)
        if joined in known.exceptions:
            return len(tail) - 1
        if joined in known.exact or ".".join(["*"] + tail[1:]) in known.exact:
            return len(tail)
    return 1


def idna(name):
    return ".".join(part if part.isascii() else part.encode("idna").decode("ascii") for part in name.split("."))
