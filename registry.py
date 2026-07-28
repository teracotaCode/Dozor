from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

PROFILES = ("minimal", "standard", "deep")

IP_IRRELEVANT = ("dns.", "domain.", "mail.", "http.canonical_host", "tls.sibling_name")

REGISTRY: dict[str, "Check"] = {}


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    fn: object
    level: int
    title: str
    opt: str | None
    needs_opt: bool
    https: bool

    @property
    def group(self):
        return self.name.split(".", 1)[0]


def check(name, title, *, profile="standard", opt=None, needs_opt=False, https=False):
    def deco(fn):
        if name in REGISTRY:
            raise RuntimeError(f"проверка {name} уже зарегистрирована")
        REGISTRY[name] = Check(name, fn, PROFILES.index(profile), title, opt, needs_opt, https)
        return fn

    return deco


def matches(name, patterns):
    for pat in patterns:
        if fnmatchcase(name, pat) or name.startswith(pat + "."):
            return True
    return False


def select(target):
    level = PROFILES.index(target.profile)
    picked = []
    for chk in REGISTRY.values():
        if chk.https and target.scheme != "https":
            continue
        if target.is_ip and chk.name.startswith(IP_IRRELEVANT):
            continue
        if target.only:
            enabled = matches(chk.name, target.only)
        else:
            enabled = chk.level <= level and not chk.needs_opt
            if chk.opt and target.opts.get(chk.opt) is not None:
                enabled = True
            if matches(chk.name, target.include):
                enabled = True
            if matches(chk.name, target.exclude):
                enabled = False
        if enabled:
            picked.append(chk)
    return picked
