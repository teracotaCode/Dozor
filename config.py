from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import units
from .model import Target
from .net.dnsclient import Resolver
from .registry import PROFILES

DEFAULT_FILES = ("dozor.toml", ".dozor.toml")

SETTING_KEYS = {
    "profile",
    "timeout",
    "retries",
    "concurrency",
    "max_redirects",
    "max_bytes",
    "resolvers",
    "state",
    "user_agent",
}
TARGET_KEYS = {
    "url",
    "name",
    "profile",
    "contains",
    "absent",
    "matches",
    "status",
    "latency",
    "expires_in",
    "domain_expires_in",
    "redirects",
    "headers",
    "ports",
    "checks",
    "only",
}
LIST_KEYS = ("contains", "absent", "matches")


class ConfigError(Exception):
    pass


@dataclass(slots=True)
class Settings:
    profile: str = "standard"
    timeout: float = 10.0
    retries: int = 1
    concurrency: int = 8
    max_redirects: int = 5
    max_bytes: int = 512 * 1024
    state: str | None = ".dozor-state.json"
    headers: dict = field(default_factory=dict)
    resolver: Resolver = None


def read(path):
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except OSError as exc:
        raise ConfigError(f"не открыть {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def build(raw, urls=()):
    section = raw.get("dozor", {})
    unknown = set(section) - SETTING_KEYS
    if unknown:
        raise ConfigError(f"[dozor]: неизвестные ключи {', '.join(sorted(unknown))}")

    settings = Settings()
    settings.profile = _profile(section.get("profile", settings.profile))
    settings.timeout = units.duration(section.get("timeout", settings.timeout))
    settings.retries = int(section.get("retries", settings.retries))
    settings.concurrency = max(1, int(section.get("concurrency", settings.concurrency)))
    settings.max_redirects = int(section.get("max_redirects", settings.max_redirects))
    settings.max_bytes = units.size(section.get("max_bytes", settings.max_bytes))
    settings.state = section.get("state", settings.state)
    if section.get("user_agent"):
        settings.headers["User-Agent"] = section["user_agent"]
    settings.resolver = Resolver(section.get("resolvers"), timeout=min(settings.timeout, 5.0))

    defaults = raw.get("defaults", {})
    unknown = set(defaults) - (TARGET_KEYS - {"url", "name"})
    if unknown:
        raise ConfigError(f"[defaults]: неизвестные ключи {', '.join(sorted(unknown))}")

    entries = list(raw.get("target", []))
    if urls:
        entries = [{"url": url} for url in urls]
    if not entries:
        raise ConfigError("не задано ни одной цели")
    return settings, [_target(entry, defaults, settings.profile) for entry in entries]


def _target(entry, defaults, fallback):
    if not isinstance(entry, dict) or "url" not in entry:
        raise ConfigError("у каждой [[target]] должен быть ключ url")
    merged = {**defaults, **entry}
    url = normalize_url(merged.pop("url"))
    unknown = set(merged) - TARGET_KEYS
    if unknown:
        raise ConfigError(f"{url}: неизвестные ключи {', '.join(sorted(unknown))}")

    name = merged.pop("name", None) or urlsplit(url).hostname
    profile = _profile(merged.pop("profile", fallback), url)
    include, exclude = _edits(merged.pop("checks", ()), url)
    only = tuple(_as_list(merged.pop("only", ())))

    opts = {}
    for key in LIST_KEYS:
        if key in merged:
            opts[key] = [str(v) for v in _as_list(merged[key])]
    if "status" in merged:
        opts["status"] = [int(v) for v in _as_list(merged["status"])]
    if "ports" in merged:
        opts["ports"] = [int(v) for v in _as_list(merged["ports"])]
    if "redirects" in merged:
        opts["redirects"] = int(merged["redirects"])
    if "headers" in merged:
        if not isinstance(merged["headers"], dict):
            raise ConfigError(f"{url}: headers должен быть таблицей")
        opts["headers"] = {str(k): str(v) for k, v in merged["headers"].items()}
    try:
        if "latency" in merged:
            opts["latency"] = units.duration(merged["latency"])
        for key in ("expires_in", "domain_expires_in"):
            if key in merged:
                opts[key] = units.days(merged[key])
    except ValueError as exc:
        raise ConfigError(f"{url}: {exc}") from exc

    return Target(url=url, name=name, profile=profile, opts=opts, include=include, exclude=exclude, only=only)


def normalize_url(value):
    url = str(value).strip()
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ConfigError(f"поддерживаются только http и https: {value}")
    if not parts.hostname:
        raise ConfigError(f"в адресе нет хоста: {value}")
    return url


def _profile(value, where=None):
    if value not in PROFILES:
        prefix = f"{where}: " if where else ""
        raise ConfigError(f"{prefix}профиль {value!r}, а бывают {', '.join(PROFILES)}")
    return value


def _edits(value, url):
    include, exclude = [], []
    for item in _as_list(value):
        item = str(item).strip()
        if item.startswith("-"):
            exclude.append(item[1:])
        elif item:
            include.append(item.lstrip("+"))
    if not include and not exclude and value:
        raise ConfigError(f"{url}: checks задан, но пуст")
    return tuple(include), tuple(exclude)


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]
