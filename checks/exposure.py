import re
from concurrent.futures import ThreadPoolExecutor

from ..model import fail, ok, warn
from ..net.httpclient import HttpError
from ..registry import check

DOTENV = ("/.env", "/.env.local", "/.env.production")
GIT = ("/.git/HEAD", "/.git/config")
BACKUPS = (
    "/backup.sql",
    "/dump.sql",
    "/db.sql",
    "/backup.zip",
    "/backup.tar.gz",
    "/wp-config.php.bak",
    "/config.php.bak",
    "/.DS_Store",
)
DEBUG = (
    ("/phpinfo.php", "phpinfo()"),
    ("/server-status", "Apache Server Status"),
    ("/server-info", "Apache Server Information"),
    ("/actuator/env", "propertySources"),
    ("/telescope/requests", "Laravel Telescope"),
    ("/_profiler", "Symfony Profiler"),
)
LISTING_PATHS = ("/uploads/", "/files/", "/images/", "/backup/", "/static/")

SERVICE_PORTS = {
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    11211: "Memcached",
    5672: "RabbitMQ",
    2375: "Docker API",
}

_ENV_LINE = re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M)


@check("expose.dotenv", "файл .env наружу не отдаётся")
def dotenv(ctx):
    hits = _probe(ctx, DOTENV, _looks_like_env)
    if hits:
        return fail("наружу открыт " + ", ".join(hits), paths=hits)
    return ok(".env недоступен")


@check("expose.git", "каталог .git наружу не отдаётся")
def git(ctx):
    hits = _probe(ctx, GIT, _looks_like_git)
    if hits:
        return fail("репозиторий выложен наружу: " + ", ".join(hits), paths=hits)
    return ok(".git недоступен")


@check("expose.backups", "дампов и бэкапов в корне нет", profile="deep")
def backups(ctx):
    hits = _probe(ctx, BACKUPS, _looks_like_download)
    if hits:
        return fail("скачивается без пароля: " + ", ".join(hits), paths=hits)
    return ok("бэкапов в корне нет")


@check("expose.debug", "отладочные эндпоинты закрыты", profile="deep")
def debug(ctx):
    hits = []
    for path, marker in DEBUG:
        resp = _fetch(ctx, path)
        if resp and resp.status == 200 and marker.lower() in resp.text[:8192].lower():
            hits.append(path)
    if hits:
        return fail("доступны снаружи: " + ", ".join(hits), paths=hits)
    return ok("отладочных эндпоинтов не видно")


@check("expose.listing", "листинг каталогов выключен", profile="deep")
def listing(ctx):
    hits = []
    for path in LISTING_PATHS:
        resp = _fetch(ctx, path)
        if resp and resp.status == 200 and "index of /" in resp.text[:4096].lower():
            hits.append(path)
    if hits:
        return warn("виден список файлов: " + ", ".join(hits), paths=hits)
    return ok("листинга нет")


@check("expose.ports", "служебные порты закрыты снаружи", profile="deep", opt="ports")
def ports(ctx):
    wanted = ctx.opt("ports") or sorted(SERVICE_PORTS)
    with ThreadPoolExecutor(max_workers=len(wanted)) as pool:
        opened = pool.map(lambda port: ctx.port_open(port, timeout=min(ctx.settings.timeout, 2.0)), wanted)
    reachable = [port for port, is_open in zip(wanted, opened) if is_open]
    if reachable:
        listed = ", ".join(f"{p} ({SERVICE_PORTS.get(p, 'неизвестно')})" for p in reachable)
        return fail("порты доступны из интернета: " + listed, ports=reachable)
    return ok(f"проверено портов: {len(wanted)}")


def _fetch(ctx, path):
    try:
        return ctx.get(ctx.path_url(path), redirects=0, max_bytes=8192)
    except HttpError:
        return None


def _probe(ctx, paths, looks_real):
    hits = []
    for path in paths:
        resp = _fetch(ctx, path)
        if resp and resp.status == 200 and resp.body and looks_real(resp):
            hits.append(path)
    return hits


def _looks_like_env(resp):
    head = resp.text[:2048]
    return "<html" not in head.lower() and bool(_ENV_LINE.search(head))


def _looks_like_git(resp):
    head = resp.text[:512]
    return head.startswith("ref:") or "[core]" in head


def _looks_like_download(resp):
    kind = (resp.header("content-type") or "").lower()
    return "html" not in kind
