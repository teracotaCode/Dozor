from urllib.parse import urlsplit

from ..model import fail, ok, skip, warn
from ..net.httpclient import HttpError
from ..registry import check
from ..units import fmt_size


@check("robots.present", "robots.txt отдаётся")
def present(ctx):
    resp = _robots(ctx)
    if resp.status == 404:
        return warn("robots.txt нет — поисковики будут ходить куда попало")
    if resp.status != 200:
        return warn(f"robots.txt отвечает {resp.status}", status=resp.status)
    if "html" in (resp.header("content-type") or "").lower():
        return warn("вместо robots.txt отдаётся html")
    return ok(fmt_size(len(resp.body)))


@check("robots.not_blocking", "robots.txt не закрывает сайт целиком")
def not_blocking(ctx):
    resp = _robots(ctx)
    if resp.status != 200:
        return skip(f"robots.txt отвечает {resp.status}")
    rules = _rules(resp.text)
    blanket = [value for agent, kind, value in rules if agent == "*" and kind == "disallow" and value == "/"]
    if blanket:
        allowed = any(agent == "*" and kind == "allow" and value for agent, kind, value in rules)
        if not allowed:
            return fail("robots.txt закрывает весь сайт — похоже, файл уехал со стенда")
        return warn("Disallow: / для всех, но есть исключения через Allow")
    return ok(f"правил: {len(rules)}")


@check("robots.sitemap", "robots.txt указывает на карту сайта", profile="deep")
def sitemap_ref(ctx):
    resp = _robots(ctx)
    if resp.status != 200:
        return skip(f"robots.txt отвечает {resp.status}")
    links = _sitemaps(resp.text)
    if not links:
        return warn("в robots.txt нет строки Sitemap")
    return ok(", ".join(links), sitemaps=links)


@check("sitemap.available", "карта сайта доступна и не пуста", profile="deep")
def sitemap_available(ctx):
    robots = _robots(ctx)
    links = _sitemaps(robots.text) if robots.status == 200 else []
    url = links[0] if links else ctx.path_url("/sitemap.xml")
    if urlsplit(url).hostname != ctx.host:
        return skip(f"карта вынесена на {urlsplit(url).hostname}")
    try:
        resp = ctx.get(url, max_bytes=256 * 1024)
    except HttpError as exc:
        return warn(f"{url} не открывается: {exc}")
    if resp.status != 200:
        return warn(f"{url} отвечает {resp.status}", status=resp.status)
    body = resp.text
    if "<urlset" not in body and "<sitemapindex" not in body:
        return warn(f"{url} не похож на карту сайта")
    entries = body.count("<loc>")
    if not entries:
        return warn("карта сайта пуста")
    return ok(f"{entries} адресов", entries=entries)


@check("wellknown.security_txt", "опубликован контакт для сообщений об уязвимостях", profile="deep")
def security_txt(ctx):
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            resp = ctx.get(ctx.path_url(path), max_bytes=8192)
        except HttpError:
            continue
        if resp.status == 200 and "contact:" in resp.text.lower():
            return ok(path)
    return warn("нет security.txt — сообщить о дыре некуда")


def _robots(ctx):
    return ctx.get(ctx.path_url("/robots.txt"), max_bytes=128 * 1024)


def _lines(text):
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" in line:
            key, _, value = line.partition(":")
            yield key.strip().lower(), value.strip()


def _rules(text):
    agents, rules, pending = [], [], False
    for key, value in _lines(text):
        if key == "user-agent":
            if not pending:
                agents, pending = [], True
            agents.append(value.lower())
        elif key in ("disallow", "allow"):
            pending = False
            rules += [(agent, key, value) for agent in agents]
    return rules


def _sitemaps(text):
    return [value for key, value in _lines(text) if key == "sitemap"]
