import hashlib
import re
from urllib.parse import urljoin, urlsplit

from ..model import fail, ok, skip, warn
from ..net.httpclient import HttpError
from ..registry import check
from ..units import fmt_size

PARKING = (
    "welcome to nginx",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "test page for the apache",
    "iis windows server",
    "future home of something quiet",
    "домен припаркован",
    "сайт не настроен",
    "страница по умолчанию",
    "this domain is parked",
    "buy this domain",
    "coming soon",
    "under construction",
    "site not configured",
)

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_NOINDEX = re.compile(r"""<meta[^>]+name=["']?robots["']?[^>]+content=["']?[^"'>]*noindex""", re.I)
_MIXED = re.compile(r"""<(?:script|img|iframe|source)\b[^>]+src=["']http://|<link\b[^>]+href=["']http://""", re.I)
_LOCAL_REF = re.compile(r"""["'](?:https?:)?//(?:localhost|127\.0\.0\.1|[\w-]*\.?(?:staging|dev|test)\.[\w.-]+)""", re.I)
_MOJIBAKE = re.compile("[ÐÑÃ][-¿]|â€[™œ¦]")
_HREF = re.compile(r"""<a\b[^>]+href=["']([^"'#]+)""", re.I)

_NOISE = re.compile(r"<script\b.*?</script>|<style\b.*?</style>|<!--.*?-->", re.S | re.I)
_VOLATILE = re.compile(r"[0-9a-f]{16,}|\d{4,}", re.I)
_SPACES = re.compile(r"\s+")


@check("content.contains", "на странице есть обязательный текст", needs_opt=True, opt="contains")
def contains(ctx):
    wanted = ctx.opt("contains")
    if not wanted:
        return skip("ключ contains не задан")
    text = ctx.get().text
    missing = [s for s in wanted if s not in text]
    if missing:
        return fail("не найдено: " + ", ".join(f"«{s}»" for s in missing), missing=missing)
    return ok(f"все фрагменты на месте ({len(wanted)})")


@check("content.absent", "на странице нет запрещённого текста", needs_opt=True, opt="absent")
def absent(ctx):
    forbidden = ctx.opt("absent")
    if not forbidden:
        return skip("ключ absent не задан")
    text = ctx.get().text
    found = [s for s in forbidden if s in text]
    if found:
        return fail("найдено то, чего быть не должно: " + ", ".join(f"«{s}»" for s in found), found=found)
    return ok("запрещённых фрагментов нет")


@check("content.matches", "страница совпадает с регулярным выражением", needs_opt=True, opt="matches")
def matches(ctx):
    patterns = ctx.opt("matches")
    if not patterns:
        return skip("ключ matches не задан")
    text = ctx.get().text
    missing = [p for p in patterns if not re.search(p, text, re.I | re.S)]
    if missing:
        return fail("не совпало: " + ", ".join(missing), missing=missing)
    return ok(f"совпало выражений: {len(patterns)}")


@check("content.size", "объём ответа правдоподобен")
def size(ctx):
    resp = ctx.get()
    length = len(resp.body)
    if not length:
        return fail("пустой ответ")
    if length < 512 and _is_html(resp):
        return warn(f"всего {fmt_size(length)} — похоже на обрубок", size=length)
    return ok(fmt_size(length) + (", обрезано лимитом" if resp.truncated else ""), size=length)


@check("content.title", "у страницы есть осмысленный заголовок")
def title(ctx):
    resp = ctx.get()
    if not _is_html(resp):
        return skip("ответ не html")
    found = _TITLE.search(resp.text)
    if not found:
        return warn("нет <title>")
    text = _SPACES.sub(" ", found.group(1)).strip()
    if not text:
        return warn("<title> пустой")
    if text.lower() in ("document", "index", "home", "untitled", "новый документ"):
        return warn(f"заголовок-заглушка: {text}", title=text)
    return ok(text, title=text)


@check("content.parking", "вместо сайта не отдаётся заглушка")
def parking(ctx):
    resp = ctx.get()
    if not _is_html(resp):
        return skip("ответ не html")
    lowered = resp.text[:8192].lower()
    hit = next((marker for marker in PARKING if marker in lowered), None)
    if hit:
        return fail(f"страница-заглушка: «{hit}»", marker=hit)
    return ok("контент похож на настоящий")


@check("content.noindex", "прод не закрыт от индексации")
def noindex(ctx):
    resp = ctx.get()
    header = resp.header("x-robots-tag", "")
    if "noindex" in header.lower():
        return fail(f"X-Robots-Tag: {header}")
    if _is_html(resp) and _NOINDEX.search(resp.text):
        return fail("в <head> стоит meta robots noindex — со стенда уехала разметка")
    return ok("индексация разрешена")


@check("content.staging_refs", "в разметке нет ссылок на стенды и localhost", profile="deep")
def staging_refs(ctx):
    resp = ctx.get()
    if not _is_html(resp):
        return skip("ответ не html")
    found = sorted({m.group(0).strip("\"'") for m in _LOCAL_REF.finditer(resp.text)})
    if found:
        return fail("ссылки на непубличные хосты: " + ", ".join(found[:5]), refs=found)
    return ok("посторонних хостов нет")


@check("content.mixed", "на https-странице нет ресурсов по http", profile="deep")
def mixed(ctx):
    resp = ctx.get()
    if ctx.scheme != "https" or not _is_html(resp):
        return skip("проверять нечего")
    hits = _MIXED.findall(resp.text)
    if hits:
        return warn(f"{len(hits)} ресурс(ов) грузятся по http — браузер их заблокирует", count=len(hits))
    return ok("смешанного содержимого нет")


@check("content.mojibake", "кодировка страницы не поехала", profile="deep")
def mojibake(ctx):
    resp = ctx.get()
    if not _is_html(resp):
        return skip("ответ не html")
    hits = _MOJIBAKE.findall(resp.text)
    if len(hits) > 3:
        return warn(f"похоже на битую кодировку, {len(hits)} подозрительных мест", count=len(hits))
    return ok("кодировка читается")


@check("content.drift", "содержимое не изменилось незаметно")
def drift(ctx):
    resp = ctx.get()
    digest = _fingerprint(resp.text)
    before = ctx.recall("content_hash")
    before_size = ctx.recall("content_size")
    ctx.remember("content_hash", digest)
    ctx.remember("content_size", len(resp.body))
    if before is None:
        return ok("эталон записан")
    if before == digest:
        return ok("без изменений")
    delta = len(resp.body) - (before_size or 0)
    return warn(f"страница изменилась, объём {'вырос' if delta >= 0 else 'упал'} на {fmt_size(abs(delta))}", delta=delta)


@check("content.links", "внутренние ссылки со страницы живые", profile="deep")
def links(ctx):
    resp = ctx.get()
    if not _is_html(resp):
        return skip("ответ не html")
    targets = []
    for href in _HREF.findall(resp.text):
        full = urljoin(resp.url, href)
        parts = urlsplit(full)
        if parts.scheme in ("http", "https") and parts.hostname == ctx.host and full not in targets:
            targets.append(full)
        if len(targets) >= 8:
            break
    if not targets:
        return skip("внутренних ссылок не нашлось")
    broken = []
    for url in targets:
        try:
            hop = ctx.get(url, max_bytes=4096)
        except HttpError as exc:
            broken.append(f"{url} — {exc}")
            continue
        if hop.status >= 400:
            broken.append(f"{url} — {hop.status}")
    if broken:
        return warn(f"битых ссылок {len(broken)} из {len(targets)}: " + "; ".join(broken[:3]), broken=broken)
    return ok(f"проверено ссылок: {len(targets)}")


def _is_html(resp):
    return "html" in (resp.header("content-type") or "").lower()


def _fingerprint(text):
    body = _NOISE.sub(" ", text)
    body = _VOLATILE.sub("#", body)
    return hashlib.sha256(_SPACES.sub(" ", body).strip().encode("utf-8")).hexdigest()
