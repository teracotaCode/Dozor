import re
import statistics
from urllib.parse import urljoin, urlsplit

from ..model import fail, ok, skip, warn
from ..net.httpclient import REDIRECT_CODES, HttpError
from ..registry import check
from ..units import duration, fmt_duration, fmt_size, plural

SESSION_COOKIE = re.compile(r"sess|auth|token|login|jwt", re.I)


@check("http.status", "код ответа в ожидаемом наборе", profile="minimal", opt="status")
def status(ctx):
    resp = ctx.get()
    line = f"{resp.status} {resp.reason}"
    detail = {"status": resp.status, "ip": resp.ip}
    expected = ctx.opt("status")
    if expected:
        if resp.status in expected:
            return ok(line, **detail)
        return fail(f"{line}, ожидался {' или '.join(str(s) for s in expected)}", **detail)
    if resp.status >= 400:
        return fail(line, **detail)
    if resp.status >= 300:
        return warn(f"{line} — редирект никуда не ведёт", **detail)
    return ok(line, **detail)


@check("http.latency", "время отклика укладывается в норматив", profile="minimal", opt="latency")
def latency(ctx):
    resp = ctx.get()
    limit = duration(ctx.opt("latency", 3))
    detail = {"total": round(resp.total, 3), "ttfb": round(resp.ttfb, 3), "connect": round(resp.connect, 3)}
    shown = f"{fmt_duration(resp.total)}, TTFB {fmt_duration(resp.ttfb)}"
    if resp.total > limit:
        return fail(f"{shown} при лимите {fmt_duration(limit)}", **detail)
    if resp.total > limit * 0.8:
        return warn(f"{shown} — почти лимит {fmt_duration(limit)}", **detail)
    return ok(shown, **detail)


@check("http.latency_drift", "отклик не деградировал относительно истории")
def latency_drift(ctx):
    resp = ctx.get()
    history = list(ctx.recall("latency", []))
    ctx.push("latency", round(resp.total, 3))
    if len(history) < 5:
        return ok(f"замеров для базы: {len(history) + 1} из 5")
    baseline = statistics.median(history)
    growth = resp.total / baseline if baseline else 1.0
    shown = f"{fmt_duration(resp.total)} против базовых {fmt_duration(baseline)}"
    if growth >= 2:
        return fail(f"{shown}, +{(growth - 1) * 100:.0f}%", baseline=round(baseline, 3), growth=round(growth, 2))
    if growth >= 1.5:
        return warn(f"{shown}, +{(growth - 1) * 100:.0f}%", baseline=round(baseline, 3), growth=round(growth, 2))
    return ok(shown, baseline=round(baseline, 3))


@check("http.redirects", "цепочка редиректов не длиннее нормы", opt="redirects")
def redirects(ctx):
    resp = ctx.get()
    hops = len(resp.history)
    if not hops:
        return ok("без редиректов")
    route = " → ".join([hop.url for hop in resp.history] + [resp.url])
    word = plural(hops, "редирект", "редиректа", "редиректов")
    if hops > int(ctx.opt("redirects", 3)):
        return warn(f"{hops} {word}: {route}", hops=hops, route=route)
    return ok(f"{hops} {word} до {resp.url}", hops=hops, route=route)


@check("http.https_redirect", "http перенаправляет на https")
def https_redirect(ctx):
    if ctx.scheme != "https":
        return skip("цель заявлена по http")
    if urlsplit(ctx.url).port:
        return skip("в адресе явный порт")
    try:
        resp = ctx.get(ctx.path_url("/", scheme="http"), redirects=0)
    except HttpError as exc:
        return ok(f"порт 80 закрыт ({exc})")
    location = resp.header("location", "")
    if resp.status in REDIRECT_CODES and location.startswith("https://"):
        return ok(f"{resp.status} → {location}", location=location)
    if resp.status in REDIRECT_CODES:
        return warn(f"редирект ведёт не на https: {location}", location=location)
    return fail(f"http отдаёт {resp.status} без перехода на https", status=resp.status)


@check("http.canonical_host", "www и apex ведут в одно место", profile="deep")
def canonical_host(ctx):
    sibling = ctx.sibling_host()
    try:
        resp = ctx.get(ctx.path_url("/", host=sibling), redirects=0)
    except HttpError as exc:
        return warn(f"{sibling} не отвечает: {exc}")
    if resp.status in REDIRECT_CODES:
        target = urlsplit(urljoin(resp.url, resp.header("location", ""))).hostname
        if target == ctx.host:
            return ok(f"{sibling} → {ctx.host}")
        return warn(f"{sibling} ведёт на {target}, а не на {ctx.host}")
    if resp.status < 400:
        return warn(f"{sibling} отвечает {resp.status} сам — сайт доступен по двум адресам")
    return ok(f"{sibling} отвечает {resp.status}")


@check("http.content_type", "у ответа объявлен корректный Content-Type")
def content_type(ctx):
    resp = ctx.get()
    value = resp.header("content-type")
    if not value:
        return warn("Content-Type не объявлен")
    if value.startswith("text/") and "charset" not in value.lower():
        return warn(f"{value} без charset — браузеры угадывают кодировку")
    return ok(value)


@check("http.soft_404", "несуществующий адрес отвечает ошибкой")
def soft_404(ctx):
    resp = ctx.get(ctx.path_url("/dozor-probe-404"), max_bytes=32768)
    if 200 <= resp.status < 300:
        return warn(f"несуществующий путь отвечает {resp.status} — мягкий 404", status=resp.status)
    return ok(f"{resp.status} на несуществующий путь", status=resp.status)


@check("http.hsts", "включён HSTS", profile="deep")
def hsts(ctx):
    if ctx.scheme != "https":
        return skip("цель по http")
    value = ctx.get().header("strict-transport-security")
    if not value:
        return warn("нет Strict-Transport-Security")
    found = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    age = int(found.group(1)) if found else 0
    if age < 15552000:
        return warn(f"max-age={age} — меньше полугода", max_age=age)
    return ok(value, max_age=age)


@check("http.security_headers", "базовые защитные заголовки на месте", profile="deep")
def security_headers(ctx):
    resp = ctx.get()
    missing = []
    if not resp.header("x-content-type-options"):
        missing.append("X-Content-Type-Options")
    if not (resp.header("content-security-policy") or resp.header("x-frame-options")):
        missing.append("CSP или X-Frame-Options")
    if not resp.header("referrer-policy"):
        missing.append("Referrer-Policy")
    if missing:
        return warn("нет " + ", ".join(missing), missing=missing)
    return ok("все на месте")


@check("http.cookies", "куки помечены Secure и SameSite", profile="deep")
def cookies(ctx):
    raw = ctx.get().headers.get_all("set-cookie") or []
    if not raw:
        return skip("сервер не ставит куки")
    problems = []
    for item in raw:
        name = item.split("=", 1)[0].strip()
        flags = item.lower()
        missing = []
        if ctx.scheme == "https" and "secure" not in flags:
            missing.append("Secure")
        if "samesite" not in flags:
            missing.append("SameSite")
        if SESSION_COOKIE.search(name) and "httponly" not in flags:
            missing.append("HttpOnly")
        if missing:
            problems.append(f"{name}: нет {', '.join(missing)}")
    if problems:
        return warn("; ".join(problems), cookies=problems)
    return ok(f"{len(raw)} кук(и) с флагами")


@check("http.server_banner", "сервер не раскрывает версии", profile="deep")
def server_banner(ctx):
    resp = ctx.get()
    leaks = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = resp.header(name)
        if value and re.search(r"\d+\.\d+", value):
            leaks.append(f"{name}: {value}")
    if leaks:
        return warn("версии видны снаружи — " + "; ".join(leaks), headers=leaks)
    return ok("версий в заголовках нет")


@check("http.compression", "текстовый ответ отдаётся сжатым", profile="deep")
def compression(ctx):
    resp = ctx.get()
    kind = resp.header("content-type", "")
    if not any(token in kind for token in ("text/", "json", "xml", "javascript")):
        return skip(f"нетекстовый ответ: {kind or 'без типа'}")
    encoding = resp.header("content-encoding")
    if encoding:
        return ok(encoding)
    if len(resp.body) < 1400:
        return skip("ответ меньше пакета, сжимать нечего")
    return warn(f"без сжатия, {fmt_size(len(resp.body))}", size=len(resp.body))


@check("http.headers_expected", "заданные заголовки совпадают", needs_opt=True, opt="headers")
def headers_expected(ctx):
    wanted = ctx.opt("headers")
    if not wanted:
        return skip("ключ headers не задан")
    resp = ctx.get()
    problems = []
    for name, expected in wanted.items():
        actual = resp.header(name)
        if actual is None:
            problems.append(f"{name}: заголовка нет")
        elif str(expected).lower() not in actual.lower():
            problems.append(f"{name}: {actual}")
    if problems:
        return fail("; ".join(problems), headers=problems)
    return ok(f"совпало заголовков: {len(wanted)}")
