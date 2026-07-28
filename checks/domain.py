from datetime import datetime, timezone

from ..model import fail, ok, skip, warn
from ..net.whois import WhoisError
from ..registry import check
from ..units import days, fmt_days

LOCKS = ("clienttransferprohibited", "servertransferprohibited")
TROUBLE = {
    "redemptionperiod": "домен не продлён, идёт период выкупа",
    "pendingdelete": "домен вот-вот освободится",
    "clienthold": "домен снят с делегирования регистратором",
    "serverhold": "домен снят с делегирования реестром",
    "inactive": "домен не делегирован",
}


@check("domain.expiry", "домен оплачен с запасом", opt="domain_expires_in")
def expiry(ctx):
    try:
        record = ctx.whois()
    except WhoisError as exc:
        return skip(f"whois недоступен: {exc}")
    if not record.expires:
        return skip(f"{record.server} не отдаёт дату окончания регистрации")
    left = (record.expires - datetime.now(timezone.utc)).total_seconds() / 86400
    threshold = days(ctx.opt("domain_expires_in", 30))
    when = record.expires.strftime("%d.%m.%Y")
    if left < 0:
        return fail(f"регистрация закончилась {when}", days_left=round(left, 1))
    if left < threshold:
        return fail(f"регистрация кончается через {fmt_days(left)}, {when}", days_left=round(left, 1))
    return ok(f"{fmt_days(left)} до {when}", days_left=round(left, 1))


@check("domain.status", "домен в рабочем состоянии", profile="deep")
def status(ctx):
    try:
        record = ctx.whois()
    except WhoisError as exc:
        return skip(f"whois недоступен: {exc}")
    if not record.statuses:
        return skip(f"{record.server} не отдаёт статусы")
    problems = [TROUBLE[s.lower()] for s in record.statuses if s.lower() in TROUBLE]
    if problems:
        return fail("; ".join(dict.fromkeys(problems)), statuses=record.statuses)
    return ok(", ".join(record.statuses[:3]), statuses=record.statuses)


@check("domain.lock", "домен защищён от переноса", profile="deep")
def lock(ctx):
    try:
        record = ctx.whois()
    except WhoisError as exc:
        return skip(f"whois недоступен: {exc}")
    if not record.statuses:
        return skip(f"{record.server} не отдаёт статусы")
    if any(s.lower() in LOCKS for s in record.statuses):
        return ok("перенос запрещён")
    return warn("нет замка на перенос — домен можно увести")
