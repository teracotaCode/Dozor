import re

from ..model import fail, ok, skip, warn
from ..registry import check

_POLICY = re.compile(r"\bp\s*=\s*(\w+)", re.I)


@check("mail.mx", "у домена есть почтовые серверы", profile="deep")
def mx(ctx):
    answer = ctx.dns("MX", ctx.domain)
    if not answer:
        return skip(f"у {ctx.domain} нет MX — почта здесь не живёт")
    hosts = sorted(answer.values)
    return ok(", ".join(hosts), servers=hosts)


@check("mail.spf", "SPF описывает, кому можно слать от домена", profile="deep")
def spf(ctx):
    if not ctx.dns("MX", ctx.domain):
        return skip("домен не принимает почту")
    records = [v for v in ctx.dns("TXT", ctx.domain).values if v.lower().startswith("v=spf1")]
    if not records:
        return warn("нет SPF — от вашего домена может писать кто угодно")
    if len(records) > 1:
        return fail("несколько SPF-записей, почтовики отвергнут обе", records=records)
    policy = records[0]
    if policy.rstrip().endswith("+all"):
        return fail(f"SPF разрешает всех: {policy}", record=policy)
    if "~all" not in policy and "-all" not in policy:
        return warn(f"SPF без замыкающего all: {policy}", record=policy)
    return ok(policy, record=policy)


@check("mail.dmarc", "DMARC защищает от подделки писем", profile="deep")
def dmarc(ctx):
    if not ctx.dns("MX", ctx.domain):
        return skip("домен не принимает почту")
    records = [v for v in ctx.dns("TXT", "_dmarc." + ctx.domain).values if v.lower().startswith("v=dmarc1")]
    if not records:
        return warn("нет DMARC — письма от вашего имени никто не отсеет")
    found = _POLICY.search(records[0])
    policy = found.group(1).lower() if found else "none"
    if policy == "none":
        return warn(f"DMARC в режиме наблюдения: {records[0]}", policy=policy)
    return ok(records[0], policy=policy)
