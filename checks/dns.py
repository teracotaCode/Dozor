from ..model import fail, ok, skip, warn
from ..net.dnsclient import DnsError
from ..registry import check


@check("dns.a", "домен резолвится в A-записи", profile="minimal")
def a(ctx):
    answer = ctx.dns("A")
    if not answer:
        return fail(f"нет A-записей, DNS ответил {answer.rcode}", rcode=answer.rcode)
    return ok(", ".join(answer.values), addresses=answer.values, ttl=min(r.ttl for r in answer.records))


@check("dns.aaaa", "домен доступен по IPv6", profile="deep")
def aaaa(ctx):
    answer = ctx.dns("AAAA")
    if not answer:
        return warn("нет AAAA — из IPv6-only сетей сайт не откроется")
    return ok(", ".join(answer.values), addresses=answer.values)


@check("dns.ns", "зона делегирована минимум на два сервера")
def ns(ctx):
    hosts = _nameservers(ctx)
    if not hosts:
        return fail(f"у {ctx.domain} нет NS-записей")
    if len(hosts) < 2:
        return warn(f"единственный NS: {hosts[0]}", nameservers=hosts)
    return ok(", ".join(hosts), nameservers=hosts)


@check("dns.ns_change", "делегирование не менялось с прошлого запуска")
def ns_change(ctx):
    hosts = _nameservers(ctx)
    if not hosts:
        return skip("NS не получены")
    before = ctx.recall("nameservers")
    ctx.remember("nameservers", hosts)
    if before is None:
        return ok("эталон записан")
    if before != hosts:
        return warn(f"NS сменились, было: {', '.join(before)}", was=before, now=hosts)
    return ok("без изменений")


@check("dns.soa", "зона отдаёт SOA", profile="deep")
def soa(ctx):
    answer = ctx.dns("SOA", ctx.domain)
    if not answer:
        return fail(f"нет SOA у {ctx.domain}, DNS ответил {answer.rcode}")
    record = answer.values[0]
    return ok(f"serial {record['serial']}, primary {record['mname']}", **record)


@check("dns.caa", "CAA ограничивает круг удостоверяющих центров", profile="deep")
def caa(ctx):
    answer = ctx.dns("CAA", ctx.domain)
    if not answer:
        return warn("CAA не настроена — сертификат может выпустить любой УЦ")
    return ok("; ".join(answer.values), records=answer.values)


@check("dns.consistency", "все резолверы отдают одинаковые адреса", profile="deep")
def consistency(ctx):
    servers = ctx.settings.resolver.servers
    if len(servers) < 2:
        return skip("настроен единственный резолвер")
    seen = {}
    for server in servers:
        try:
            seen[server] = sorted(ctx.dns("A", server=server).values)
        except DnsError:
            continue
    if not seen:
        return fail("ни один резолвер не ответил")
    variants = {tuple(v) for v in seen.values()}
    if len(variants) > 1:
        detail = "; ".join(f"{srv} → {', '.join(v) or 'пусто'}" for srv, v in seen.items())
        return warn(f"резолверы расходятся: {detail}", answers=seen)
    return ok(f"{len(seen)} резолвера сходятся", answers=seen)


def _nameservers(ctx):
    return sorted(v.lower().rstrip(".") for v in ctx.dns("NS", ctx.domain).values)
