import ssl
from datetime import datetime, timezone

from ..model import fail, ok, skip, warn
from ..net import tlsinfo
from ..registry import check
from ..units import days, fmt_days

WEAK_CIPHERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")


@check("tls.handshake", "TLS-соединение устанавливается", profile="minimal", https=True)
def handshake(ctx):
    info = ctx.tls()
    return ok(f"{info.version}, {info.cipher}", version=info.version, cipher=info.cipher, bits=info.bits)


@check("tls.chain", "цепочку принимают системные корневые сертификаты", https=True)
def chain(ctx):
    info = ctx.tls()
    if info.verified:
        return ok(f"выдан {info.issuer or 'неизвестным УЦ'}", issuer=info.issuer)
    return fail(f"сертификат не проходит проверку: {info.verify_error}", reason=info.verify_error)


@check("tls.expiry", "запас до конца сертификата", profile="minimal", opt="expires_in", https=True)
def expiry(ctx):
    info = ctx.tls()
    if not info.cert:
        return skip(f"сертификат не разобран: {info.verify_error}")
    left = (info.not_after - ctx.now) / 86400
    threshold = days(ctx.opt("expires_in", 14))
    when = datetime.fromtimestamp(info.not_after, timezone.utc).strftime("%d.%m.%Y")
    if left < 0:
        return fail(f"сертификат истёк {when}", days_left=round(left, 1))
    if left < threshold:
        return fail(f"истекает через {fmt_days(left)}, {when}", days_left=round(left, 1))
    if left < threshold * 2:
        return warn(f"истекает через {fmt_days(left)}, {when}", days_left=round(left, 1))
    return ok(f"{fmt_days(left)} до {when}", days_left=round(left, 1))


@check("tls.rotation", "сертификат не подменили с прошлого запуска", https=True)
def rotation(ctx):
    info = ctx.tls()
    if not info.fingerprint:
        return skip("отпечаток недоступен")
    before, before_issuer = ctx.recall("tls_fingerprint"), ctx.recall("tls_issuer")
    ctx.remember("tls_fingerprint", info.fingerprint)
    ctx.remember("tls_issuer", info.issuer)
    if before is None:
        return ok("эталон записан")
    if before == info.fingerprint:
        return ok("тот же сертификат")
    if before_issuer and before_issuer != info.issuer:
        return warn(f"сертификат перевыпущен другим УЦ: было {before_issuer}, стало {info.issuer}")
    return ok(f"сертификат перевыпущен, УЦ прежний ({info.issuer})")


@check("tls.sibling_name", "сертификат покрывает соседнее имя www/apex", profile="deep", https=True)
def sibling_name(ctx):
    info = ctx.tls()
    if not info.cert:
        return skip("список имён недоступен")
    sibling = ctx.sibling_host()
    if tlsinfo.covers(info.names, sibling):
        return ok(f"покрывает {sibling}")
    return warn(f"{sibling} не покрыт сертификатом", names=info.names)


@check("tls.legacy_protocol", "устаревшие TLS 1.0 и 1.1 отключены", profile="deep", https=True)
def legacy_protocol(ctx):
    accepted, unchecked = [], []
    for label, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        supported = tlsinfo.supports_version(ctx.host, ctx.port, ctx.settings.timeout, version)
        if supported:
            accepted.append(label)
        elif supported is None:
            unchecked.append(label)
    if accepted:
        return warn("сервер принимает " + " и ".join(accepted), accepted=accepted)
    if len(unchecked) == 2:
        return skip("локальный OpenSSL собран без старых версий")
    return ok("только TLS 1.2 и выше")


@check("tls.cipher", "согласован стойкий шифр", profile="deep", https=True)
def cipher(ctx):
    info = ctx.tls()
    name = (info.cipher or "").upper()
    hit = next((w for w in WEAK_CIPHERS if w in name), None)
    if hit:
        return fail(f"слабый шифр {info.cipher}")
    if (info.bits or 0) < 128:
        return warn(f"{info.cipher}, всего {info.bits} бит")
    return ok(f"{info.cipher}, {info.bits} бит")
