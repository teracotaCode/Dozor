from __future__ import annotations

import hashlib
import socket
import ssl
import time
from dataclasses import dataclass


@dataclass(slots=True)
class TlsInfo:
    host: str
    port: int
    version: str | None = None
    cipher: str | None = None
    bits: int | None = None
    cert: dict | None = None
    fingerprint: str | None = None
    verified: bool = False
    verify_error: str | None = None
    handshake: float = 0.0

    @property
    def not_after(self):
        return ssl.cert_time_to_seconds(self.cert["notAfter"]) if self.cert else None

    @property
    def issuer(self):
        for rdn in self.cert.get("issuer", ()) if self.cert else ():
            for key, value in rdn:
                if key == "organizationName":
                    return value
        return None

    @property
    def names(self):
        alt = self.cert.get("subjectAltName", ()) if self.cert else ()
        return [value.lower() for kind, value in alt if kind == "DNS"]


def context(verify):
    if verify:
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def describe(sock, host, port, verified, verify_error=None):
    der = sock.getpeercert(True)
    cipher, _, bits = sock.cipher() or (None, None, None)
    return TlsInfo(
        host=host,
        port=port,
        version=sock.version(),
        cipher=cipher,
        bits=bits,
        cert=sock.getpeercert() if verified else None,
        fingerprint=hashlib.sha256(der).hexdigest() if der else None,
        verified=verified,
        verify_error=verify_error,
    )


def inspect(host, port, timeout, verify=True):
    reason = None
    if verify:
        try:
            return _probe(host, port, timeout, True)
        except ssl.SSLCertVerificationError as exc:
            reason = exc.verify_message or str(exc)
        except ssl.SSLError as exc:
            reason = exc.reason or str(exc)
    info = _probe(host, port, timeout, False)
    info.verify_error = reason
    return info


def _probe(host, port, timeout, verify):
    started = time.perf_counter()
    with socket.create_connection((host, port), timeout) as raw:
        with context(verify).wrap_socket(raw, server_hostname=host) as sock:
            info = describe(sock, host, port, verify)
    info.handshake = time.perf_counter() - started
    return info


def supports_version(host, port, timeout, version):
    ctx = context(False)
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return True
    except TimeoutError:
        return None
    except (ssl.SSLError, OSError):
        return False


def covers(names, host):
    host = host.lower().rstrip(".")
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and host.split(".", 1)[-1] == name[2:] and host.count(".") == name.count("."):
            return True
    return False
