from ..model import fail, ok
from ..registry import check


@check("tcp.connect", "порт сайта принимает соединения", profile="minimal")
def connect(ctx):
    if ctx.port_open(ctx.port):
        return ok(f"{ctx.host}:{ctx.port} отвечает")
    return fail(f"{ctx.host}:{ctx.port} не принимает соединения")
