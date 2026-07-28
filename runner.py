from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from .context import Ctx
from .model import CheckResult, Status, TargetReport, error, fail
from .net import NetworkError
from .registry import select


def run(targets, settings, store, on_report=None):
    reports = []
    with ThreadPoolExecutor(max_workers=settings.concurrency) as pool:
        queued = []
        for target in targets:
            ctx = Ctx(target, settings, store.bucket(target.url))
            futures = [pool.submit(_execute, chk, ctx) for chk in select(target)]
            queued.append((target, time.perf_counter(), futures))
        for target, started, futures in queued:
            report = TargetReport(target, [f.result() for f in futures], time.perf_counter() - started)
            if on_report:
                on_report(report)
            reports.append(report)
    return reports


def _execute(chk, ctx):
    started = time.perf_counter()
    try:
        outcome = chk.fn(ctx)
    except NetworkError as exc:
        outcome = fail(str(exc))
    except OSError as exc:
        outcome = fail(f"сеть недоступна: {exc}")
    except Exception as exc:
        outcome = error(f"{type(exc).__name__}: {exc}")
    return CheckResult(chk.name, outcome, time.perf_counter() - started)


def exit_code(reports):
    worst = max((report.status for report in reports), default=Status.OK)
    if worst >= Status.FAIL:
        return 2
    return 1 if worst == Status.WARN else 0
