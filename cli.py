from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from . import config, report, runner, units
from .registry import PROFILES, REGISTRY
from .state import Store


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="dozor",
        description="мониторинг сайтов: dns, tls, http, содержимое, домен",
    )
    parser.add_argument("urls", nargs="*", metavar="URL", help="проверить эти адреса вместо целей из конфига")
    parser.add_argument("-c", "--config", metavar="FILE", help="файл конфигурации")
    parser.add_argument("-p", "--profile", choices=PROFILES, help="перекрыть профиль всех целей")
    parser.add_argument("--only", metavar="PAT", action="append", default=[], help="только эти проверки, можно шаблоном")
    parser.add_argument("--timeout", metavar="D", help="сетевой таймаут, например 5s")
    parser.add_argument("--state", metavar="FILE", help="файл памяти между запусками")
    parser.add_argument("--no-state", action="store_true", help="не читать и не писать память между запусками")
    parser.add_argument("--json", action="store_true", help="машинный вывод")
    parser.add_argument("-v", "--verbose", action="store_true", help="показывать и успешные проверки")
    parser.add_argument("--list-checks", action="store_true", help="показать реестр проверок и выйти")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    console = report.Console(verbose=args.verbose)

    if args.list_checks:
        _list_checks(console)
        return 0

    try:
        settings, targets = _prepare(args)
    except config.ConfigError as exc:
        console.error(f"конфиг: {exc}")
        return 3

    store = Store(settings.state)
    try:
        reports = runner.run(targets, settings, store, on_report=None if args.json else console.report)
    except KeyboardInterrupt:
        console.error("прервано")
        return 130

    try:
        store.save()
    except OSError as exc:
        console.error(f"не сохранить состояние: {exc}")

    if args.json:
        report.dump(reports, sys.stdout)
    else:
        console.summary(reports)
    return runner.exit_code(reports)


def _prepare(args):
    raw = config.read(args.config) if args.config else _autoload()
    if not raw.get("target") and not args.urls:
        raise config.ConfigError("нет ни одной цели: передайте URL аргументом или опишите [[target]] в dozor.toml")

    settings, targets = config.build(raw, urls=args.urls)
    if args.timeout:
        settings.timeout = units.duration(args.timeout)
        settings.resolver.timeout = min(settings.timeout, 5.0)
    if args.no_state:
        settings.state = None
    elif args.state:
        settings.state = args.state

    if args.profile:
        targets = [replace(target, profile=args.profile) for target in targets]
    if args.only:
        targets = [replace(target, only=tuple(args.only)) for target in targets]
    return settings, targets


def _autoload():
    for name in config.DEFAULT_FILES:
        if Path(name).exists():
            return config.read(name)
    return {}


def _list_checks(console):
    rows = []
    for chk in REGISTRY.values():
        marks = f"по ключу {chk.opt}" if chk.needs_opt else PROFILES[chk.level]
        if chk.opt and not chk.needs_opt:
            marks += f" / {chk.opt}"
        rows.append((chk.name, marks, chk.title))
    names = max(len(row[0]) for row in rows)
    marks = max(len(row[1]) for row in rows)
    for name, mark, title in rows:
        console.line(f"{name:<{names}}  {mark:<{marks}}  {title}")
