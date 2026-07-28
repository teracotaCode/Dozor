import os
import sys

from ..model import Status
from ..units import fmt_duration

LABELS = {Status.OK: "ok", Status.SKIP: "skip", Status.WARN: "warn", Status.FAIL: "FAIL", Status.ERROR: "ERR"}
COLORS = {Status.OK: "32", Status.SKIP: "90", Status.WARN: "33", Status.FAIL: "31", Status.ERROR: "35"}
ORDER = (Status.FAIL, Status.ERROR, Status.WARN, Status.OK, Status.SKIP)

FALLBACK = {"·": "|", "→": "->", "«": '"', "»": '"', "—": "-"}


class Console:
    def __init__(self, stream=None, verbose=False, color=None):
        self.stream = stream or sys.stdout
        self.verbose = verbose
        self.color = self.stream.isatty() and not os.environ.get("NO_COLOR") if color is None else color
        self.rich = _supports(self.stream, "·→«»—")

    def report(self, report):
        shown = [r for r in report.results if self.verbose or r.status not in (Status.OK, Status.SKIP)]
        counts = report.tally()
        tally = " · ".join(f"{counts[s]} {LABELS[s]}" for s in ORDER if counts[s])
        self.line(f"{self._paint(report.target.name, report.status)}  {report.target.url}  {fmt_duration(report.elapsed)}")
        self.line(f"  {tally}")
        width = max((len(r.name) for r in shown), default=0)
        for result in sorted(shown, key=lambda r: (-r.status, r.name)):
            label = self._paint(f"{LABELS[result.status]:>4}", result.status)
            self.line(f"  {label}  {result.name:<{width}}  {result.outcome.summary}")
        self.line("")

    def summary(self, reports):
        counts = dict.fromkeys(Status, 0)
        for report in reports:
            for status, count in report.tally().items():
                counts[status] += count
        total = sum(counts.values())
        parts = " · ".join(f"{counts[s]} {LABELS[s]}" for s in ORDER if counts[s])
        self.line(f"итого: целей {len(reports)}, проверок {total} — {parts}")

    def error(self, message):
        print(self._safe(message), file=sys.stderr)

    def _paint(self, text, status):
        return f"\033[{COLORS[status]}m{text}\033[0m" if self.color else text

    def line(self, text):
        print(self._safe(text), file=self.stream)

    def _safe(self, text):
        if self.rich:
            return text
        for char, plain in FALLBACK.items():
            text = text.replace(char, plain)
        encoding = getattr(self.stream, "encoding", None) or "ascii"
        return text.encode(encoding, "replace").decode(encoding)


def _supports(stream, chars):
    encoding = getattr(stream, "encoding", None)
    if not encoding:
        return False
    try:
        chars.encode(encoding)
    except UnicodeEncodeError:
        return False
    return True
