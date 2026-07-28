import re

_STEP = re.compile(r"(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)?")
_SECONDS = {"ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0, "w": 604800.0}

_SIZE = re.compile(r"^(\d+(?:\.\d+)?)\s*(b|k|kb|m|mb|g|gb)?$")
_BYTES = {"b": 1, "k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3}


def duration(value):
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().lower()
    total, pos, seen = 0.0, 0, False
    for m in _STEP.finditer(text):
        if m.start() != pos:
            break
        total += float(m.group(1)) * _SECONDS[m.group(2) or "s"]
        pos, seen = m.end(), True
    if not seen or pos != len(text):
        raise ValueError(f"не разобрать длительность: {value!r}")
    return total


def days(value):
    if isinstance(value, (int, float)):
        return float(value)
    return duration(value) / 86400.0


def size(value):
    if isinstance(value, int):
        return value
    m = _SIZE.match(str(value).strip().lower())
    if not m:
        raise ValueError(f"не разобрать размер: {value!r}")
    return int(float(m.group(1)) * _BYTES[m.group(2) or "b"])


def fmt_duration(sec):
    if sec < 1:
        return f"{sec * 1000:.0f}ms"
    if sec < 10:
        return f"{sec:.1f}s"
    return f"{sec:.0f}s"


def fmt_size(n):
    if n < 1024:
        return f"{n}B"
    if n < 1024**2:
        return f"{n / 1024:.1f}KB"
    return f"{n / 1024**2:.1f}MB"


def plural(n, one, few, many):
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def fmt_days(n):
    n = int(n)
    return f"{n} {plural(n, 'день', 'дня', 'дней')}"
