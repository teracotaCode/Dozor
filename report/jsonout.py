import json
from datetime import datetime, timezone


def dump(reports, stream):
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "targets": [_target(report) for report in reports],
    }
    json.dump(payload, stream, ensure_ascii=False, indent=2)
    stream.write("\n")


def _target(report):
    return {
        "name": report.target.name,
        "url": report.target.url,
        "profile": report.target.profile,
        "status": report.status.name.lower(),
        "elapsed": round(report.elapsed, 3),
        "checks": [
            {
                "name": result.name,
                "status": result.status.name.lower(),
                "summary": result.outcome.summary,
                "detail": result.outcome.detail,
                "elapsed": round(result.elapsed, 3),
            }
            for result in report.results
        ],
    }
