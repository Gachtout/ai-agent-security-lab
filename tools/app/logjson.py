"""Minimal structured logger: one JSON object per line on stdout, ECS-inspired keys."""

import json
import sys
from datetime import datetime, timezone

SERVICE = "tools"


def log(message: str, level: str = "info", **fields) -> None:
    """Emit one log event. Dotted keys (tool.name, user.roles...) follow ECS naming."""
    event = {
        "@timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "log.level": level,
        "service.name": SERVICE,
        "message": message,
        **{k: v for k, v in fields.items() if v is not None},
    }
    sys.stdout.write(json.dumps(event, default=str) + "\n")
    sys.stdout.flush()
