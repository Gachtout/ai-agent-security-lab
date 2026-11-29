"""Minimal structured logger: one JSON object per line, ECS-inspired keys.

Every event goes to stdout (docker logs). When LOG_FILE is set, it is ALSO appended to
that file (shared lab_logs volume, read by Filebeat in phase 3, ADR-0008): the file
survives container re-creation, docker logs do not.
"""

import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

SERVICE = "tools"
LOG_FILE = os.environ.get("LOG_FILE", "")
MAX_BYTES = int(os.environ.get("LOG_FILE_MAX_BYTES", str(10 * 1024 * 1024)))
BACKUPS = 3  # pep.jsonl.1 .. .3; Filebeat follows renamed files

_lock = threading.Lock()


def _rotate(path: Path) -> None:
    for i in range(BACKUPS - 1, 0, -1):
        older = path.with_name(f"{path.name}.{i}")
        if older.exists():
            older.replace(path.with_name(f"{path.name}.{i + 1}"))
    path.replace(path.with_name(f"{path.name}.1"))


def _to_file(line: str) -> None:
    path = Path(LOG_FILE)
    try:
        with _lock:
            if path.exists() and path.stat().st_size >= MAX_BYTES:
                _rotate(path)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
    except OSError as exc:  # never break a request because the log volume is missing or full
        sys.stderr.write(json.dumps({"service.name": SERVICE, "log.level": "error", "message": f"log file write failed: {exc}"}) + "\n")


def log(message: str, level: str = "info", **fields) -> None:
    """Emit one log event. Dotted keys (tool.name, user.roles...) follow ECS naming.

    A key must never be both a value and a prefix of another key (e.g. "decision" and
    "decision.id"): Elasticsearch cannot map a field that is a leaf and an object at once.
    """
    event = {
        "@timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "log.level": level,
        "service.name": SERVICE,
        "message": message,
        **{k: v for k, v in fields.items() if v is not None},
    }
    line = json.dumps(event, default=str) + "\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    if LOG_FILE:
        _to_file(line)
