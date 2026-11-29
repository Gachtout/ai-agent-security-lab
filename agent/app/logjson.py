"""Minimal structured logger: one JSON object per line, ECS-inspired keys.

Every event goes to stdout (docker logs). When LOG_FILE is set, it is ALSO appended to
that file (per-service log volume, read by Filebeat in phase 3, ADR-0008): the file
survives container re-creation, docker logs do not. Both get the same masked line.
"""

import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

SERVICE = "agent"

# Values of the secrets this service loaded (config.read_secret). They are masked in
# every log line, whatever field carries them: defense in depth on top of safe_error.
_SECRETS: set[str] = set()
MASK = "[REDACTED]"

LOG_FILE = os.environ.get("LOG_FILE", "")
MAX_BYTES = int(os.environ.get("LOG_FILE_MAX_BYTES", str(10 * 1024 * 1024)))
BACKUPS = 3  # <service>.jsonl.1 .. .3; Filebeat follows renamed files
_lock = threading.Lock()


def register_secret(value: str) -> None:
    # Very short values would mask ordinary words: never register them.
    if len(value) >= 8:
        _SECRETS.add(value)


def _mask(text: str) -> str:
    for value in _SECRETS:
        text = text.replace(value, MASK)
    return text


def safe_error(exc: BaseException) -> str:
    """Loggable error text. httpx errors carry URLs and bodies (where a provider could
    put a key): only their type and HTTP status are kept. Other errors are messages
    written by this code base (auth, policy), kept but masked and truncated."""
    import httpx  # local import: keeps the logger usable without httpx

    if isinstance(exc, httpx.HTTPStatusError):
        return f"{type(exc).__name__}: HTTP {exc.response.status_code}"
    if isinstance(exc, httpx.HTTPError):
        return type(exc).__name__
    return _mask(str(exc))[:300]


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
        sys.stderr.write(json.dumps({"service.name": SERVICE, "log.level": "error", "message": f"log file write failed: {type(exc).__name__}"}) + "\n")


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
    line = _mask(json.dumps(event, default=str)) + "\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    if LOG_FILE:
        _to_file(line)
