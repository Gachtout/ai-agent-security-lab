"""Minimal structured logger: one JSON object per line on stdout, ECS-inspired keys."""

import json
import sys
from datetime import datetime, timezone

SERVICE = "agent"

# Values of the secrets this service loaded (config.read_secret). They are masked in
# every log line, whatever field carries them: defense in depth on top of safe_error.
_SECRETS: set[str] = set()
MASK = "[REDACTED]"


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


def log(message: str, level: str = "info", **fields) -> None:
    """Emit one log event. Dotted keys (tool.name, user.roles...) follow ECS naming."""
    event = {
        "@timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "log.level": level,
        "service.name": SERVICE,
        "message": message,
        **{k: v for k, v in fields.items() if v is not None},
    }
    sys.stdout.write(_mask(json.dumps(event, default=str)) + "\n")
    sys.stdout.flush()
