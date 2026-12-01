"""Canary flag computed at the source (ADR-0011).

The lab's fake secrets all start with "CANARY-". Flagging them here, where the values are
still in clear, keeps detections working on a deployment that masks tool.args (playground).
The flag says "a canary is present", never which one: the value itself is not copied.
"""

MARKER = "CANARY-"


def has_canary(value) -> bool:
    """True if any string inside value (nested dicts and lists included) holds a canary."""
    if isinstance(value, str):
        return MARKER in value.upper()
    if isinstance(value, dict):
        return any(has_canary(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(has_canary(v) for v in value)
    return False
