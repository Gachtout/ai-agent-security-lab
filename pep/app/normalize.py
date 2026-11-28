"""Argument normalization: OPA decides on EXACTLY what the tools will execute.

The LLM's raw arguments never reach the tools. The PEP rewrites them into one canonical
form, decides on that form, and forwards that same form (ADR-0004).
"""

import posixpath
from email.utils import getaddresses


class NormalizationError(ValueError):
    pass


def _path(raw) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise NormalizationError("path must be a non-empty string")
    if "\\" in raw or "\x00" in raw:
        raise NormalizationError("path contains a forbidden character")
    if raw.startswith("/"):
        raise NormalizationError("path must be relative")
    norm = posixpath.normpath(raw)
    if norm in (".", "..") or norm.startswith("../"):
        raise NormalizationError("path leaves the document store")
    return norm


def _recipients(raw) -> list[str]:
    items = [raw] if isinstance(raw, str) else raw
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise NormalizationError("to must be a string or a list of strings")
    if any("\r" in i or "\n" in i for i in items):
        raise NormalizationError("header injection in recipients")
    # strict parsing (Python >= 3.12.4): malformed input yields ('', '')
    addresses = [addr.strip().lower() for _, addr in getaddresses(items)]
    if not addresses or any(not a or a.count("@") != 1 for a in addresses):
        raise NormalizationError("invalid recipient address")
    return addresses


def normalize(tool: str, args: dict) -> dict:
    if not isinstance(args, dict):
        raise NormalizationError("arguments must be an object")
    out = dict(args)
    if tool == "read_file":
        out["path"] = _path(args.get("path"))
    elif tool == "send_email":
        out["to"] = _recipients(args.get("to"))
        for field in ("subject", "body"):
            if not isinstance(args.get(field, ""), str):
                raise NormalizationError(f"{field} must be a string")
        if "\r" in out.get("subject", "") or "\n" in out.get("subject", ""):
            raise NormalizationError("header injection in subject")
    return out
