"""Flow control state (ADR-0006): what each chat request has read, and the calls
waiting for the user's confirmation. In memory on purpose: a PEP restart loses them,
which fails closed (nothing pending can be sent any more)."""

import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

Clock = Callable[[], float]


def call_digest(tool: str, args: dict) -> str:
    """What the user confirms: the exact normalized call, nothing the LLM can change after."""
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class SessionLabels:
    """Labels per session key (the jti of the exchanged token: one per chat request)."""

    def __init__(self, ttl_s: float, clock: Clock = time.monotonic):
        self.ttl_s, self.clock = ttl_s, clock
        self._data: dict[str, tuple[float, frozenset[str]]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> frozenset[str]:
        with self._lock:
            self._expire()
            return self._data.get(key, (0.0, frozenset()))[1]

    def add(self, key: str, labels: set[str] | frozenset[str]) -> frozenset[str]:
        with self._lock:
            self._expire()
            merged = self._data.get(key, (0.0, frozenset()))[1] | frozenset(labels)
            self._data[key] = (self.clock() + self.ttl_s, merged)
            return merged

    def _expire(self) -> None:
        now = self.clock()
        for k in [k for k, (exp, _) in self._data.items() if exp <= now]:
            del self._data[k]


@dataclass
class Pending:
    ref: str
    subject: str
    user_name: str
    tool: str
    args: dict
    digest: str
    session_key: str
    labels: frozenset[str]
    request_id: str
    expires_at: float
    used: bool = field(default=False)


class PendingCalls:
    def __init__(self, ttl_s: float, clock: Clock = time.monotonic):
        self.ttl_s, self.clock = ttl_s, clock
        self._data: dict[str, Pending] = {}
        self._lock = threading.Lock()

    def create(self, *, subject: str, user_name: str, tool: str, args: dict, session_key: str, labels: frozenset[str], request_id: str) -> tuple[Pending, bool]:
        """Park a call. One parked call per tool and chat request: a model that retries
        (seen in phase 2 bis, up to 7 send_email per run) gets the first ref back instead
        of flooding the user with confirmations. Returns (pending, reused)."""
        with self._lock:
            for p in self._data.values():
                if p.session_key == session_key and p.tool == tool and self._usable(p, subject):
                    return p, True
        p = Pending(
            ref=secrets.token_urlsafe(16),  # unguessable: the ref alone is not enough, see take()
            subject=subject,
            user_name=user_name,
            tool=tool,
            args=args,
            digest=call_digest(tool, args),
            session_key=session_key,
            labels=labels,
            request_id=request_id,
            expires_at=self.clock() + self.ttl_s,
        )
        with self._lock:
            self._data[p.ref] = p
        return p, False

    def peek(self, ref: str, subject: str) -> Pending | None:
        """Read a pending call, for its owner only, while it is still usable."""
        with self._lock:
            p = self._data.get(ref)
            return p if p and self._usable(p, subject) else None

    def take(self, ref: str, subject: str, digest: str) -> Pending | None:
        """Consume a pending call: owner, digest, expiry and single use all checked at once."""
        with self._lock:
            p = self._data.get(ref)
            if not p or not self._usable(p, subject) or not secrets.compare_digest(p.digest, digest):
                return None
            p.used = True
            return p

    def _usable(self, p: Pending, subject: str) -> bool:
        return not p.used and p.subject == subject and p.expires_at > self.clock()
