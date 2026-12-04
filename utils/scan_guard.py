"""Abuse protection for the public POST /scan endpoint.

Quantum Vault is open for guest testing (Firebase anonymous auth), so every
scan request passes three gates before the pipeline runs:

1. :func:`validate_target` — public DNS hostnames only. Rejects IP literals,
   ``localhost``, single-label names and anything that resolves to a private,
   loopback, link-local, reserved or multicast address (SSRF guard).
2. :class:`RateLimiter` — sliding-window quota per client IP and per user id.
   Anonymous users get a smaller daily quota than signed-up users.
3. :data:`SCAN_SLOTS` — a semaphore capping concurrent scans per instance.

The limiter is in-memory, so it is per Cloud Run instance. That is acceptable
for an MVP; set ``--max-instances`` low on deploy to keep it meaningful.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Optional

from fastapi import HTTPException

logger = logging.getLogger("scan_guard")

# ── Quotas ────────────────────────────────────────────────────────────────────

WINDOW_SECONDS = 24 * 60 * 60
ANON_SCANS_PER_WINDOW = 5
USER_SCANS_PER_WINDOW = 20
IP_SCANS_PER_WINDOW = 15
MAX_CONCURRENT_SCANS = 3
ALLOWED_PORTS = frozenset({443})

_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$"
)


def normalise_target(raw: str) -> str:
    """Strip scheme, path, port and whitespace so users can paste a URL.

    Args:
        raw: What the user typed, e.g. ``"https://Example.com/login"``.

    Returns:
        Lower-case bare hostname, e.g. ``"example.com"``.
    """
    t = raw.strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    t = t.rsplit("@", 1)[-1]
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.rstrip(".")


def _is_public_ip(addr: str) -> bool:
    """Return True only for globally routable unicast addresses."""
    ip = ipaddress.ip_address(addr)
    return ip.is_global and not ip.is_multicast


def validate_target(
    raw: str,
    port: int = 443,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Validate a scan target and return the normalised hostname.

    Args:
        raw: User-supplied target (hostname or URL).
        port: Requested TLS port. Only 443 is allowed publicly.
        resolver: Injectable DNS resolver (tests); defaults to getaddrinfo.

    Returns:
        Normalised hostname that is safe to scan.

    Raises:
        HTTPException 400: Target is malformed, an IP literal, or not public.
    """
    target = normalise_target(raw)
    if not target:
        raise HTTPException(status_code=400, detail="Enter a domain to scan, e.g. example.com")

    if port not in ALLOWED_PORTS:
        raise HTTPException(status_code=400, detail="Only port 443 can be scanned in the public demo.")

    try:
        ipaddress.ip_address(target.strip("[]"))
        raise HTTPException(status_code=400, detail="Please enter a domain name, not an IP address.")
    except ValueError:
        pass

    if not _HOSTNAME_RE.match(target):
        raise HTTPException(status_code=400, detail=f"'{target}' is not a valid public domain name.")

    resolve = resolver or _resolve
    try:
        addresses = resolve(target)
    except OSError:
        raise HTTPException(status_code=400, detail=f"Could not resolve '{target}'. Check the spelling.")

    if not addresses or not all(_is_public_ip(a) for a in addresses):
        logger.warning("Rejected non-public target %s -> %s", target, addresses)
        raise HTTPException(status_code=400, detail=f"'{target}' does not point to a public internet address.")

    return target


def _resolve(host: str) -> list[str]:
    """Resolve a hostname to all of its IPv4/IPv6 addresses."""
    infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


# ── Rate limiting ─────────────────────────────────────────────────────────────


class RateLimiter:
    """Thread-safe sliding-window counter keyed by arbitrary strings."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        """Create an empty limiter.

        Args:
            clock: Monotonic time source; injectable for tests.
        """
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def remaining(self, key: str, limit: int, window: float = WINDOW_SECONDS) -> int:
        """Return how many hits ``key`` has left in the current window."""
        with self._lock:
            return max(0, limit - len(self._prune(key, window)))

    def hit(self, key: str, limit: int, window: float = WINDOW_SECONDS) -> bool:
        """Record a hit for ``key`` if under ``limit``.

        Returns:
            True if the hit was allowed and recorded, False if over quota.
        """
        with self._lock:
            q = self._prune(key, window)
            if len(q) >= limit:
                return False
            q.append(self._clock())
            return True

    def _prune(self, key: str, window: float) -> deque[float]:
        """Drop timestamps older than the window and return the deque."""
        q = self._hits[key]
        cutoff = self._clock() - window
        while q and q[0] <= cutoff:
            q.popleft()
        return q


LIMITER = RateLimiter()
SCAN_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)


def is_anonymous(user: dict) -> bool:
    """True when the Firebase token was issued to an anonymous (guest) user."""
    return (user.get("firebase") or {}).get("sign_in_provider") == "anonymous"


def client_ip(forwarded_for: Optional[str], fallback: Optional[str]) -> str:
    """Best-effort client IP: first X-Forwarded-For hop (Cloud Run), else socket peer."""
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return fallback or "unknown"


def enforce_quota(user: dict, ip: str, limiter: RateLimiter = LIMITER) -> None:
    """Charge one scan against the user's and the IP's quotas.

    Raises:
        HTTPException 429: Either quota is exhausted. The message tells guests
        that creating a free account raises their limit.
    """
    anon = is_anonymous(user)
    user_limit = ANON_SCANS_PER_WINDOW if anon else USER_SCANS_PER_WINDOW
    user_key = f"uid:{user.get('uid')}"
    ip_key = f"ip:{ip}"

    if limiter.remaining(user_key, user_limit) == 0 or limiter.remaining(ip_key, IP_SCANS_PER_WINDOW) == 0:
        hint = " Create a free account to raise your limit." if anon else ""
        raise HTTPException(
            status_code=429,
            detail=f"Daily scan limit reached for this demo.{hint} Try again tomorrow.",
        )
    limiter.hit(user_key, user_limit)
    limiter.hit(ip_key, IP_SCANS_PER_WINDOW)
