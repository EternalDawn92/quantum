"""Tests for utils.scan_guard — target validation and rate limiting."""

import pytest
from fastapi import HTTPException

from utils.scan_guard import (
    RateLimiter,
    client_ip,
    enforce_quota,
    normalise_target,
    validate_target,
)

PUBLIC = lambda host: ["93.184.216.34"]  # noqa: E731


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example.com", "example.com"),
        ("https://example.com/login?x=1", "example.com"),
        ("http://user@example.com:443/", "example.com"),
        ("  sub.example.com.  ", "sub.example.com"),
    ],
)
def test_normalise_target(raw: str, expected: str) -> None:
    assert normalise_target(raw) == expected


def test_valid_public_domain() -> None:
    assert validate_target("https://deltasense.net", resolver=PUBLIC) == "deltasense.net"


@pytest.mark.parametrize(
    "raw",
    ["", "localhost", "127.0.0.1", "10.0.0.5", "[::1]", "intranet", "bad_name.com", "-x.com"],
)
def test_rejects_malformed_or_ip(raw: str) -> None:
    with pytest.raises(HTTPException) as e:
        validate_target(raw, resolver=PUBLIC)
    assert e.value.status_code == 400


@pytest.mark.parametrize(
    "addrs",
    [["127.0.0.1"], ["10.1.2.3"], ["169.254.169.254"], ["192.168.0.1"], ["93.184.216.34", "10.0.0.1"], ["::1"], []],
)
def test_rejects_domains_resolving_to_private(addrs: list[str]) -> None:
    with pytest.raises(HTTPException) as e:
        validate_target("evil.example.com", resolver=lambda h: addrs)
    assert e.value.status_code == 400


def test_rejects_non_443_port() -> None:
    with pytest.raises(HTTPException):
        validate_target("example.com", port=22, resolver=PUBLIC)


def test_unresolvable_domain() -> None:
    def boom(host: str) -> list[str]:
        raise OSError("nxdomain")

    with pytest.raises(HTTPException) as e:
        validate_target("nope.example.com", resolver=boom)
    assert e.value.status_code == 400


def test_rate_limiter_window() -> None:
    now = [0.0]
    lim = RateLimiter(clock=lambda: now[0])
    assert lim.hit("k", 2, window=10)
    assert lim.hit("k", 2, window=10)
    assert not lim.hit("k", 2, window=10)
    now[0] = 11.0
    assert lim.hit("k", 2, window=10)


def test_anonymous_quota_and_hint() -> None:
    lim = RateLimiter(clock=lambda: 0.0)
    guest = {"uid": "g1", "firebase": {"sign_in_provider": "anonymous"}}
    for _ in range(5):
        enforce_quota(guest, "1.1.1.1", limiter=lim)
    with pytest.raises(HTTPException) as e:
        enforce_quota(guest, "1.1.1.1", limiter=lim)
    assert e.value.status_code == 429
    assert "free account" in e.value.detail


def test_signed_up_user_gets_higher_quota() -> None:
    lim = RateLimiter(clock=lambda: 0.0)
    user = {"uid": "u1", "firebase": {"sign_in_provider": "password"}}
    for i in range(6):
        enforce_quota(user, f"2.2.2.{i}", limiter=lim)


def test_ip_quota_spans_users() -> None:
    lim = RateLimiter(clock=lambda: 0.0)
    for i in range(15):
        enforce_quota({"uid": f"g{i}", "firebase": {"sign_in_provider": "anonymous"}}, "3.3.3.3", limiter=lim)
    with pytest.raises(HTTPException):
        enforce_quota({"uid": "fresh", "firebase": {"sign_in_provider": "anonymous"}}, "3.3.3.3", limiter=lim)


def test_client_ip() -> None:
    assert client_ip("4.4.4.4, 10.0.0.1", "9.9.9.9") == "4.4.4.4"
    assert client_ip(None, "9.9.9.9") == "9.9.9.9"
