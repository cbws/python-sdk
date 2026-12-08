from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from cbws.sdk.auth.token import ReuseTokenSource, Token

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_reuse_source_fetches_once_for_concurrent_callers() -> None:
    fetches = 0
    start = threading.Barrier(8)

    def fetch() -> Token:
        nonlocal fetches
        fetches += 1
        time.sleep(0.05)  # long enough for every caller to arrive meanwhile
        return Token("shared", expiry=datetime.now(timezone.utc) + timedelta(minutes=5))

    source = ReuseTokenSource(fetch)

    def call() -> str:
        start.wait()
        return source.token().access_token

    with ThreadPoolExecutor(max_workers=8) as pool:
        tokens = list(pool.map(lambda _: call(), range(8)))

    assert tokens == ["shared"] * 8
    assert fetches == 1


def test_token_without_expiry_is_valid() -> None:
    assert Token("t").valid(NOW)


def test_empty_token_is_invalid() -> None:
    assert not Token("").valid(NOW)


def test_token_expiring_within_delta_is_invalid() -> None:
    assert not Token("t", expiry=NOW + timedelta(seconds=5)).valid(NOW)
    assert Token("t", expiry=NOW + timedelta(seconds=30)).valid(NOW)


def test_reuse_source_fetches_once_per_lifetime() -> None:
    now = [NOW]
    fetched: list[Token] = []

    def fetch() -> Token:
        token = Token(f"t{len(fetched)}", expiry=now[0] + timedelta(minutes=1))
        fetched.append(token)
        return token

    source = ReuseTokenSource(fetch, now=lambda: now[0])
    assert source.token().access_token == "t0"
    assert source.token().access_token == "t0"
    now[0] += timedelta(minutes=2)
    assert source.token().access_token == "t1"
    assert len(fetched) == 2
