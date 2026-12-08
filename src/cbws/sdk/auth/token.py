from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

# How long before its expiry a token is treated as expired, so a call never
# sets out with a token that lapses on the way.
EXPIRY_DELTA = timedelta(seconds=10)


@dataclass(frozen=True)
class Token:
    access_token: str
    token_type: str = "Bearer"
    # None means the token does not expire, or that its source cannot tell.
    expiry: datetime | None = None

    def valid(self, now: datetime | None = None) -> bool:
        if not self.access_token:
            return False
        if self.expiry is None:
            return True
        now = now or datetime.now(timezone.utc)
        return now < self.expiry - EXPIRY_DELTA

    def authorization(self) -> str:
        """The value of the Authorization header that carries the token.

        The scheme is spelled the way servers match it, whatever case the
        token endpoint answered in. CBWS Accounts answers "bearer", and the
        mesh only reads a token after "Bearer ", so a token sent as "bearer"
        reaches it without an identity and is refused. An empty type is a
        bearer token, as in the Go SDK.
        """
        scheme = _SCHEMES.get(self.token_type.lower(), self.token_type) or "Bearer"
        return f"{scheme} {self.access_token}"


_SCHEMES = {"bearer": "Bearer", "mac": "MAC", "basic": "Basic"}


class TokenSource(Protocol):
    def token(self) -> Token: ...


class StaticTokenSource:
    """Hands out one token, for a caller that obtained it elsewhere."""

    def __init__(self, token: Token) -> None:
        self._token = token

    def token(self) -> Token:
        return self._token


class ReuseTokenSource:
    """Holds the token of another source until it is no longer valid.

    Sources that mint tokens over the network are wrapped in it, so that a
    token is fetched once per lifetime rather than once per call. It is safe
    to share between threads; only one of them fetches at a time.
    """

    def __init__(
        self,
        fetch: Callable[[], Token],
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._fetch = fetch
        self._now = now
        self._lock = threading.Lock()
        self._token: Token | None = None

    def token(self) -> Token:
        with self._lock:
            if self._token is None or not self._token.valid(self._now()):
                self._token = self._fetch()
            return self._token
