from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass

from cbws.sdk import __version__

USER_AGENT = f"python-cbws/{__version__}"


@dataclass(frozen=True)
class Response:
    status: int
    content_type: str
    body: bytes


class TransportError(Exception):
    """The request did not reach the server, or its answer did not come back.

    Only these are retried: an answer, whatever its status, is the server's
    decision.
    """


def request(
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 10.0,
) -> Response:
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    req.add_header("User-Agent", USER_AGENT)
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return Response(resp.status, resp.headers.get("Content-Type", ""), resp.read(1 << 20))
    except urllib.error.HTTPError as err:
        return Response(err.code, err.headers.get("Content-Type", ""), err.read(1 << 20))
    except (urllib.error.URLError, OSError) as err:
        raise TransportError(str(err)) from err


def request_with_retry(
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    attempts: int = 4,
    attempt_timeout: float = 10.0,
    budget: float = 30.0,
    initial_backoff: float = 0.25,
    max_backoff: float = 2.0,
) -> Response:
    """Sends a request, retrying transport failures within a time budget.

    The defaults are sized against an endpoint that answers in well under a
    second: a single attempt is cut off long before a stalled connection
    would give up on its own, and the whole exchange still fits inside the
    deadline a caller typically allows.
    """
    deadline = time.monotonic() + budget
    backoff = initial_backoff
    for attempt in range(attempts):
        remaining = deadline - time.monotonic()
        try:
            return request(url, data=data, headers=headers, timeout=min(attempt_timeout, remaining))
        except TransportError:
            if attempt == attempts - 1 or time.monotonic() + backoff >= deadline:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, max_backoff)
    raise AssertionError("unreachable")
