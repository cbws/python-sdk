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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hands a redirect back as the answer instead of following it.

    urllib re-sends every header of a request to wherever a redirect points,
    on any host and over plain HTTP, so a header carrying a credential would
    follow it. No endpoint the SDK talks to redirects.
    """

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def build_opener(direct: bool = False) -> urllib.request.OpenerDirector:
    """Builds an opener that never follows a redirect.

    A direct opener bypasses the proxies the environment names. It is for
    the link-local metadata endpoint, which is never behind a proxy; a proxy
    would otherwise see the tokens it hands out. An empty ProxyHandler is
    what keeps urllib from adding one that reads the environment.
    """
    if direct:
        return urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(_NoRedirect())


_opener = build_opener()
_direct_opener = build_opener(direct=True)


def request(
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 10.0,
    direct: bool = False,
) -> Response:
    """Sends a request and returns the answer, whatever its status.

    direct bypasses any proxy the environment names.
    """
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    req.add_header("User-Agent", USER_AGENT)
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    opener = _direct_opener if direct else _opener
    try:
        with opener.open(req, timeout=timeout) as resp:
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
    direct: bool = False,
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
        # A sleep can overrun the deadline it was checked against, and
        # urllib refuses a timeout that is not positive.
        if remaining <= 0:
            raise TransportError(f"no answer from {url} within {budget:g}s")
        try:
            return request(
                url,
                data=data,
                headers=headers,
                timeout=min(attempt_timeout, remaining),
                direct=direct,
            )
        except TransportError:
            if attempt == attempts - 1 or time.monotonic() + backoff >= deadline:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, max_backoff)
    raise AssertionError("unreachable")
