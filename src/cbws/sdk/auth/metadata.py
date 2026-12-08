"""The metadata endpoint of a CBWS machine.

It mints tokens for the service account attached to the machine the caller
runs on, and names the project that machine belongs to.
"""

from __future__ import annotations

import functools
import json
import urllib.parse
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Callable

from cbws.sdk.auth import _http
from cbws.sdk.auth._time import parse_rfc3339
from cbws.sdk.auth.errors import CredentialsError, TokenError
from cbws.sdk.auth.token import ReuseTokenSource, Token

PROBE_URL = "http://169.254.169.254/cbws/core/test"
TOKEN_URL = "http://169.254.169.254/cbws/core/test/token"
PROJECT_NAME_URL = "http://169.254.169.254/cbws/core/project-name"

# How long a token is taken to live when the endpoint does not say. It is
# short so that a token is never held past its real expiry.
ASSUMED_LIFETIME = timedelta(seconds=60)

JSON = "application/json"


@functools.lru_cache(maxsize=1)
def on_cbws() -> bool:
    """Reports whether the caller runs on a CBWS machine.

    The answer is probed once per process: the link-local address does not
    move while a process runs.
    """
    try:
        return _http.request(PROBE_URL, timeout=2.0, direct=True).status == 200
    except _http.TransportError:
        return False


def request_url(scopes: Sequence[str]) -> str:
    """Adds each scope as its own scopes parameter, which is the form the
    metadata server reads. Without scopes the URL is left as it is."""
    if not scopes:
        return TOKEN_URL
    return TOKEN_URL + "?" + urllib.parse.urlencode([("scopes", s) for s in scopes])


def fetch(
    scopes: Sequence[str],
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> Token:
    # The metadata server chooses its answer by the request's Content-Type,
    # so JSON is named there as well as in Accept.
    url = request_url(scopes)
    response = _http.request_with_retry(
        url, headers={"Accept": JSON, "Content-Type": JSON}, attempt_timeout=5.0, direct=True
    )
    body = response.body.decode(errors="replace")
    if response.status == 404:
        raise CredentialsError(
            "the machine has no service account attached; attach one to the machine, or name "
            f"a service account key with CBWS_CREDENTIALS: {body}"
        )
    if response.status != 200:
        raise TokenError(url, response.status, body)

    if response.content_type.split(";")[0].strip() != JSON:
        return Token(access_token=body.strip(), expiry=now() + ASSUMED_LIFETIME)

    try:
        raw = json.loads(body)
    except ValueError as err:
        raise CredentialsError(f"could not read the metadata token response: {err}") from err
    if not raw.get("accessToken"):
        raise CredentialsError("the metadata token response carries no access token")
    expiry = parse_rfc3339(str(raw.get("expiresAt") or ""))
    return Token(
        access_token=raw["accessToken"],
        token_type=raw.get("tokenType") or "Bearer",
        expiry=expiry or now() + ASSUMED_LIFETIME,
    )


def token_source(scopes: Sequence[str]) -> ReuseTokenSource:
    scopes = list(scopes)
    return ReuseTokenSource(lambda: fetch(scopes))


@functools.lru_cache(maxsize=1)
def project_name() -> str:
    """Names the project of the machine. A machine never changes project, so
    the answer is asked once per process; a failure is not kept and is asked
    again."""
    response = _http.request_with_retry(PROJECT_NAME_URL, attempt_timeout=5.0, direct=True)
    body = response.body.decode(errors="replace").strip()
    if response.status != 200:
        raise TokenError(PROJECT_NAME_URL, response.status, body)
    return body
