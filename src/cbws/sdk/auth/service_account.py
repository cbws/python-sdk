"""Service account keys, exchanged for access tokens with a signed assertion.

A key is exchanged at the CBWS Accounts token endpoint as an OAuth 2.0 client
credentials grant authenticated by a JWT client assertion (RFC 7523), signed
with the key's RS256 private key.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from cbws.sdk.auth import _http
from cbws.sdk.auth.errors import CredentialsError, TokenError
from cbws.sdk.auth.token import ReuseTokenSource, Token

KEY_TYPE = "service_account"

# Moves the endpoint keys are exchanged at, for a deployment that is not
# production CBWS. It does not move the audience the assertion names, which
# the token service checks against its own public URL.
TOKEN_URL_ENV_VAR = "CBWS_TOKEN_URL"
DEFAULT_TOKEN_URL = "https://accounts.cbws.cloud/oauth2/token"
AUDIENCE = DEFAULT_TOKEN_URL

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_LIFETIME = timedelta(hours=1)


def token_url() -> str:
    return os.environ.get(TOKEN_URL_ENV_VAR) or DEFAULT_TOKEN_URL


@dataclass(frozen=True)
class ServiceAccountKey:
    project_name: str
    private_key_id: str
    private_key: str
    client_email: str
    client_id: str
    type: str = KEY_TYPE

    @classmethod
    def from_json(cls, data: str | bytes) -> ServiceAccountKey:
        try:
            raw = json.loads(data)
        except ValueError as err:
            raise CredentialsError(f"not a CBWS service account key file: {err}") from err
        if not isinstance(raw, dict):
            raise CredentialsError("not a CBWS service account key file: not a JSON object")
        key = cls(
            type=raw.get("type", ""),
            project_name=raw.get("project_name", ""),
            private_key_id=raw.get("private_key_id", ""),
            private_key=raw.get("private_key", ""),
            client_email=raw.get("client_email", ""),
            client_id=raw.get("client_id", ""),
        )
        key.validate()
        return key

    def validate(self) -> None:
        """Checks the key is complete as IAM issues it.

        Only the token endpoint can say whether a key that passes is still
        active.
        """
        if self.type != KEY_TYPE:
            raise CredentialsError(f"key file has type {self.type!r}, expected {KEY_TYPE!r}")
        missing = [
            name
            for name in (
                "project_name",
                "private_key_id",
                "private_key",
                "client_email",
                "client_id",
            )
            if not getattr(self, name)
        ]
        if missing:
            raise CredentialsError(f"key file is missing {', '.join(missing)}")
        self.signing_key()

    def signing_key(self) -> RSAPrivateKey:
        try:
            key = load_pem_private_key(self.private_key.encode(), password=None)
        except ValueError as err:
            raise CredentialsError(
                f"could not parse the private key of {self.client_email}: {err}"
            ) from err
        if not isinstance(key, RSAPrivateKey):
            raise CredentialsError(f"the private key of {self.client_email} is not an RSA key")
        return key

    def assertion(self, scopes: Sequence[str], now: datetime | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        claims: dict[str, Any] = {
            "aud": AUDIENCE,
            "exp": int((now + ASSERTION_LIFETIME).timestamp()),
            "jti": str(uuid.uuid4()),
            "iss": self.client_id,
            "sub": self.client_id,
        }
        if scopes:
            claims["scope"] = " ".join(scopes)
        return jwt.encode(
            claims,
            self.signing_key(),
            algorithm="RS256",
            headers={"kid": self.private_key_id},
        )


def exchange(
    key: ServiceAccountKey,
    scopes: Sequence[str],
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> Token:
    url = token_url()
    form = {
        "grant_type": "client_credentials",
        "client_assertion_type": CLIENT_ASSERTION_TYPE,
        "client_assertion": key.assertion(scopes, now()),
        "scope": " ".join(scopes),
    }
    response = _http.request_with_retry(
        url,
        data=urllib.parse.urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    body = response.body.decode(errors="replace")
    if not 200 <= response.status <= 299:
        raise TokenError(url, response.status, body)
    return parse_token_response(body, now())


def parse_token_response(body: str, now: datetime) -> Token:
    try:
        raw = json.loads(body)
    except ValueError as err:
        raise CredentialsError(f"cannot read the token response: {err}") from err

    expiry: datetime | None = None
    expires_in = raw.get("expires_in")
    if isinstance(expires_in, (int, float)) and expires_in > 0:
        expiry = now + timedelta(seconds=expires_in)
    # The ID token's expiry takes precedence over expires_in. It is read
    # without verifying the signature: it arrived over the same TLS
    # connection as the access token, and only its expiry is used.
    id_token = raw.get("id_token")
    if id_token:
        try:
            claims = jwt.decode(id_token, options={"verify_signature": False})
        except jwt.PyJWTError as err:
            raise CredentialsError(f"cannot decode the ID token: {err}") from err
        if "exp" in claims:
            expiry = datetime.fromtimestamp(claims["exp"], timezone.utc)

    return Token(
        access_token=raw.get("access_token", ""),
        token_type=raw.get("token_type") or "Bearer",
        expiry=expiry,
    )


def token_source(key: ServiceAccountKey, scopes: Sequence[str]) -> ReuseTokenSource:
    scopes = list(scopes)
    return ReuseTokenSource(lambda: exchange(key, scopes))
