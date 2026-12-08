from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from cbws.sdk.auth import service_account
from cbws.sdk.auth.errors import CredentialsError, TokenError
from cbws.sdk.auth.service_account import ServiceAccountKey
from tests.conftest import TokenServer

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_key_parses(key_json: dict[str, str]) -> None:
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    assert key.project_name == "example-project"


def test_key_names_missing_fields(key_json: dict[str, str]) -> None:
    del key_json["client_id"]
    del key_json["project_name"]
    with pytest.raises(CredentialsError, match="missing project_name, client_id"):
        ServiceAccountKey.from_json(json.dumps(key_json))


def test_key_of_other_type_is_refused(key_json: dict[str, str]) -> None:
    key_json["type"] = "authorized_user"
    with pytest.raises(CredentialsError, match="expected 'service_account'"):
        ServiceAccountKey.from_json(json.dumps(key_json))


def test_key_with_unparseable_private_key_is_refused(key_json: dict[str, str]) -> None:
    key_json["private_key"] = "not a key"
    with pytest.raises(CredentialsError, match="could not parse the private key"):
        ServiceAccountKey.from_json(json.dumps(key_json))


def test_assertion_matches_the_go_sdk(key_json: dict[str, str], rsa_key: rsa.RSAPrivateKey) -> None:
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    assertion = key.assertion(["cbws.compute", "cbws.iam"], NOW)

    header = jwt.get_unverified_header(assertion)
    assert header["alg"] == "RS256"
    assert header["kid"] == "key-1"

    claims = jwt.decode(
        assertion,
        rsa_key.public_key(),
        algorithms=["RS256"],
        audience="https://accounts.cbws.cloud/oauth2/token",
        options={"verify_exp": False},
    )
    assert claims["iss"] == key_json["client_id"]
    assert claims["sub"] == key_json["client_id"]
    assert claims["scope"] == "cbws.compute cbws.iam"
    assert claims["exp"] == int((NOW + timedelta(hours=1)).timestamp())
    assert claims["jti"]


def test_assertion_leaves_out_empty_scope(key_json: dict[str, str]) -> None:
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    claims = jwt.decode(key.assertion([], NOW), options={"verify_signature": False})
    assert "scope" not in claims


def test_exchange_posts_a_client_credentials_grant(
    key_json: dict[str, str], token_server: TokenServer
) -> None:
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    token = service_account.exchange(key, ["cbws.compute"], now=lambda: NOW)

    assert token.access_token == "minted"
    assert token.expiry == NOW + timedelta(hours=1)
    (form,) = token_server.requests
    assert form["grant_type"] == ["client_credentials"]
    assert form["client_assertion_type"] == [service_account.CLIENT_ASSERTION_TYPE]
    assert form["scope"] == ["cbws.compute"]
    # Moving the endpoint does not move the audience.
    claims = jwt.decode(form["client_assertion"][0], options={"verify_signature": False})
    assert claims["aud"] == "https://accounts.cbws.cloud/oauth2/token"


def test_id_token_expiry_takes_precedence(
    key_json: dict[str, str], token_server: TokenServer
) -> None:
    id_expiry = NOW + timedelta(minutes=5)
    token_server.response["id_token"] = jwt.encode(
        {"exp": int(id_expiry.timestamp())},
        "an unverified signature key, 32 bytes+",
        algorithm="HS256",
    )
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    assert service_account.exchange(key, [], now=lambda: NOW).expiry == id_expiry


def test_refused_exchange_raises(key_json: dict[str, str], token_server: TokenServer) -> None:
    token_server.status = 401
    token_server.response = {"error": "invalid_client"}
    key = ServiceAccountKey.from_json(json.dumps(key_json))
    with pytest.raises(TokenError) as err:
        service_account.exchange(key, [])
    assert err.value.status == 401
    assert len(token_server.requests) == 1, "an answer from the endpoint is never retried"
