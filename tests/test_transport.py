from __future__ import annotations

from typing import Any

from cbws.sdk.auth.errors import CredentialsError
from cbws.sdk.auth.token import StaticTokenSource, Token
from cbws.sdk.transport import API_CLIENT_HEADER, _TokenAuth, user_agent


def call(plugin: _TokenAuth) -> tuple[Any, Any]:
    got: list[tuple[Any, Any]] = []
    plugin(None, lambda metadata, error: got.append((metadata, error)))  # type: ignore[arg-type]
    return got[0]


def test_plugin_sends_the_token_and_api_client() -> None:
    metadata, error = call(_TokenAuth(StaticTokenSource(Token("abc"))))
    assert error is None
    assert dict(metadata)["authorization"] == "Bearer abc"
    assert dict(metadata)[API_CLIENT_HEADER].startswith("lang-python/")


def test_plugin_spells_the_scheme_as_servers_match_it() -> None:
    # CBWS Accounts answers token_type "bearer"; the mesh reads only "Bearer ".
    for token_type in ("bearer", "BEARER", ""):
        metadata, _ = call(_TokenAuth(StaticTokenSource(Token("abc", token_type=token_type))))
        assert dict(metadata)["authorization"] == "Bearer abc"
    metadata, _ = call(_TokenAuth(StaticTokenSource(Token("abc", token_type="DPoP"))))
    assert dict(metadata)["authorization"] == "DPoP abc"


def test_plugin_hands_a_token_failure_to_grpc() -> None:
    class Failing:
        def token(self) -> Token:
            raise CredentialsError("no credentials found")

    metadata, error = call(_TokenAuth(Failing()))
    assert metadata == ()
    assert isinstance(error, CredentialsError)


def test_user_agent_names_the_application_first() -> None:
    assert user_agent(" ansible ").startswith("ansible python-cbws/")
    assert user_agent("").startswith("python-cbws/")
