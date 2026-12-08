"""Credentials for the CBWS APIs."""

from cbws.sdk.auth.credentials import (
    Credentials,
    Kind,
    find_default,
    from_access_token,
    from_external_account,
    from_file,
    from_json,
)
from cbws.sdk.auth.errors import CredentialsError, TokenError
from cbws.sdk.auth.external_account import STSError
from cbws.sdk.auth.token import Token, TokenSource

__all__ = [
    "Credentials",
    "CredentialsError",
    "Kind",
    "STSError",
    "Token",
    "TokenError",
    "TokenSource",
    "find_default",
    "from_access_token",
    "from_external_account",
    "from_file",
    "from_json",
]
