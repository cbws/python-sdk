"""Finding credentials the way every CBWS SDK and the CBWS CLI do."""

from __future__ import annotations

import enum
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from cbws.sdk.auth import cli, external_account, metadata, service_account
from cbws.sdk.auth.errors import CredentialsError
from cbws.sdk.auth.token import StaticTokenSource, Token, TokenSource

# An access token obtained elsewhere, such as from Vault. It is used as it
# is, ahead of every other source; there is nothing to refresh it with, and
# requested scopes do not apply to it.
ACCESS_TOKEN_ENV_VAR = "CBWS_ACCESS_TOKEN"
CREDENTIALS_ENV_VAR = "CBWS_CREDENTIALS"
# The older spelling, still read for setups that set only it.
LEGACY_CREDENTIALS_ENV_VAR = "CLOUDBEAR_CREDENTIALS"

EXTERNAL_ACCOUNT_TYPE = external_account.CONFIG_TYPE


def well_known_file() -> Path:
    return Path.home() / ".config" / "cbws" / "credentials.json"


class Kind(enum.Enum):
    ACCESS_TOKEN = "access_token"
    SERVICE_ACCOUNT_KEY = "service_account_key"
    CLI = "cli"
    METADATA = "metadata"
    EXTERNAL_ACCOUNT = "external_account"


def _no_project() -> str:
    return ""


@dataclass(frozen=True)
class Credentials:
    token_source: TokenSource
    kind: Kind
    # The project the credentials belong to: the project named in a service
    # account key, the project of the machine whose metadata endpoint mints
    # the tokens, or the project of an external account's impersonated
    # account or pool. Credentials not bound to a project, such as a user's
    # CLI login, give an empty name. It is a callable because the metadata
    # endpoint has to be asked, and a caller that never wants the project
    # should not pay for that.
    project_name: Callable[[], str] = field(default=_no_project)

    def token(self) -> Token:
        return self.token_source.token()


def from_json(data: str | bytes, scopes: Sequence[str] = ()) -> Credentials:
    """Builds credentials from the contents of a credentials file.

    The type field selects the kind: a service account key is
    "service_account" or has no type, and an external account configuration
    is "external_account".
    """
    try:
        header = json.loads(data)
    except ValueError as err:
        raise CredentialsError(f"could not parse credentials: {err}") from err
    kind = header.get("type", "") if isinstance(header, dict) else None

    if kind == EXTERNAL_ACCOUNT_TYPE:
        return from_external_account(external_account.Config.from_dict(header), scopes)
    if kind not in ("", service_account.KEY_TYPE):
        raise CredentialsError(
            f"credentials have type {kind!r}, expected {service_account.KEY_TYPE!r} "
            f"or {EXTERNAL_ACCOUNT_TYPE!r}"
        )

    # A key without a type predates the field, and is a service account key.
    if kind == "":
        header["type"] = service_account.KEY_TYPE
        data = json.dumps(header)
    key = service_account.ServiceAccountKey.from_json(data)
    return Credentials(
        token_source=service_account.token_source(key, scopes),
        kind=Kind.SERVICE_ACCOUNT_KEY,
        project_name=lambda: key.project_name,
    )


def from_file(path: str | os.PathLike[str], scopes: Sequence[str] = ()) -> Credentials:
    return from_json(Path(path).read_bytes(), scopes)


def from_access_token(access_token: str) -> Credentials:
    return Credentials(StaticTokenSource(Token(access_token)), Kind.ACCESS_TOKEN)


def from_external_account(
    config: external_account.Config, scopes: Sequence[str] = ()
) -> Credentials:
    """Builds credentials from an external account configuration, such as
    one whose subject token a SubjectTokenSupplier provides in code."""
    return Credentials(
        token_source=external_account.token_source(config, scopes),
        kind=Kind.EXTERNAL_ACCOUNT,
        project_name=config.project_name,
    )


def find_default(scopes: Sequence[str] = ()) -> Credentials:
    """Finds credentials in the same places, and in the same order, as the
    Go SDK and the CBWS CLI:

    1. an access token in CBWS_ACCESS_TOKEN;
    2. a credentials file named by CBWS_CREDENTIALS, then by the legacy
       CLOUDBEAR_CREDENTIALS;
    3. the well-known file ~/.config/cbws/credentials.json;
    4. the login of the CBWS CLI;
    5. the metadata endpoint of the CBWS machine the caller runs on.

    A source named explicitly that cannot be used is an error, rather than a
    reason to fall through to the next one: the caller asked for it.
    """
    access_token = os.environ.get(ACCESS_TOKEN_ENV_VAR)
    if access_token:
        return from_access_token(access_token)

    for env_var in (CREDENTIALS_ENV_VAR, LEGACY_CREDENTIALS_ENV_VAR):
        filename = os.environ.get(env_var)
        if filename:
            try:
                return from_file(filename, scopes)
            except (OSError, CredentialsError) as err:
                raise CredentialsError(
                    f"cbws: error getting credentials using {env_var} environment variable: {err}"
                ) from err

    path = well_known_file()
    try:
        return from_file(path, scopes)
    except FileNotFoundError:
        pass
    except (OSError, CredentialsError) as err:
        raise CredentialsError(
            f"cbws: error getting credentials using well-known file ({path}): {err}"
        ) from err

    for path in cli.config_files():
        if cli.load(path) is not None:
            return Credentials(cli.CLITokenSource(path), Kind.CLI)

    if metadata.on_cbws():
        return Credentials(
            metadata.token_source(scopes),
            Kind.METADATA,
            project_name=metadata.project_name,
        )

    raise CredentialsError("no credentials found")


def resolve(
    credentials: Credentials | None,
    credentials_file: str | os.PathLike[str] | None,
    scopes: Sequence[str],
) -> Credentials:
    """Picks the credentials a client was given, or finds the default ones."""
    if credentials is not None:
        return credentials
    if credentials_file is not None:
        return from_file(credentials_file, scopes)
    return find_default(scopes)
