"""The login of the CBWS CLI, read from its configuration file.

It is the credential of last resort for a developer's own machine: a tool
built on the SDK picks it up without the developer issuing a service account
key for themselves.

The SDK only reads the token and never refreshes it. The CLI rotates its
refresh token on every refresh, so a second writer that does not take the
CLI's lock would sign the user out. When the stored token has expired, any
CLI command refreshes it.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from cbws.sdk.auth._time import parse_rfc3339
from cbws.sdk.auth.errors import CredentialsError
from cbws.sdk.auth.token import Token

CONFIG_FILE_ENV_VAR = "CBWS_CONFIG_FILE"


def config_files() -> list[Path]:
    """The files the CLI configuration is looked for in, in order.

    CBWS_CONFIG_FILE, when set, is the only one: a caller that names a file
    does not want another one picked up behind its back.
    """
    if os.environ.get(CONFIG_FILE_ENV_VAR):
        return [Path(os.environ[CONFIG_FILE_ENV_VAR])]
    home = Path.home()
    return [home / ".cbws.yaml", home / "cbws.yaml"]


def load(path: Path) -> Token | None:
    """Reads the stored token, or None when the CLI is not logged in there.

    A file that is not there, a path that is not a regular file and a file
    holding no token all mean the CLI is not logged in, which is a reason to
    try the next source rather than to fail. Reading a FIFO would block.
    """
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return None
        raw: Any = yaml.safe_load(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as err:
        raise CredentialsError(f"cannot read the CBWS CLI configuration {path}: {err}") from err

    stored = raw.get("oauth_token") if isinstance(raw, dict) else None
    if not isinstance(stored, dict):
        return None
    # A token without an expiry that parses is one of unknown age, which is
    # never used.
    expiry = parse_rfc3339(str(stored.get("expiry") or ""))
    if expiry is None or not stored.get("accesstoken"):
        return None
    return Token(
        access_token=str(stored["accesstoken"]),
        token_type=str(stored.get("tokentype") or "Bearer"),
        expiry=expiry,
    )


class CLITokenSource:
    """Hands out the CLI's stored token, rereading the file once it expires."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def token(self) -> Token:
        token = load(self.path)
        if token is None:
            raise CredentialsError(f"the CBWS CLI is no longer logged in according to {self.path}")
        if not token.valid(datetime.now(timezone.utc)):
            raise CredentialsError(
                f"the CBWS CLI token in {self.path} has expired; run any cbws command to "
                "refresh it, or log in again with `cbws login`"
            )
        return token
