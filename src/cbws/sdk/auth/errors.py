from __future__ import annotations


class CredentialsError(Exception):
    """Credentials could not be found, read or used."""


class TokenError(CredentialsError):
    """A token endpoint refused to issue a token."""

    def __init__(self, url: str, status: int, body: str) -> None:
        super().__init__(f"{url} answered {status}: {body}")
        self.url = url
        self.status = status
        self.body = body
