"""Authenticated gRPC channels to the CBWS APIs."""

from __future__ import annotations

import os
import platform
from collections.abc import Sequence
from dataclasses import dataclass, field

import grpc

from cbws.sdk import __version__
from cbws.sdk.auth.credentials import Credentials, resolve
from cbws.sdk.auth.token import TokenSource

API_CLIENT_HEADER = "x-cbws-api-client"
SDK = f"python-cbws/{__version__}"
API_CLIENT = f"lang-python/{platform.python_version()} {SDK} grpc/{grpc.__version__}"


@dataclass
class ClientOptions:
    """How a client reaches its API. Every field has a default that suits
    production CBWS, so most callers pass none of them."""

    # host:port of the API, in place of the client's own.
    endpoint: str | None = None
    credentials: Credentials | None = None
    credentials_file: str | os.PathLike[str] | None = None
    # Replace the client's default scope rather than adding to it.
    scopes: Sequence[str] | None = None
    # Put in front of the SDK's own user agent, to name the application.
    user_agent: str = ""
    # A channel the caller dialled, used as it is. The caller then owns its
    # credentials and closing it.
    channel: grpc.Channel | None = None
    extra_channel_options: Sequence[tuple[str, object]] = field(default_factory=tuple)


class _TokenAuth(grpc.AuthMetadataPlugin):  # type: ignore[misc]
    def __init__(self, source: TokenSource) -> None:
        self._source = source

    def __call__(
        self,
        context: grpc.AuthMetadataContext,
        callback: grpc.AuthMetadataPluginCallback,
    ) -> None:
        try:
            token = self._source.token()
        except Exception as err:  # noqa: BLE001 - handed to gRPC, which fails the call with it
            callback((), err)
            return
        callback(
            (
                ("authorization", f"{token.token_type} {token.access_token}"),
                (API_CLIENT_HEADER, API_CLIENT),
            ),
            None,
        )


def user_agent(app: str) -> str:
    app = app.strip()
    return f"{app} {SDK}" if app else SDK


def create_channel(
    default_endpoint: str,
    default_scopes: Sequence[str],
    options: ClientOptions | None = None,
) -> tuple[grpc.Channel, Credentials | None]:
    """Dials the API a client talks to, as its options say.

    Returns the channel and the credentials it authenticates with, which are
    None when the caller supplied the channel.
    """
    options = options or ClientOptions()
    if options.channel is not None:
        return options.channel, options.credentials

    scopes = list(options.scopes) if options.scopes is not None else list(default_scopes)
    credentials = resolve(options.credentials, options.credentials_file, scopes)
    channel_credentials = grpc.composite_channel_credentials(
        grpc.ssl_channel_credentials(),
        grpc.metadata_call_credentials(_TokenAuth(credentials.token_source)),
    )
    channel_options = [("grpc.primary_user_agent", user_agent(options.user_agent))]
    channel_options.extend(options.extra_channel_options)  # type: ignore[arg-type]
    channel = grpc.secure_channel(
        options.endpoint or default_endpoint,
        channel_credentials,
        options=channel_options,
    )
    return channel, credentials
