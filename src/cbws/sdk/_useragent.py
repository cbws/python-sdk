"""How the SDK identifies itself to the CBWS APIs."""

from __future__ import annotations

import platform

import grpc

from cbws.sdk import __version__

API_CLIENT_HEADER = "x-cbws-api-client"
SDK = f"python-cbws/{__version__}"
API_CLIENT = f"lang-python/{platform.python_version()} {SDK} grpc/{grpc.__version__}"


def user_agent(app: str) -> str:
    app = app.strip()
    return f"{app} {SDK}" if app else SDK
