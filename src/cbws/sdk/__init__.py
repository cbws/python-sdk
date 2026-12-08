"""CBWS SDK for Python.

The clients build on the generated messages and stubs of cbws-grpc, and add
what every caller needs on top of them: finding credentials, keeping tokens
fresh, dialling the right endpoint and waiting on long-running operations.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cbws-sdk")
except PackageNotFoundError:
    __version__ = "0.0.0"
