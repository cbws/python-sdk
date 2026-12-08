from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cbws.sdk.auth import metadata

_ISOLATED_ENV_VARS = (
    "CBWS_ACCESS_TOKEN",
    "CBWS_CREDENTIALS",
    "CLOUDBEAR_CREDENTIALS",
    "CBWS_CONFIG_FILE",
    "CBWS_TOKEN_URL",
)


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Keeps every test away from the developer's own credentials and from
    the link-local metadata address."""
    for name in _ISOLATED_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    metadata.on_cbws.cache_clear()
    metadata.project_name.cache_clear()
    monkeypatch.setattr(metadata, "on_cbws", lambda: False)
    return home


@pytest.fixture(scope="session")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def key_json(rsa_key: rsa.RSAPrivateKey) -> dict[str, str]:
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return {
        "type": "service_account",
        "project_name": "example-project",
        "private_key_id": "key-1",
        "private_key": pem,
        "client_email": "robot@example-project.iam-sa.cbws.xyz",
        "client_id": "0f6a6a43-7c7e-4b39-9d4c-111111111111",
    }


@dataclass
class TokenServer:
    url: str
    status: int = 200
    response: dict[str, Any] = field(
        default_factory=lambda: {
            "access_token": "minted",
            "token_type": "Bearer",
            "expires_in": 3600,
        }
    )
    requests: list[dict[str, list[str]]] = field(default_factory=list)


@pytest.fixture
def token_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[TokenServer]:
    """A stand-in for the Accounts token endpoint, on a local port."""
    from urllib.parse import parse_qs

    state = TokenServer(url="")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
            length = int(self.headers.get("Content-Length", 0))
            state.requests.append(parse_qs(self.rfile.read(length).decode()))
            body = json.dumps(state.response).encode()
            self.send_response(state.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_port}/oauth2/token"
    monkeypatch.setenv("CBWS_TOKEN_URL", state.url)
    yield state
    server.shutdown()
    server.server_close()
