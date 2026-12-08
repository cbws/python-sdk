from __future__ import annotations

import threading
import urllib.error
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from cbws.sdk.auth import _http


@pytest.fixture
def servers() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """A server that redirects to a second one on another host name, which
    records what reaches it."""
    reached: list[dict[str, Any]] = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
            reached.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    target = HTTPServer(("127.0.0.1", 0), Target)

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{target.server_port}/")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    redirect = HTTPServer(("127.0.0.1", 0), Redirect)
    for server in (target, redirect):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{redirect.server_port}/", reached
    for server in (target, redirect):
        server.shutdown()
        server.server_close()


def test_redirect_is_answered_not_followed(servers: tuple[str, list[dict[str, Any]]]) -> None:
    url, reached = servers
    response = _http.request(url, headers={"Authorization": "Bearer secret"})
    assert response.status == 302
    assert reached == [], "a credential header must not follow a redirect"


def test_spent_budget_is_a_transport_error() -> None:
    with pytest.raises(_http.TransportError, match="within 0s"):
        _http.request_with_retry("http://127.0.0.1:9/", budget=0)


def test_direct_opener_ignores_the_environment_proxy(
    monkeypatch: pytest.MonkeyPatch, servers: tuple[str, list[dict[str, Any]]]
) -> None:
    url, _ = servers
    # A proxy that does not exist: anything sent through it fails.
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("no_proxy", "")
    with pytest.raises(urllib.error.URLError):
        _http.build_opener().open(url, timeout=5)
    with pytest.raises(urllib.error.HTTPError) as answered:
        _http.build_opener(direct=True).open(url, timeout=5)
    assert answered.value.code == 302, "the direct request reached the server"
