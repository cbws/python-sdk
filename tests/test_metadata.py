from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from cbws.sdk.auth import _http, metadata
from cbws.sdk.auth.errors import CredentialsError, TokenError

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_request_url_without_scopes_is_unchanged() -> None:
    assert metadata.request_url([]) == metadata.TOKEN_URL


def test_request_url_repeats_the_scopes_parameter() -> None:
    assert metadata.request_url(["cbws.compute", "cbws.iam"]) == (
        metadata.TOKEN_URL + "?scopes=cbws.compute&scopes=cbws.iam"
    )


def answer(monkeypatch: pytest.MonkeyPatch, response: _http.Response) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake(url: str, **kwargs: Any) -> _http.Response:
        calls.append({"url": url, **kwargs})
        return response

    monkeypatch.setattr(_http, "request_with_retry", fake)
    return calls


def test_fetch_reads_json(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = answer(
        monkeypatch,
        _http.Response(
            200,
            "application/json; charset=utf-8",
            b'{"accessToken":"m","expiresAt":"2026-01-01T01:00:00Z","tokenType":"Bearer"}',
        ),
    )
    token = metadata.fetch(["cbws.compute"], now=lambda: NOW)
    assert token.access_token == "m"
    assert token.expiry == NOW + timedelta(hours=1)
    assert calls[0]["headers"]["Content-Type"] == "application/json"


def test_fetch_gives_plain_text_the_assumed_lifetime(monkeypatch: pytest.MonkeyPatch) -> None:
    answer(monkeypatch, _http.Response(200, "text/plain", b"plain\n"))
    token = metadata.fetch([], now=lambda: NOW)
    assert token.access_token == "plain"
    assert token.expiry == NOW + metadata.ASSUMED_LIFETIME


def test_not_found_means_no_service_account(monkeypatch: pytest.MonkeyPatch) -> None:
    answer(monkeypatch, _http.Response(404, "text/plain", b"not found"))
    with pytest.raises(CredentialsError, match="no service account attached"):
        metadata.fetch([])


def test_metadata_requests_bypass_the_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = answer(monkeypatch, _http.Response(200, "text/plain", b"x"))
    metadata.fetch([])
    metadata.project_name()
    assert [c["direct"] for c in calls] == [True, True]


def test_project_name_is_asked_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = answer(monkeypatch, _http.Response(500, "text/plain", b"unavailable"))
    with pytest.raises(TokenError):
        metadata.project_name()
    answer(monkeypatch, _http.Response(200, "text/plain", b"example-project\n"))
    assert metadata.project_name() == "example-project"
    calls = answer(monkeypatch, _http.Response(200, "text/plain", b"other"))
    assert metadata.project_name() == "example-project"
    assert calls == [], "a known project is not asked again"
