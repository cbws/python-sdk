from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cbws.sdk import auth
from cbws.sdk.auth import credentials, metadata
from cbws.sdk.auth.credentials import Kind
from tests.test_cli import write_config


def write_key(path: Path, key_json: dict[str, str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(key_json))
    return path


def logged_in(home: Path) -> Path:
    return write_config(home / ".cbws.yaml", datetime.now(timezone.utc) + timedelta(hours=1))


def test_access_token_comes_first(
    monkeypatch: pytest.MonkeyPatch, isolated: Path, key_json: dict[str, str]
) -> None:
    monkeypatch.setenv("CBWS_ACCESS_TOKEN", "from-vault")
    monkeypatch.setenv("CBWS_CREDENTIALS", str(write_key(isolated / "k.json", key_json)))
    found = auth.find_default()
    assert found.kind is Kind.ACCESS_TOKEN
    assert found.token().access_token == "from-vault"


def test_credentials_env_var_before_well_known_file_and_cli(
    monkeypatch: pytest.MonkeyPatch, isolated: Path, key_json: dict[str, str]
) -> None:
    write_key(credentials.well_known_file(), {**key_json, "project_name": "well-known"})
    logged_in(isolated)
    monkeypatch.setenv("CBWS_CREDENTIALS", str(write_key(isolated / "k.json", key_json)))
    found = auth.find_default()
    assert found.kind is Kind.SERVICE_ACCOUNT_KEY
    assert found.project_name() == "example-project"


def test_legacy_env_var_is_read(
    monkeypatch: pytest.MonkeyPatch, isolated: Path, key_json: dict[str, str]
) -> None:
    monkeypatch.setenv("CLOUDBEAR_CREDENTIALS", str(write_key(isolated / "k.json", key_json)))
    assert auth.find_default().kind is Kind.SERVICE_ACCOUNT_KEY


def test_named_file_that_is_missing_is_an_error(
    monkeypatch: pytest.MonkeyPatch, isolated: Path
) -> None:
    logged_in(isolated)
    monkeypatch.setenv("CBWS_CREDENTIALS", str(isolated / "absent.json"))
    with pytest.raises(auth.CredentialsError, match="CBWS_CREDENTIALS"):
        auth.find_default()


def test_well_known_file_before_cli(isolated: Path, key_json: dict[str, str]) -> None:
    write_key(credentials.well_known_file(), key_json)
    logged_in(isolated)
    assert auth.find_default().kind is Kind.SERVICE_ACCOUNT_KEY


def test_cli_login_before_metadata(monkeypatch: pytest.MonkeyPatch, isolated: Path) -> None:
    logged_in(isolated)
    monkeypatch.setattr(metadata, "on_cbws", lambda: True)
    found = auth.find_default()
    assert found.kind is Kind.CLI
    assert found.project_name() == ""
    assert found.token().access_token == "cli-token"


def test_metadata_last(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metadata, "on_cbws", lambda: True)
    assert auth.find_default().kind is Kind.METADATA


def test_nothing_found() -> None:
    with pytest.raises(auth.CredentialsError, match="no credentials found"):
        auth.find_default()


def test_key_without_type_is_a_service_account_key(key_json: dict[str, str]) -> None:
    del key_json["type"]
    assert auth.from_json(json.dumps(key_json)).kind is Kind.SERVICE_ACCOUNT_KEY


def test_credentials_env_var_reads_an_external_account(
    monkeypatch: pytest.MonkeyPatch, isolated: Path
) -> None:
    config = isolated / "external.json"
    config.write_text(
        json.dumps(
            {
                "type": "external_account",
                "audience": "projects/ci/workloadIdentityPools/gitlab/providers/main",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "credential_source": {"file": str(isolated / "token")},
            }
        )
    )
    monkeypatch.setenv("CBWS_CREDENTIALS", str(config))
    found = auth.find_default()
    assert found.kind is Kind.EXTERNAL_ACCOUNT
    assert found.project_name() == "ci"


def test_unknown_credentials_type_is_refused() -> None:
    with pytest.raises(auth.CredentialsError, match="expected 'service_account'"):
        auth.from_json('{"type": "authorized_user"}')
