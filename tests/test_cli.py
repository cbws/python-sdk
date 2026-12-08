from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cbws.sdk.auth import cli
from cbws.sdk.auth._time import parse_rfc3339
from cbws.sdk.auth.errors import CredentialsError


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-03-04T05:06:07Z", datetime(2026, 3, 4, 5, 6, 7, tzinfo=timezone.utc)),
        ("2026-03-04T05:06:07z", datetime(2026, 3, 4, 5, 6, 7, tzinfo=timezone.utc)),
        (
            "2026-03-04T05:06:07.123456789Z",
            datetime(2026, 3, 4, 5, 6, 7, 123456, tzinfo=timezone.utc),
        ),
        (
            "2026-03-04T06:06:07.5+01:00",
            datetime(2026, 3, 4, 5, 6, 7, 500000, tzinfo=timezone.utc),
        ),
        ("2026-03-04T05:06:07", None),
        ("yesterday", None),
        ("", None),
    ],
)
def test_parse_rfc3339(value: str, expected: datetime | None) -> None:
    assert parse_rfc3339(value) == expected


def write_config(path: Path, expiry: datetime | str, access_token: str = "cli-token") -> Path:
    if isinstance(expiry, datetime):
        expiry = expiry.isoformat().replace("+00:00", "Z")
    path.write_text(
        "project: example-project\n"
        "oauth_token:\n"
        f"  accesstoken: {access_token}\n"
        "  tokentype: Bearer\n"
        "  refreshtoken: refresh\n"
        f"  expiry: '{expiry}'\n"
    )
    return path


def test_config_files_default_to_home(isolated: Path) -> None:
    assert cli.config_files() == [isolated / ".cbws.yaml", isolated / "cbws.yaml"]


def test_config_file_env_var_is_the_only_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CBWS_CONFIG_FILE", str(tmp_path / "custom.yaml"))
    assert cli.config_files() == [tmp_path / "custom.yaml"]


def test_load_reads_the_stored_token(tmp_path: Path) -> None:
    expiry = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=1)
    token = cli.load(write_config(tmp_path / "c.yaml", expiry))
    assert token is not None
    assert token.access_token == "cli-token"
    assert token.expiry == expiry


def test_missing_file_is_not_logged_in(tmp_path: Path) -> None:
    assert cli.load(tmp_path / "absent.yaml") is None


def test_path_that_is_not_a_regular_file_is_not_logged_in(tmp_path: Path) -> None:
    assert cli.load(tmp_path) is None
    fifo = tmp_path / "fifo.yaml"
    os.mkfifo(fifo)
    assert cli.load(fifo) is None, "reading a FIFO would block"


def test_file_without_token_is_not_logged_in(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("project: example-project\n")
    assert cli.load(path) is None


def test_token_of_unknown_age_is_not_used(tmp_path: Path) -> None:
    # What the CLI writes when it keeps only the refresh token.
    path = write_config(tmp_path / "c.yaml", "0001-01-01T00:00:00Z", access_token="")
    assert cli.load(path) is None


def test_expired_token_is_refused_rather_than_refreshed(tmp_path: Path) -> None:
    path = write_config(tmp_path / "c.yaml", datetime.now(timezone.utc) - timedelta(minutes=1))
    with pytest.raises(CredentialsError, match="has expired"):
        cli.CLITokenSource(path).token()
