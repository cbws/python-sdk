from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from concurrent import futures
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import grpc
import pytest
from cbws.iam.v1alpha1 import iam_pb2, iam_pb2_grpc

from cbws.sdk.auth import _http
from cbws.sdk.auth import external_account as ea
from cbws.sdk.auth.errors import CredentialsError
from tests.conftest import TokenServer

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AUDIENCE = "projects/ci/workloadIdentityPools/gitlab/providers/main"
ACCOUNT = "projects/deploy/serviceAccounts/ansible"


def config(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": ea.TOKEN_TYPE_JWT,
        "credential_source": {"file": "/nonexistent"},
    }
    raw.update(overrides)
    return raw


class Static:
    def __init__(self, token: str = "subject") -> None:
        self.token = token
        self.calls: list[ea.SupplierOptions] = []

    def subject_token(self, options: ea.SupplierOptions) -> str:
        self.calls.append(options)
        return self.token


# Configuration


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"type": "service_account"}, "expected 'external_account'"),
        ({"audience": "projects/ci"}, "not a workload identity pool provider"),
        ({"subject_token_type": "saml"}, "is not supported"),
        ({"token_url": "ftp://sts"}, "not an HTTP URL"),
        ({"service_account_impersonation": "ansible"}, "not a service account name"),
        ({"credential_source": {"file": "a", "url": "b"}}, "exactly one of"),
        ({"credential_source": {}}, "exactly one of"),
        (
            {"credential_source": {"file": "a", "format": {"type": "json"}}},
            "needs a subject_token_field_name",
        ),
        ({"credential_source": {"file": "a", "format": {"type": "xml"}}}, "not supported"),
    ],
)
def test_invalid_configuration_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(CredentialsError, match=message):
        ea.Config.from_dict(config(**overrides))


def test_source_and_supplier_are_exclusive() -> None:
    with pytest.raises(CredentialsError, match="both a credential_source"):
        ea.Config.from_dict(config(), supplier=Static())
    raw = config()
    del raw["credential_source"]
    with pytest.raises(CredentialsError, match="neither a credential_source"):
        ea.Config.from_dict(raw)
    assert ea.Config.from_dict(raw, supplier=Static()).audience == AUDIENCE


def test_project_name_prefers_the_impersonated_account() -> None:
    assert ea.Config.from_dict(config()).project_name() == "ci"
    impersonating = config(service_account_impersonation=ACCOUNT)
    assert ea.Config.from_dict(impersonating).project_name() == "deploy"
    wildcard = config(service_account_impersonation="projects/-/serviceAccounts/ansible")
    assert ea.Config.from_dict(wildcard).project_name() == "ci"


# Subject token sources


def test_file_supplier_reads_text_and_json(tmp_path: Path) -> None:
    options = ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT)
    (tmp_path / "t").write_text("  from-file\n")
    assert ea.FileSupplier(str(tmp_path / "t")).subject_token(options) == "from-file"
    (tmp_path / "j").write_text('{"id_token": "from-json"}')
    fmt = ea.Format("json", "id_token")
    assert ea.FileSupplier(str(tmp_path / "j"), fmt).subject_token(options) == "from-json"


def test_format_errors_never_quote_the_token() -> None:
    with pytest.raises(CredentialsError) as err:
        ea.Format("json", "token").parse(b"secret-not-json")
    assert "secret" not in str(err.value)
    with pytest.raises(CredentialsError, match="empty token"):
        ea.Format().parse(b"  \n")


def test_url_supplier_sends_headers_and_refuses_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def answer(status: int) -> Any:
        def fake(url: str, **kwargs: Any) -> _http.Response:
            seen.update(url=url, **kwargs)
            return _http.Response(status, "text/plain", b"from-url")

        return fake

    supplier = ea.URLSupplier("http://token.local/", {"Metadata": "true"})
    options = ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT)
    monkeypatch.setattr(_http, "request_with_retry", answer(200))
    assert supplier.subject_token(options) == "from-url"
    assert seen["headers"] == {"Metadata": "true"}

    monkeypatch.setattr(_http, "request_with_retry", answer(500))
    with pytest.raises(CredentialsError, match="answered 500") as err:
        supplier.subject_token(options)
    assert "from-url" not in str(err.value)


def write_script(tmp_path: Path, body: str) -> str:
    script = tmp_path / "token.py"
    script.write_text(body)
    return f"{sys.executable} {script}"


def test_executable_needs_the_owner_to_allow_it(tmp_path: Path) -> None:
    command = write_script(tmp_path, "print('t')")
    with pytest.raises(CredentialsError, match="CBWS_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1"):
        ea.Config.from_dict(config(credential_source={"executable": {"command": command}}))


def test_executable_is_told_the_audience_and_account(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(ea.ALLOW_EXECUTABLES_ENV_VAR, "1")
    command = write_script(
        tmp_path,
        "import os, sys\n"
        "sys.stderr.write('noise that must not surface')\n"
        "print(os.environ['CBWS_EXTERNAL_ACCOUNT_AUDIENCE'] + '|'"
        " + os.environ['CBWS_EXTERNAL_ACCOUNT_IMPERSONATED_ACCOUNT'])\n",
    )
    parsed = ea.Config.from_dict(
        config(
            service_account_impersonation=ACCOUNT,
            credential_source={"executable": {"command": command}},
        )
    )
    token = parsed.supplier.subject_token(ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT))
    assert token == f"{AUDIENCE}|{ACCOUNT}"


def test_executable_failure_does_not_quote_its_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(ea.ALLOW_EXECUTABLES_ENV_VAR, "1")
    command = write_script(tmp_path, "import sys\nprint('secret')\nsys.exit(3)\n")
    parsed = ea.Config.from_dict(config(credential_source={"executable": {"command": command}}))
    with pytest.raises(CredentialsError, match="exit status 3") as err:
        parsed.supplier.subject_token(ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT))
    assert "secret" not in str(err.value)


def test_executable_timeout_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ea.ALLOW_EXECUTABLES_ENV_VAR, "1")
    source = {"executable": {"command": "true", "timeout_millis": 1000}}
    with pytest.raises(CredentialsError, match="from 5000 to 120000"):
        ea.Config.from_dict(config(credential_source=source))


def test_executable_output_is_capped_while_read(tmp_path: Path) -> None:
    # Prints a token, then far more than the cap; only the cap is kept, so
    # the text format sees the token followed by a run of padding.
    command = write_script(
        tmp_path,
        "import sys\n"
        "sys.stdout.write('token' + ' ' * (4 << 20))\n"
        "sys.stdout.write('tail-past-the-cap')\n",
    )
    supplier = ea.ExecutableSupplier(command.split())
    assert supplier.subject_token(ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT)) == "token"


def test_executable_past_its_timeout_is_killed(tmp_path: Path) -> None:
    command = write_script(tmp_path, "import time\ntime.sleep(30)\n")
    supplier = ea.ExecutableSupplier(command.split(), timeout=0.5)
    with pytest.raises(CredentialsError, match="did not finish within 0.5s"):
        supplier.subject_token(ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT))


# Exchange


def sts_config(token_server: TokenServer, **overrides: Any) -> ea.Config:
    raw = config(token_url=token_server.url, **overrides)
    del raw["credential_source"]
    return ea.Config.from_dict(raw, supplier=Static())


def test_exchange_posts_an_rfc_8693_request(token_server: TokenServer) -> None:
    token = ea.exchange(sts_config(token_server), now=lambda: NOW)

    assert token.access_token == "minted"
    assert token.expiry == NOW + timedelta(hours=1)
    (form,) = token_server.requests
    assert form == {
        "grant_type": [ea.GRANT_TYPE_EXCHANGE],
        "subject_token": ["subject"],
        "subject_token_type": [ea.TOKEN_TYPE_JWT],
        "requested_token_type": [ea.TOKEN_TYPE_ACCESS_TOKEN],
        "audience": [AUDIENCE],
    }


def test_exchange_refuses_a_token_without_expiry(token_server: TokenServer) -> None:
    token_server.response = {"access_token": "minted", "token_type": "Bearer"}
    with pytest.raises(CredentialsError, match="no expiry"):
        ea.exchange(sts_config(token_server))


def test_sts_refusal_names_the_error_code(token_server: TokenServer) -> None:
    token_server.status = 400
    token_server.response = {"error": "unauthorized_client", "error_description": "condition"}
    with pytest.raises(ea.STSError, match="unauthorized_client: condition") as err:
        ea.exchange(sts_config(token_server))
    assert err.value.code == "unauthorized_client"
    assert err.value.status == 400


def test_each_fetch_reads_the_subject_token_afresh(token_server: TokenServer) -> None:
    parsed = sts_config(token_server)
    supplier = parsed.supplier
    assert isinstance(supplier, Static)
    ea.exchange(parsed)
    supplier.token = "rotated"
    ea.exchange(parsed)
    assert [r["subject_token"] for r in token_server.requests] == [["subject"], ["rotated"]]
    assert supplier.calls[0] == ea.SupplierOptions(AUDIENCE, ea.TOKEN_TYPE_JWT)


# Impersonation


class FakeIAM(iam_pb2_grpc.IAMServiceServicer):  # type: ignore[misc]
    def __init__(self) -> None:
        self.requests: list[tuple[iam_pb2.GenerateAccessTokenRequest, dict[str, str]]] = []
        self.deny = False

    def GenerateAccessToken(self, request: Any, context: Any) -> Any:  # noqa: N802
        self.requests.append((request, dict(context.invocation_metadata())))
        if self.deny:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "no tokenCreator on the account")
        response = iam_pb2.GenerateAccessTokenResponse(access_token="impersonated")
        response.expire_time.FromDatetime(datetime(2026, 1, 1, 1, tzinfo=timezone.utc))
        return response


@pytest.fixture
def iam() -> Iterator[tuple[FakeIAM, ea.ChannelFactory]]:
    servicer = FakeIAM()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    iam_pb2_grpc.add_IAMServiceServicer_to_server(servicer, server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()

    def factory(target: str, call_credentials: grpc.CallCredentials) -> grpc.Channel:
        assert target == ea.DEFAULT_IAM_ENDPOINT
        return grpc.secure_channel(
            f"127.0.0.1:{port}",
            grpc.composite_channel_credentials(grpc.local_channel_credentials(), call_credentials),
        )

    yield servicer, factory
    server.stop(None)


def test_impersonation_asks_iam_with_the_sts_token(
    token_server: TokenServer, iam: tuple[FakeIAM, ea.ChannelFactory]
) -> None:
    servicer, factory = iam
    parsed = sts_config(token_server, service_account_impersonation=ACCOUNT)

    token = ea.token_source(parsed, ["cbws.compute"], factory).token()

    assert token.access_token == "impersonated"
    assert token.expiry == datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
    ((request, metadata),) = servicer.requests
    assert request.name == ACCOUNT
    assert list(request.scope) == ["cbws.compute"]
    assert metadata["authorization"] == "Bearer minted"
    assert metadata["x-cbws-api-client"].startswith("lang-python/")


def test_impersonation_refusal_keeps_the_status(
    token_server: TokenServer, iam: tuple[FakeIAM, ea.ChannelFactory]
) -> None:
    servicer, factory = iam
    servicer.deny = True
    parsed = sts_config(token_server, service_account_impersonation=ACCOUNT)
    with pytest.raises(CredentialsError, match="PERMISSION_DENIED") as err:
        ea.impersonate(parsed, [], factory)
    assert isinstance(err.value.__cause__, grpc.RpcError)


def test_without_impersonation_the_sts_token_is_used(token_server: TokenServer) -> None:
    token = ea.token_source(sts_config(token_server), ["cbws.compute"]).token()
    assert token.access_token == "minted"


def test_supplier_config_round_trips_through_json(tmp_path: Path) -> None:
    raw = config(credential_source={"file": str(tmp_path / "t")})
    assert ea.Config.from_dict(json.loads(json.dumps(raw))).audience == AUDIENCE
