"""External account credentials, exchanged for CBWS tokens through STS.

A workload outside CBWS, such as a CI job, proves who it is with a token its
own platform issued, the subject token. STS exchanges that token for a CBWS
access token (RFC 8693) when a workload identity pool provider trusts its
issuer. When the configuration names a service account, the exchanged token
is used once more to have IAM issue a token of that account.

The configuration file and its behaviour follow the Go SDK's
oauth2/externalaccount package.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Protocol

import grpc
from cbws.iam.v1alpha1 import iam_pb2, iam_pb2_grpc

from cbws.sdk._useragent import API_CLIENT, API_CLIENT_HEADER, user_agent
from cbws.sdk.auth import _http
from cbws.sdk.auth.errors import CredentialsError, TokenError
from cbws.sdk.auth.token import ReuseTokenSource, Token

CONFIG_TYPE = "external_account"
DEFAULT_TOKEN_URL = "https://sts.cbws.cloud/v1alpha1/token"
DEFAULT_IAM_ENDPOINT = "dns:///iam.cbws.cloud:443"

TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
TOKEN_TYPE_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
TOKEN_TYPE_ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
GRANT_TYPE_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"

# Must be set to 1 before a configuration may run an executable for its
# subject token. A configuration is found through an environment variable,
# and whoever can point that variable at a file of their own would otherwise
# choose a command for this process to run. Setting this variable is the
# process owner's statement that running one is intended.
ALLOW_EXECUTABLES_ENV_VAR = "CBWS_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES"

DEFAULT_EXECUTABLE_TIMEOUT = 30.0
MINIMUM_EXECUTABLE_TIMEOUT = 5.0
MAXIMUM_EXECUTABLE_TIMEOUT = 120.0

# Bounds what is read from a file, a URL or an executable. A subject token is
# a few kilobytes at most, and the bound keeps a misconfigured source from
# filling memory.
MAXIMUM_TOKEN_SIZE = 1 << 20

_AUDIENCE = re.compile(r"^projects/([^/]+)/workloadIdentityPools/[^/]+/providers/[^/]+$")
_SERVICE_ACCOUNT = re.compile(r"^projects/([^/?#]+)/serviceAccounts/[^/?#]+$")


class STSError(TokenError):
    """STS refused an exchange.

    code is the RFC 6749 error code STS answered with, such as invalid_grant
    for a subject token it did not accept, or unauthorized_client for one
    the provider's attribute condition refused. It is empty when the answer
    carried none.
    """

    def __init__(self, url: str, status: int, body: str) -> None:
        super().__init__(url, status, body)
        try:
            fields = json.loads(body)
        except ValueError:
            fields = {}
        if not isinstance(fields, dict):
            fields = {}
        self.code: str = str(fields.get("error") or "")
        self.description: str = str(fields.get("error_description") or "")
        if self.code:
            message = f"STS refused the exchange: {self.code}"
            if self.description:
                message += f": {self.description}"
            self.args = (message,)


@dataclass(frozen=True)
class SupplierOptions:
    audience: str
    subject_token_type: str


class SubjectTokenSupplier(Protocol):
    """Supplies the subject token, for a caller that obtains it in code
    rather than from a file, a URL or a command."""

    def subject_token(self, options: SupplierOptions) -> str: ...


@dataclass(frozen=True)
class Format:
    """How the subject token is read out of what a source returns: the whole
    of it ("text"), or a string field of a JSON object ("json")."""

    type: str = "text"
    subject_token_field_name: str = ""

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> Format:
        raw = raw or {}
        fmt = cls(
            type=str(raw.get("type") or "text"),
            subject_token_field_name=str(raw.get("subject_token_field_name") or ""),
        )
        if fmt.type not in ("text", "json"):
            raise CredentialsError(
                f"credential_source format type {fmt.type!r} is not supported, "
                "expected text or json"
            )
        if fmt.type == "json" and not fmt.subject_token_field_name:
            raise CredentialsError("credential_source format json needs a subject_token_field_name")
        return fmt

    def parse(self, raw: bytes) -> str:
        # No error raised here quotes raw, which is or holds the token.
        if self.type == "json":
            try:
                fields = json.loads(raw)
            except ValueError:
                raise CredentialsError(
                    "the subject token source did not return a JSON object"
                ) from None
            value = fields.get(self.subject_token_field_name) if isinstance(fields, dict) else None
            if not isinstance(value, str):
                raise CredentialsError(
                    "the subject token source returned no string in "
                    f"{self.subject_token_field_name!r}"
                )
            token = value.strip()
        else:
            token = raw.decode(errors="replace").strip()
        if not token:
            raise CredentialsError("the subject token source returned an empty token")
        return token


@dataclass(frozen=True)
class FileSupplier:
    """Reads the token from a file, such as a projected Kubernetes service
    account token, afresh for every exchange."""

    path: str
    format: Format = field(default_factory=Format)

    def subject_token(self, options: SupplierOptions) -> str:
        try:
            with open(self.path, "rb") as f:
                raw = f.read(MAXIMUM_TOKEN_SIZE)
        except OSError as err:
            raise CredentialsError(f"could not read the subject token: {err}") from err
        return self.format.parse(raw)


@dataclass(frozen=True)
class URLSupplier:
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    format: Format = field(default_factory=Format)

    def subject_token(self, options: SupplierOptions) -> str:
        try:
            response = _http.request_with_retry(self.url, headers=self.headers)
        except _http.TransportError as err:
            raise CredentialsError(f"could not request the subject token: {err}") from err
        # The body is not quoted: a source that answers with an error page
        # may still have put a token in it.
        if not 200 <= response.status <= 299:
            raise CredentialsError(f"the subject token URL {self.url} answered {response.status}")
        return self.format.parse(response.body)


@dataclass(frozen=True)
class ExecutableSupplier:
    """Runs a command that prints the token to its standard output.

    The command is split on white space alone and run without a shell, as in
    the Go SDK, so a configuration means the same in both. It sees the
    environment of this process, plus the audience, the token type and any
    impersonated account. Its standard error is discarded, so that a caller
    logging the error does not log whatever the command printed.
    """

    args: Sequence[str]
    timeout: float = DEFAULT_EXECUTABLE_TIMEOUT
    format: Format = field(default_factory=Format)
    impersonated: str = ""

    def subject_token(self, options: SupplierOptions) -> str:
        env = dict(os.environ)
        env["CBWS_EXTERNAL_ACCOUNT_AUDIENCE"] = options.audience
        env["CBWS_EXTERNAL_ACCOUNT_TOKEN_TYPE"] = options.subject_token_type
        if self.impersonated:
            env["CBWS_EXTERNAL_ACCOUNT_IMPERSONATED_ACCOUNT"] = self.impersonated
        try:
            process = subprocess.Popen(
                list(self.args), env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
        except OSError as err:
            raise CredentialsError(
                f"the subject token executable {self.args[0]} failed: {err}"
            ) from err

        # The output is capped while it is read, and the rest is read and
        # dropped, so that a command printing without end cannot fill memory
        # and does not block on a full pipe either.
        kept = bytearray()
        stdout = process.stdout
        assert stdout is not None

        def drain() -> None:
            for chunk in iter(lambda: stdout.read(65536), b""):
                room = MAXIMUM_TOKEN_SIZE - len(kept)
                if room > 0:
                    kept.extend(chunk[:room])

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            returncode = process.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise CredentialsError(
                f"the subject token executable {self.args[0]} did not finish within "
                f"{self.timeout:g}s"
            ) from None
        # A child the command leaves behind may hold its output open, so the
        # rest of the output is waited for only briefly.
        reader.join(timeout=1.0)
        if returncode != 0:
            raise CredentialsError(
                f"the subject token executable {self.args[0]} failed with exit status {returncode}"
            )
        return self.format.parse(bytes(kept))


def supplier_from_credential_source(
    source: Mapping[str, Any], impersonated: str
) -> SubjectTokenSupplier:
    present = [key for key in ("file", "url", "executable") if source.get(key)]
    if len(present) != 1:
        raise CredentialsError("credential_source must set exactly one of file, url and executable")
    fmt = Format.from_dict(source.get("format"))

    if source.get("file"):
        return FileSupplier(str(source["file"]), fmt)
    if source.get("url"):
        headers = source.get("headers") or {}
        return URLSupplier(str(source["url"]), {str(k): str(v) for k, v in headers.items()}, fmt)

    executable = source["executable"]
    if os.environ.get(ALLOW_EXECUTABLES_ENV_VAR) != "1":
        raise CredentialsError(
            "credential_source runs an executable, which needs "
            f"{ALLOW_EXECUTABLES_ENV_VAR}=1 in the environment"
        )
    args = str(executable.get("command") or "").split()
    if not args:
        raise CredentialsError("credential_source executable has no command")
    timeout = DEFAULT_EXECUTABLE_TIMEOUT
    if executable.get("timeout_millis") is not None:
        timeout = int(executable["timeout_millis"]) / 1000
        if not MINIMUM_EXECUTABLE_TIMEOUT <= timeout <= MAXIMUM_EXECUTABLE_TIMEOUT:
            low, high = (
                int(MINIMUM_EXECUTABLE_TIMEOUT * 1000),
                int(MAXIMUM_EXECUTABLE_TIMEOUT * 1000),
            )
            raise CredentialsError(
                f"credential_source executable timeout_millis must be from {low} to {high}"
            )
    return ExecutableSupplier(args, timeout, fmt, impersonated)


# Dials IAM for the impersonation step with the call credentials it is given.
# A test replaces it to reach a server without TLS.
ChannelFactory = Callable[[str, grpc.CallCredentials], grpc.Channel]


def _secure_channel(target: str, call_credentials: grpc.CallCredentials) -> grpc.Channel:
    return grpc.secure_channel(
        target,
        grpc.composite_channel_credentials(grpc.ssl_channel_credentials(), call_credentials),
        options=[("grpc.primary_user_agent", user_agent(""))],
    )


@dataclass(frozen=True)
class Config:
    audience: str
    subject_token_type: str
    supplier: SubjectTokenSupplier
    token_url: str = DEFAULT_TOKEN_URL
    service_account_impersonation: str = ""
    iam_endpoint: str = DEFAULT_IAM_ENDPOINT

    @classmethod
    def from_dict(
        cls, raw: Mapping[str, Any], supplier: SubjectTokenSupplier | None = None
    ) -> Config:
        """Reads an external account configuration file.

        supplier stands in for a credential_source, for a caller that
        obtains the subject token in code. Exactly one of the two is needed.
        """
        kind = raw.get("type", "")
        if kind not in ("", CONFIG_TYPE):
            raise CredentialsError(f"configuration has type {kind!r}, expected {CONFIG_TYPE!r}")
        audience = str(raw.get("audience") or "")
        if not _AUDIENCE.match(audience):
            raise CredentialsError(
                f"audience {audience!r} is not a workload identity pool provider"
            )
        token_type = str(raw.get("subject_token_type") or "")
        if token_type not in (TOKEN_TYPE_JWT, TOKEN_TYPE_ID_TOKEN):
            raise CredentialsError(
                f"subject_token_type {token_type!r} is not supported, expected "
                f"{TOKEN_TYPE_JWT!r} or {TOKEN_TYPE_ID_TOKEN!r}"
            )
        token_url = str(raw.get("token_url") or DEFAULT_TOKEN_URL)
        parsed = urllib.parse.urlparse(token_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise CredentialsError(f"token_url {token_url!r} is not an HTTP URL")
        impersonated = str(raw.get("service_account_impersonation") or "")
        if impersonated and not _SERVICE_ACCOUNT.match(impersonated):
            raise CredentialsError(
                f"service_account_impersonation {impersonated!r} is not a service account name"
            )

        source = raw.get("credential_source")
        if source is None and supplier is None:
            raise CredentialsError(
                "neither a credential_source nor a subject token supplier is set"
            )
        if source is not None and supplier is not None:
            raise CredentialsError("both a credential_source and a subject token supplier are set")
        if supplier is None:
            if not isinstance(source, Mapping):
                raise CredentialsError("credential_source is not an object")
            supplier = supplier_from_credential_source(source, impersonated)

        return cls(
            audience=audience,
            subject_token_type=token_type,
            supplier=supplier,
            token_url=token_url,
            service_account_impersonation=impersonated,
            iam_endpoint=str(raw.get("iam_endpoint") or DEFAULT_IAM_ENDPOINT),
        )

    def project_name(self) -> str:
        """The project an impersonated account belongs to, else the project
        of the workload identity pool."""
        match = _SERVICE_ACCOUNT.match(self.service_account_impersonation)
        if match and match.group(1) != "-":
            return match.group(1)
        match = _AUDIENCE.match(self.audience)
        return match.group(1) if match else ""


def exchange(
    config: Config,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> Token:
    """Exchanges a fresh subject token for an STS token."""
    subject_token = config.supplier.subject_token(
        SupplierOptions(config.audience, config.subject_token_type)
    )
    form = {
        "grant_type": GRANT_TYPE_EXCHANGE,
        "subject_token": subject_token,
        "subject_token_type": config.subject_token_type,
        "requested_token_type": TOKEN_TYPE_ACCESS_TOKEN,
        "audience": config.audience,
    }
    try:
        response = _http.request_with_retry(
            config.token_url,
            data=urllib.parse.urlencode(form).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    except _http.TransportError as err:
        raise CredentialsError(f"could not reach STS: {err}") from err
    body = response.body.decode(errors="replace")
    if not 200 <= response.status <= 299:
        raise STSError(config.token_url, response.status, body)
    try:
        fields = json.loads(body)
    except ValueError:
        raise CredentialsError("STS answered with a body that is not a token response") from None
    # A token without an expiry would be held forever, so one is refused
    # rather than handed on.
    access_token = fields.get("access_token") if isinstance(fields, dict) else None
    expires_in = fields.get("expires_in") if isinstance(fields, dict) else None
    if not access_token or not isinstance(expires_in, (int, float)) or expires_in <= 0:
        raise CredentialsError("STS returned no access token or no expiry")
    return Token(str(access_token), expiry=now() + timedelta(seconds=expires_in))


def impersonate(
    config: Config,
    scopes: Sequence[str],
    channel_factory: ChannelFactory = _secure_channel,
) -> Token:
    """Has IAM issue a token of the impersonated account, authenticated with
    an STS token exchanged for the purpose.

    The STS token is not kept between calls: it is needed once per
    impersonated token, and exchanging again reads the subject token afresh.
    """
    federated = exchange(config)
    call_credentials = grpc.access_token_call_credentials(federated.access_token)
    with channel_factory(config.iam_endpoint, call_credentials) as channel:
        try:
            response = iam_pb2_grpc.IAMServiceStub(channel).GenerateAccessToken(
                iam_pb2.GenerateAccessTokenRequest(
                    name=config.service_account_impersonation, scope=list(scopes)
                ),
                metadata=((API_CLIENT_HEADER, API_CLIENT),),
            )
        except grpc.RpcError as err:
            raise CredentialsError(
                f"IAM refused a token for {config.service_account_impersonation}: "
                f"{err.code().name}: {err.details()}"
            ) from err
    if not response.access_token or not response.HasField("expire_time"):
        raise CredentialsError(
            f"IAM returned no access token or no expiry for {config.service_account_impersonation}"
        )
    return Token(
        response.access_token,
        expiry=response.expire_time.ToDatetime(tzinfo=timezone.utc),
    )


def token_source(
    config: Config,
    scopes: Sequence[str],
    channel_factory: ChannelFactory = _secure_channel,
) -> ReuseTokenSource:
    scopes = list(scopes)
    if config.service_account_impersonation:
        return ReuseTokenSource(lambda: impersonate(config, scopes, channel_factory))
    return ReuseTokenSource(lambda: exchange(config))


__all__ = [
    "ALLOW_EXECUTABLES_ENV_VAR",
    "Config",
    "ExecutableSupplier",
    "FileSupplier",
    "Format",
    "STSError",
    "SubjectTokenSupplier",
    "SupplierOptions",
    "URLSupplier",
    "exchange",
    "impersonate",
    "token_source",
]
