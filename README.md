# CBWS SDK for Python

The `cbws-sdk` package is the Python client library for the CBWS APIs. It builds on the generated
messages and gRPC stubs, and adds what every caller needs on top of them: finding credentials,
keeping tokens fresh, connecting to the right endpoint and waiting on long-running operations.

## Installation

```
pip install cbws-sdk
```

## Usage

```python
from cbws.compute.v1alpha1 import machine_pb2
from cbws.sdk.compute.v1alpha1 import Client

with Client("my-project") as compute:
    machine = compute.create_machine("web-1", machine_pb2.Machine(type="g2.1"))
    print(machine.address)
```

A client finds credentials in this order:

1. An access token in `CBWS_ACCESS_TOKEN`.
2. A credentials file named by `CBWS_CREDENTIALS`: a service account key or an external account
   configuration.
3. A credentials file at `~/.config/cbws/credentials.json`.
4. The login of the CBWS CLI, from `CBWS_CONFIG_FILE` or `~/.cbws.yaml`.
5. The metadata endpoint of the CBWS machine the code runs on.

To use other credentials, give them in `ClientOptions`:

```python
from cbws.sdk import auth
from cbws.sdk.compute.v1alpha1 import Client
from cbws.sdk.transport import ClientOptions

client = Client(options=ClientOptions(credentials=auth.from_file("key.json")))
```

With a service account key, the project defaults to the project of the key.

### External accounts

A workload outside CBWS, such as a CI job, can authenticate with a token that its own platform
issues, without a service account key. CBWS STS exchanges that token for a CBWS token when a
workload identity pool provider trusts its issuer. Put the configuration in a file and name the
file in `CBWS_CREDENTIALS`:

```json
{
  "type": "external_account",
  "audience": "projects/my-project/workloadIdentityPools/my-pool/providers/my-provider",
  "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "service_account_impersonation": "projects/my-project/serviceAccounts/deploy",
  "credential_source": { "file": "/path/to/token" }
}
```

- `credential_source` reads the token from a `file`, from a `url` (with optional `headers`), or
  from the output of an `executable`. Add `"format": {"type": "json",
  "subject_token_field_name": "..."}` when the token is a field of a JSON document.
- An `executable` runs only when `CBWS_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` is set.
- `service_account_impersonation` is optional. Without it, the client uses the STS token.
- The token is read again for each exchange, so a source that rotates the token keeps working.

To supply the token in code, give a `SubjectTokenSupplier` to `external_account.Config.from_dict`
and pass the result to `auth.from_external_account`.

The generated stubs stay available as `client.compute` and `client.operations` for methods that the
client does not wrap.

## Development

The tests need Python 3.9 or later:

```
pip install -e ".[test]"
pytest
ruff check . && ruff format --check .
mypy src
```

## License

The package is available under the Apache License, Version 2.0.
