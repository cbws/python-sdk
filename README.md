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
2. A service account key file named by `CBWS_CREDENTIALS`.
3. A service account key file at `~/.config/cbws/credentials.json`.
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
