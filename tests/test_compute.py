from __future__ import annotations

import uuid
from collections.abc import Iterator
from concurrent import futures
from typing import Any

import grpc
import pytest
from cbws.compute.v1alpha1 import compute_pb2, compute_pb2_grpc, machine_pb2
from google.longrunning import operations_pb2, operations_pb2_grpc
from google.protobuf import any_pb2
from google.rpc import status_pb2

from cbws.sdk import auth, longrunning
from cbws.sdk.compute.v1alpha1 import Client
from cbws.sdk.transport import ClientOptions


class FakeCompute(compute_pb2_grpc.ComputeServiceServicer):  # type: ignore[misc]
    def __init__(self) -> None:
        self.machines: dict[str, machine_pb2.Machine] = {}
        self.operations: dict[str, operations_pb2.Operation] = {}
        self.list_requests: list[compute_pb2.ListMachinesRequest] = []
        self.idempotency_keys: list[str] = []
        self.respond_with_machine = False

    def ListMachines(self, request: Any, context: Any) -> compute_pb2.ListMachinesResponse:  # noqa: N802
        self.list_requests.append(request)
        names = sorted(n for n in self.machines if n.startswith(request.parent + "/"))
        start = int(request.page_token or 0)
        end = start + 2
        return compute_pb2.ListMachinesResponse(
            machines=[self.machines[n] for n in names[start:end]],
            next_page_token=str(end) if end < len(names) else "",
        )

    def GetMachine(self, request: Any, context: Any) -> machine_pb2.Machine:  # noqa: N802
        if request.name not in self.machines:
            context.abort(grpc.StatusCode.NOT_FOUND, f"{request.name} not found")
        return self.machines[request.name]

    def _require_idempotency_key(self, context: Any) -> None:
        # The real service refuses a change without a UUID in this header.
        key = dict(context.invocation_metadata()).get("idempotency-key", "")
        try:
            uuid.UUID(key)
        except ValueError:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "provide Idempotency-Key header with UUID"
            )
        self.idempotency_keys.append(key)

    def CreateMachine(self, request: Any, context: Any) -> operations_pb2.Operation:  # noqa: N802
        self._require_idempotency_key(context)
        machine = machine_pb2.Machine()
        machine.CopyFrom(request.machine)
        machine.name = f"{request.parent}/machines/{request.machine_id}"
        machine.address = "192.0.2.10"
        self.machines[machine.name] = machine
        # As the real service does: an empty response, and the machine in the
        # metadata. respond_with_machine sends what the API annotation names.
        response = any_pb2.Any()
        metadata = any_pb2.Any()
        if self.respond_with_machine:
            response.Pack(machine)
        else:
            response.Pack(compute_pb2.CreateMachineResponse())
            metadata.Pack(compute_pb2.CreateMachineMetadata(machine=machine))
        return self._operation(f"operations/create-{request.machine_id}", response, metadata)

    def DeleteMachine(self, request: Any, context: Any) -> operations_pb2.Operation:  # noqa: N802
        self._require_idempotency_key(context)
        self.machines.pop(request.name, None)
        return self._operation(
            f"operations/delete-{request.name.rsplit('/', 1)[-1]}", any_pb2.Any()
        )

    def _operation(
        self, name: str, response: any_pb2.Any, metadata: any_pb2.Any | None = None
    ) -> operations_pb2.Operation:
        # The operation is pending when returned and done on the first wait,
        # so a client that does not wait would see no result.
        self.operations[name] = operations_pb2.Operation(
            name=name, done=True, response=response, metadata=metadata
        )
        return operations_pb2.Operation(name=name)


class FakeOperations(operations_pb2_grpc.OperationsServicer):  # type: ignore[misc]
    def __init__(self, compute: FakeCompute) -> None:
        self.compute = compute
        self.waits = 0

    def WaitOperation(self, request: Any, context: Any) -> operations_pb2.Operation:  # noqa: N802
        self.waits += 1
        return self.compute.operations[request.name]


@pytest.fixture
def server() -> Iterator[tuple[FakeCompute, FakeOperations, grpc.Channel]]:
    compute = FakeCompute()
    operations = FakeOperations(compute)
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    compute_pb2_grpc.add_ComputeServiceServicer_to_server(compute, srv)
    operations_pb2_grpc.add_OperationsServicer_to_server(operations, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield compute, operations, channel
    channel.close()
    srv.stop(None)


@pytest.fixture
def client(server: tuple[FakeCompute, FakeOperations, grpc.Channel]) -> Client:
    return Client("example-project", ClientOptions(channel=server[2]))


def test_list_machines_follows_pages(
    client: Client, server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    compute = server[0]
    for i in range(5):
        name = client.machine_name(f"m{i}")
        compute.machines[name] = machine_pb2.Machine(name=name)
    compute.machines["projects/other/machines/x"] = machine_pb2.Machine()

    names = [m.name for m in client.list_machines()]

    assert names == [client.machine_name(f"m{i}") for i in range(5)]
    assert len(compute.list_requests) == 3


def test_get_machine_returns_none_when_absent(client: Client) -> None:
    assert client.get_machine("absent") is None


def test_create_machine_waits_for_the_operation(
    client: Client, server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    machine = client.create_machine("web", machine_pb2.Machine(type="g2.1"))

    assert machine.name == "projects/example-project/machines/web"
    assert machine.address == "192.0.2.10"
    assert server[1].waits == 1
    assert client.get_machine("web") == machine


def test_create_machine_accepts_a_machine_in_the_response(
    client: Client, server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    server[0].respond_with_machine = True
    machine = client.create_machine("web", machine_pb2.Machine(type="g2.1"))
    assert machine.address == "192.0.2.10"


def test_created_machine_must_be_somewhere() -> None:
    from cbws.sdk.compute.v1alpha1.client import _created_machine

    response = any_pb2.Any()
    response.Pack(compute_pb2.CreateMachineResponse())
    operation = operations_pb2.Operation(name="op", done=True, response=response)
    with pytest.raises(TypeError, match="finished without the machine"):
        _created_machine(operation)


def test_delete_machine_waits_for_the_operation(
    client: Client, server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    client.create_machine("web", machine_pb2.Machine(type="g2.1"))
    client.delete_machine("web")
    assert client.get_machine("web") is None
    assert server[1].waits == 2


def test_changes_carry_an_idempotency_key(
    client: Client, server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    key = "0f6a6a43-7c7e-4b39-9d4c-222222222222"
    client.create_machine("web", machine_pb2.Machine(type="g2.1"), idempotency_key=key)
    client.delete_machine("web")
    given, generated = server[0].idempotency_keys
    assert given == key
    assert generated != key, "a key the caller did not give is generated per request"


def test_project_defaults_to_the_credentials(
    key_json: dict[str, str], server: tuple[FakeCompute, FakeOperations, grpc.Channel]
) -> None:
    import json

    creds = auth.from_json(json.dumps(key_json))
    # Credentials alongside a supplied channel only name the project.
    client = Client(options=ClientOptions(channel=server[2], credentials=creds))
    assert client.project == "example-project"


def test_project_is_required_without_one_from_credentials(
    server: tuple[FakeCompute, FakeOperations, grpc.Channel],
) -> None:
    with pytest.raises(ValueError, match="no project given"):
        Client(options=ClientOptions(channel=server[2]))


class ScriptedOperations:
    """Answers WaitOperation from a script of operations and errors."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.requests: list[operations_pb2.WaitOperationRequest] = []

    def WaitOperation(self, request: Any, timeout: float) -> Any:  # noqa: N802
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class Code(grpc.RpcError):  # type: ignore[misc]
    def __init__(self, code: grpc.StatusCode) -> None:
        self._code = code

    def code(self) -> grpc.StatusCode:
        return self._code


def test_wait_asks_again_while_the_operation_runs() -> None:
    stub = ScriptedOperations(
        Code(grpc.StatusCode.DEADLINE_EXCEEDED),
        operations_pb2.Operation(name="op", done=False),
        Code(grpc.StatusCode.INTERNAL),
        operations_pb2.Operation(name="op", done=True),
    )
    assert longrunning.wait(stub, "op").done  # type: ignore[arg-type]
    assert len(stub.requests) == 4
    assert stub.requests[0].timeout.seconds == 10


def test_wait_raises_other_errors() -> None:
    stub = ScriptedOperations(Code(grpc.StatusCode.PERMISSION_DENIED))
    with pytest.raises(grpc.RpcError):
        longrunning.wait(stub, "op")  # type: ignore[arg-type]


def test_wait_raises_a_failed_operation() -> None:
    failed = operations_pb2.Operation(
        name="op", done=True, error=status_pb2.Status(code=9, message="quota exceeded")
    )
    with pytest.raises(longrunning.OperationError, match="quota exceeded") as err:
        longrunning.wait(ScriptedOperations(failed), "op")  # type: ignore[arg-type]
    assert err.value.code == 9


def test_result_refuses_another_type() -> None:
    response = any_pb2.Any()
    response.Pack(compute_pb2.ListMachinesResponse())
    operation = operations_pb2.Operation(name="op", done=True, response=response)
    with pytest.raises(TypeError, match="not cbws.compute.v1alpha1.Machine"):
        longrunning.result(operation, machine_pb2.Machine())
