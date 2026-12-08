from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import TracebackType

import grpc
from cbws.compute.v1alpha1 import compute_pb2, compute_pb2_grpc, machine_pb2
from google.longrunning import operations_pb2, operations_pb2_grpc

from cbws.sdk import longrunning
from cbws.sdk.transport import ClientOptions, create_channel

DEFAULT_ENDPOINT = "compute.cbws.cloud:443"
DEFAULT_SCOPES = ("cbws.compute",)


class Client:
    """Manages the machines of one project.

    The project defaults to the one the credentials belong to, which a
    service account key and the metadata endpoint name and a CLI login does
    not. The generated stubs stay reachable as compute and operations, for
    the methods this client does not wrap.
    """

    def __init__(self, project: str = "", options: ClientOptions | None = None) -> None:
        self._options = options or ClientOptions()
        self._channel, credentials = create_channel(DEFAULT_ENDPOINT, DEFAULT_SCOPES, self._options)
        if not project and credentials is not None:
            project = credentials.project_name()
        if not project:
            raise ValueError("no project given, and the credentials do not name one")
        self.project = project
        self.compute = compute_pb2_grpc.ComputeServiceStub(self._channel)
        self.operations = operations_pb2_grpc.OperationsStub(self._channel)

    def close(self) -> None:
        # A channel the caller supplied is the caller's to close.
        if self._options.channel is None:
            self._channel.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def parent(self) -> str:
        return f"projects/{self.project}"

    def machine_name(self, machine_id: str) -> str:
        return f"{self.parent}/machines/{machine_id}"

    def list_machines(self, page_size: int = 0) -> Iterator[machine_pb2.Machine]:
        """Yields every machine of the project, fetching pages as needed."""
        page_token = ""
        while True:
            response = self.compute.ListMachines(
                compute_pb2.ListMachinesRequest(
                    parent=self.parent, page_size=page_size, page_token=page_token
                )
            )
            yield from response.machines
            page_token = response.next_page_token
            if not page_token:
                return

    def get_machine(self, machine_id: str) -> machine_pb2.Machine | None:
        """Returns the machine, or None when the API answers NOT_FOUND.

        The Compute API answers a get for a machine that does not exist with
        PERMISSION_DENIED, so that a get does not reveal whether a machine
        exists. That error is raised, not turned into None. To find out
        whether a machine exists, look for it in list_machines.
        """
        try:
            machine: machine_pb2.Machine = self.compute.GetMachine(
                compute_pb2.GetMachineRequest(name=self.machine_name(machine_id))
            )
        except grpc.RpcError as err:
            if err.code() == grpc.StatusCode.NOT_FOUND:
                return None
            raise
        return machine

    def create_machine(
        self,
        machine_id: str,
        machine: machine_pb2.Machine,
        timeout: float | None = None,
        idempotency_key: str | None = None,
    ) -> machine_pb2.Machine:
        """Creates a machine, waits until it is created, and returns it.

        idempotency_key is a UUID that identifies the request; a retry with
        the same key returns the first operation instead of creating the
        machine again. Without one, a new key is generated.
        """
        operation = self.compute.CreateMachine(
            compute_pb2.CreateMachineRequest(
                parent=self.parent, machine_id=machine_id, machine=machine
            ),
            metadata=_idempotency(idempotency_key),
        )
        done = longrunning.wait(self.operations, operation.name, timeout)
        return _created_machine(done)

    def delete_machine(
        self,
        machine_id: str,
        timeout: float | None = None,
        idempotency_key: str | None = None,
    ) -> None:
        """Deletes a machine and waits until it is gone. idempotency_key is
        as for create_machine."""
        operation = self.compute.DeleteMachine(
            compute_pb2.DeleteMachineRequest(name=self.machine_name(machine_id)),
            metadata=_idempotency(idempotency_key),
        )
        longrunning.wait(self.operations, operation.name, timeout)


# Compute refuses a request that changes a machine unless it carries this
# header with a UUID.
IDEMPOTENCY_KEY_HEADER = "idempotency-key"


def _idempotency(key: str | None) -> tuple[tuple[str, str], ...]:
    return ((IDEMPOTENCY_KEY_HEADER, key or str(uuid.uuid4())),)


def _created_machine(operation: operations_pb2.Operation) -> machine_pb2.Machine:
    """The machine a finished CreateMachine operation created.

    The service answers with an empty CreateMachineResponse and puts the
    machine in the operation's CreateMachineMetadata, which is where the CLI
    reads it too. A Machine in the response, which the API's annotation
    names, is used when the service sends one.
    """
    machine = machine_pb2.Machine()
    if operation.response.Is(machine.DESCRIPTOR):
        return longrunning.result(operation, machine)
    metadata = compute_pb2.CreateMachineMetadata()
    if operation.metadata.Unpack(metadata) and metadata.HasField("machine"):
        return metadata.machine
    raise TypeError(
        f"operation {operation.name} finished without the machine it created: it responded "
        f"with {operation.response.type_url or 'nothing'} and its metadata names none"
    )
