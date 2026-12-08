"""Waiting on the long-running operations the CBWS APIs return."""

from __future__ import annotations

import time
from typing import TypeVar

import grpc
from google.longrunning import operations_pb2, operations_pb2_grpc
from google.protobuf import duration_pb2
from google.protobuf.message import Message

M = TypeVar("M", bound=Message)

# How long the server holds each WaitOperation call open. The client allows
# a little more on top, so it is the server that ends a call which is still
# waiting rather than the client cutting it off.
SERVER_TIMEOUT = 10.0
CLIENT_MARGIN = 5.0

# Codes on which a wait is simply asked again: the server ending a call
# that is still waiting, or a transient failure behind it.
_RETRY_CODES = (grpc.StatusCode.DEADLINE_EXCEEDED, grpc.StatusCode.INTERNAL)


class OperationError(Exception):
    """An operation finished with an error."""

    def __init__(self, operation: operations_pb2.Operation) -> None:
        super().__init__(
            f"operation {operation.name} failed with code {operation.error.code}: "
            f"{operation.error.message}"
        )
        self.operation = operation
        self.code = operation.error.code


def wait(
    stub: operations_pb2_grpc.OperationsStub,
    name: str,
    timeout: float | None = None,
) -> operations_pb2.Operation:
    """Waits until the operation is done, and returns it.

    It raises OperationError when the operation failed. timeout bounds the
    whole wait; None waits as long as the operation takes.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        server_timeout = SERVER_TIMEOUT
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"operation {name} is not done after {timeout} seconds")
            server_timeout = min(server_timeout, remaining)
        request = operations_pb2.WaitOperationRequest(
            name=name,
            timeout=duration_pb2.Duration(
                seconds=int(server_timeout), nanos=int((server_timeout % 1) * 1e9)
            ),
        )
        try:
            operation: operations_pb2.Operation = stub.WaitOperation(
                request, timeout=server_timeout + CLIENT_MARGIN
            )
        except grpc.RpcError as err:
            if err.code() in _RETRY_CODES:
                continue
            raise
        if operation.done:
            if operation.HasField("error"):
                raise OperationError(operation)
            return operation


def result(operation: operations_pb2.Operation, message: M) -> M:
    """Unpacks the response of a finished operation into message."""
    if not operation.response.Unpack(message):
        raise TypeError(
            f"operation {operation.name} responded with {operation.response.type_url}, "
            f"not {message.DESCRIPTOR.full_name}"
        )
    return message
