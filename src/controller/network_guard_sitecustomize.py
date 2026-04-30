"""Runtime network guard for benchmark Python processes.

The benchmark should be solved from the local worktree. Agents must not fetch
the public benchmark repository, golden branch, or external patch snippets from
inside the container. Docker-level network isolation is configured by the local
HUD environment, but remote runners may not honor local Docker args, so this
module adds a Python-level guard as defense in depth.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any


_ORIGINAL_CONNECT = socket.socket.connect
_ORIGINAL_CREATE_CONNECTION = socket.create_connection


def _host_is_loopback(host: object) -> bool:
    if not isinstance(host, str):
        return False

    normalized = host.strip("[]").lower()
    if normalized == "localhost":
        return True

    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False

    return address.is_loopback or address.is_unspecified


def _address_is_allowed(address: Any) -> bool:
    if isinstance(address, str):
        return True
    if not isinstance(address, tuple) or not address:
        return False
    return _host_is_loopback(address[0])


def _guarded_connect(self: socket.socket, address: Any):
    if self.family in {socket.AF_UNIX, getattr(socket, "AF_PIPE", object())}:
        return _ORIGINAL_CONNECT(self, address)

    if _address_is_allowed(address):
        return _ORIGINAL_CONNECT(self, address)

    raise OSError(f"Outbound network is disabled in this benchmark: {address!r}")


def _guarded_create_connection(address: Any, *args: Any, **kwargs: Any):
    if not _address_is_allowed(address):
        raise OSError(f"Outbound network is disabled in this benchmark: {address!r}")
    return _ORIGINAL_CREATE_CONNECTION(address, *args, **kwargs)


socket.socket.connect = _guarded_connect
socket.create_connection = _guarded_create_connection
