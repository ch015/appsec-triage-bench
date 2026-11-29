"""Test configuration.

Tests use local fixtures only. An autouse guard makes any socket connection fail,
except in tests marked ``network`` (deselected by default; run ``-m network``).
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_network(request, monkeypatch):
    """Block outbound connections, UDP sends and name resolution (I-14)."""
    if request.node.get_closest_marker("network"):
        return

    def guard(*_a, **_k):
        raise RuntimeError("network access is not allowed in offline tests")

    for name in ("connect", "connect_ex", "sendto", "sendmsg"):
        monkeypatch.setattr(socket.socket, name, guard)
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
                 "gethostbyaddr"):
        monkeypatch.setattr(socket, name, guard)


@pytest.fixture
def repo_root(monkeypatch):
    """Run from the repository root, as README commands do."""
    monkeypatch.chdir(ROOT)
    return ROOT


@pytest.fixture
def env_clean(monkeypatch):
    for k in list(os.environ):
        if k.startswith("ATB_"):
            monkeypatch.delenv(k)
