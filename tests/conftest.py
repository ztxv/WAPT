import socket

import pytest


@pytest.fixture(autouse=True)
def no_internet(monkeypatch):
    """The test suite must never touch the internet, even by mistake."""
    real = socket.socket.connect

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"A test tried to reach {address}")
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
