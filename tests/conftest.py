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


@pytest.fixture(autouse=True)
def no_lookups(monkeypatch):
    """DNS and the outside services too. A test that needs answers brings its own."""

    def refuse(address):
        raise AssertionError(f"A test tried to ask {address}")

    monkeypatch.setattr("wapt.siteinfo.lookup", lambda name, kind: [])
    monkeypatch.setattr("wapt.outside.get_json", refuse)


@pytest.fixture(autouse=True)
def own_folder(monkeypatch, tmp_path):
    """Keep the tests away from the scans and tokens of whoever runs them, and make every message predictable."""
    monkeypatch.setenv("WAPT_HOME", str(tmp_path / "wapt-home"))
    monkeypatch.setattr("wapt.commands.shutil.which", lambda name: f"/bin/{name}")


@pytest.fixture(scope="session")
def demos():
    """Both demo apps, running for the whole test session on free ports."""
    from wapt.demo.server import run_demo

    with run_demo("insecure", (0, 0)) as insecure, run_demo("fixed", (0, 0)) as fixed:
        yield {"insecure": insecure, "fixed": fixed}


@pytest.fixture(scope="session")
def demo_results(demos, tmp_path_factory):
    """One full scan of each demo app, shared by every test that looks at the results."""
    from helpers import scan

    return {
        name: scan(tmp_path_factory.mktemp(name), demo.https_url, http_port=demo.http_port, local_ca_file=demo.ca_file)
        for name, demo in demos.items()
    }
