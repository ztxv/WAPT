"""Runs a demo app on this computer over both HTTP and HTTPS."""

from __future__ import annotations

import ipaddress
import os
import ssl
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wapt.commands import install
from wapt.demo.apps import App, Request, fixed_app, insecure_app
from wapt.errors import WaptError

ADDRESS = "127.0.0.1"  # this computer only; there is deliberately no option to change it
DEFAULT_PORTS = {"insecure": (8901, 8902), "fixed": (8903, 8904)}


@dataclass(frozen=True)
class RunningDemo:
    http_port: int
    https_port: int
    ca_file: Path

    @property
    def http_url(self) -> str:
        return f"http://localhost:{self.http_port}/"

    @property
    def https_url(self) -> str:
        return f"https://localhost:{self.https_port}/"


def _make_certificates(folder: Path) -> tuple[Path, Path]:
    """Make a throwaway certificate authority and a localhost certificate signed by it."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        raise WaptError(f"The demo apps need one more package. Run: {install('cryptography')}") from None

    now = datetime.now(UTC)

    def name(text: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    def usage(signs_certificates: bool) -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=not signs_certificates, key_cert_sign=signs_certificates, crl_sign=signs_certificates,
            content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False,
            encipher_only=False, decipher_only=False,
        )  # fmt: skip

    def start(subject: str, public_key) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name("WAPT demo (throwaway)"))
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        )

    ca_key, site_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = (
        start("WAPT demo (throwaway)", ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage(True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(ADDRESS))]
    site = (
        start("localhost", site_key.public_key())
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage(False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_file, site_file = folder / "ca.pem", folder / "site.pem"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    site_file.write_bytes(
        site_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        + site.public_bytes(serialization.Encoding.PEM)
    )
    return ca_file, site_file


def _handler(app: App, tls: ssl.SSLContext | None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "WAPTDemo", ""
        timeout = 15

        def setup(self) -> None:
            if tls:
                # Done here, in the request's own thread, so one bad visitor can't block the rest.
                self.request.settimeout(self.timeout)
                self.request = tls.wrap_socket(self.request, server_side=True)
            super().setup()

        def _answer(self) -> None:
            reply = app(Request(self.path.split("?")[0], self.headers, tls is not None, self.command))
            body = reply.body.encode() if isinstance(reply.body, str) else reply.body
            self.send_response(reply.status)
            self.send_header("Content-Type", reply.kind)
            self.send_header("Content-Length", str(len(body)))
            for name, value in reply.headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_OPTIONS = _answer

        def log_message(self, *args: object) -> None:
            pass

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # Mac and Linux need this to restart soon after stopping. On Windows the same setting means
    # something else: it lets two programs share a port, which would hide a clash.
    allow_reuse_address = os.name != "nt"

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # a dropped connection or a browser that dislikes the certificate


def _listen(port: int, handler: type[BaseHTTPRequestHandler]) -> _Server:
    try:
        return _Server((ADDRESS, port), handler)
    except OSError:
        raise WaptError(
            f"Port {port} is already in use, maybe by another demo app. Close it, or pick other "
            "ports with --port (the HTTPS port is always one higher)."
        ) from None


@contextmanager
def run_app(make_app: Callable[[str], App], ports: tuple[int, int] = (0, 0)) -> Iterator[RunningDemo]:
    """Run an app over HTTP and HTTPS, and stop it when the block ends. Port 0 picks a free one.

    `make_app` is given the app's own HTTPS address, which it may need for redirects.
    """
    http_port, https_port = ports
    with tempfile.TemporaryDirectory(prefix="wapt-demo-") as folder:
        ca_file, site_file = _make_certificates(Path(folder))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(site_file)
        servers: list[_Server] = []
        started = False
        try:
            # The HTTPS server starts first because the app has to know its port.
            app: list[App] = []
            servers.append(_listen(https_port, _handler(lambda request: app[0](request), tls)))
            servers.append(_listen(http_port, _handler(lambda request: app[0](request), None)))
            demo = RunningDemo(servers[1].server_port, servers[0].server_port, ca_file)
            app.append(make_app(demo.https_url.rstrip("/")))
            for server in servers:
                threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
            started = True
            yield demo
        finally:
            for server in servers:
                if started:
                    server.shutdown()
                server.server_close()


@contextmanager
def run_demo(version: str, ports: tuple[int, int] | None = None) -> Iterator[RunningDemo]:
    """Start the 'insecure' or 'fixed' app, and stop it when the block ends."""
    make_app = fixed_app if version == "fixed" else lambda origin: insecure_app
    with run_app(make_app, ports or DEFAULT_PORTS[version]) as demo:
        yield demo
