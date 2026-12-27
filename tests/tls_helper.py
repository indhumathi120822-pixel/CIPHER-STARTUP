"""Test-only loopback TLS server fixture (replaces deleted mox/demo_tls.py)."""
import socket
import ssl
from pathlib import Path


def make_server(certfile: Path, keyfile: Path, host: str = "127.0.0.1", port: int = 0) -> socket.socket:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw.bind((host, port))
    raw.listen(16)
    return ctx.wrap_socket(raw, server_side=True)


def serve_forever(server: socket.socket) -> None:
    while True:
        try:
            conn, _ = server.accept()
        except ssl.SSLError:
            # Aborted or incompatible client handshakes must not terminate the test listener.
            continue
        except OSError:
            return
        try:
            conn.close()
        except OSError:
            pass