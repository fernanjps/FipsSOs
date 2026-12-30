"""Serve loopback HTTP and TLS fixtures for the sanitized C harness."""

import http.server
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack

from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent.parent / "e2e"))
from test_v86_pthreads_nonblock_tls13 import generate_test_certs, start_tls13_server


class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        servers = self.server.urls
        plain = servers["plain"]
        redirects = {
            "/dir/start": "../middle?step=1#drop",
            "/dir/start?old=1": "../middle?step=1#drop",
            "/middle?step=1": "?step=2",
            "/middle?step=2": plain + "/./abs",
            "/abs": "//" + plain.split("://", 1)[1] + "/last",
            "/last": "/end?done=1#drop",
            "/loop/a": "b",
            "/loop/b": "./a",
            "/fragment?x=1": "#same-resource",
            "/tls-good": servers["valid"] + "/end?done=1",
            "/tls-ca": servers["untrusted"] + "/",
            "/tls-san": servers["wrong_san"] + "/",
            "/tls-downgrade": plain + "/end?done=1",
            "/auth-same": "/auth-check",
            "/auth-cross": plain.replace("127.0.0.1", "localhost") + "/auth-check",
        }
        if self.path == "/stall":
            time.sleep(2)
        location = redirects.get(self.path)
        if self.path.startswith("/unbounded/"):
            location = f"/unbounded/{int(self.path.rsplit('/', 1)[1]) + 1}"
        self.send_response(302 if location else 200)
        body = (b"ignore redirect body" if location else
                b"tiny" if self.path == "/short" else
                b"x" * 64 if self.path == "/over" else
                (b"auth" if self.headers.get("Authorization") else b"no auth") if self.path == "/auth-check" else
                b"redirects complete")
        self.send_header("Connection", "close")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(12 if self.path == "/short" else len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def log_message(self, *_args):
        pass


def start_fixture(cleanup, urls, name, cert=None, key=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    cleanup.callback(server.server_close)
    server.urls = urls
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    urls[name] = f"{'https' if cert else 'http'}://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cleanup.callback(server.shutdown)


def main(executable):
    with tempfile.TemporaryDirectory() as cert_dir, ExitStack() as cleanup:
        ca, good, key, bad, bad_key, wrong = generate_test_certs(cert_dir)
        urls = {}
        for name, cert, leaf_key in (("untrusted", bad, bad_key), ("wrong_san", wrong, key)):
            server, port = start_tls13_server(cert, leaf_key)
            cleanup.callback(server.server_close)
            cleanup.callback(server.shutdown)
            urls[name] = f"https://127.0.0.1:{port}"
        start_fixture(cleanup, urls, "plain")
        start_fixture(cleanup, urls, "valid", good, key)
        subprocess.run([executable, ca, urls["plain"], urls["valid"]], check=True, timeout=35)


if __name__ == "__main__":
    main(sys.argv[1])
