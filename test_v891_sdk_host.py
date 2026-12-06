"""Run the SDK host harness against local TLS 1.3 fixtures."""

import subprocess
import sys
import tempfile
from contextlib import ExitStack

from test_v86_pthreads_nonblock_tls13 import generate_test_certs, start_tls13_server


def main(executable):
    with tempfile.TemporaryDirectory() as cert_dir, ExitStack() as cleanup:
        ca, cert, key, _, _, wrong_cert = generate_test_certs(cert_dir)
        urls = []
        for pem in (cert, wrong_cert):
            server, port = start_tls13_server(pem, key)
            cleanup.callback(server.server_close)
            cleanup.callback(server.shutdown)
            urls.append(f"https://127.0.0.1:{port}/")
        subprocess.run([executable, ca, *urls], check=True, timeout=35)


if __name__ == "__main__":
    main(sys.argv[1])
