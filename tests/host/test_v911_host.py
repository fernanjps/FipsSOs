#!/usr/bin/env python3
import hashlib
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent.parent / "e2e"))
from test_v91_internet_https_pkg import generate_ecdsa_chain, start_tls_server


class Repository(http.server.BaseHTTPRequestHandler):
    payload = b"FipSOs host verification fixture\n"
    digest = hashlib.sha256(payload).hexdigest()

    def do_GET(self):
        if self.path == "/index.json":
            self.send_response(302)
            self.send_header("Location", "/repo/index.json")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/repo/index.json":
            body = json.dumps({"packages": [
                {"name": name, "path": name, "sha256": digest}
                for name, digest in (("sample_tool.elf", self.digest), ("corrupt.elf", "0" * 64),
                                     ("missing.elf", self.digest))
            ]}).encode()
        elif self.path in ("/repo/sample_tool.elf", "/repo/corrupt.elf"):
            body = self.payload
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main():
    with tempfile.TemporaryDirectory(prefix="fips-v911-") as tmp:
        directory = Path(tmp)
        ca, chain, key, _, _ = generate_ecdsa_chain(tmp)
        der = [directory / f"{name}.der" for name in ("leaf", "inter")]
        for path in der:
            subprocess.run(["openssl", "x509", "-in", path.with_suffix(".crt"), "-outform", "DER",
                            "-out", path], check=True)
        apps = directory / "apps"
        apps.mkdir()
        with start_tls_server(chain, key, Repository) as server:
            try:
                index = f"https://127.0.0.1:{server.server_address[1]}/index.json"
                subprocess.run([sys.argv[1], ca, *der, index, apps], check=True)
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
