#!/usr/bin/env python3
"""
FipSOs v9.1 End-to-End Verification Suite (Real Internet TLS 1.3 + Gzip + HTTPS Pkg):
  1. Verifies uname -r >= (9, 1, 0), release banner, and /etc/ssl/certs/ca-bundle.pem in QEMU SMP.
  2. Runs /bin/v91_inet_pkg_probe.elf against host TLS 1.3 servers using:
     - ECDSA P-256 3-cert chain (Root -> Intermediate CA:TRUE -> Leaf) + TLS_AES_128_GCM_SHA256
     - Content-Encoding: gzip HTML response
     - Untrusted ECDSA cert rejection
     - /bin/pkg.elf (update, list, install sample_tool.elf w/ SHA-256, verify, exec, reject corrupt.elf)
     - UsedFr delta == +0 frames
  3. Launches FipSOs desktop (`gui`) + /bin/fips_browser.elf --auto-test --url 10.0.2.2:<port>/gzip.html
     verifying URL autocomplete (`https://`), ECDSA+AES-128-GCM+gzip page load, clean close,
     and UsedFr delta == +0 frames.
  4. Exercises CLI /bin/pkg.elf install/verify/remove and checks UsedFr delta == +0 frames.
"""

import gzip
import hashlib
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v86_pthreads_nonblock_tls13 as v86

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "v91_test_sata.img")
LOG_PREFIX = os.path.join(BUILD_DIR, os.environ.get("FIPSOS_V91_LOG_PREFIX", "v91_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
QMP_PORT = 4531
MIN_VERSION = (9, 1, 1)


def generate_ecdsa_chain(out_dir: str):
    def run_ssl(args):
        subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    root_key = os.path.join(out_dir, "root.key")
    root_crt = os.path.join(out_dir, "root.crt")
    inter_key = os.path.join(out_dir, "inter.key")
    inter_csr = os.path.join(out_dir, "inter.csr")
    inter_crt = os.path.join(out_dir, "inter.crt")
    inter_ext = os.path.join(out_dir, "inter.ext")
    leaf_key = os.path.join(out_dir, "leaf.key")
    leaf_csr = os.path.join(out_dir, "leaf.csr")
    leaf_crt = os.path.join(out_dir, "leaf.crt")
    leaf_ext = os.path.join(out_dir, "leaf.ext")
    chain_crt = os.path.join(out_dir, "leaf_chain.pem")
    bad_key = os.path.join(out_dir, "bad.key")
    bad_crt = os.path.join(out_dir, "bad.crt")

    for k in (root_key, inter_key, leaf_key, bad_key):
        run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k])

    run_ssl([
        "req", "-x509", "-new", "-key", root_key, "-sha256", "-days", "30",
        "-subj", "/CN=FipSOs v9.1 Root ECDSA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", root_crt,
    ])

    with open(inter_ext, "w") as f:
        f.write("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
    run_ssl(["req", "-new", "-key", inter_key, "-subj", "/CN=FipSOs v9.1 Inter ECDSA", "-out", inter_csr])
    run_ssl([
        "x509", "-req", "-in", inter_csr, "-CA", root_crt, "-CAkey", root_key, "-CAcreateserial",
        "-out", inter_crt, "-days", "30", "-sha256", "-extfile", inter_ext,
    ])

    with open(leaf_ext, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:10.0.2.2,IP:127.0.0.1,DNS:fipsos.local\n"
        )
    run_ssl(["req", "-new", "-key", leaf_key, "-subj", "/CN=10.0.2.2", "-out", leaf_csr])
    run_ssl([
        "x509", "-req", "-in", leaf_csr, "-CA", inter_crt, "-CAkey", inter_key, "-CAcreateserial",
        "-out", leaf_crt, "-days", "30", "-sha256", "-extfile", leaf_ext,
    ])

    with open(chain_crt, "wb") as out_f:
        for p in (leaf_crt, inter_crt):
            with open(p, "rb") as in_f:
                out_f.write(in_f.read())

    run_ssl([
        "req", "-x509", "-new", "-key", bad_key, "-sha256", "-days", "30",
        "-subj", "/CN=Untrusted ECDSA",
        "-addext", "subjectAltName=IP:10.0.2.2,IP:127.0.0.1",
        "-out", bad_crt,
    ])
    return root_crt, chain_crt, leaf_key, bad_crt, bad_key


def make_handler(sample_elf_bytes: bytes, root_pem: bytes):
    sample_sha = hashlib.sha256(sample_elf_bytes).hexdigest()
    bad_sha = "0" * 64
    index_bytes = json.dumps({
        "packages": [
            {
                "name": "sample_tool.elf",
                "version": "9.1.0",
                "desc": "Herramienta POSIX verificada SHA-256",
                "path": "/sample_tool.elf",
                "sha256": sample_sha,
            },
            {
                "name": "corrupt.elf",
                "version": "9.1.0",
                "desc": "Paquete con hash manipulado",
                "path": "/corrupt.elf",
                "sha256": bad_sha,
            },
        ]
    }).encode()
    gzip_html = gzip.compress(
        b"<html><head><title>FipSOs v9.1 Gzip</title></head>"
        b"<body><h1>FIPSOS_V91_GZIP_ECDSA_GCM_OK</h1>"
        b"<p>TLS 1.3 AES-128-GCM + ECDSA P-256 + Chain + Gzip OK.</p></body></html>"
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/gzip.html":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(gzip_html)))
                self.end_headers()
                self.wfile.write(gzip_html)
            elif self.path == "/index.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(index_bytes)))
                self.end_headers()
                self.wfile.write(index_bytes)
            elif self.path in ("/sample_tool.elf", "/corrupt.elf"):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(sample_elf_bytes)))
                self.end_headers()
                self.wfile.write(sample_elf_bytes)
            elif self.path == "/fixture-ca.pem":
                self.send_response(200)
                self.send_header("Content-Length", str(len(root_pem)))
                self.end_headers()
                self.wfile.write(root_pem)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, format, *args):
            pass

    return Handler


def start_tls_server(cert_file: str, key_file: str, handler_cls):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(ctx, "set_ciphersuites"):
        ctx.set_ciphersuites("TLS_AES_128_GCM_SHA256")
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def launch_qemu(serial_log=SERIAL_LOG, qemu_log=QEMU_LOG, with_disk=True) -> subprocess.Popen:
    for p in (serial_log, qemu_log):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "order=d",
        "-no-reboot",
        "-no-shutdown",
        "-cdrom", base.ISO_PATH,
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    if with_disk:
        cmd.extend(["-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
                    "-device", "ide-hd,drive=satadisk,bus=ide.0"])
    with open(qemu_log, "wb") as log_fh:
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def stop_qemu(proc, qmp):
    try:
        if qmp is not None:
            qmp.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def check_diskless_pkg(handler_cls, https_port):
    serial_log = f"{LOG_PREFIX}_diskless_serial.log"
    base.SERIAL_LOG = v73.SERIAL_LOG = serial_log
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        proc = launch_qemu(serial_log, f"{LOG_PREFIX}_diskless_qemu.log", with_disk=False)
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            booted, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert booted, base.read_serial()[-1500:]
            before = v73.parse_used_frames(qmp)
            ca_url = f"http://10.0.2.2:{server.server_address[1]}/fixture-ca.pem"
            v73.run_cli_cmd(qmp, f"/bin/fips_fetch.elf {ca_url} > /tmp/qa-ca.pem", "salida redirigida")
            url = f"https://10.0.2.2:{https_port}/index.json"
            pkg = "/bin/pkg.elf"
            ca = "--ca /tmp/qa-ca.pem"
            v73.run_cli_cmd(qmp, f"{pkg} update {url} {ca}", "en /tmp/apps")
            v73.run_cli_cmd(qmp, f"{pkg} install corrupt.elf {ca}", "SHA256_MISMATCH")
            v73.run_cli_cmd(qmp, f"{pkg} install sample_tool.elf {ca}", "en /tmp/apps/sample_tool.elf")
            v73.run_cli_cmd(qmp, f"{pkg} verify sample_tool.elf", "VERIFY_OK")
            v73.run_cli_cmd(qmp, f"{pkg} remove sample_tool.elf", "Eliminado")
            listing = v73.run_cli_cmd(qmp, "ls -la /tmp")
            assert "pkg_" not in listing, listing
            for path in ("qa-ca.pem", "apps/index.json", "apps/index.cfg", "apps/repo.cfg", "apps/installed.cfg"):
                v73.run_cli_cmd(qmp, f"rm /tmp/{path}")
            after = v73.parse_used_frames(qmp)
            assert after == before, f"Diskless pkg UsedFr leak: {before} -> {after}"
            print(f"[PASS] Diskless HTTPS pkg and /tmp cleanup, UsedFr delta = +0 frames ({before} -> {after})")
        finally:
            stop_qemu(proc, qmp)
            server.shutdown()


def main() -> int:
    print("=== FipSOs v9.1 E2E Suite: TLS 1.3 (AES-GCM/ECDSA/Chain) + Gzip + HTTPS Pkg ===")
    v73.DISK_PATH = SATA_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    # Keep the test package name independent of the executable used as its payload.
    sample_elf_path = os.path.join(BUILD_DIR, "dyn_hello.elf")
    with open(sample_elf_path, "rb") as f:
        sample_elf_bytes = f.read()

    with tempfile.TemporaryDirectory() as tmp:
        root_crt, chain_crt, leaf_key, bad_crt, bad_key = generate_ecdsa_chain(tmp)
        with open(root_crt, "rb") as f:
            root_pem = f.read()
        v86.create_fat32_sata_with_ca(SATA_IMG, root_pem)

        handler_cls = make_handler(sample_elf_bytes, root_pem)
        good_srv = start_tls_server(chain_crt, leaf_key, handler_cls)
        bad_srv = start_tls_server(bad_crt, bad_key, handler_cls)
        good_port = good_srv.server_address[1]
        bad_port = bad_srv.server_address[1]
        print(f"[PASS] ECDSA P-256 + AES-128-GCM servers ready: good={good_port}, bad={bad_port}")

        proc = launch_qemu()
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            assert v86.parse_banner_version(boot_log) >= MIN_VERSION, f"Banner < {MIN_VERSION}"
            uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
            ver = v86.parse_version_tuple(uname_out)
            assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
            print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

            v73.run_cli_cmd(qmp, "ls -la /etc/ssl/certs/ca-bundle.pem", "ca-bundle.pem")
            print("[PASS] /etc/ssl/certs/ca-bundle.pem present in initramfs")

            # 1. Run /bin/v91_inet_pkg_probe.elf + UsedFr delta == +0
            used_before = v73.parse_used_frames(qmp)
            probe_cmd = (
                f"/bin/v91_inet_pkg_probe.elf "
                f"https://10.0.2.2:{good_port}/gzip.html "
                f"https://10.0.2.2:{bad_port}/gzip.html "
                f"https://10.0.2.2:{good_port}/index.json "
                f"/mnt/fat0/ca.pem"
            )
            probe_out = v73.run_cli_cmd(qmp, probe_cmd, "V91_PROBE_PASS", timeout=45.0)
            for m in ("CA_BUNDLE_OK", "HTTPS_ECDSA_GCM_GZIP_OK", "BAD_ECDSA_REJECTED_OK",
                      "PKG_INSTALL_VERIFY_EXEC_OK", "PKG_CORRUPT_REJECTED_OK", "V91_PROBE_PASS"):
                assert m in probe_out, f"Missing {m} in probe output:\n{probe_out}"
            used_after = v73.parse_used_frames(qmp)
            assert used_after == used_before, f"Probe UsedFr leak: {used_before} -> {used_after}"
            print(f"[PASS] v91_inet_pkg_probe.elf passed, UsedFr delta = +0 frames ({used_before} -> {used_after})")

            # 2. Launch desktop + FipSBrowser --auto-test with URL autocomplete (no https://) + gzip
            used_gui_before = v73.parse_used_frames(qmp)
            qmp.send_text(
                f"/bin/fips_browser.elf --auto-test "
                f"--url 10.0.2.2:{good_port}/gzip.html "
                f"--bad-tls-url https://10.0.2.2:{bad_port}/gzip.html "
            )
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
            qmp.send_text("\n")
            time.sleep(0.4)
            qmp.send_text("gui\n")

            for marker in (
                f"autocomplete=https://10.0.2.2:{good_port}/gzip.html",
                "title=FipSOs v9.1 Gzip",
                "tls_error=",
                "BROWSER_AUTOTEST_PASS",
                "BROWSER_CLOSED_OK",
            ):
                seen, _ = base.wait_for_serial(marker, timeout=35.0)
                assert seen, f"Missing {marker} in browser serial:\n{base.read_serial()[-2500:]}"

            time.sleep(0.5)
            offset = len(base.read_serial())
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
            returned, _ = base.wait_for_serial("fipsos:/#", timeout=20.0, offset=offset)
            assert returned, f"Desktop did not exit to TTY:\n{base.read_serial()[-1500:]}"
            used_gui_after = v73.parse_used_frames(qmp)
            assert used_gui_after == used_gui_before, f"GUI+Browser UsedFr leak: {used_gui_before} -> {used_gui_after}"
            print(f"[PASS] FipSBrowser autocomplete + ECDSA + AES-128-GCM + gzip, UsedFr delta = +0 frames ({used_gui_before} -> {used_gui_after})")

            # 3. Verify CLI pkg remove & re-install cleanly with UsedFr delta == +0
            used_pkg_before = v73.parse_used_frames(qmp)
            v73.run_cli_cmd(qmp, "/bin/pkg.elf remove sample_tool.elf", "Eliminado sample_tool.elf")
            v73.run_cli_cmd(qmp, "/bin/pkg.elf install sample_tool.elf --ca /mnt/fat0/ca.pem", "Instalado sample_tool.elf")
            v73.run_cli_cmd(qmp, "/bin/pkg.elf verify sample_tool.elf", "VERIFY_OK sample_tool.elf")
            used_pkg_after = v73.parse_used_frames(qmp)
            assert used_pkg_after == used_pkg_before, f"pkg CLI UsedFr leak: {used_pkg_before} -> {used_pkg_after}"
            print(f"[PASS] /bin/pkg.elf CLI lifecycle, UsedFr delta = +0 frames ({used_pkg_before} -> {used_pkg_after})")

            stop_qemu(proc, qmp)
            qmp = None
            check_diskless_pkg(handler_cls, good_port)
            print("[ALL PASS] FipSOs v9.1 Internet Real + HTTPS Pkg Suite PASSED")
            return 0
        finally:
            stop_qemu(proc, qmp)
            good_srv.shutdown()
            good_srv.server_close()
            bad_srv.shutdown()
            bad_srv.server_close()


if __name__ == "__main__":
    sys.exit(main())
