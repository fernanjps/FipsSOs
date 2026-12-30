#!/usr/bin/env python3
"""Boot v8.6.1 in QEMU and check SMP exit, TCP, HTTPS and physical frame accounting."""

import http.server
import argparse
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
ISO_PATH = base.ISO_PATH
SATA_IMG = os.path.join(BUILD_DIR, "v86_test_sata.img")
LOG_PREFIX = os.path.join(BUILD_DIR, os.environ.get("FIPSOS_V86_LOG_PREFIX", "v861_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
QMP_PORT = 4526
MINIMUM_VERSION = (8, 6, 0)
HTTPS_BODY = b"FIPSOS_V86_TLS13_OPENSSL_VERIFIED_OK\n"


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    match = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert match is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in match.groups())


def parse_banner_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", text)
    assert match is not None, f"Missing FipSOs version banner:\n{text[:2500]}"
    return tuple(int(g or "0") for g in match.groups())


def pick_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_fat32_sata_with_ca(path: str, ca_pem_bytes: bytes) -> None:
    """Builds a 36 MiB MBR + FAT32 raw disk image containing CA.PEM in the root directory."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    total_sectors = 73728  # 36 MiB
    part_start = 2048
    part_sectors = total_sectors - part_start
    reserved = 32
    num_fats = 2
    fat_sectors = 560
    root_cluster = 2

    img = bytearray(total_sectors * 512)
    mbr_part = struct.pack("<BBBBBBBBII", 0x00, 0, 0, 0, 0x0C, 0, 0, 0, part_start, part_sectors)
    img[446:462] = mbr_part
    img[510:512] = b"\x55\xAA"

    vbr_off = part_start * 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"FIPSOS86"
    struct.pack_into("<H", vbr, 11, 512)
    vbr[13] = 1
    struct.pack_into("<H", vbr, 14, reserved)
    vbr[16] = num_fats
    vbr[21] = 0xF8
    struct.pack_into("<I", vbr, 28, part_start)
    struct.pack_into("<I", vbr, 32, part_sectors)
    struct.pack_into("<I", vbr, 36, fat_sectors)
    struct.pack_into("<I", vbr, 44, root_cluster)
    struct.pack_into("<H", vbr, 48, 1)
    struct.pack_into("<H", vbr, 50, 6)
    vbr[66] = 0x29
    struct.pack_into("<I", vbr, 67, 0x8600_2026)
    vbr[71:82] = b"FIPSOS_FAT0"
    vbr[82:90] = b"FAT32   "
    vbr[510:512] = b"\x55\xAA"
    img[vbr_off:vbr_off + 512] = vbr

    fsi_off = (part_start + 1) * 512
    struct.pack_into("<I", img, fsi_off + 0, 0x41615252)
    struct.pack_into("<I", img, fsi_off + 484, 0x61417272)
    struct.pack_into("<I", img, fsi_off + 488, 0xFFFFFFFF)
    struct.pack_into("<I", img, fsi_off + 492, 4)
    img[fsi_off + 510:fsi_off + 512] = b"\x55\xAA"

    data_start = part_start + reserved + num_fats * fat_sectors
    root_off = data_start * 512

    # Initialize FAT entries 0, 1, 2 (root dir)
    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        struct.pack_into("<III", img, fat_off, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)

    # Write CA.PEM starting at cluster 3
    cluster = 3
    entry = bytearray(32)
    entry[0:11] = b"CA      PEM"
    entry[11] = 0x20
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, len(ca_pem_bytes))
    img[root_off:root_off + 32] = entry

    for offset in range(0, len(ca_pem_bytes), 512):
        chunk = ca_pem_bytes[offset:offset + 512]
        addr = (data_start + cluster - 2) * 512
        img[addr:addr + len(chunk)] = chunk
        next_c = cluster + 1 if offset + 512 < len(ca_pem_bytes) else 0x0FFFFFFF
        for fidx in range(num_fats):
            fat_off = (part_start + reserved + fidx * fat_sectors) * 512
            struct.pack_into("<I", img, fat_off + cluster * 4, next_c)
        cluster += 1

    with open(path, "wb") as f:
        f.write(img)


def generate_test_certs(td: str) -> tuple[str, str, str, str, str, str]:
    ca_key = os.path.join(td, "ca.key")
    ca_pem = os.path.join(td, "ca.pem")
    srv_key = os.path.join(td, "srv.key")
    srv_csr = os.path.join(td, "srv.csr")
    srv_pem = os.path.join(td, "srv.pem")
    ext_cnf = os.path.join(td, "ext.cnf")
    bad_key = os.path.join(td, "bad.key")
    bad_pem = os.path.join(td, "bad.pem")
    wrong_pem = os.path.join(td, "wrong.pem")

    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca_pem, "-days", "30",
        "-subj", "/CN=FipSOs-v86-Root-CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ], check=True, stderr=subprocess.DEVNULL)

    with open(ext_cnf, "w") as f:
        f.write("subjectAltName=IP:10.0.2.2,IP:127.0.0.1,DNS:localhost\n")

    subprocess.run([
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", srv_key, "-out", srv_csr,
        "-subj", "/CN=10.0.2.2",
    ], check=True, stderr=subprocess.DEVNULL)

    subprocess.run([
        "openssl", "x509", "-req", "-in", srv_csr,
        "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial",
        "-out", srv_pem, "-days", "30", "-extfile", ext_cnf,
    ], check=True, stderr=subprocess.DEVNULL)

    # Reuse the valid leaf key and CN; only the CA-signed SAN changes.
    with open(ext_cnf, "w") as f:
        f.write("subjectAltName=IP:192.0.2.7,DNS:other.invalid\n")
    subprocess.run([
        "openssl", "x509", "-req", "-in", srv_csr,
        "-CA", ca_pem, "-CAkey", ca_key, "-CAserial", os.path.join(td, "ca.srl"),
        "-out", wrong_pem, "-days", "30", "-extfile", ext_cnf,
    ], check=True, stderr=subprocess.DEVNULL)

    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", bad_key, "-out", bad_pem, "-days", "30",
        "-subj", "/CN=10.0.2.2", "-addext", "subjectAltName=IP:10.0.2.2",
    ], check=True, stderr=subprocess.DEVNULL)

    return ca_pem, srv_pem, srv_key, bad_pem, bad_key, wrong_pem


class ProbeHttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ping":
            body = b"PONG_V86_NONBLOCK\n"
        else:
            body = HTTPS_BODY
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def start_plain_server() -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProbeHttpHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def start_tls13_server(cert_path: str, key_path: str) -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProbeHttpHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def launch_qemu() -> subprocess.Popen:
    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "order=d",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-cdrom", ISO_PATH,
    ]
    with open(QEMU_LOG, "wb") as log_f:
        return subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)


def run_host_ubsan() -> int:
    lib_dir = os.path.join(REPO_DIR, "libs", "libfips_tls")
    flags = [
        "gcc", "-std=c11", "-D_DEFAULT_SOURCE", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", lib_dir,
    ]
    sources = sorted(os.path.join(lib_dir, f) for f in os.listdir(lib_dir) if f.endswith(".c"))
    with tempfile.TemporaryDirectory() as td:
        ca, good, key, _, _, wrong = generate_test_certs(td)
        good_der, wrong_der = os.path.join(td, "good.der"), os.path.join(td, "wrong.der")
        for pem, der in ((good, good_der), (wrong, wrong_der)):
            subprocess.run(["openssl", "x509", "-in", pem, "-outform", "DER", "-out", der], check=True)
        probe = os.path.join(td, "probe")
        fetch = os.path.join(td, "fetch")
        for executable, source in (
            (probe, "tests/host/test_v861_tls_host.c"),
            (fetch, "c_std_userland/fips_fetch.c"),
        ):
            subprocess.run(flags + sources + [os.path.join(REPO_DIR, source), "-o", executable], check=True)
        subprocess.run([probe, ca, good_der, wrong_der], check=True, timeout=10)

        server, port = start_tls13_server(good, key)
        try:
            response = subprocess.run(
                [fetch, "--ca", ca, f"https://127.0.0.1:{port}/hello"],
                check=True, capture_output=True, timeout=10,
            )
            assert response.stdout == HTTPS_BODY and not response.stderr, response
        finally:
            server.shutdown()
            server.server_close()
        print("[PASS] UBSan OpenSSL TLS 1.3 HTTPS handshake and authenticated body")

        body = b"x" * 20_000
        prefix = b"HTTP/1.1 200 OK\r\n"
        chunked = b"Transfer-Encoding: chunked\r\n\r\n"
        cases = (
            ("chunk split across buffers", chunked + b"4e20\r\n" + body + b"\r\n0\r\nX-Trailer: yes\r\n\r\n", 0),
            ("missing final CRLF", chunked + b"1\r\nx\r\n0\r\n", 3),
            ("invalid chunk terminator", chunked + b"1\r\nx00\r\n", 3),
            ("overflowing chunk", chunked + b"10000000000000000\r\n", 3),
            ("negative length", b"Content-Length: -1\r\n\r\n", 3),
            ("overflowing length", b"Content-Length: 18446744073709551616\r\n\r\n", 3),
            ("truncated body", b"Content-Length: 4\r\n\r\nx", 3),
            ("conflicting lengths", b"Content-Length: 1\r\nContent-Length: 0\r\n\r\nx", 3),
            ("ambiguous framing", b"Content-Length: 0\r\n" + chunked + b"0\r\n\r\n", 3),
            ("oversized headers", b"X: " + body + b"\r\n\r\n", 3),
        )
        for name, wire, code in cases:
            with socket.create_server(("127.0.0.1", 0)) as listener:
                with subprocess.Popen(
                    [fetch, f"http://127.0.0.1:{listener.getsockname()[1]}/"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                ) as client:
                    listener.settimeout(5)
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        request = conn.makefile("rb")
                        with request:
                            while request.readline() not in (b"\r\n", b""):
                                pass
                        conn.sendall(prefix + wire)
                    stdout, stderr = client.communicate(timeout=5)
                assert client.returncode == code, (name, client.returncode, stderr)
                assert not stderr or stderr == b"[fips_fetch] Invalid or incomplete HTTP response\n", (name, stderr)
                if code == 0:
                    assert stdout == body, name
        print("[PASS] UBSan HTTP framing, header cap, overflow and truncation")
    return 0


def main() -> int:
    print("=== FipSOs v8.6.1 E2E Suite: POSIX SMP Threads, Non-Blocking TCP & Real TLS 1.3 HTTPS ===")
    base.SERIAL_LOG = SERIAL_LOG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT

    with tempfile.TemporaryDirectory() as td:
        ca_pem, srv_pem, srv_key, bad_pem, bad_key, wrong_pem = generate_test_certs(td)
        with open(ca_pem, "rb") as f:
            ca_bytes = f.read()
        create_fat32_sata_with_ca(SATA_IMG, ca_bytes)

        plain1, port1 = start_plain_server()
        plain2, port2 = start_plain_server()
        closed_port = pick_closed_port()
        tls_ok_srv, tls_ok_port = start_tls13_server(srv_pem, srv_key)
        tls_bad_srv, tls_bad_port = start_tls13_server(bad_pem, bad_key)
        tls_wrong_srv, tls_wrong_port = start_tls13_server(wrong_pem, srv_key)
        print(f"[INFO] Host servers: HTTP=({port1},{port2}) closed={closed_port} "
              f"TLS1.3_OK={tls_ok_port} TLS1.3_BAD={tls_bad_port} TLS1.3_WRONG_SAN={tls_wrong_port}")

        proc = launch_qemu()
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            bver = parse_banner_version(boot_log)
            assert bver >= MINIMUM_VERSION, f"Expected banner >= {MINIMUM_VERSION}, got {bver}"

            uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
            ver = parse_version_tuple(uname_out)
            assert ver >= MINIMUM_VERSION, f"Expected uname -r >= {MINIMUM_VERSION}, got {ver}"
            print(f"[PASS] Banner v{bver[0]}.{bver[1]}.{bver[2]} & uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

            # Warm up FAT32 /mnt/fat0 mount & verify ca.pem is on disk
            ca_ls = v73.run_cli_cmd(qmp, "ls /mnt/fat0", "ca.pem", timeout=15.0)
            assert "ca.pem" in ca_ls, f"ca.pem not found in /mnt/fat0:\n{ca_ls}"
            print("[PASS] /mnt/fat0/ca.pem visible on disk")

            used_before = v73.parse_used_frames(qmp)

            # 1. Run SMP threads + futex + FS_BASE + non-blocking TCP poll probe
            probe_cmd = (
                f"/bin/v86_thread_net_probe.elf --host 10.0.2.2 "
                f"--port1 {port1} --port2 {port2} --closed {closed_port}"
            )
            probe_out = v73.run_cli_cmd(qmp, probe_cmd, "V86_PROBE_ALL_PASS", timeout=45.0)
            for marker in (
                "V86_THREADS_FUTEX_FSBASE_OK",
                "V86_NONBLOCK_TCP_POLL_OK",
                "V861_SMP_EXIT_RACES_OK",
                "V861_TCP_SO_ERROR_CLEARED_OK",
                "V86_PROBE_ALL_PASS",
            ):
                assert marker in probe_out, f"Missing {marker} in:\n{probe_out}"
            print("[PASS] CLONE_THREAD, FS_BASE, futex, getrandom and concurrent exit/exit_group on SMP")
            # Hold network packets while the two connect calls run, so an immediate RST
            # from the local closed port cannot move the socket out of SynSent first.
            result = qmp.cmd("object-add", {
                "qom-type": "filter-buffer", "id": "v861-hold-syn", "netdev": "net0",
                "queue": "all", "interval": 60_000_000,
            })
            assert "return" in result, result
            try:
                syn_cmd = f"/bin/v86_thread_net_probe.elf --synsent --host 10.0.2.2 --closed {closed_port}"
                v73.run_cli_cmd(qmp, syn_cmd, "V861_TCP_CLOSE_SYNSENT_OK", timeout=20.0)
            finally:
                result = qmp.cmd("object-del", {"id": "v861-hold-syn"})
                assert "return" in result, result
            print("[PASS] TCP EALREADY/EISCONN, destructive SO_ERROR read and close in SynSent")

            # 2. Real TLS 1.3 HTTPS fetch against host OpenSSL 3.x with trusted CA
            ok_cmd = f"/bin/fips_fetch.elf --ca /mnt/fat0/ca.pem https://10.0.2.2:{tls_ok_port}/hello"
            ok_out = v73.run_cli_cmd(qmp, ok_cmd, "FIPSOS_V86_TLS13_OPENSSL_VERIFIED_OK", timeout=35.0)
            assert "FIPSOS_V86_TLS13_OPENSSL_VERIFIED_OK" in ok_out, f"TLS 1.3 fetch failed:\n{ok_out}"
            print("[PASS] Real TLS 1.3 (RFC 8446) HTTPS fetch verified against host OpenSSL CA")

            # 3. Real TLS 1.3 HTTPS fetch against untrusted self-signed cert MUST fail
            bad_cmd = f"/bin/fips_fetch.elf --ca /mnt/fat0/ca.pem https://10.0.2.2:{tls_bad_port}/hello"
            bad_out = v73.run_cli_cmd(qmp, bad_cmd, "TLS 1.3 handshake failed", timeout=35.0)
            assert "FIPSOS_V86_TLS13_OPENSSL_VERIFIED_OK" not in bad_out, (
                f"Untrusted cert was NOT rejected!\n{bad_out}"
            )
            assert "err=-3" in bad_out, f"Expected cert verify error (-3), got:\n{bad_out}"
            print("[PASS] Untrusted self-signed TLS 1.3 server certificate rejected (err=-3)")

            wrong_cmd = f"/bin/fips_fetch.elf --ca /mnt/fat0/ca.pem https://10.0.2.2:{tls_wrong_port}/hello"
            wrong_out = v73.run_cli_cmd(qmp, wrong_cmd, "TLS 1.3 handshake failed", timeout=35.0)
            assert "err=-3" in wrong_out and HTTPS_BODY.decode().strip() not in wrong_out, wrong_out
            print("[PASS] Trusted CA signature and matching CN with mismatched IP SAN rejected")

            # 4. Strict physical frame accounting: UsedFr delta = +0 frames
            used_after = v73.parse_used_frames(qmp)
            delta = used_after - used_before
            print(f"[INFO] UsedFr across full v8.6.1 cycle: {used_before} -> {used_after} (delta={delta:+d})")
            assert delta == 0, f"Physical frame leak detected! delta={delta:+d}"
            print("[PASS] Strict physical memory accounting: UsedFr delta = +0 frames")
            print("=== FipSOs v8.6.1 E2E SUITE: ALL PASSED ===")
            return 0
        finally:
            if qmp is not None:
                try:
                    qmp.close()
                except Exception:
                    pass
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            for srv in (plain1, plain2, tls_ok_srv, tls_bad_srv, tls_wrong_srv):
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-ubsan", action="store_true", help="run the Linux host regressions")
    sys.exit(run_host_ubsan() if parser.parse_args().host_ubsan else main())
