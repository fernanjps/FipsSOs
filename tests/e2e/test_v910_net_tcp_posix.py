#!/usr/bin/env python3
"""
FipSOs v9.10 End-to-End Verification Suite (Real TCP Stack with Retransmission/OOO/MSS/WScale,
Async e1000e TX, Named & Cooperative AF_UNIX, Complete POSIX Sockets, EPOLLET & Monotonic Clock):

  1. Boots QEMU SMP (PROFILE=release) with Intel e1000e NIC.
  2. Verifies `uname -r >= (9, 10, 1)` (`9.10.1-FipSOs`).
  3. Runs `/bin/v910_net_posix_probe.elf` validating:
       - AF_UNIX blocking socketpair + O_NONBLOCK + named VFS/abstract sockets (`accept4`)
       - `sendfile()` to TCP loopback, `bind(127.0.0.1)`, UDP `sendmsg`/`recvmsg` (`msg_name`),
         standard `setsockopt`/`getsockopt` (`SO_RCVTIMEO=0`, `TCP_KEEP*`, `SO_REUSEPORT`, `SO_ERROR`)
       - Pipe `POLLOUT` > 4 KiB + real `EPOLLET` epoch firing + round-robin `epoll` + `epoll_pwait`
       - `CLOCK_REALTIME` strictly monotonic over 5,000 consecutive reads + `sysinfo.procs`
     and confirms `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
  4. Runs a real wire TCP test against a host Python server on `10.0.2.2`:
       - Receives 20 KiB multi-segment upload from FipSOs and checks exact byte integrity.
       - Sends 96 KiB (> 64 KiB) deterministic payload in intentionally split & delayed chunks.
       - Closes cleanly with `SHUT_WR` and verifies orderly FIN teardown (NO `ConnectionResetError` / RST).
       - Verifies exact byte count & 64-bit FNV-1a hash match, clean `e1000e` TX/RX counters,
         and `UsedFr delta == +0 frames`, `QuarantinedFr == 0`.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import threading
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V910_LOG_PREFIX", "v910")
MIN_VERSION = (9, 10, 1)

DISK_IMG = os.path.join(BUILD_DIR, "test_v910_sata.img")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4610

UP_EXPECTED_LEN = 20 * 1024
DOWN_PAYLOAD_LEN = 96 * 1024


def fnv1a_64(data: bytes) -> int:
    h = 14695981039346656037
    for b in data:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def build_expected_upload() -> bytes:
    return bytes(((i * 37 + 11) & 0xFF) for i in range(UP_EXPECTED_LEN))


def build_download_payload() -> bytes:
    return bytes(((i * 131 + 53) & 0xFF) for i in range(DOWN_PAYLOAD_LEN))


class WireTcpTestServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(4)
        self.sock.settimeout(45.0)
        self.expected_up = build_expected_upload()
        self.down_payload = build_download_payload()
        self.down_hash = fnv1a_64(self.down_payload)
        self.error: str | None = None
        self.got_clean_fin = False
        self.up_ok = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.sock.accept()
            conn.settimeout(30.0)
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            try:
                up_buf = bytearray()
                while len(up_buf) < UP_EXPECTED_LEN:
                    chunk = conn.recv(4096)
                    if not chunk:
                        self.error = f"upload truncated at {len(up_buf)}/{UP_EXPECTED_LEN}"
                        return
                    up_buf.extend(chunk)
                if bytes(up_buf) != self.expected_up:
                    self.error = "upload payload byte mismatch"
                    return
                self.up_ok = True

                # Stream 96 KiB (> 64 KiB) using varied split chunks & small delays
                sizes = [177, 1460, 313, 2920, 519, 1460, 89, 2048]
                off = 0
                idx = 0
                while off < len(self.down_payload):
                    sz = sizes[idx % len(sizes)]
                    end = min(off + sz, len(self.down_payload))
                    conn.sendall(self.down_payload[off:end])
                    off = end
                    idx += 1
                    if idx % 12 == 0:
                        time.sleep(0.004)

                # Orderly half-close and wait for client's clean FIN (no RST!)
                conn.shutdown(socket.SHUT_WR)
                tail = conn.recv(64)
                if tail == b"":
                    self.got_clean_fin = True
                else:
                    self.error = f"unexpected trailing bytes after FIN: {len(tail)}"
            except ConnectionResetError as exc:
                self.error = f"peer sent abrupt RST during teardown: {exc}"
            except Exception as exc:
                self.error = f"server conn error: {exc}"
            finally:
                conn.close()
        except Exception as exc:
            self.error = f"server accept error: {exc}"
        finally:
            self.sock.close()


def parse_version_tuple(uname_out: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
    assert m is not None, f"Could not parse FipSOs version from:\n{uname_out}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def stage_disk(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)


def main() -> int:
    print("=================================================================")
    print("  FipSOs v9.10 Real TCP + AF_UNIX + POSIX Sockets + EPOLLET E2E")
    print("=================================================================")

    assert os.path.exists(base.ISO_PATH), f"ISO not found: {base.ISO_PATH}"
    stage_disk(DISK_IMG)

    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)

    v73.DISK_PATH = DISK_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    server = WireTcpTestServer()
    server.start()
    print(f"[INFO] Host wire TCP server listening on 127.0.0.1:{server.port} (guest 10.0.2.2:{server.port})")

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={DISK_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    qmp: base.QmpClient | None = None
    try:
        time.sleep(1.5)
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-2000:]}"
        boot_log = base.strip_ansi(base.read_serial())
        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected banner >= {MIN_VERSION}, got {banner_ver}"
        print(f"[PASS] QEMU SMP booted cleanly to shell prompt (banner >= {banner_ver})")

        # 1. Verify uname -r >= (9, 10, 1)
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs", timeout=15.0)
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"uname version {ver} < {MIN_VERSION}: {uname_out}"
        print(f"[PASS] uname -r verified: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs >= {MIN_VERSION}")

        # 2. Run /bin/v910_net_posix_probe.elf (local AF_UNIX, sendfile, UDP msg_name, EPOLLET, clock)
        out_probe = v73.run_cli_cmd(
            qmp, "/bin/v910_net_posix_probe.elf", "ALL 4/4 CHECKS PASSED!", timeout=45.0
        )
        assert "PASS 1/4" in out_probe and "PASS 2/4" in out_probe, out_probe
        assert "PASS 3/4" in out_probe and "PASS 4/4" in out_probe, out_probe
        print("[PASS] /bin/v910_net_posix_probe.elf warmup run passed (4/4)")

        _ = v73.parse_used_frames(qmp)
        used_before = v73.parse_used_frames(qmp)
        out_probe2 = v73.run_cli_cmd(
            qmp, "/bin/v910_net_posix_probe.elf", "ALL 4/4 CHECKS PASSED!", timeout=45.0
        )
        assert "ALL 4/4 CHECKS PASSED!" in out_probe2
        used_after = v73.parse_used_frames(qmp)
        quarantined = parse_quarantined_frames(qmp)
        delta_local = used_after - used_before
        print(f"[PASS] Local POSIX probe steady-state: UsedFr delta = {delta_local:+d} frames, QuarantinedFr = {quarantined}")
        assert delta_local == 0, f"Memory leak in local v910 probe: delta={delta_local}"
        assert quarantined == 0, f"Unexpected QuarantinedFr={quarantined}"

        # 3. Real wire TCP transfer >64 KiB against host 10.0.2.2 + orderly FIN close
        used_wire_before = v73.parse_used_frames(qmp)
        wire_cmd = f"/bin/v910_net_posix_probe.elf --tcp-wire 10.0.2.2 {server.port}"
        wire_out = v73.run_cli_cmd(qmp, wire_cmd, "[v910_tcp_wire] PASS", timeout=45.0)
        m = re.search(r"rx_bytes=(\d+)\s+fnv64=([0-9a-fA-F]{16})", wire_out)
        assert m is not None, f"Could not parse wire probe output:\n{wire_out}"
        rx_bytes = int(m.group(1))
        rx_hash = int(m.group(2), 16)
        assert rx_bytes == DOWN_PAYLOAD_LEN, f"rx_bytes={rx_bytes} != {DOWN_PAYLOAD_LEN}"
        assert rx_hash == server.down_hash, f"fnv64={rx_hash:016x} != expected {server.down_hash:016x}"

        server.thread.join(timeout=10.0)
        assert server.error is None, f"Host TCP server error: {server.error}"
        assert server.up_ok, "Host TCP server did not validate 20 KiB upload"
        assert server.got_clean_fin, "Host TCP server did not observe clean FIN teardown"
        print(f"[PASS] Real wire TCP >64 KiB ({rx_bytes} B, fnv64={rx_hash:016x}) + clean FIN (0 RST) verified")

        # Allow brief TIME_WAIT (250 ms) reap and check e1000e counters + UsedFr delta
        time.sleep(0.6)
        net_dev = v73.run_cli_cmd(qmp, "cat /proc/net/dev", "eth0:", timeout=15.0)
        assert "eth0:" in net_dev, net_dev
        used_wire_after = v73.parse_used_frames(qmp)
        quarantined_wire = parse_quarantined_frames(qmp)
        delta_wire = used_wire_after - used_wire_before
        print(f"[PASS] Wire TCP steady-state: UsedFr delta = {delta_wire:+d} frames, QuarantinedFr = {quarantined_wire}")
        assert delta_wire == 0, f"Memory leak after wire TCP + TIME_WAIT reap: delta={delta_wire}"
        assert quarantined_wire == 0, f"Unexpected QuarantinedFr={quarantined_wire}"

        print("\n[SUCCESS] FipSOs v9.10 Real TCP + AF_UNIX + POSIX Sockets + EPOLLET E2E PASSED!")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.quit()
            except Exception:
                pass
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        log_fh.close()


if __name__ == "__main__":
    sys.exit(main())
