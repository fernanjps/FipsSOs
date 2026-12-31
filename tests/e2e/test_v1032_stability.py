"""Run after make -j4 PROFILE=release iso (full image with probes)."""
import os
import re
import socket
import struct
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_v102_firefox_wayland import assert_quarantine_zero, base, pick_free_port, v73

PROBE = "/bin/v1032_stability_probe.elf"
SERIAL = f"{base.BUILD_DIR}/v1071_stress_serial.log"
CHUNK = 512 * 1024
BURSTS = 8


def serve(listener, payload):
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(30)
        for i in range(BURSTS):
            assert peer.recv(1) == b"g"
            # Give the final short segment of a full, unscaled window an
            # opportunity to reach the wire before queuing the next block.
            start = i * CHUNK
            peer.sendall(payload[start:start + 65535])
            time.sleep(.08)
            peer.sendall(payload[start + 65535:start + CHUNK])


def check_updates(path, port):
    """Find ACKs growing the receive window at the same ACK number without an intervening probe."""
    last = None
    zero = updates = reopened_zero = 0
    minimum = 65535
    with open(path, "rb") as f:
        magic = f.read(24)
        assert magic[:4] == b"\xd4\xc3\xb2\xa1"
        while header := f.read(16):
            _, _, size, _ = struct.unpack("<4I", header)
            pkt = f.read(size)
            if len(pkt) < 54 or pkt[12:14] != b"\x08\x00" or pkt[23] != 6:
                continue
            tcp = pkt[14 + (pkt[14] & 15) * 4:]
            src, dst, seq, ack, flags, wnd = struct.unpack_from("!HHIIHH", tcp)
            if src == port:
                # A reply to a retransmission/zero-window probe is not an update.
                last = None
            if dst != port or flags & 0x3f != 0x10:
                continue
            minimum = min(minimum, wnd)
            zero += int(wnd == 0)
            if last and last[:2] == (seq, ack) and last[2] < 1460 and wnd >= 2920:
                if updates < 4:
                    print(f"[WIRE] ACK {ack} window {last[2]} -> {wnd}")
                reopened_zero += int(last[2] == 0)
                updates += 1
            last = (seq, ack, wnd)
    print(f"[WIRE] min_window={minimum} zero_acks={zero} reopened_zero={reopened_zero} unsolicited_reopen={updates}")
    assert reopened_zero > 0, "no spontaneous ACK reopening a zero window"


def counters(q):
    text = v73.run_cli_cmd(q, "cat /sys/fipsos/hwmon", "Resched IPIs=")
    result = re.search(r"Futex Wakes=(\d+) \| Resched IPIs=(\d+)", text)
    assert result, text
    return tuple(map(int, result.groups()))


def run(tmp, listener):
    serial = Path(SERIAL)
    serial.write_bytes(b"")
    base.SERIAL_LOG = v73.SERIAL_LOG = SERIAL
    qmp_port = pick_free_port()
    disk = os.path.join(tmp, "sata.img")
    pcap = os.path.join(tmp, "test.pcap")
    v73.create_raw_disk(disk, 2048)
    payload = bytes((i * 37 + (i >> 8) + (i >> 16)) & 255 for i in range(BURSTS * CHUNK))
    proc = subprocess.Popen([
        "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
        "-display", "none", "-no-reboot", "-no-shutdown", "-serial", "file:" + SERIAL,
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-drive", f"id=sata,file={disk},format=raw,if=none", "-device", "ide-hd,drive=sata,bus=ide.0",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
        "-object", f"filter-dump,id=rx,netdev=net0,file={pcap}",
        "-boot", "d", "-cdrom", os.environ.get("FIPSOS_TEST_ISO", base.ISO_PATH),
    ])
    q = None
    port = listener.getsockname()[1]
    try:
        q = base.QmpClient(qmp_port)
        assert base.wait_for_serial("fipsos:/#", timeout=60)[0]
        v73.run_cli_cmd(q, "uname -a", "10.17.1-FipSOs")
        cpus = v73.run_cli_cmd(q, "cat /proc/cpuinfo")
        assert re.findall(r"processor\s*:\s*(\d+)", cpus) == ["0", "1", "2", "3"]
        assert_quarantine_zero(q, "boot")
        baseline = v73.parse_used_frames(q)
        w0, i0 = counters(q)
        out = v73.run_cli_cmd(q, PROBE, "FUTEX_OK", timeout=120)
        count = int(re.search(r"woken=(\d+)", out)[1])
        w1, i1 = counters(q)
        print(f"[SMP] woken={count} FutexWakes={w1-w0} resched_ipi={i1-i0}")
        assert w1 - w0 >= count >= 3072 and 0 < (i1 - i0) * 4 < count
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(serve, listener, payload)
            v73.run_cli_cmd(q, f"{PROBE} {port}", "STREAM_OK bytes=4194304 edges=8", timeout=120)
            server.result(timeout=10)
        print("[PASS] 4 MiB byte-for-byte, 8 EPOLLET cycles and intermittent reads")
        assert_quarantine_zero(q, "after stress")
        delta = v73.parse_used_frames(q) - baseline
        assert delta == 0, delta
        print("[PASS] UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0")
    finally:
        v73.stop_qemu(proc, q)
    check_updates(pcap, port)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmpdir, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(30)
        run(tmpdir, sock)
