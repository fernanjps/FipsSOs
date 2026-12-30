#!/usr/bin/env python3
"""
FipSOs v7.3 End-to-End Verification Suite (Unmodified Alpine Linux x86_64 / musl):
  1. Verifies/caches official alpine-minirootfs-3.24.4-x86_64.tar.gz and validates its
     unmodified ELF64 ET_DYN /bin/busybox (PT_INTERP=/lib/ld-musl-x86_64.so.1) & /bin/sh symlink.
  2. Stages alpine.tar inside a 160 MiB GPT NVMe partition p2 (Linux FS ext2, 4096 inodes).
  3. Boots FipSOs v7.3 in QEMU (-cpu EPYC,+hypervisor,+avx2 -smp 2 -m 2048M) and checks
     FipSOs v7.3 banner + uname 7.3.0-FipSOs + /mnt/ext2/alpine.tar.
  4. Runs `docker import /mnt/ext2/alpine.tar alpine:mini` -> `Ext2RootFS`.
  5. Executes unmodified Alpine BusyBox + ld-musl inside /mnt/ext2 container:
       - `cat /etc/alpine-release && uname -a && ls -la /bin/sh`
       - `echo 'alpha:beta:42' | awk -F: '{print $1"="$3}'` + `/tmp` mkdir/write/cat/rm
  6. Verifies `docker ps`, `docker rm`, zero frame leaks across GUI (`shot_v73_split_dock.png`),
     and core v7.0/v7.1/v7.2 regressions (`avx_smp_probe`, `ext2_pc_perf_probe`, `v71_soundness_probe`).
"""

import gzip
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zlib

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v73_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "nvme_v73_test.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v73_serial.log")
ALPINE_GZ = "/tmp/alpine_inspect/alpine.tar.gz"
ALPINE_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz"
ARTIFACT_DIR = (
    "/mnt/c/Users/Ferna/.gemini/antigravity/brain/777caf9e-c858-42b1-83f4-eea381593b91"
    if os.name == "posix"
    else r"C:\Users\Ferna\.gemini\antigravity\brain\777caf9e-c858-42b1-83f4-eea381593b91"
)
QMP_PORT = 4506


def inspect_and_unpack_alpine(tar_out: str) -> tuple[str, str]:
    os.makedirs(os.path.dirname(ALPINE_GZ), exist_ok=True)
    if not os.path.exists(ALPINE_GZ) or os.path.getsize(ALPINE_GZ) < 1_000_000:
        print(f"[INFO] Downloading official Alpine minirootfs from {ALPINE_URL}...")
        urllib.request.urlretrieve(ALPINE_URL, ALPINE_GZ)
    with open(ALPINE_GZ, "rb") as archive:
        digest = hashlib.sha256(archive.read()).hexdigest()
    assert digest == "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012", digest
    with gzip.open(ALPINE_GZ, "rb") as gz, open(tar_out, "wb") as out:
        shutil.copyfileobj(gz, out)

    with tarfile.open(tar_out, "r:") as tf:
        rel = tf.extractfile("./etc/alpine-release").read().decode().strip()
        assert rel == "3.24.4", f"Unexpected alpine-release: {rel!r}"
        sh_info = tf.getmember("./bin/sh")
        assert sh_info.issym() and sh_info.linkname in ("/bin/busybox", "busybox"), (
            f"Unexpected /bin/sh link: {sh_info.linkname!r}"
        )
        bb = tf.extractfile("./bin/busybox").read()
        ld = tf.extractfile("./lib/ld-musl-x86_64.so.1").read()

    assert bb[:4] == b"\x7fELF" and bb[4] == 2 and struct.unpack_from("<H", bb, 16)[0] == 3, "busybox not ELF64 ET_DYN"
    assert ld[:4] == b"\x7fELF" and ld[4] == 2 and struct.unpack_from("<H", ld, 16)[0] == 3, "ld-musl not ELF64 ET_DYN"
    e_phoff = struct.unpack_from("<Q", bb, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", bb, 54)
    interp = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", bb, off)[0]
        if p_type == 3:
            p_off = struct.unpack_from("<Q", bb, off + 8)[0]
            p_filesz = struct.unpack_from("<Q", bb, off + 32)[0]
            interp = bb[p_off:p_off + p_filesz].rstrip(b"\x00").decode()
            break
    assert interp == "/lib/ld-musl-x86_64.so.1", f"Unexpected PT_INTERP: {interp!r}"
    print(f"[PASS] Official Alpine {rel} minirootfs verified (busybox ET_DYN PT_INTERP={interp})")
    return hashlib.sha256(bb).hexdigest(), hashlib.sha256(ld).hexdigest()


def build_nvme_with_alpine_ext2(nvme_path: str, alpine_tar: str) -> None:
    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    if os.path.exists(nvme_path):
        os.remove(nvme_path)
    total_mib = 160
    p1_start, p1_end = 2048, 83967      # ~40 MiB MS Basic Data (FAT32)
    p2_start, p2_end = 83968, total_mib * 2048 - 64  # ~119 MiB Linux FS (single ext2 group)
    p2_sectors = p2_end - p2_start + 1

    with open(nvme_path, "wb") as f:
        f.truncate(total_mib * 1024 * 1024)

    subprocess.run(
        [
            "/usr/sbin/sgdisk", "--clear",
            f"--new=1:{p1_start}:{p1_end}", "--typecode=1:0700", "--change-name=1:FIPSOS_NVME0",
            f"--new=2:{p2_start}:{p2_end}", "--typecode=2:8300", "--change-name=2:FIPSOS_EXT2",
            nvme_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "stage")
        os.makedirs(stage_dir, exist_ok=True)
        shutil.copy2(alpine_tar, os.path.join(stage_dir, "alpine.tar"))
        subprocess.run(["gcc", "-static", "-no-pie", "-O2", "-Wall", "-Wextra", "-Werror",
                        os.path.join(REPO_DIR, "tests", "probes", "v73_abi_probe.c"),
                        "-o", os.path.join(stage_dir, "v73_abi_probe")], check=True)
        p2_img = os.path.join(tmpdir, "p2.ext2")
        with open(p2_img, "wb") as pf:
            pf.truncate(p2_sectors * 512)
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "4096", "-O", "filetype,^sparse_super,^resize_inode,^ext_attr,^dir_index",
                "-L", "FIPSOS_EXT2", "-d", stage_dir, p2_img,
            ],
            check=True,
        )
        with open(p2_img, "rb") as src, open(nvme_path, "r+b") as dst:
            dst.seek(p2_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print(f"[PASS] NVMe GPT (p1 FAT32 + p2 ext2 w/ alpine.tar) staged at {nvme_path}")


def create_raw_disk(path: str, size_mib: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def load_ppm_rgb(ppm_path: str) -> tuple[int, int, bytes]:
    with open(ppm_path, "rb") as f:
        tokens = []
        while len(tokens) < 4:
            line = f.readline()
            if not line.startswith(b"#"):
                tokens.extend(line.split())
        w, h = int(tokens[1]), int(tokens[2])
        data = f.read(w * h * 3)
    return w, h, data


def save_ppm_as_png(ppm_path: str, png_name: str) -> str:
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    out_png = os.path.join(ARTIFACT_DIR, png_name)
    if shutil.which("ffmpeg"):
        subprocess.run(["ffmpeg", "-y", "-i", ppm_path, out_png], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out_png
    w, h, rgb = load_ppm_rgb(ppm_path)
    raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    with open(out_png, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 6)))
        f.write(chunk(b"IEND", b""))
    return out_png


def send_text_ext(qmp: base.QmpClient, text: str) -> None:
    special = {
        "\n": ["ret"], " ": ["spc"], "-": ["minus"], "_": ["shift", "minus"],
        ".": ["dot"], ",": ["comma"], "/": ["slash"], "\\": ["backslash"],
        ":": ["shift", "semicolon"], ";": ["semicolon"], "=": ["equal"],
        "<": ["shift", "comma"], ">": ["shift", "dot"], "(": ["shift", "9"],
        ")": ["shift", "0"], "{": ["shift", "bracket_left"], "}": ["shift", "bracket_right"],
        "[": ["bracket_left"], "]": ["bracket_right"], "|": ["shift", "backslash"],
        "?": ["shift", "slash"], "!": ["shift", "1"], "@": ["shift", "2"],
        "#": ["shift", "3"], "$": ["shift", "4"], "%": ["shift", "5"],
        "^": ["shift", "6"], "&": ["shift", "7"], "*": ["shift", "8"],
        '"': ["shift", "apostrophe"], "'": ["apostrophe"], "+": ["shift", "equal"],
    }
    for ch in text:
        if ch in special:
            qmp.send_combo(special[ch])
        elif ch.isupper():
            qmp.send_combo(["shift", ch.lower()])
        else:
            qmp.send_key(ch)
        time.sleep(0.035)


def _print_timeout_qmp_forensics(qmp: base.QmpClient) -> None:
    print("[VCPU_REGISTERS_ON_FAIL]")
    samples: list[str | None] = []
    for sample_idx in range(3):
        try:
            response = qmp.cmd(
                "human-monitor-command",
                {"command-line": "info registers -a"},
            )
            registers = response.get("return")
            if not isinstance(registers, str):
                raise RuntimeError(f"Unexpected QMP response: {response}")
            samples.append(registers)
            print(f"[VCPU_SAMPLE_{sample_idx + 1}_OF_3]\n{registers}")
        except Exception as exc:
            samples.append(None)
            print(f"[VCPU_SAMPLE_{sample_idx + 1}_OF_3] unavailable: {exc}")
        if sample_idx < 2:
            time.sleep(0.2)

    cpu0_states: list[tuple[int, int]] = []
    for sample_idx, registers in enumerate(samples, start=1):
        if registers is None:
            continue
        cpu0 = re.search(r"CPU#0\b(.*?)(?=CPU#\d+\b|\Z)", registers, re.DOTALL)
        if cpu0 is None:
            print(f"[VCPU_SAMPLE_{sample_idx}_CPU0] registers not found")
            continue
        rip = re.search(r"\bRIP=([0-9a-fA-F]+)\b", cpu0.group(1))
        rsp = re.search(r"\bRSP=([0-9a-fA-F]+)\b", cpu0.group(1))
        if rip is None or rsp is None:
            print(f"[VCPU_SAMPLE_{sample_idx}_CPU0] RIP or RSP not found")
            continue
        cpu0_states.append((int(rip.group(1), 16), int(rsp.group(1), 16)))

    if cpu0_states:
        rsp = cpu0_states[-1][1]
        try:
            response = qmp.cmd(
                "human-monitor-command",
                {"command-line": f"x /24gx 0x{rsp:x}"},
            )
            print("[KERNEL_STACK_CPU0]\n" + response.get("return", str(response)))
        except Exception as exc:
            print(f"[KERNEL_STACK_CPU0] unavailable: {exc}")

        for sample_idx, (rip, _) in enumerate(cpu0_states, start=1):
            try:
                response = qmp.cmd(
                    "human-monitor-command",
                    {"command-line": f"x /8i 0x{rip:x}"},
                )
                print(
                    f"[CPU0_INSTRUCTIONS_SAMPLE_{sample_idx} RIP=0x{rip:x}]\n"
                    + response.get("return", str(response))
                )
            except Exception as exc:
                print(f"[CPU0_INSTRUCTIONS_SAMPLE_{sample_idx}] unavailable: {exc}")


def run_cli_cmd(qmp: base.QmpClient, cmd: str, expected: str | None = None, timeout: float = 35.0) -> str:
    pos = len(base.read_serial())
    t0 = time.monotonic()
    send_text_ext(qmp, cmd + "\n")
    ok_prompt, _ = base.wait_for_serial("fipsos:/#", timeout=timeout, offset=pos)
    elapsed = time.monotonic() - t0
    out = base.strip_ansi(base.read_serial()[pos:])
    if not ok_prompt:
        _print_timeout_qmp_forensics(qmp)
        raise AssertionError(f"Command {cmd!r} timed out after {elapsed:.2f}s:\n{out}")
    if expected is not None:
        assert expected in out, f"Command {cmd!r} missing {expected!r}:\n{out}"
    print(f"[PASS] {cmd} ({elapsed:.2f}s)")
    return out


def assert_empty_quarantine(qmp: base.QmpClient) -> None:
    text = run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    match = re.search(r"QuarantinedFr:\s+(\d+)", text)
    assert match and int(match.group(1)) == 0, f"Invalid quarantine:\n{text}"
    print("[PASS] QuarantinedFr = 0")


def parse_used_frames(qmp: base.QmpClient) -> int:
    txt = run_cli_cmd(qmp, "cat /sys/fipsos/hwmon", "Memoria Fisica:", timeout=10.0)
    m = re.search(r"KiB Usados \((\d+) frames\)", txt)
    assert m, f"Missing UsedFrames in /sys/fipsos/hwmon:\n{txt}"
    return int(m.group(1))


def launch_qemu(cpu="EPYC,+hypervisor,+avx2", *, smp=2, headless=False):
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)
    base.DISK_PATH = DISK_PATH
    base.SERIAL_LOG = SERIAL_LOG
    base.QMP_PORT = QMP_PORT
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", cpu,
        "-smp", str(smp),
        *(["-display", "none"] if headless else []),
        "-m", "2048M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={DISK_PATH},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_PATH},format=raw,if=none",
        "-device", "nvme,serial=FIPS73NVME,drive=nvmedisk",
        "-device", "qemu-xhci,id=xhci0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", ISO_PATH,
    ]
    return subprocess.Popen(qemu_cmd)


def stop_qemu(proc, qmp) -> None:
    if qmp is not None:
        try:
            qmp.cmd("quit")
        except Exception:
            pass
        try:
            qmp.close()
        except Exception:
            pass
    try:
        proc.wait(timeout=6)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    print("=== FipSOs v7.3 Real Unmodified Alpine Linux x86_64 / musl E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    alpine_tar = os.path.join(REPO_DIR, "build", "alpine-minirootfs.tar")
    bb_hash, ld_hash = inspect_and_unpack_alpine(alpine_tar)
    create_raw_disk(DISK_PATH, 2048)
    build_nvme_with_alpine_ext2(NVME_PATH, alpine_tar)

    ppm_files: list[str] = []
    proc = launch_qemu()
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v7.3" in boot_log, f"Missing FipSOs v7.3 banner:\n{boot_log[:2500]}"
        run_cli_cmd(qmp, "uname -a", "7.3.0-FipSOs")
        run_cli_cmd(qmp, "ls /mnt/ext2", "alpine.tar")

        run_cli_cmd(qmp, "/mnt/ext2/v73_abi_probe", "V73_ABI_OK")

        # Import real Alpine tarball onto /mnt/ext2/containers/alpine_mini-rootfs
        imp_out = run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)
        assert "/mnt/ext2/containers/alpine_mini-rootfs" in imp_out, imp_out
        run_cli_cmd(qmp, "docker images", "Ext2RootFS", timeout=10.0)

        # Execute unmodified Alpine /bin/sh -> /bin/busybox dynamically linked against /lib/ld-musl-x86_64.so.1
        out_basic = run_cli_cmd(
            qmp,
            'docker run --name alp1 alpine:mini /bin/sh -c "cat /etc/alpine-release && uname -a && ls -la /bin/sh /lib/ld-musl-x86_64.so.1"',
            "3.24.4",
            timeout=45.0,
        )
        assert "7.3.0-FipSOs" in out_basic and "/bin/busybox" in out_basic and "ld-musl" in out_basic, (
            f"Unexpected Alpine output:\n{out_basic}"
        )

        hashes = run_cli_cmd(qmp, "docker run --name hash alpine:mini /bin/busybox sha256sum /bin/busybox /lib/ld-musl-x86_64.so.1", bb_hash)
        assert ld_hash in hashes and 'PT_INTERP="/lib/ld-musl-x86_64.so.1"' in hashes, hashes
        run_cli_cmd(qmp, "docker rm hash", "eliminado")
        before_exec = parse_used_frames(qmp)

        # Pipeline, awk applet, directory creation, redirection & cleanup inside unmodified Alpine busybox
        out_pipe = run_cli_cmd(
            qmp,
            "docker run --name alp2 alpine:mini /bin/sh -c \"echo alpha:beta:42 | awk -F: -v OFS== '{print $1,$3}' && mkdir -p /tmp/testd && echo ok_ext2 > /tmp/testd/f && cat /tmp/testd/f && rm -rf /tmp/testd\"",
            "alpha=42",
            timeout=45.0,
        )
        assert re.search(r"(?m)^ok_ext2\s*$", out_pipe), f"Missing ok_ext2 in Alpine pipe test:\n{out_pipe}"

        run_cli_cmd(qmp, "docker ps", "alp1", timeout=10.0)
        run_cli_cmd(qmp, "docker rm alp1", "eliminado", timeout=10.0)
        run_cli_cmd(qmp, "docker rm alp2", "eliminado", timeout=10.0)

        after_exec = parse_used_frames(qmp)
        print(f"[INFO] UsedFr across Alpine fork/exec and cleanup: {after_exec - before_exec:+d}")
        assert after_exec == before_exec, (before_exec, after_exec)

        # Zero frame leak check across GUI launch + Super+E Explorer + exit
        used_before = parse_used_frames(qmp)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.3.1 Split Dock", timeout=15.0)
        assert ok_gui, "GUI v7.3.1 failed to start!"
        time.sleep(0.8)
        qmp.screendump("shot_v73_split_dock")
        ppm = os.path.join(REPO_DIR, "build", "shot_v73_split_dock.ppm")
        ppm_files.append(ppm)
        save_ppm_as_png(ppm, "shot_v73_split_dock.png")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "fipsos@v7.3.1:/$" in base.read_serial()[pos_q:], "GUI v7.3.1 exit failed!"
        used_after = parse_used_frames(qmp)
        delta = used_after - used_before
        print(f"[INFO] UsedFr GUI before={used_before}, after={used_after}, delta={delta:+d}")
        assert delta == 0, f"Frame leak detected! delta={delta}"

        # Regression checks
        run_cli_cmd(qmp, "/bin/avx_smp_probe", "AVX_SMP_PROBE_OK", timeout=90.0)
        run_cli_cmd(qmp, "/bin/ext2_pc_perf_probe", "[V70_PROBE] PASS ALL", timeout=60.0)
        run_cli_cmd(qmp, "/bin/v71_soundness_probe", "V71_SOUNDNESS_PROBE_OK", timeout=60.0)

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel exception detected during v7.3 E2E run!"
        stop_qemu(proc, qmp)
        qmp = None
        proc = launch_qemu("qemu64")
        qmp = base.QmpClient(QMP_PORT)
        assert base.wait_for_serial("fipsos:/#", timeout=55)[0], base.read_serial()[-1800:]
        assert "FALLBACK_TSC_HPET_RTC" in base.read_serial()
        run_cli_cmd(qmp, "/mnt/ext2/v73_abi_probe", "V73_ABI_OK")
        print("[PASS] qemu64 without CPU RNG: devices, AT_RANDOM and getrandom across 64 KiB")
    except Exception:
        try:
            print("[SERIAL_TAIL_ON_FAIL]\n" + base.strip_ansi(base.read_serial())[-3000:])
        except Exception:
            pass
        raise
    finally:
        stop_qemu(proc, qmp)
        for temp in [DISK_PATH, NVME_PATH, SERIAL_LOG, alpine_tar] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v7.3 UNMODIFIED ALPINE LINUX / MUSL TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
