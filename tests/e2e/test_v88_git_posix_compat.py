#!/usr/bin/env python3
"""
FipSOs v8.8.1 End-to-End Verification Suite (Real Upstream Git Compatibility):
  1. Verifies uname -r and FipSOs v8.8.1 banners in QEMU SMP (PROFILE=release).
  2. Runs /bin/v88_git_posix_probe.elf on /mnt/ext2 verifying:
     - pread64/pwrite64 (cursor preservation, -EINVAL on offset < 0, -ESPIPE on pipe)
     - File-backed mmap (MAP_PRIVATE isolation, MAP_SHARED writeback + msync, W^X rejection)
     - Hard links (st_nlink == 2, unlink persistence) + atomic rename over existing target
     - ftruncate (shrink/zero-extend), flock (LOCK_EX|LOCK_NB contention + close auto-release),
       pipe2(O_CLOEXEC|O_NONBLOCK), utimensat + statx
     - EOF writeback after partial munmap, fork/exit_group and SIGKILL, plus eventfd/poll/epoll
     - UsedFr delta == +0 frames
  3. Runs official upstream Alpine Linux x86_64 (musl) `git` inside FipSOs on /mnt/ext2:
     - `git --version`, `git init`, `git config`, `git add`, `git commit`, `git status`,
       `git diff`, `git branch feature && git checkout feature`, second commit, `git log`,
       and local `git clone`.
     - Real network `git clone http://10.0.2.2:<port>/repo.git` from a real host Git repository
       (2 commits, 2 files), verifying cloned file contents, commit hashes in `git log`, `git status`,
       `sync`, and final UsedFr delta == +0 frames.
"""

import gzip
import http.server
import io
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
CACHE_DIR = os.path.join(BUILD_DIR, "cache", "alpine_v324")
SATA_IMG = os.path.join(BUILD_DIR, "test_v88_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v88_nvme.img")
ALPINE_TAR = os.path.join(BUILD_DIR, "alpine-v88.tar")
LOG_PREFIX = os.environ.get("FIPSOS_V88_LOG_PREFIX", "v881")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4528
MIN_VERSION = (8, 8, 1)
ALPINE_MAIN_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64"


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    match = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert match is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in match.groups())


def parse_banner_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", text)
    assert match is not None, f"Missing FipSOs version banner:\n{text[:2500]}"
    return tuple(int(g or "0") for g in match.groups())


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_cached(url: str, dest: str) -> str:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    print(f"[INFO] Downloading {os.path.basename(dest)} ...")
    urllib.request.urlretrieve(url, dest)
    return dest


def load_apkindex() -> tuple[dict, dict]:
    idx_gz = fetch_cached(f"{ALPINE_MAIN_URL}/APKINDEX.tar.gz", os.path.join(CACHE_DIR, "APKINDEX.tar.gz"))
    with tarfile.open(idx_gz, "r:gz") as tf:
        raw = tf.extractfile("APKINDEX").read().decode("utf-8", errors="replace")
    by_name = {}
    provides = {}
    for stanza in raw.strip().split("\n\n"):
        pkg = {}
        for line in stanza.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                pkg[k] = v
        name = pkg.get("P")
        ver = pkg.get("V")
        if not name or not ver:
            continue
        by_name[name] = pkg
        provides[name] = name
        for p in pkg.get("p", "").split():
            tok = p.split("=")[0]
            provides.setdefault(tok, name)
    return by_name, provides


def resolve_apk_closure(root_pkgs: list[str]) -> list[tuple[str, str]]:
    by_name, provides = load_apkindex()
    seen = set()
    queue = list(root_pkgs)
    result = []
    while queue:
        req = queue.pop(0)
        if req.startswith("!"):
            continue
        tok = re.split(r"[<>=~]", req)[0]
        pkg_name = provides.get(tok)
        if not pkg_name or pkg_name in seen:
            continue
        seen.add(pkg_name)
        pkg = by_name[pkg_name]
        result.append((pkg_name, pkg["V"]))
        for dep in pkg.get("D", "").split():
            if dep and not dep.startswith("!"):
                queue.append(dep)
    return result


def extract_apk_into(apk_path: str, rootfs_dir: str) -> None:
    """Extracts the data stream of an Alpine .apk (concatenated gzip tar streams) into rootfs_dir."""
    with open(apk_path, "rb") as f:
        data = f.read()
    # Find gzip stream headers (\x1f\x8b\x08); last stream is the package data tarball.
    offsets = [m.start() for m in re.finditer(b"\x1f\x8b\x08", data)]
    assert offsets, f"No gzip stream in {apk_path}"
    for off in offsets:
        try:
            decompressed = gzip.decompress(data[off:])
            with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as tf:
                names = tf.getnames()
                if any(n.startswith(".SIGN.") for n in names):
                    continue
                for member in tf.getmembers():
                    if member.name.startswith("."):
                        continue
                    dst = os.path.join(rootfs_dir, member.name.lstrip("/"))
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    if member.isdir():
                        os.makedirs(dst, exist_ok=True)
                    elif member.issym():
                        if os.path.lexists(dst):
                            os.unlink(dst)
                        os.symlink(member.linkname, dst)
                    elif member.islnk():
                        src = os.path.join(rootfs_dir, member.linkname.lstrip("/"))
                        if os.path.lexists(dst):
                            os.unlink(dst)
                        if os.path.exists(src):
                            os.link(src, dst)
                    elif member.isfile():
                        if os.path.lexists(dst):
                            os.unlink(dst)
                        with tf.extractfile(member) as src_f, open(dst, "wb") as out_f:
                            shutil.copyfileobj(src_f, out_f)
                        os.chmod(dst, member.mode & 0o777)
        except Exception:
            continue


def build_nvme_with_alpine_git(nvme_path: str) -> None:
    """Builds a 220 MiB GPT NVMe disk with Alpine 3.24 + official musl `git` in /mnt/ext2/containers/alpine_git-rootfs."""
    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    pkgs = resolve_apk_closure(["git", "ca-certificates-bundle"])
    apk_files = []
    for name, ver in pkgs:
        fname = f"{name}-{ver}.apk"
        apk_files.append(fetch_cached(f"{ALPINE_MAIN_URL}/{fname}", os.path.join(CACHE_DIR, fname)))
    print(f"[PASS] Resolved & cached {len(apk_files)} official Alpine v3.24 packages for git")

    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    total_mib = 220
    fat_mib = 16
    ext2_mib = total_mib - fat_mib - 4
    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "ext2_root")
        rootfs = os.path.join(stage_dir, "containers", "alpine_git-rootfs")
        os.makedirs(rootfs, exist_ok=True)
        with tarfile.open(ALPINE_TAR, "r:") as tf:
            tf.extractall(rootfs, filter="tar")
        for apk in apk_files:
            extract_apk_into(apk, rootfs)
        assert os.path.exists(os.path.join(rootfs, "usr", "bin", "git")), "git binary missing in rootfs!"
        os.makedirs(os.path.join(rootfs, "work"), exist_ok=True)
        os.makedirs(os.path.join(rootfs, "tmp"), exist_ok=True)
        os.makedirs(os.path.join(rootfs, "dev"), exist_ok=True)
        os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
        with open(os.path.join(rootfs, "etc", "resolv.conf"), "w") as rf:
            rf.write("nameserver 10.0.2.3\n")

        ext2_part = os.path.join(tmpdir, "p2.ext2")
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "16384", "-O", "^has_journal,^ext_attr,^dir_index,^resize_inode,^64bit",
                "-d", stage_dir, ext2_part, f"{ext2_mib}M",
            ],
            check=True,
        )

        # Assemble GPT disk: p1 FAT32 (LBA 2048..34815), p2 ext2 (LBA 34816..)
        fat_sectors = fat_mib * 2048
        p1_start = 2048
        p1_end = p1_start + fat_sectors - 1
        p2_start = p1_end + 1
        ext2_bytes = os.path.getsize(ext2_part)
        p2_sectors = (ext2_bytes + 511) // 512
        total_sectors = p2_start + p2_sectors + 64

        with open(nvme_path, "wb") as disk:
            disk.truncate(total_sectors * 512)
            # Protective MBR
            disk.seek(446)
            disk.write(b"\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00" + (total_sectors - 1).to_bytes(4, "little"))
            disk.seek(510)
            disk.write(b"\x55\xAA")

            # GPT entries
            import struct, zlib, uuid
            entries = bytearray(128 * 128)
            esp_guid = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
            linux_guid = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
            struct.pack_into("<16s16sQQQ72s", entries, 0, esp_guid, uuid.uuid4().bytes_le, p1_start, p1_end, 0, "FAT32".encode("utf-16le"))
            struct.pack_into("<16s16sQQQ72s", entries, 128, linux_guid, uuid.uuid4().bytes_le, p2_start, p2_start + p2_sectors - 1, 0, "EXT2".encode("utf-16le"))
            entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

            hdr = bytearray(92)
            struct.pack_into(
                "<8sIIIIQQQQ16sQIII", hdr, 0,
                b"EFI PART", 0x00010000, 92, 0, 0,
                1, total_sectors - 1, 34, total_sectors - 34,
                uuid.uuid4().bytes_le, 2, 128, 128, entries_crc,
            )
            hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
            struct.pack_into("<I", hdr, 16, hdr_crc)
            disk.seek(512)
            disk.write(hdr)
            disk.seek(1024)
            disk.write(entries)

            # Write ext2 partition image
            disk.seek(p2_start * 512)
            with open(ext2_part, "rb") as ef:
                shutil.copyfileobj(ef, disk)
    print(f"[PASS] NVMe GPT ext2 image with official Alpine git staged at {nvme_path}")


def create_host_git_server(serve_dir: str) -> tuple[socketserver.TCPServer, int, str, str]:
    """Creates a real bare Git repository with 2 commits and serves it via HTTP for `git clone`."""
    work = os.path.join(serve_dir, "src_work")
    bare = os.path.join(serve_dir, "repo.git")
    os.makedirs(work, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "FipSOs Host",
        "GIT_AUTHOR_EMAIL": "host@fipsos.local",
        "GIT_COMMITTER_NAME": "FipSOs Host",
        "GIT_COMMITTER_EMAIL": "host@fipsos.local",
    })
    subprocess.run(["git", "init", "-b", "main"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    with open(os.path.join(work, "README.md"), "w") as f:
        f.write("FipSOs v8.8 Real Git HTTP Repository\n")
    with open(os.path.join(work, "hello.txt"), "w") as f:
        f.write("commit-1-payload\n")
    subprocess.run(["git", "add", "."], cwd=work, check=True, env=env)
    subprocess.run(["git", "commit", "-m", "Initial commit v8.8"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    h1 = subprocess.check_output(["git", "rev-parse", "--short=7", "HEAD"], cwd=work, env=env).decode().strip()

    with open(os.path.join(work, "hello.txt"), "w") as f:
        f.write("commit-2-verified-v88\n")
    subprocess.run(["git", "commit", "-am", "Second commit v8.8"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    h2 = subprocess.check_output(["git", "rev-parse", "--short=7", "HEAD"], cwd=work, env=env).decode().strip()

    subprocess.run(["git", "clone", "--bare", work, bare], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "--git-dir", bare, "update-server-info"], check=True, env=env)

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=serve_dir, **kwargs)

        def log_message(self, format, *args):
            pass

    port = pick_free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), QuietHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print(f"[PASS] Host Git HTTP server ready at http://127.0.0.1:{port}/repo.git (commits {h1}, {h2})")
    return httpd, port, h1, h2


def launch_qemu_v88() -> subprocess.Popen:
    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_IMG},format=raw,if=none",
        "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME88",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def main() -> int:
    print("=== FipSOs v8.8.1 E2E Suite: Real Git POSIX Compatibility (Local + Network HTTP Clone) ===")
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.create_raw_disk(SATA_IMG, 64)
    build_nvme_with_alpine_git(NVME_IMG)

    with tempfile.TemporaryDirectory() as git_srv_dir:
        httpd, git_port, h1, h2 = create_host_git_server(git_srv_dir)
        proc = launch_qemu_v88()
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            banner_ver = parse_banner_version(boot_log)
            assert banner_ver >= MIN_VERSION, f"Expected FipSOs banner >= {MIN_VERSION}, got {banner_ver}"

            uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
            ver = parse_version_tuple(uname_out)
            assert ver >= MIN_VERSION, f"Expected version >= {MIN_VERSION}, got {ver}"
            print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner v{'.'.join(map(str, banner_ver))})")

            # 1. Native POSIX probe + UsedFr delta == +0
            used_before_probe = v73.parse_used_frames(qmp)
            probe_out = v73.run_cli_cmd(qmp, "/bin/v88_git_posix_probe.elf", "V88_GIT_POSIX_PROBE_ALL_PASS", timeout=45.0)
            for marker in (
                "PREAD_PWRITE_OK",
                "FILE_MMAP_OK",
                "LINK_RENAME_ATOMIC_OK",
                "TRUNCATE_FLOCK_PIPE2_STATX_OK",
                "V881_MMAP_LIFECYCLE_OK",
                "V881_EVENTFD_OK",
                "V881_EXT2_FLOCK_OK",
                "V961_SOCKET_SELECT_OK",
                "V88_GIT_POSIX_PROBE_ALL_PASS",
            ):
                assert marker in probe_out, f"Missing {marker} in:\n{probe_out}"
            used_after_probe = v73.parse_used_frames(qmp)
            delta_probe = used_after_probe - used_before_probe
            print(f"[INFO] UsedFr across v88_git_posix_probe: {used_before_probe} -> {used_after_probe} (delta={delta_probe:+d})")
            assert delta_probe == 0, f"Frame leak in v88_git_posix_probe! delta={delta_probe}"
            print("[PASS] /bin/v88_git_posix_probe.elf passed all POSIX checks (UsedFr delta = +0)")

            # 2. Real upstream Alpine musl `git` local workflow + local clone
            used_before_git = v73.parse_used_frames(qmp)
            local_script = (
                "set -e; git --version; mkdir -p /work/r && cd /work/r; "
                "git init -b main; git config user.name Dev; git config user.email d@f.io; "
                "echo v88 > a.txt; git add a.txt; git commit -m c1; "
                "echo l2 >> a.txt; git diff | grep +l2; "
                "git checkout -b feat; git commit -am c2; git log --oneline; "
                "git clone /work/r /work/lc; grep l2 /work/lc/a.txt; echo V88_LOCAL_GIT_OK"
            )
            local_out = v73.run_cli_cmd(
                qmp,
                f'docker run /mnt/ext2/containers/alpine_git-rootfs /bin/sh -c "{local_script}"',
                "V88_LOCAL_GIT_OK",
                timeout=90.0,
            )
            for marker in ("git version", "c1", "c2", "V88_LOCAL_GIT_OK"):
                assert marker in local_out, f"Missing '{marker}' in local git output:\n{local_out[-1500:]}"
            print("[PASS] Official Alpine git passed local workflow (init/add/commit/diff/branch/log/local clone)")

            # 3. Real network HTTP `git clone` from host Git repository
            net_script = (
                f"set -e; git clone http://10.0.2.2:{git_port}/repo.git /work/nc; "
                "cd /work/nc; git status; git log --oneline; "
                "cat README.md; cat hello.txt; echo V88_NET_GIT_OK"
            )
            net_out = v73.run_cli_cmd(
                qmp,
                f'docker run /mnt/ext2/containers/alpine_git-rootfs /bin/sh -c "{net_script}"',
                "V88_NET_GIT_OK",
                timeout=90.0,
            )
            for marker in (
                "FipSOs v8.8 Real Git HTTP Repository",
                "commit-2-verified-v88",
                h1,
                h2,
                "V88_NET_GIT_OK",
            ):
                assert marker in net_out, f"Missing '{marker}' in network git clone output:\n{net_out[-1500:]}"
            print(f"[PASS] Official Alpine git passed real network HTTP clone (commits {h1}, {h2})")

            v73.run_cli_cmd(qmp, "sync", "fipsos:/#", timeout=15.0)
            used_after_git = v73.parse_used_frames(qmp)
            meminfo = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
            quarantine = re.search(r"QuarantinedFr:\s+(\d+)", meminfo)
            assert quarantine and int(quarantine[1]) == 0, meminfo
            print("[PASS] QuarantinedFr = 0")
            v73.assert_empty_quarantine(qmp)
            delta_git = used_after_git - used_before_git
            print(f"[INFO] UsedFr across real Alpine git session: {used_before_git} -> {used_after_git} (delta={delta_git:+d})")
            assert delta_git == 0, f"Frame leak across real Alpine git session! delta={delta_git}"
            print("[PASS] ALL FipSOs v8.8.1 E2E CHECKS PASSED (UsedFr delta = +0 frames)")
            return 0
        finally:
            httpd.shutdown()
            if qmp is not None:
                try:
                    qmp.close()
                except Exception:
                    pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    sys.exit(main())
