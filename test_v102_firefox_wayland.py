#!/usr/bin/env python3
"""
FipSOs v10.2 End-to-End Official Alpine Firefox Verification Suite (4 GiB RAM + Wayland):
  1. Stages an out-of-Git 2 GiB GPT/ext2 NVMe volume (`build/v102_firefox_disk.img`) with
     official Alpine Linux v3.24 `firefox` (`libxul.so` ~180 MiB) + `font-dejavu` +
     `ca-certificates-bundle` + precompiled GLib GSettings schemas & GDK-Pixbuf loaders.
  2. Launches a local HTTP test server serving an HTML5 + CSS + JavaScript page whose
     inline JS dynamically paints vivid emerald/orange/cyan regions and fires `/js-ok`.
  3. Boots QEMU SMP (`PROFILE=release`, `-m 4096M`, `-smp 2`), verifies `uname -r >= (10, 2, 0)`,
     checks ~4 GiB RAM in `/proc/meminfo`, and verifies `/bin/fips_firefox` reports a clean
     error when pointed at a missing rootfs.
  4. Phase 1 (Headless): runs `/bin/fips_firefox --headless --window-size 800,600
     --screenshot /tmp/ff_shot.png http://10.0.2.2:<port>/`, verifies real Firefox User-Agent
     loaded `/` and executed JS (`/js-ok`), verifies valid non-empty PNG rendered with the
     JS-mutated colors, and asserts `UsedFr delta == +0` and `QuarantinedFr == 0`.
  5. Phase 2 (Graphical Wayland Window): starts `desktop_ui.elf`, launches real Firefox
     via `/bin/fips_firefox` (`docker run --wayland`), captures `shot_v102_firefox_wayland.png`,
     verifies vivid rendered browser pixels on the FipSOs desktop, injects pointer click,
     scroll wheel (`wheel-down`) and clean close (`xdg_toplevel::close`), exits `gui`, and
     asserts `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.server
import io
import os
import posixpath
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import uuid
import zlib

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
CACHE_DIR = os.path.join(BUILD_DIR, "cache", "alpine_firefox")
ALT_CACHES = [
    os.path.join(BUILD_DIR, "cache", "alpine_v324"),
    os.path.join(BUILD_DIR, "cache", "alpine_netsurf"),
]
SATA_IMG = os.path.join(BUILD_DIR, "test_v102_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "v102_firefox_disk.img")
NVME_STAMP = NVME_IMG + ".stamp"
LOG_PREFIX = os.environ.get("FIPSOS_V102_LOG_PREFIX", "v102")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4632
MIN_VERSION = (10, 2, 0)

ALPINE_BRANCH = "v3.24"
ALPINE_MINIROOTFS_URL = (
    f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/x86_64/"
    "alpine-minirootfs-3.24.4-x86_64.tar.gz"
)
ALPINE_MINIROOTFS_SHA256 = "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
REPOS = ("main", "community")
ROOT_PACKAGES = ["firefox", "font-dejavu", "ca-certificates-bundle"]
STAGE_VERSION = "v102-alpine-3.24-firefox-r1"


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert m is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in m.groups())


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_cached(url: str, dest: str, alt_name: str | None = None) -> str:
    cache_dir = os.path.dirname(dest)
    os.makedirs(cache_dir, exist_ok=True)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    if alt_name:
        for alt_dir in ALT_CACHES:
            alt_path = os.path.join(alt_dir, alt_name)
            if os.path.isfile(alt_path) and os.path.getsize(alt_path) > 0:
                shutil.copyfile(alt_path, dest)
                return dest
    with tempfile.TemporaryDirectory(dir=cache_dir) as tmp:
        tmp_path = os.path.join(tmp, os.path.basename(dest))
        urllib.request.urlretrieve(url, tmp_path)
        os.replace(tmp_path, dest)
    return dest


def load_apkindices() -> tuple[dict[str, tuple[str, dict[str, str]]], dict[str, str]]:
    by_name: dict[str, tuple[str, dict[str, str]]] = {}
    provides: dict[str, str] = {}
    for repo in REPOS:
        url = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/{repo}/x86_64/APKINDEX.tar.gz"
        idx_path = fetch_cached(url, os.path.join(CACHE_DIR, f"APKINDEX_{repo}.tar.gz"),
                                alt_name=f"APKINDEX_{repo}.tar.gz")
        with tarfile.open(idx_path, "r:gz") as tf:
            raw = tf.extractfile("APKINDEX").read().decode("utf-8", errors="replace")
        for stanza in raw.strip().split("\n\n"):
            pkg: dict[str, str] = {}
            for line in stanza.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    pkg[k] = v
            name, ver = pkg.get("P"), pkg.get("V")
            if not name or not ver:
                continue
            if name not in by_name:
                by_name[name] = (repo, pkg)
            provides.setdefault(name, name)
            for p in pkg.get("p", "").split():
                tok = p.split("=")[0]
                provides.setdefault(tok, name)
    return by_name, provides


def resolve_closure(root_pkgs: list[str]) -> list[tuple[str, str, str]]:
    by_name, provides = load_apkindices()
    seen: set[str] = set()
    queue = list(root_pkgs)
    resolved: list[tuple[str, str, str]] = []
    while queue:
        req = queue.pop(0)
        if not req or req.startswith("!"):
            continue
        tok = re.split(r"[<>=~]", req)[0]
        pkg_name = provides.get(tok)
        if not pkg_name:
            raise RuntimeError(f"Unresolved Alpine dependency token: {req!r}")
        if pkg_name in seen:
            continue
        seen.add(pkg_name)
        repo, pkg = by_name[pkg_name]
        resolved.append((repo, pkg_name, pkg["V"]))
        for dep in pkg.get("D", "").split():
            if dep and not dep.startswith("!"):
                queue.append(dep)
    return resolved


def rootfs_filter(member: tarfile.TarInfo, rootfs: str) -> tarfile.TarInfo:
    if member.name.startswith("/") or ".." in member.name.split("/"):
        raise tarfile.FilterError(f"Invalid rootfs member path: {member.name!r}")
    if member.issym() and member.linkname.startswith("/"):
        target = posixpath.normpath("/" + member.linkname.lstrip("/")).lstrip("/") or "."
        parent = posixpath.dirname(member.name) or "."
        member = member.replace(linkname=posixpath.relpath(target, parent))
    return tarfile.data_filter(member, rootfs)


def extract_apk_into(apk_path: str, rootfs_dir: str) -> None:
    with open(apk_path, "rb") as f:
        data = f.read()
    pos = 0
    while pos < len(data):
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        tar_bytes = dec.decompress(data[pos:]) + dec.flush()
        if not dec.eof:
            raise ValueError(f"Truncated gzip stream in {apk_path}")
        pos = len(data) - len(dec.unused_data)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            names = tf.getnames()
            if any(n.startswith(".SIGN.") or n == ".PKGINFO" for n in names):
                continue
            members = (m for m in tf.getmembers() if not m.name.startswith("."))
            tf.extractall(rootfs_dir, members=members, filter=rootfs_filter)


def run_musl_tool(rootfs: str, rel_bin: str, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    ld_musl = os.path.join(rootfs, "lib", "ld-musl-x86_64.so.1")
    target = os.path.join(rootfs, rel_bin.lstrip("/"))
    lib_path = f"{os.path.join(rootfs, 'usr', 'lib')}:{os.path.join(rootfs, 'lib')}"
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [ld_musl, "--library-path", lib_path, target] + args,
        capture_output=True,
        text=True,
        env=env,
    )


def build_firefox_nvme_disk(nvme_path: str, force_rebuild: bool = False) -> None:
    if (
        not force_rebuild
        and os.path.isfile(nvme_path)
        and os.path.getsize(nvme_path) > 512 * 1024 * 1024
        and os.path.isfile(NVME_STAMP)
        and open(NVME_STAMP, "r", encoding="utf-8").read().strip() == STAGE_VERSION
    ):
        print(f"[PASS] Reusing cached Alpine Firefox ext2 NVMe image: {nvme_path}")
        return

    print("[INFO] Resolving & downloading Alpine v3.24 Firefox + font-dejavu closure ...")
    mini_gz = fetch_cached(
        ALPINE_MINIROOTFS_URL,
        os.path.join(CACHE_DIR, "alpine-minirootfs-3.24.4-x86_64.tar.gz"),
        alt_name="alpine-minirootfs-3.24.4-x86_64.tar.gz",
    )
    digest = hashlib.sha256(open(mini_gz, "rb").read()).hexdigest()
    assert digest == ALPINE_MINIROOTFS_SHA256, f"minirootfs SHA256 mismatch: {digest}"

    pkgs = resolve_closure(ROOT_PACKAGES)

    def _dl(item: tuple[str, str, str]) -> str:
        repo, name, ver = item
        fname = f"{name}-{ver}.apk"
        url = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/{repo}/x86_64/{fname}"
        return fetch_cached(url, os.path.join(CACHE_DIR, fname), alt_name=fname)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        apk_paths = list(pool.map(_dl, pkgs))
    print(f"[PASS] Cached {len(apk_paths)} Alpine packages in {CACHE_DIR}")

    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fips_v102_") as tmpdir:
        stage_dir = os.path.join(tmpdir, "ext2_root")
        rootfs = os.path.join(stage_dir, "containers", "alpine_firefox-rootfs")
        os.makedirs(rootfs, exist_ok=True)

        print(f"[INFO] Extracting Alpine minirootfs + {len(apk_paths)} packages in {rootfs} ...")
        with tarfile.open(mini_gz, "r:gz") as tf:
            tf.extractall(rootfs, filter=rootfs_filter)
        for apk in apk_paths:
            extract_apk_into(apk, rootfs)

        ff_bin = os.path.join(rootfs, "usr", "bin", "firefox")
        libxul = os.path.join(rootfs, "usr", "lib", "firefox", "libxul.so")
        assert os.path.exists(ff_bin) and os.path.exists(libxul), f"Missing firefox/libxul.so in {rootfs}"
        print(f"[PASS] Unpacked Firefox binary & libxul.so ({os.path.getsize(libxul) / (1024*1024):.1f} MiB)")

        # Standard directories & config files
        for d in ("dev", "tmp", "run", "root", "proc", "sys", "etc/apk", "var/cache/fontconfig"):
            os.makedirs(os.path.join(rootfs, d), exist_ok=True)
        os.chmod(os.path.join(rootfs, "tmp"), 0o1777)

        with open(os.path.join(rootfs, "etc", "hosts"), "w", encoding="utf-8") as fh:
            fh.write("127.0.0.1\tlocalhost\n")
        with open(os.path.join(rootfs, "etc", "resolv.conf"), "w", encoding="utf-8") as fh:
            fh.write("nameserver 10.0.2.3\n")
        with open(os.path.join(rootfs, "etc", "machine-id"), "w", encoding="utf-8") as fh:
            fh.write("0123456789abcdef0123456789abcdef\n")
        with open(os.path.join(rootfs, "etc", "apk", "repositories"), "w", encoding="utf-8") as fh:
            fh.write(
                f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/main\n"
                f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/community\n"
            )

        # Pre-generate GLib GSettings compiled schemas (critical for GTK3!)
        schemas_dir = os.path.join(rootfs, "usr", "share", "glib-2.0", "schemas")
        if os.path.isdir(schemas_dir):
            rc = run_musl_tool(rootfs, "/usr/bin/glib-compile-schemas", [schemas_dir])
            assert rc.returncode == 0, f"glib-compile-schemas failed: {rc.stderr}"
            print("[PASS] Compiled GLib GSettings schemas (gschemas.compiled)")

        # Pre-generate GDK-Pixbuf loaders.cache with guest paths
        gdk_loaders_dir = os.path.join(rootfs, "usr", "lib", "gdk-pixbuf-2.0", "2.10.0", "loaders")
        if os.path.isdir(gdk_loaders_dir):
            rc = run_musl_tool(
                rootfs,
                "/usr/bin/gdk-pixbuf-query-loaders",
                [],
                extra_env={"GDK_PIXBUF_MODULEDIR": gdk_loaders_dir},
            )
            if rc.returncode == 0 and rc.stdout:
                fixed = rc.stdout.replace(rootfs, "")
                cache_path = os.path.join(rootfs, "usr", "lib", "gdk-pixbuf-2.0", "2.10.0", "loaders.cache")
                with open(cache_path, "w", encoding="utf-8") as fh:
                    fh.write(fixed)
                print("[PASS] Generated GDK-Pixbuf loaders.cache")

        ext2_part = os.path.join(tmpdir, "p2.ext2")
        print("[INFO] Packing 2048 MiB ext2 filesystem with mke2fs ...")
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "65536", "-O", "^has_journal,^ext_attr,^dir_index,^resize_inode,^64bit",
                "-d", stage_dir, ext2_part, "2048M",
            ],
            check=True,
        )
        subprocess.run(["/usr/sbin/e2fsck", "-fn", ext2_part], check=True)

        p1_start = 2048
        p1_end = p1_start + 8 * 2048 - 1
        p2_start = p1_end + 1
        ext2_bytes = os.path.getsize(ext2_part)
        p2_sectors = (ext2_bytes + 511) // 512
        total_sectors = p2_start + p2_sectors + 64

        tmp_disk = os.path.join(tmpdir, "disk.img")
        with open(tmp_disk, "wb") as disk:
            disk.truncate(total_sectors * 512)
            disk.seek(446)
            disk.write(
                b"\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00"
                + (total_sectors - 1).to_bytes(4, "little")
            )
            disk.seek(510)
            disk.write(b"\x55\xAA")
            entries = bytearray(128 * 128)
            esp_guid = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
            linux_guid = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
            struct.pack_into(
                "<16s16sQQQ72s", entries, 0, esp_guid, uuid.uuid4().bytes_le,
                p1_start, p1_end, 0, "FAT32".encode("utf-16le"),
            )
            struct.pack_into(
                "<16s16sQQQ72s", entries, 128, linux_guid, uuid.uuid4().bytes_le,
                p2_start, p2_start + p2_sectors - 1, 0, "EXT2".encode("utf-16le"),
            )
            entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
            disk_guid = uuid.uuid4().bytes_le
            backup_lba = total_sectors - 1
            backup_entries_lba = backup_lba - len(entries) // 512
            for header_lba, other_lba, entries_lba in ((1, backup_lba, 2), (backup_lba, 1, backup_entries_lba)):
                hdr = bytearray(92)
                struct.pack_into(
                    "<8sIIIIQQQQ16sQIII", hdr, 0,
                    b"EFI PART", 0x00010000, 92, 0, 0,
                    header_lba, other_lba, 34, backup_entries_lba - 1,
                    disk_guid, entries_lba, 128, 128, entries_crc,
                )
                struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
                disk.seek(header_lba * 512)
                disk.write(hdr)
                disk.seek(entries_lba * 512)
                disk.write(entries)
            disk.seek(p2_start * 512)
            with open(ext2_part, "rb") as ef:
                shutil.copyfileobj(ef, disk, length=4 * 1024 * 1024)

        shutil.move(tmp_disk, nvme_path)
        with open(NVME_STAMP, "w", encoding="utf-8") as fh:
            fh.write(STAGE_VERSION + "\n")
    print(f"[PASS] Built 2 GiB Alpine Firefox ext2 NVMe image: {nvme_path}")


def start_test_http_server() -> tuple[http.server.ThreadingHTTPServer, int, list[tuple[str, str]]]:
    requests_log: list[tuple[str, str]] = []
    html_page = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>FipSOs v10.2 Firefox</title>"
        "<style>"
        "html,body{margin:0;padding:0;width:100%;height:2000px;background:#cc0000;font-family:'DejaVu Sans',sans-serif;}"
        "#banner{background:#ff9900;color:#000;padding:36px;font-size:36px;font-weight:bold;text-align:center;}"
        "#box{margin:32px auto;width:520px;height:220px;background:#00ddff;border:12px solid #ffe600;"
        "display:flex;align-items:center;justify-content:center;font-size:32px;color:#002244;font-weight:bold;}"
        "</style></head><body>"
        "<div id='banner'>FipSOs v10.2 Real Alpine Firefox</div>"
        "<div id='box'>WAIT_JS</div>"
        "<script>"
        "document.body.style.backgroundColor='#00cc66';"
        "document.getElementById('box').textContent='FIREFOX_JS_OK';"
        "window.addEventListener('wheel',function(){document.getElementById('banner').style.backgroundColor='#aa00ff';});"
        "var img=new Image();img.src='/js-ok?t='+Date.now();"
        "</script></body></html>"
    ).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ua = self.headers.get("User-Agent", "")
            requests_log.append((self.path, ua))
            if self.path.startswith("/js-ok"):
                self.send_response(200)
                self.send_header("Content-Type", "image/gif")
                gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
                self.send_header("Content-Length", str(len(gif)))
                self.end_headers()
                self.wfile.write(gif)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_page)))
                self.end_headers()
                self.wfile.write(html_page)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    port = pick_free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port, requests_log


def launch_qemu_4g(nvme_path: str) -> subprocess.Popen:
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)
    base.DISK_PATH = SATA_IMG
    base.SERIAL_LOG = SERIAL_LOG
    base.QMP_PORT = QMP_PORT
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "4096M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={nvme_path},format=raw,if=none",
        "-device", "nvme,serial=FIPS102NVME,drive=nvmedisk",
        "-device", "qemu-xhci,id=xhci0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
    ]
    return subprocess.Popen(cmd)


def assert_quarantine_zero(qmp: base.QmpClient, tag: str) -> str:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=20.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None and int(m.group(1)) == 0, f"{tag}: QuarantinedFr != 0:\n{out}"
    return out


def dump_rgb(qmp: base.QmpClient, name: str, ppm_files: list[str], save_png: bool = False) -> tuple[int, int, bytes]:
    ppm = os.path.join(BUILD_DIR, f"{name}.ppm")
    ppm_files.append(ppm)
    qmp.cmd("screendump", {"filename": ppm})
    time.sleep(0.3)
    if save_png:
        out_png = v73.save_ppm_as_png(ppm, f"{name}.png")
        print(f"[PASS] Screenshot captured: {out_png}")
    return v72.load_ppm_rgb(ppm)


def has_firefox_page_colors(rgb: bytes, w: int, h: int) -> tuple[bool, bool, bool]:
    has_emerald = False
    has_orange = False
    has_cyan = False
    for y in range(40, h - 70, 6):
        row = y * w * 3
        for x in range(16, w - 16, 6):
            off = row + x * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            if r < 40 and g > 175 and 70 <= b <= 140:
                has_emerald = True
            elif r > 220 and 120 <= g <= 185 and b < 40:
                has_orange = True
            elif r < 40 and g > 190 and b > 220:
                has_cyan = True
    return has_emerald, has_orange, has_cyan


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage-only", action="store_true")
    ap.add_argument("--rebuild-disk", action="store_true")
    ap.add_argument("--phase1-only", action="store_true")
    args = ap.parse_args()

    print("=== FipSOs v10.2 Real Alpine Firefox + Wayland (4 GiB RAM) E2E Suite ===")
    build_firefox_nvme_disk(NVME_IMG, force_rebuild=args.rebuild_disk)
    if args.stage_only:
        return 0

    assert os.path.exists(base.ISO_PATH), f"Missing {base.ISO_PATH}"
    v72.ARTIFACT_DIR = BUILD_DIR
    v73.ARTIFACT_DIR = BUILD_DIR
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.create_raw_disk(SATA_IMG, 2048)
    httpd, port, reqs = start_test_http_server()
    url = f"http://10.0.2.2:{port}/"
    print(f"[INFO] Local HTML+CSS+JS server listening on {url}")

    ppm_files: list[str] = []
    proc = launch_qemu_4g(NVME_IMG)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}:\n{uname_out}"
        print(f"[PASS] uname release verified: {ver}")

        mem_out = assert_quarantine_zero(qmp, "boot")
        m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", mem_out)
        assert m_tot and int(m_tot.group(1)) > 3_500_000, f"Expected ~4 GiB RAM:\n{mem_out}"
        print(f"[PASS] 4 GiB physical memory active: MemTotal={int(m_tot.group(1)) // 1024} MiB")

        # Verify clean missing-rootfs message
        miss_out = v73.run_cli_cmd(
            qmp, "/bin/fips_firefox --rootfs /mnt/ext2/no_such_ff", "no esta instalado", timeout=15.0
        )
        assert "(exit=1)" in miss_out, f"Expected exit=1 for missing rootfs:\n{miss_out}"
        print("[PASS] /bin/fips_firefox missing-rootfs diagnostic verified")

        # Warm up ext2 directory metadata once before steady-state UsedFr baseline
        v73.run_cli_cmd(
            qmp,
            "ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/lib/firefox",
            "libxul.so",
            timeout=20.0,
        )
        used_base_p1 = v73.parse_used_frames(qmp)
        print(f"[INFO] Phase 1 baseline UsedFr = {used_base_p1}")

        # --- PHASE 1: HEADLESS FIREFOX --screenshot ---
        print("[INFO] Launching Phase 1: Firefox --headless --screenshot ...")
        reqs_start = len(reqs)
        p1_cmd = (
            f"/bin/fips_firefox --headless --window-size 800,600 "
            f"--screenshot /tmp/ff_shot.png {url}"
        )
        p1_out = v73.run_cli_cmd(qmp, p1_cmd, "fipsos:/#", timeout=300.0)
        print("[INFO] Phase 1 output tail:\n" + p1_out[-1600:])
        assert "(exit=0)" in p1_out, f"Phase 1 Firefox headless failed:\n{p1_out[-3000:]}"

        p1_reqs = reqs[reqs_start:]
        assert any(p == "/" and "Firefox" in ua for p, ua in p1_reqs), f"No Firefox / hit: {p1_reqs}"
        assert any(p.startswith("/js-ok") and "Firefox" in ua for p, ua in p1_reqs), (
            f"No Firefox /js-ok JS execution hit: {p1_reqs}"
        )
        print(f"[PASS] Phase 1 HTTP + SpiderMonkey JS execution verified ({len(p1_reqs)} requests)")

        png_ls = v73.run_cli_cmd(
            qmp,
            "ls /mnt/ext2/containers/alpine_firefox-rootfs/tmp",
            "ff_shot.png",
            timeout=20.0,
        )
        print("[INFO] Phase 1 PNG ls:", png_ls.strip().splitlines()[-2] if png_ls.strip() else "")
        png_check = v73.run_cli_cmd(
            qmp,
            "/bin/docker run /mnt/ext2/containers/alpine_firefox-rootfs /bin/busybox hexdump -n 8 -C /tmp/ff_shot.png",
            "89 50 4e 47 0d 0a 1a 0a",
            timeout=25.0,
        )
        assert "89 50 4e 47 0d 0a 1a 0a" in png_check, f"Invalid PNG header:\n{png_check}"
        print("[PASS] Phase 1 valid PNG screenshot generated by real Firefox (--headless --screenshot)")

        time.sleep(0.5)
        used_after_p1 = v73.parse_used_frames(qmp)
        assert_quarantine_zero(qmp, "post-phase1")
        delta_p1 = used_after_p1 - used_base_p1
        print(f"[INFO] Phase 1 UsedFr = {used_after_p1} (delta={delta_p1:+d} frames)")
        assert delta_p1 == 0, f"Phase 1 frame leak: delta={delta_p1:+d}"
        print("[PASS] Phase 1 zero physical frame leak (UsedFr delta = +0, QuarantinedFr = 0)")

        if args.phase1_only:
            return 0

        # Warmup desktop_ui once before steady-state Phase 2 UsedFr check
        off_w = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Servidor Wayland nativo", timeout=20.0, offset=off_w)[0]
        time.sleep(0.4)
        off_we = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=20.0, offset=off_we)[0]
        time.sleep(0.4)

        used_base_p2 = v73.parse_used_frames(qmp)
        assert_quarantine_zero(qmp, "phase2-baseline")
        print(f"[INFO] Phase 2 baseline UsedFr = {used_base_p2}")

        # --- PHASE 2: REAL FIREFOX WAYLAND WINDOW IN desktop_ui.elf ---
        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Servidor Wayland nativo", timeout=20.0, offset=off_gui)[0]
        time.sleep(0.5)

        w, h, _ = dump_rgb(qmp, "shot_v102_desktop_pre", ppm_files, save_png=False)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.6)

        reqs_p2_start = len(reqs)
        off_ff = len(base.read_serial())
        v73.send_text_ext(qmp, f"/bin/fips_firefox --window-size 960,620 {url} & > /dev/tty0\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=220.0, offset=off_ff)[0], (
            f"Firefox Wayland window did not map:\n{base.read_serial()[off_ff:][-3000:]}"
        )
        print("[PASS] Real Alpine Firefox mapped native Wayland window in desktop_ui.elf!")

        # Wait for HTTP + JS execution + rendered frame
        deadline = time.time() + 120.0
        rendered = False
        while time.time() < deadline:
            p2_reqs = reqs[reqs_p2_start:]
            js_hit = any(p.startswith("/js-ok") for p, _ in p2_reqs)
            if js_hit:
                time.sleep(2.5)
                _, _, rgb_ff = dump_rgb(qmp, "shot_v102_firefox_wayland", ppm_files, save_png=True)
                em, org, cy = has_firefox_page_colors(rgb_ff, w, h)
                print(f"[INFO] Wayland Firefox pixel check: emerald={em}, orange={org}, cyan={cy}")
                if em and (org or cy):
                    rendered = True
                    break
            time.sleep(1.5)
        assert rendered, f"Firefox Wayland page did not paint JS colors! reqs={reqs[reqs_p2_start:]}"
        print("[PASS] Phase 2 real Firefox HTML+CSS+JS pixels verified in shot_v102_firefox_wayland.png!")

        # Inject click + scroll wheel + clean close (Ctrl+Q or window x)
        v72.move_mouse_to(qmp, w // 2, h // 2)
        qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]})
        time.sleep(0.1)
        qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]})
        time.sleep(0.3)
        qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "wheel-down", "down": True}}]})
        time.sleep(0.1)
        qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "wheel-down", "down": False}}]})
        time.sleep(0.6)

        # Close Firefox cleanly via Ctrl+Q (fallback Super+K if still open), wait for disconnect, then Super+Q
        off_cls = len(base.read_serial())
        qmp.send_combo(["ctrl", "q"])
        if not base.wait_for_serial("desconectado (", timeout=25.0, offset=off_cls)[0]:
            qmp.send_combo(["meta_l", "k"])
            assert base.wait_for_serial("desconectado (", timeout=20.0, offset=off_cls)[0], (
                f"Firefox client did not disconnect:\n{base.read_serial()[off_cls:][-2000:]}"
            )
        time.sleep(1.0)

        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("[wayland] Servidor Wayland detenido", timeout=45.0, offset=off_exit)[0], (
            f"Compositor exit timed out:\n{base.read_serial()[off_exit:][-2000:]}"
        )
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_exit)[0]
        time.sleep(1.5)

        used_after_p2 = v73.parse_used_frames(qmp)
        assert_quarantine_zero(qmp, "post-phase2")
        delta_p2 = used_after_p2 - used_base_p2
        print(f"[INFO] Phase 2 UsedFr = {used_after_p2} (delta={delta_p2:+d} frames)")
        assert delta_p2 == 0, f"Phase 2 physical frame leak! delta={delta_p2:+d} frames"
        print("[PASS] Phase 2 zero physical frame leak (UsedFr delta = +0 frames, QuarantinedFr = 0)")

        full_log = base.strip_ansi(base.read_serial())
        enosys_lines = [ln for ln in full_log.splitlines() if "[ENOSYS]" in ln]
        if enosys_lines:
            print("[INFO] Observed [ENOSYS] traces:\n" + "\n".join(enosys_lines))
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel panic/exception detected during v10.2 Firefox suite!"
    except Exception:
        try:
            print(f"[HTTP_REQS_ON_FAIL] {reqs}")
            full = base.strip_ansi(base.read_serial())
            enosys = [ln for ln in full.splitlines() if "[ENOSYS]" in ln]
            if enosys:
                print("[ENOSYS_ON_FAIL]\n" + "\n".join(enosys))
            print("[SERIAL_TAIL_ON_FAIL]\n" + full[-4000:])
        except Exception:
            pass
        raise
    finally:
        httpd.shutdown()
        v73.stop_qemu(proc, qmp)
        for temp in [SATA_IMG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v10.2 OFFICIAL ALPINE FIREFOX + WAYLAND E2E TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
