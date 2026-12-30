"""Prepare the optional Alpine Firefox NVMe fixture for the v10.2 E2E suite."""

from __future__ import annotations

import concurrent.futures
import hashlib
import io
import os
import posixpath
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import urllib.request
import uuid
import zlib

REPO_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD_DIR = os.path.join(REPO_DIR, "build")
CACHE_DIR = os.path.join(BUILD_DIR, "cache", "alpine_firefox")
ALT_CACHES = [
    os.path.join(BUILD_DIR, "cache", "alpine_v324"),
    os.path.join(BUILD_DIR, "cache", "alpine_netsurf"),
]
NVME_IMG = os.path.join(BUILD_DIR, "v102_firefox_disk.img")
NVME_STAMP = NVME_IMG + ".stamp"

ALPINE_BRANCH = "v3.24"
ALPINE_MINIROOTFS_URL = (
    f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/x86_64/"
    "alpine-minirootfs-3.24.4-x86_64.tar.gz"
)
ALPINE_MINIROOTFS_SHA256 = "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
REPOS = ("main", "community")
ROOT_PACKAGES = [
    "firefox",
    "font-dejavu",
    "ffmpeg-libavcodec",
    "ffmpeg-libavutil",
    "ffmpeg-libswresample",
    "x264-libs",
    "opus",
    "lame-libs",
    "ca-certificates",
    "ca-certificates-bundle",
]
STAGE_VERSION = "v1010-alpine-3.24-firefox-r2"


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

        # Verify FFmpeg H.264/AAC/MP3/Opus shared libraries resolve cleanly via musl ld.so
        ld_musl = os.path.join(rootfs, "lib", "ld-musl-x86_64.so.1")
        ff_lib_path = f"{os.path.join(rootfs, 'usr', 'lib')}:{os.path.join(rootfs, 'lib')}:{os.path.join(rootfs, 'usr', 'lib', 'firefox')}"
        for rel_lib in (
            "usr/lib/libavcodec.so.62",
            "usr/lib/libavutil.so.60",
            "usr/lib/libswresample.so.6",
            "usr/lib/libx264.so.164",
            "usr/lib/firefox/libxul.so",
        ):
            lib_abs = os.path.join(rootfs, rel_lib)
            assert os.path.exists(lib_abs), f"Missing {rel_lib} in {rootfs}"
            rc_ld = subprocess.run(
                [ld_musl, "--list", "--library-path", ff_lib_path, lib_abs],
                capture_output=True,
                text=True,
            )
            bad = [
                ln for ln in (rc_ld.stdout + "\n" + rc_ld.stderr).splitlines()
                if "Error" in ln or "not found" in ln or "relocating" in ln
            ]
            assert rc_ld.returncode == 0 and not bad, f"ld-musl check failed for {rel_lib}: {bad}"
        print("[PASS] Verified musl dynamic linkage for libavcodec.so.62, libavutil.so.60, libswresample.so.6, libx264.so.164")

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
