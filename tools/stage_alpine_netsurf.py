#!/usr/bin/env python3
"""Stages official Alpine Linux netsurf-framebuffer + deps outside Git and packs build/v96_netsurf_disk.img."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import urllib.request
import uuid
import zlib

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_DIR = os.path.join(REPO_DIR, "build")
CACHE_DIR = os.path.join(BUILD_DIR, "cache", "alpine_netsurf")
ALT_CACHE_DIR = os.path.join(BUILD_DIR, "cache", "alpine_v324")
ROOTFS_DIR = os.path.join(CACHE_DIR, "rootfs")
DEFAULT_DISK = os.path.join(BUILD_DIR, "v96_netsurf_disk.img")
DEFAULT_SDL = os.path.join(BUILD_DIR, "libSDL-1.2.so.0")

ALPINE_BRANCH = "v3.24"
ALPINE_MINIROOTFS_URL = (
    f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/x86_64/"
    "alpine-minirootfs-3.24.4-x86_64.tar.gz"
)
ALPINE_MINIROOTFS_SHA256 = "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
REPOS = ("main", "community")
ROOT_PACKAGES = ["netsurf-framebuffer", "ca-certificates-bundle"]


def fetch_cached(url: str, dest: str, alt_name: str | None = None) -> str:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    if alt_name:
        alt_path = os.path.join(ALT_CACHE_DIR, alt_name)
        if os.path.exists(alt_path) and os.path.getsize(alt_path) > 0:
            shutil.copy2(alt_path, dest)
            return dest
    print(f"[stage_alpine_netsurf] Downloading {os.path.basename(dest)} ...")
    urllib.request.urlretrieve(url, dest)
    return dest


def load_apkindices() -> tuple[dict[str, tuple[str, dict]], dict[str, str]]:
    by_name: dict[str, tuple[str, dict]] = {}
    provides: dict[str, str] = {}
    for repo in REPOS:
        url = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/{repo}/x86_64/APKINDEX.tar.gz"
        idx_path = fetch_cached(url, os.path.join(CACHE_DIR, f"APKINDEX_{repo}.tar.gz"))
        with tarfile.open(idx_path, "r:gz") as tf:
            raw = tf.extractfile("APKINDEX").read().decode("utf-8", errors="replace")
        for stanza in raw.strip().split("\n\n"):
            pkg: dict[str, str] = {}
            for line in stanza.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    pkg[k] = v
            name = pkg.get("P")
            ver = pkg.get("V")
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


def extract_apk_into(apk_path: str, rootfs_dir: str) -> None:
    with open(apk_path, "rb") as f:
        data = f.read()
    pos = 0
    hardlinks: list[tuple[str, str]] = []
    while pos < len(data):
        if data[pos:pos + 2] != b"\x1f\x8b":
            pos += 1
            continue
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            tar_bytes = dec.decompress(data[pos:]) + dec.flush()
        except zlib.error:
            pos += 1
            continue
        consumed = len(data[pos:]) - len(dec.unused_data)
        pos += max(consumed, 1)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            names = tf.getnames()
            if any(n.startswith(".SIGN.") or n == ".PKGINFO" for n in names):
                continue
            for member in tf.getmembers():
                if member.name.startswith("."):
                    continue
                rel = member.name.lstrip("/")
                if not rel:
                    continue
                dst = os.path.join(rootfs_dir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if member.isdir():
                    os.makedirs(dst, exist_ok=True)
                elif member.issym():
                    if os.path.lexists(dst) and not os.path.isdir(dst):
                        os.unlink(dst)
                    if not os.path.lexists(dst):
                        os.symlink(member.linkname, dst)
                elif member.islnk():
                    hardlinks.append((member.linkname.lstrip("/"), dst))
                elif member.isfile():
                    if os.path.lexists(dst):
                        os.unlink(dst)
                    src_f = tf.extractfile(member)
                    assert src_f is not None
                    with src_f, open(dst, "wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
                    os.chmod(dst, member.mode & 0o777)
    for target_rel, dst in hardlinks:
        src = os.path.join(rootfs_dir, target_rel)
        if os.path.lexists(dst):
            os.unlink(dst)
        if os.path.exists(src):
            os.link(src, dst)


def stage_rootfs(sdl_so_path: str | None) -> str:
    mini_gz = fetch_cached(
        ALPINE_MINIROOTFS_URL,
        os.path.join(CACHE_DIR, "alpine-minirootfs-3.24.4-x86_64.tar.gz"),
    )
    with open(mini_gz, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != ALPINE_MINIROOTFS_SHA256:
        raise RuntimeError(f"Alpine minirootfs SHA256 mismatch: {digest}")

    pkgs = resolve_closure(ROOT_PACKAGES)
    apk_paths: list[str] = []
    for repo, name, ver in pkgs:
        fname = f"{name}-{ver}.apk"
        url = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/{repo}/x86_64/{fname}"
        apk_paths.append(fetch_cached(url, os.path.join(CACHE_DIR, fname), alt_name=fname))
    print(f"[stage_alpine_netsurf] Cached {len(apk_paths)} Alpine packages in {CACHE_DIR}")

    if os.path.exists(ROOTFS_DIR):
        shutil.rmtree(ROOTFS_DIR)
    os.makedirs(ROOTFS_DIR, exist_ok=True)
    with tarfile.open(mini_gz, "r:gz") as tf:
        tf.extractall(ROOTFS_DIR, filter="tar")
    for apk in apk_paths:
        extract_apk_into(apk, ROOTFS_DIR)

    nsfb = os.path.join(ROOTFS_DIR, "usr", "bin", "netsurf-fb")
    if not os.path.isfile(nsfb):
        raise RuntimeError(f"Missing binary after extraction: {nsfb}")

    # Materialize standard TLS CA bundle path cleanly so OpenSSL/libcurl work with or without symlinks.
    ssl_certs_dir = os.path.join(ROOTFS_DIR, "etc", "ssl", "certs")
    os.makedirs(ssl_certs_dir, exist_ok=True)
    cert_pem = os.path.join(ROOTFS_DIR, "etc", "ssl", "cert.pem")
    ca_crt = os.path.join(ssl_certs_dir, "ca-certificates.crt")
    if os.path.exists(cert_pem) and not os.path.exists(ca_crt):
        shutil.copy2(cert_pem, ca_crt)
    if not os.path.exists(ca_crt):
        raise RuntimeError(f"Missing CA bundle: {ca_crt}")

    for d in ("dev", "dev/input", "tmp", "root", "root/.netsurf", "opt/fipsos/lib", "etc"):
        os.makedirs(os.path.join(ROOTFS_DIR, d), exist_ok=True)
    os.chmod(os.path.join(ROOTFS_DIR, "tmp"), 0o1777)
    with open(os.path.join(ROOTFS_DIR, "etc", "hosts"), "w") as f:
        f.write("127.0.0.1\tlocalhost\n")
    with open(os.path.join(ROOTFS_DIR, "etc", "resolv.conf"), "w") as f:
        f.write("nameserver 10.0.2.3\n")
    with open(os.path.join(ROOTFS_DIR, "root", ".netsurf", "Choices"), "w") as f:
        f.write("ca_bundle:/etc/ssl/certs/ca-certificates.crt\nhomepage_url:https://www.netsurf-browser.org/\n")

    if sdl_so_path and os.path.isfile(sdl_so_path):
        shutil.copy2(sdl_so_path, os.path.join(ROOTFS_DIR, "opt", "fipsos", "lib", "libSDL-1.2.so.0"))
        print(f"[stage_alpine_netsurf] Staged {sdl_so_path} -> /opt/fipsos/lib/libSDL-1.2.so.0")
    return ROOTFS_DIR


def pack_gpt_ext2_disk(rootfs_dir: str, out_img: str, ext2_mib: int = 64, fat_mib: int = 16) -> None:
    os.makedirs(os.path.dirname(out_img), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "ext2_root")
        containers_dir = os.path.join(stage_dir, "containers")
        os.makedirs(containers_dir, exist_ok=True)
        shutil.copytree(rootfs_dir, os.path.join(containers_dir, "alpine_netsurf-rootfs"), symlinks=True)

        ext2_part = os.path.join(tmpdir, "p2.ext2")
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "16384", "-O", "^has_journal,^ext_attr,^dir_index,^resize_inode,^64bit",
                "-d", stage_dir, ext2_part, f"{ext2_mib}M",
            ],
            check=True,
        )
        subprocess.run(["/usr/sbin/e2fsck", "-fn", ext2_part], check=True)

        fat_sectors = fat_mib * 2048
        p1_start = 2048
        p1_end = p1_start + fat_sectors - 1
        p2_start = p1_end + 1
        p2_sectors = (os.path.getsize(ext2_part) + 511) // 512
        total_sectors = p2_start + p2_sectors + 64

        with open(out_img, "wb") as disk:
            disk.truncate(total_sectors * 512)
            disk.seek(446)
            disk.write(b"\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00" + (total_sectors - 1).to_bytes(4, "little"))
            disk.seek(510)
            disk.write(b"\x55\xAA")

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
            struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
            disk.seek(512)
            disk.write(hdr)
            disk.seek(1024)
            disk.write(entries)
            disk.seek(p2_start * 512)
            with open(ext2_part, "rb") as ef:
                shutil.copyfileobj(ef, disk)
    print(f"[stage_alpine_netsurf] Packed GPT/ext2 NetSurf disk image: {out_img}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download-only", action="store_true", help="Only cache packages and stage rootfs")
    ap.add_argument("--sdl", default=DEFAULT_SDL, help="Path to libSDL-1.2.so.0")
    ap.add_argument("--out", default=DEFAULT_DISK, help="Output GPT+ext2 disk image path")
    args = ap.parse_args()

    sdl = args.sdl if os.path.isfile(args.sdl) else None
    rootfs = stage_rootfs(sdl)
    if not args.download_only:
        if sdl is None:
            raise RuntimeError(f"Missing {args.sdl}; build libSDL-1.2.so.0 first or pass --download-only")
        pack_gpt_ext2_disk(rootfs, args.out)


if __name__ == "__main__":
    main()
