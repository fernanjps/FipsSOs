#!/usr/bin/env python3
"""Build Limine 8.7.0 without BIOS/UEFI disk write probes, including EFI CD."""
from hashlib import sha256
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

ARCHIVE = "limine-8.7.0.tar.xz"
URL = "https://github.com/limine-bootloader/limine/releases/download/v8.7.0/" + ARCHIVE
DIGEST = "e30c14c35063cbd79b69ed9e05a2843a4ee1d6543424aae8515ad90b7c6e0e70"


def read_only(source):
    def cut(text, start, stop, replacement=""):
        i = text.index(start)
        return text[:i] + replacement + text[text.index(stop, i):]

    # BIOS used INT 13h AH=43h to test writability even for 512-byte disks.
    source = cut(source, "static int disk_write_sectors(", "static bool detect_sector_size(")
    source = cut(source, "block->is_optical = (disk_write_sectors(", "block->sector_size == 2048;",
                 "block->is_optical = ")
    # UEFI already matches a volume by its first 64 KiB. An ambiguous
    # handle must fail closed instead of stamping a temporary disk signature.
    source = cut(source, "    // Fallback to read-back method", "static void find_unique_sectors(",
                 "fallback:\n    return NULL;\n}\n\n")
    source = cut(source, "        status = drive->WriteBlocks(", "        struct volume *block")
    source = source.replace("(status || drive->Media->ReadOnly) && ", "")
    source = source.replace("    block_io->Media->WriteCaching = false;\n", "")
    source = source.replace("        drive->Media->WriteCaching = false;\n", "")
    if any(token in source for token in ("disk_write_sectors", "WriteBlocks", "FlushBlocks", "0x4301")):
        raise ValueError("Limine disk writer still present")
    return source


def build(dest):
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest.parent / ARCHIVE
    with tempfile.TemporaryDirectory() as work:
        if not archive.exists():
            download = Path(work) / ARCHIVE
            subprocess.run(["curl", "-fsSL", "--retry", "2", URL, "-o", download], check=True)
            if sha256(download.read_bytes()).hexdigest() != DIGEST:
                raise ValueError("Unexpected Limine download")
            shutil.copyfile(download, archive)
        if sha256(archive.read_bytes()).hexdigest() != DIGEST:
            raise ValueError(f"Unexpected Limine archive {archive}")
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
        src = Path(work) / "limine-8.7.0"
        disk = src / "common/drivers/disk.s2.c"
        disk.write_text(read_only(disk.read_text()))
        # Never inherit FipSOs userland compiler flags or GNU make jobserver FDs.
        env = os.environ.copy()
        for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "CFLAGS", "LDFLAGS"):
            env.pop(name, None)
        subprocess.run(["./configure", "--enable-bios", "--enable-bios-cd", "--enable-uefi-x86-64",
                        "--enable-uefi-cd", "TOOLCHAIN_FOR_TARGET=gnu"], cwd=src, env=env, check=True)
        subprocess.run(["make", "-j4"], cwd=src, env=env, check=True)
        for file in ("limine", "limine-bios.sys", "limine-bios-hdd.h", "limine-bios-cd.bin",
                     "BOOTX64.EFI", "limine-uefi-cd.bin"):
            shutil.copy(src / "bin" / file, dest / file)
        shutil.copy(src / "COPYING", dest / "COPYING")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
