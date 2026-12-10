#!/usr/bin/env python3
"""Extracts raw binary payload from Limine's limine-bios-hdd.h C header array."""

import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <input_header.h> <output.bin>", file=sys.stderr)
        return 1

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    text = src.read_text(encoding="ascii")
    match = re.search(r"binary_limine_hdd_bin_data\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if not match:
        print(f"error: binary_limine_hdd_bin_data not found in {src}", file=sys.stderr)
        return 1

    payload = bytes(int(tok, 16) for tok in re.findall(r"0x[0-9a-fA-F]{2}", match.group(1)))
    if len(payload) <= 512 or len(payload) > 65536:
        print(f"error: unexpected payload size {len(payload)}", file=sys.stderr)
        return 1
    if payload[510] != 0x55 or payload[511] != 0xAA:
        print("error: missing 0x55AA MBR signature in limine-bios-hdd.h", file=sys.stderr)
        return 1

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(payload)
    print(f"[extract_limine_hdd] Wrote {len(payload)} bytes -> {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
