#!/usr/bin/env python3
"""Static architecture audit for FipSOs:
  1. Source files outside ostd/ (.rs/.c/.h/.cpp/.hpp/.s/.S, Makefile, tools/*.{py,sh}) < 600 lines (hard cap).
  2. Source files inside ostd/ (Layer 0): soft informational warning >= 600 lines, hard cap < 950 lines.
  3. Every .rs file outside ostd/ starts with `#![forbid(unsafe_code)]` on line 1.
"""

from __future__ import annotations

import os
import pathlib
import sys

MAX_LINES_DEFAULT = 600
SOFT_LINES_OSTD = 600
MAX_LINES_OSTD = 950
SKIP_DIRS = {".git", "target", "build", "__pycache__", "node_modules"}
SOURCE_EXTS = {".rs", ".c", ".h", ".cpp", ".hpp", ".s", ".S"}
FORBID_DIRECTIVE = "#![forbid(unsafe_code)]"


def should_check_length(rel: pathlib.PurePosixPath) -> bool:
    if rel.suffix in SOURCE_EXTS:
        return True
    if rel.as_posix() == "Makefile":
        return True
    if rel.parts and rel.parts[0] == "tools" and rel.suffix in {".py", ".sh", ".mk"}:
        return True
    return False


def is_ostd_path(rel: pathlib.PurePosixPath) -> bool:
    return bool(rel.parts and rel.parts[0] == "ostd")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    checked_len = 0
    checked_forbid = 0
    length_violations: list[tuple[int, int, str]] = []
    ostd_soft_warnings: list[tuple[int, str]] = []
    forbid_violations: list[tuple[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = pathlib.Path(dirpath) / fname
            rel = pathlib.PurePosixPath(fpath.relative_to(root).as_posix())
            is_len = should_check_length(rel)
            in_ostd = is_ostd_path(rel)
            is_non_ostd_rs = rel.suffix == ".rs" and not in_ostd
            if not is_len and not is_non_ostd_rs:
                continue

            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            if is_len:
                checked_len += 1
                line_count = len(lines)
                if in_ostd:
                    if line_count >= MAX_LINES_OSTD:
                        length_violations.append((line_count, MAX_LINES_OSTD, rel.as_posix()))
                    elif line_count >= SOFT_LINES_OSTD:
                        ostd_soft_warnings.append((line_count, rel.as_posix()))
                else:
                    if line_count >= MAX_LINES_DEFAULT:
                        length_violations.append((line_count, MAX_LINES_DEFAULT, rel.as_posix()))

            if is_non_ostd_rs:
                checked_forbid += 1
                first = lines[0].lstrip("\ufeff").strip() if lines else ""
                if first != FORBID_DIRECTIVE:
                    forbid_violations.append((rel.as_posix(), first))

    if ostd_soft_warnings:
        print(
            f"[INFO] Layer 0 (ostd/) files >= {SOFT_LINES_OSTD} lines (hard cap < {MAX_LINES_OSTD}):"
        )
        for count, path in sorted(ostd_soft_warnings, reverse=True):
            print(f"  {count:5d}  {path}")

    if length_violations:
        print(
            f"[FAIL] Source files exceeding line caps "
            f"(non-ostd < {MAX_LINES_DEFAULT}, ostd < {MAX_LINES_OSTD}):",
            file=sys.stderr,
        )
        for count, cap, path in sorted(length_violations, reverse=True):
            print(f"  {count:5d} / {cap:3d}  {path}", file=sys.stderr)

    if forbid_violations:
        print(f"[FAIL] Non-ostd .rs files missing line-1 `{FORBID_DIRECTIVE}`:", file=sys.stderr)
        for path, first in forbid_violations:
            print(f"  {path}: line 1 = {first!r}", file=sys.stderr)

    if length_violations or forbid_violations:
        return 1

    print(
        f"[PASS] static_audit: {checked_len} source files checked "
        f"(non-ostd < {MAX_LINES_DEFAULT}, ostd < {MAX_LINES_OSTD}, "
        f"{len(ostd_soft_warnings)} ostd soft warnings) | "
        f"{checked_forbid} non-ostd .rs files enforce line-1 `{FORBID_DIRECTIVE}`"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
