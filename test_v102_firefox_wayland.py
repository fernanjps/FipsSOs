#!/usr/bin/env python3
"""
FipSOs v10.2 End-to-End Official Alpine Firefox Verification Suite (4 GiB RAM + Wayland):
  1. Stages an out-of-Git 2 GiB GPT/ext2 NVMe volume (`build/v102_firefox_disk.img`) with
     official Alpine Linux v3.24 `firefox` (`libxul.so` ~180 MiB) + `font-dejavu` +
     `ca-certificates-bundle` + precompiled GLib GSettings schemas & GDK-Pixbuf loaders.
  2. Launches a local HTTP test server serving an HTML5 + CSS + JavaScript page whose
     inline JS dynamically paints vivid emerald/orange/cyan regions and fires `/js-ok`.
  3. Boots QEMU SMP (`PROFILE=release`, `-m 4096M`, `-smp 4`), verifies `uname -r >= (10, 2, 3)`,
     checks ~4 GiB RAM in `/proc/meminfo`, and verifies `/bin/fips_firefox` reports a clean
     error when pointed at a missing rootfs.
  4. Phase 1 (Headless): runs `/bin/fips_firefox --headless --window-size 800,600
     --screenshot /tmp/ff_<nonce>.png http://10.0.2.2:<port>/`, verifies real Firefox User-Agent
     loaded `/` and executed JS (`/js-ok`), verifies valid non-empty PNG rendered with the
     JS-mutated colors, and asserts `UsedFr delta == +0` and `QuarantinedFr == 0`.
  5. Phase 2 (Graphical Wayland Window): starts `desktop_ui.elf`, launches real Firefox
     via `/bin/fips_firefox` (`docker run --wayland`), captures `shot_v102_firefox_wayland.png`,
     verifies vivid rendered browser pixels on the FipSOs desktop, injects pointer click,
     scroll wheel (`wheel-down`) and clean close (`Ctrl+Q`), exits `gui`, and
     asserts `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import os
from pathlib import Path
import re
import socket
import secrets
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import zlib

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73

from v102_firefox_disk import BUILD_DIR, NVME_IMG, build_firefox_nvme_disk

SATA_IMG = os.path.join(BUILD_DIR, "test_v102_sata.img")
LOG_PREFIX = os.environ.get("FIPSOS_V102_LOG_PREFIX", "v102")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4632
MIN_VERSION = (10, 2, 3)


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert m is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in m.groups())


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_test_http_server() -> tuple[http.server.ThreadingHTTPServer, int, list[tuple[str, str]]]:
    requests_log: list[tuple[str, str]] = []
    # Gate Wayland input on real decoding of a deterministic image >128 KiB.
    pixels = bytes(range(256)) * (192 * 3)
    bmp = (struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
           + struct.pack("<IiiHHIIiiII", 40, 256, 192, 1, 24, 0, len(pixels), 0, 0, 0, 0)
           + pixels)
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
        "<img id='large' src='/large.bmp' style='position:absolute;top:1600px'>"
        "<script>"
        "document.body.style.backgroundColor='#00cc66';"
        "document.getElementById('box').textContent='FIREFOX_JS_OK';"
        "window.addEventListener('load',()=>requestAnimationFrame(()=>{"
        "const large=document.getElementById('large');"
        "large.decode().then(()=>{if(large.naturalWidth===256&&large.naturalHeight===192)"
        "new Image().src='/js-ok/ready';});}),{once:true});"
        "function ready(e){if(!document.hasFocus()||document.readyState!=='complete')return;"
        "window.removeEventListener('mousemove',ready);const im=new Image();im.src='/js-ok/focus';}"
        "window.addEventListener('mousemove',ready);"
        "for (const ev of ['mousedown','click','wheel']) window.addEventListener(ev,()=>{"
        "const im=new Image();im.src='/js-ok/'+ev;},{once:true});"
        "window.addEventListener('wheel',function(){document.getElementById('banner').style.backgroundColor='#aa00ff';});"
        "var img=new Image();img.src='/js-ok?t='+Date.now();"
        "</script></body></html>"
    ).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ua = self.headers.get("User-Agent", "")
            requests_log.append((self.path, ua))
            if self.path == "/large.bmp":
                self.send_response(200)
                self.send_header("Content-Type", "image/bmp")
                self.send_header("Content-Length", str(len(bmp)))
                self.end_headers()
                self.wfile.write(bmp)
            elif self.path.startswith("/js-ok"):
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


def launch_qemu(nvme_path: str, ram_mib: int, smp: int, *, daily_copy: bool = False,
                audio_path: str | None = None) -> subprocess.Popen:
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)
    base.DISK_PATH = SATA_IMG
    base.SERIAL_LOG = SERIAL_LOG
    base.QMP_PORT = QMP_PORT
    if daily_copy and os.path.samefile(nvme_path, NVME_IMG):
        raise ValueError("Refusing to modify the cached rootfs")
    snapshot = "off" if daily_copy else "on"
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", str(smp),
        "-m", f"{ram_mib}M",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={nvme_path},format=raw,if=none,snapshot={snapshot}",
        "-device", "nvme,serial=FIPS102NVME,drive=nvmedisk",
        "-device", "qemu-xhci,id=xhci0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
    ]
    if daily_copy:
        backend = f"wav,id=audio0,out.frequency=48000,path={audio_path}" if audio_path else "none,id=audio0"
        cmd.extend(["-audiodev", backend, "-device", "intel-hda",
                    "-device", "hda-duplex,audiodev=audio0"])
    return subprocess.Popen(cmd)


def assert_quarantine_zero(qmp: base.QmpClient, tag: str) -> str:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=20.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None and int(m.group(1)) == 0, f"{tag}: QuarantinedFr != 0:\n{out}"
    t = re.search(r"TlbTimeouts:\s+(\d+)", out)
    assert t and int(t[1]) == 0, f"{tag}: TLB timeout:\n{out}"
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


def verify_headless_png(qmp: base.QmpClient, name: str) -> None:
    cmd = "/bin/docker run --name ff_png /mnt/ext2/containers/alpine_firefox-rootfs"
    output = v73.run_cli_cmd(qmp, f"{cmd} /bin/busybox base64 /tmp/{name}", "iVBOR", timeout=45)
    v73.run_cli_cmd(qmp, "docker rm ff_png", "eliminado")
    encoded = "".join(line for line in output.splitlines() if re.fullmatch(r"[A-Za-z0-9+/]+=*", line))
    png = base64.b64decode(encoded, validate=True)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    pos = 8
    data = bytearray()
    while pos < len(png):
        size, tag = struct.unpack_from(">I4s", png, pos)
        end = pos + 8 + size
        payload = png[pos + 8:end]
        assert zlib.crc32(tag + payload) == struct.unpack_from(">I", png, end)[0], tag
        pos = end + 4
        if tag == b"IHDR":
            w, h, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", payload)
            assert (w, h, depth, comp, filt, interlace) == (800, 600, 8, 0, 0, 0)
            channels = {2: 3, 6: 4}[color]
        elif tag == b"IDAT":
            data.extend(payload)
        elif tag == b"IEND":
            assert size == 0 and pos == len(png)
            break
    assert tag == b"IEND"
    raw = zlib.decompress(data)
    stride = w * channels
    assert len(raw) == (stride + 1) * h
    # Decode the PNG row filters before checking the JS-painted background.
    prior = bytearray(stride)
    pixels = bytearray()
    for offset in range(0, len(raw), stride + 1):
        kind = raw[offset]
        assert kind <= 4
        row = bytearray(raw[offset + 1:offset + 1 + stride])
        for i in range(stride):
            left = row[i - channels] if i >= channels else 0
            above = prior[i]
            if kind == 4:
                corner = prior[i - channels] if i >= channels else 0
                a, b = abs(above - corner), abs(left - corner)
                c = abs(left + above - 2 * corner)
                pred = left if a <= b and a <= c else above if b <= c else corner
            else:
                pred = (0, left, above, (left + above) // 2)[kind]
            row[i] = (row[i] + pred) & 255
        prior = row.copy()
        if channels == 4:
            del row[3::4]
        pixels.extend(row)
    assert all(has_firefox_page_colors(pixels, w, h)), "Headless PNG missing JS/CSS colors"
    Path(BUILD_DIR, "shot_v102_firefox_headless.png").write_bytes(png)
    print(f"[PASS] Firefox PNG {w}x{h}, {len(png)} bytes, CRC, scanlines and JS colors verified")


def run_headless(qmp: base.QmpClient, url: str, reqs: list[tuple[str, str]]) -> None:
    used_base_p1 = v73.parse_used_frames(qmp)
    print(f"[INFO] Phase 1 baseline UsedFr = {used_base_p1}")

    # --- PHASE 1: HEADLESS FIREFOX --screenshot ---
    print("[INFO] Launching Phase 1: Firefox --headless --screenshot ...")
    reqs_start = len(reqs)
    shot = f"ff_{secrets.token_hex(5)}.png"
    p1_cmd = (
        f"/bin/fips_firefox --headless --window-size 800,600 "
        f"--screenshot /tmp/{shot} {url}"
    )
    p1_out = v73.run_cli_cmd(qmp, p1_cmd, "fipsos:/#", timeout=300.0)
    print("[INFO] Phase 1 output tail:\n" + p1_out[-1600:])
    assert "[USER FAULT" not in p1_out and "[ENOSYS]" not in p1_out
    assert "[fips_firefox] Firefox exit=0" in p1_out
    check_firefox_sharing(p1_out)
    assert re.findall(r"\(exit=(\d+)\)", p1_out)[-1:] == ["0"], f"Phase 1 Firefox headless failed:\n{p1_out[-3000:]}"

    p1_reqs = reqs[reqs_start:]
    assert any(p == "/" and "Firefox" in ua for p, ua in p1_reqs), f"No Firefox / hit: {p1_reqs}"
    assert any(p.startswith("/js-ok") and "Firefox" in ua for p, ua in p1_reqs), (
        f"No Firefox /js-ok JS execution hit: {p1_reqs}"
    )
    print(f"[PASS] Phase 1 HTTP + SpiderMonkey JS execution verified ({len(p1_reqs)} requests)")

    verify_headless_png(qmp, shot)
    time.sleep(0.5)
    used_after_p1 = v73.parse_used_frames(qmp)
    assert_quarantine_zero(qmp, "post-phase1")
    delta_p1 = used_after_p1 - used_base_p1
    print(f"[INFO] Phase 1 UsedFr = {used_after_p1} (delta={delta_p1:+d} frames)")
    assert delta_p1 == 0, f"Phase 1 frame leak: delta={delta_p1:+d}"
    print("[PASS] Phase 1 zero physical frame leak (UsedFr delta = +0, QuarantinedFr = 0)")


def check_private(qmp: base.QmpClient, force: bool) -> None:
    before = v73.parse_used_frames(qmp)
    cmd = "/bin/v102_private_probe.elf" + (" kill" if force else "")
    out = v73.run_cli_cmd(qmp, cmd, "fipsos:/#", timeout=90.0)
    how = "SIGKILL" if force else "exit"
    marker = "IPC PASS stream=262181 rights=64 packet=262144"
    assert marker in out, out[-2000:]
    print(f"[PASS] {marker}")
    assert f"private PASS {how}" in out, out[-2000:]
    assert re.search(r"pages=2048 resident=2048 exec=true zero=0 file=.*libxul\.so", out), out[-2000:]
    overhead = re.search(r"private aliases overhead=(-?\d+) KiB CoW=1", out)
    assert overhead, out[-2000:]
    assert "pages=2048 resident=1 exec=false zero=2047" in out, out[-2000:]
    delta = v73.parse_used_frames(qmp) - before
    assert_quarantine_zero(qmp, how)
    assert delta == 0, f"private {how}: delta={delta:+d}"
    print(f"[PASS] private {how}, 2048 RX frames shared, two aliases cost "
          f"{overhead[1]} KiB, one CoW, UsedFr delta = +0 frames, QuarantinedFr = 0")


def check_firefox_sharing(log: str) -> None:
    maps = re.findall(r"\[mmap.private\] slot=(\d+) pages=(\d+) resident=(\d+) "
                      r"exec=(?:true|false) zero=\d+ file=[^\r\n]*libxul\.so", log)
    # Count only the first large mapping per address-space owner. The loader
    # may later overlay the same pages at MAP_FIXED with different permissions.
    first = {}
    for slot, pages, resident in maps:
        first.setdefault(slot, (int(pages), int(resident)))
    assert "Out of memory" not in log and "Tab crash reporter" not in log
    assert len(first) >= 2, f"Expected multiprocess libxul mappings: {maps}"
    saved = max(n for _, n in list(first.values())[1:])
    assert saved >= 2048, f"No large shared libxul segment: {maps}"
    print(f"[PASS] Firefox libxul: {len(first)} slots, one child reused {saved} "
          f"resident frames ({saved / 256:.2f} MiB) at mmap")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage-only", action="store_true")
    ap.add_argument("--smp", type=int, default=4, choices=(2, 4))
    ap.add_argument("--ram-mib", type=int, default=4096, choices=(3264, 4096))
    disk = ap.add_mutually_exclusive_group()
    disk.add_argument("--rebuild-disk", action="store_true")
    disk.add_argument("--cached-only", action="store_true",
                      help="Require the existing Firefox image and never stage a disk")
    ap.add_argument("--kill-window", action="store_true",
                    help="Exercise SIGKILL after DOM verification instead of normal Ctrl+Q shutdown")
    phase = ap.add_mutually_exclusive_group()
    phase.add_argument("--phase1-only", action="store_true")
    phase.add_argument("--phase2-only", action="store_true")
    args = ap.parse_args()

    print(f"=== FipSOs v10.5.1 Real Alpine Firefox + Wayland ({args.ram_mib} MiB RAM) E2E Suite ===")
    if args.cached_only:
        if not os.path.isfile(NVME_IMG) or os.path.getsize(NVME_IMG) <= 512 * 1024 * 1024:
            raise FileNotFoundError(NVME_IMG)
    else:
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
    # With WSL, small NVMe reads across the Windows mount dominate TCG runtime.
    # Copy the cached bytes to Linux storage once and discard all guest writes.
    local_disk = None
    if NVME_IMG.startswith("/mnt/") and "microsoft" in os.uname().release.lower():
        local_disk = tempfile.NamedTemporaryFile(suffix=".img", dir="/tmp")
        shutil.copyfile(NVME_IMG, local_disk.name)
    proc = launch_qemu(local_disk.name if local_disk else NVME_IMG, args.ram_mib, args.smp)
    qmp = None
    try:
        # The QMP greeting can stall while TCG is mapping the 4 GiB VM.
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        qmp = base.QmpClient(QMP_PORT)
        cpus = v73.run_cli_cmd(qmp, "cat /proc/cpuinfo", "fipsos:/#", timeout=20.0)
        assert re.findall(r"processor\s*:\s*(\d+)", cpus) == list(map(str, range(args.smp))), cpus
        print(f"[PASS] QEMU -smp {args.smp}, all CPUs online")
        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}:\n{uname_out}"
        print(f"[PASS] uname release verified: {ver}")

        mem_out = assert_quarantine_zero(qmp, "boot")
        m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", mem_out)
        assert m_tot and args.ram_mib - 256 < int(m_tot[1]) // 1024 <= args.ram_mib, mem_out
        print(f"[PASS] MemTotal={int(m_tot[1]) // 1024} MiB")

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
        check_private(qmp, args.kill_window)
        if not args.phase2_only:
            run_headless(qmp, url, reqs)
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
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=20.0, offset=off_gui)[0]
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
        window = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
        assert window, "Missing Wayland client PID"
        print("[PASS] Real Alpine Firefox mapped native Wayland window in desktop_ui.elf!")

        # Wait for HTTP + JS execution + rendered frame
        deadline = time.monotonic() + 240.0
        rendered = False
        while time.monotonic() < deadline:
            p2_reqs = reqs[reqs_p2_start:]
            js_hit = any(p.startswith("/js-ok?") and "Firefox" in ua for p, ua in p2_reqs)
            if js_hit:
                time.sleep(2.5)
                _, _, rgb_ff = dump_rgb(qmp, "shot_v102_firefox_wayland", ppm_files, save_png=True)
                em, org, cy = has_firefox_page_colors(rgb_ff, w, h)
                print(f"[INFO] Wayland Firefox pixel check: emerald={em}, orange={org}, cyan={cy}")
                if em and org and cy:
                    rendered = True
                    break
            time.sleep(1.5)
        assert rendered, f"Firefox Wayland page did not paint JS colors! reqs={reqs[reqs_p2_start:]}"
        print("[PASS] Phase 2 real Firefox HTML+CSS+JS pixels verified in shot_v102_firefox_wayland.png!")

        # The compositor polls the current button state. Under TCG, a complete
        # short click can occur between polls. Synchronize each step with Gecko.
        def button(name: str, down: bool) -> None:
            response = qmp.cmd("input-send-event", {"events": [
                {"type": "btn", "data": {"button": name, "down": down}}
            ]})
            assert "error" not in response, response

        def wait_for_dom(event: str) -> None:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if any(p == f"/js-ok/{event}" and "Firefox" in ua
                       for p, ua in reqs[reqs_p2_start:]):
                    return
                time.sleep(0.2)
            raise AssertionError(f"Missing Firefox {event} callback: {reqs[reqs_p2_start:]}")

        wait_for_dom("ready")
        print("[PASS] Firefox decoded 256x192 BMP (147510 bytes)")
        # Require a real focused DOM motion after load, before a single press.
        v72.move_mouse_to(qmp, w // 2 - 24, h // 2)
        v72.move_mouse_to(qmp, w // 2, h // 2)
        wait_for_dom("focus")
        button("left", True)
        try:
            wait_for_dom("mousedown")
        finally:
            button("left", False)
        wait_for_dom("click")
        button("wheel-down", True)
        button("wheel-down", False)
        wait_for_dom("wheel")
        print("[PASS] Firefox DOM click and wheel verified")

        # A forced disconnect would conceal a failed shutdown.
        off_cls = len(base.read_serial())
        pid = window.group(1)
        if args.kill_window:
            qmp.send_combo(["meta_l", "k"])
            assert base.wait_for_serial(f"SIGKILL enviado a cliente Wayland pid={pid}",
                                        timeout=20, offset=off_cls)[0]
            disconnected = f"Cliente pid={pid} desconectado ("
        else:
            qmp.send_combo(["ctrl", "q"])
            disconnected = f"Cliente pid={pid} desconectado (EOF)"
        # Under TCG, reaping the content processes can take minutes before
        # the browser itself drops its Wayland connection.
        if not base.wait_for_serial(disconnected, timeout=60, offset=off_cls)[0]:
            v73._print_timeout_qmp_forensics(qmp)
        assert base.wait_for_serial(disconnected, timeout=240, offset=off_cls)[0], (
            f"Firefox client did not disconnect:\n{base.read_serial()[off_cls:][-2000:]}"
        )
        status = 137 if args.kill_window else 0
        assert base.wait_for_serial(f"[fips_firefox] Firefox exit={status}", timeout=120, offset=off_cls)[0], (
            f"Firefox failed to exit cleanly:\n{base.read_serial()[off_cls:][-2000:]}"
        )
        print(f"[PASS] Firefox exit={status} verified")

        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("[wayland] Servidor Wayland detenido", timeout=45.0, offset=off_exit)[0], (
            f"Compositor exit timed out:\n{base.read_serial()[off_exit:][-2000:]}"
        )
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_exit)[0]
        time.sleep(1.5)

        used_after_p2 = v73.parse_used_frames(qmp)
        post = assert_quarantine_zero(qmp, "post-phase2")
        def shootdowns(snapshot: str) -> int:
            return int(re.search(r"TlbShootdowns:\s+(\d+)", snapshot)[1])
        ipis = shootdowns(post) - shootdowns(mem_out)
        assert ipis > 0, "No TLB shootdowns observed during Firefox workload"
        print(f"[PASS] TlbShootdowns delta={ipis}, TlbTimeouts=0")
        delta_p2 = used_after_p2 - used_base_p2
        print(f"[INFO] Phase 2 UsedFr = {used_after_p2} (delta={delta_p2:+d} frames)")
        assert delta_p2 == 0, f"Phase 2 physical frame leak! delta={delta_p2:+d} frames"
        print("[PASS] Phase 2 zero physical frame leak (UsedFr delta = +0 frames, QuarantinedFr = 0)")

        check_firefox_sharing(base.strip_ansi(base.read_serial()[off_ff:]))
        full_log = base.strip_ansi(base.read_serial())
        assert "failed with error 10" not in full_log, "Firefox process watcher ECHILD"
        enosys_lines = [ln for ln in full_log.splitlines() if "[ENOSYS]" in ln]
        if enosys_lines:
            print("[INFO] Observed [ENOSYS] traces:\n" + "\n".join(enosys_lines))
        assert (
            "[USER FAULT" not in full_log and not enosys_lines and "[ERROR neqo_glue]" not in full_log
            and "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "pipe error: Message too large" not in full_log
            and "Triple" not in full_log
        ), "Kernel panic/exception detected during v10.2 Firefox suite!"
    except Exception:
        try:
            print(f"[HTTP_REQS_ON_FAIL] {reqs}")
            if qmp:
                print(qmp.cmd("human-monitor-command", {"command-line": "info registers -a"}).get("return", ""))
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
        if local_disk:
            local_disk.close()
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
