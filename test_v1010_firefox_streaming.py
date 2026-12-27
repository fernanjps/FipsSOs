#!/usr/bin/env python3
"""
FipSOs v10.10.0 End-to-End Firefox 160 Streaming (H.264/AAC MP4 + MSE + WebAssembly + JS JIT) Suite:
  1. Generates a real H.264 + AAC MP4 video on the host using ffmpeg (native or cached Alpine musl ffmpeg).
  2. Serves an HTML5 page over local HTTP (10.0.2.2) exercising:
     - Real WebAssembly module (`add_mul`, `fib(20)=6765`, linear memory `mem_sum(100)=5050`,
       and out-of-bounds guard-page `SIGSEGV` -> `WebAssembly.RuntimeError` recovery).
     - Hot JavaScript loop + RegExp exercising SpiderMonkey `blinterp`/`baselinejit`/`native_regexp`
       under strict W^X (`content_process_write_protect_code = true`) and Sandbox Level 4.
     - `MediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E, mp4a.40.2"')`.
     - Real `<video>` H.264 + AAC MP4 playback (`videoWidth == 320`, `videoHeight == 240`,
       `currentTime > 0`, `decodedVideoFrames > 0`) with real Intel HDA audio output verified.
  3. Runs BOTH:
     - Phase A (Persistent RW disposable disk copy): Wayland Firefox 160 + Sandbox Level 4 + HDA WAV capture + `e2fsck -fn`.
     - Phase B (Live RO `BOOT_MODE=LIVE` with NVMe mounted `ro`): Wayland Firefox 160 in Live RAM profile +
       Sandbox Level 4 + H.264/AAC + WASM + HDA + **0 bytes written** to internal NVMe/SATA + unchanged NVMe SHA-256.
  4. Enforces `UsedFr delta == +0`, `QuarantinedFr == 0`, `TlbTimeouts == 0`, zero `[ENOSYS]`, zero `[USER FAULT]`.
"""

from __future__ import annotations

import concurrent.futures
import http.server
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
import wave

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73
from test_v104_firefox_sandbox import has_yellow_sandbox_banner
from test_v106_baremetal_readiness import digest, no_internal_writes
import v102_firefox_disk as disk_mod

FFMPEG_HOST_DIR = os.path.join(ff.BUILD_DIR, "cache", "alpine_ffmpeg_tool")


def _leb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _leb128(len(payload)) + payload


def build_test_wasm() -> bytes:
    """Builds a valid WebAssembly 1.0 module exporting memory, add_mul, fib, mem_sum, and oob_load."""
    types = bytes([
        0x02,
        0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,  # type 0: (i32, i32) -> i32
        0x60, 0x01, 0x7F, 0x01, 0x7F,        # type 1: (i32) -> i32
    ])
    funcs = bytes([0x04, 0x00, 0x01, 0x01, 0x01])
    mems = bytes([0x01, 0x01, 0x01, 0x02])  # min=1 page (64 KiB), max=2 pages (128 KiB)

    def exp(name: str, kind: int, idx: int) -> bytes:
        b = name.encode("ascii")
        return _leb128(len(b)) + b + bytes([kind, idx])

    exports = bytes([0x05]) + (
        exp("memory", 0x02, 0)
        + exp("add_mul", 0x00, 0)
        + exp("fib", 0x00, 1)
        + exp("mem_sum", 0x00, 2)
        + exp("oob_load", 0x00, 3)
    )

    body_add_mul = bytes([0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x41, 0x07, 0x6C, 0x0B])
    body_fib = bytes([
        0x01, 0x03, 0x7F,
        0x41, 0x00, 0x21, 0x01,
        0x41, 0x01, 0x21, 0x02,
        0x02, 0x40,
        0x03, 0x40,
        0x20, 0x00, 0x45, 0x0D, 0x01,
        0x20, 0x01, 0x20, 0x02, 0x6A, 0x21, 0x03,
        0x20, 0x02, 0x21, 0x01,
        0x20, 0x03, 0x21, 0x02,
        0x20, 0x00, 0x41, 0x01, 0x6B, 0x21, 0x00,
        0x0C, 0x00,
        0x0B, 0x0B,
        0x20, 0x01, 0x0B,
    ])
    body_mem_sum = bytes([
        0x01, 0x02, 0x7F,
        0x02, 0x40,
        0x03, 0x40,
        0x20, 0x01, 0x20, 0x00, 0x4E, 0x0D, 0x01,
        0x20, 0x01, 0x41, 0x02, 0x74,
        0x20, 0x01, 0x41, 0x01, 0x6A,
        0x36, 0x02, 0x00,
        0x20, 0x02,
        0x20, 0x01, 0x41, 0x02, 0x74,
        0x28, 0x02, 0x00,
        0x6A, 0x21, 0x02,
        0x20, 0x01, 0x41, 0x01, 0x6A, 0x21, 0x01,
        0x0C, 0x00,
        0x0B, 0x0B,
        0x20, 0x02, 0x0B,
    ])
    body_oob_load = bytes([0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0B])

    bodies = [body_add_mul, body_fib, body_mem_sum, body_oob_load]
    code_payload = bytes([len(bodies)]) + b"".join(_leb128(len(b)) + b for b in bodies)
    return (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, types)
        + _wasm_section(3, funcs)
        + _wasm_section(5, mems)
        + _wasm_section(7, exports)
        + _wasm_section(10, code_payload)
    )


def ensure_host_ffmpeg() -> list[str]:
    native = shutil.which("ffmpeg")
    if native:
        return [native]
    ld_musl = os.path.join(FFMPEG_HOST_DIR, "lib", "ld-musl-x86_64.so.1")
    ff_bin = os.path.join(FFMPEG_HOST_DIR, "usr", "bin", "ffmpeg")
    lib_path = ":".join([
        os.path.join(FFMPEG_HOST_DIR, "usr", "lib"),
        os.path.join(FFMPEG_HOST_DIR, "usr", "lib", "pulseaudio"),
        os.path.join(FFMPEG_HOST_DIR, "lib"),
    ])
    stamp = os.path.join(FFMPEG_HOST_DIR, ".ready")
    if os.path.isfile(stamp) and os.path.isfile(ld_musl) and os.path.isfile(ff_bin):
        return [ld_musl, "--library-path", lib_path, ff_bin]

    print("[INFO] Staging Alpine musl ffmpeg tool into build/cache/alpine_ffmpeg_tool ...")
    mini_gz = disk_mod.fetch_cached(
        disk_mod.ALPINE_MINIROOTFS_URL,
        os.path.join(disk_mod.CACHE_DIR, "alpine-minirootfs-3.24.4-x86_64.tar.gz"),
        alt_name="alpine-minirootfs-3.24.4-x86_64.tar.gz",
    )
    pkgs = disk_mod.resolve_closure(["ffmpeg"])

    def _dl(item: tuple[str, str, str]) -> str:
        repo, name, ver = item
        fname = f"{name}-{ver}.apk"
        url = f"https://dl-cdn.alpinelinux.org/alpine/{disk_mod.ALPINE_BRANCH}/{repo}/x86_64/{fname}"
        return disk_mod.fetch_cached(url, os.path.join(disk_mod.CACHE_DIR, fname), alt_name=fname)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        apk_paths = list(pool.map(_dl, pkgs))

    os.makedirs(FFMPEG_HOST_DIR, exist_ok=True)
    with tarfile.open(mini_gz, "r:gz") as tf:
        tf.extractall(FFMPEG_HOST_DIR, filter=disk_mod.rootfs_filter)
    for apk in apk_paths:
        disk_mod.extract_apk_into(apk, FFMPEG_HOST_DIR)
    Path(stamp).write_text("ok\n", encoding="utf-8")
    return [ld_musl, "--library-path", lib_path, ff_bin]


def generate_h264_aac_mp4(out_path: str) -> bytes:
    ff_cmd = ensure_host_ffmpeg()
    cmd = ff_cmd + [
        "-y", "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", "testsrc2=duration=2:size=320x240:rate=15",
        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=2",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "baseline", "-level", "3.0",
        "-preset", "ultrafast", "-g", "15",
        "-c:a", "aac", "-b:a", "128k", "-ar", "48000", "-ac", "2",
        "-movflags", "+faststart", "-shortest", out_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"ffmpeg failed: {res.stderr}"
    data = Path(out_path).read_bytes()
    assert len(data) > 8192 and b"ftyp" in data[:32] and b"avc1" in data and b"mp4a" in data, (
        f"Invalid H.264/AAC MP4 ({len(data)} bytes)"
    )
    print(f"[PASS] Generated real H.264 + AAC MP4 ({len(data)} bytes, 320x240@15fps + 440Hz AAC)")
    return data


def start_streaming_server(mp4_bytes: bytes, wasm_bytes: bytes):
    events: dict[str, dict[str, str]] = {}
    requests_log: list[tuple[str, str]] = []
    html = (
        "<!doctype html><html><head><meta charset='utf-8'><title>FipSOs v10.10.0 Streaming</title>"
        "<style>"
        "html,body{margin:0;padding:0;width:100%;height:100vh;background:#00cc66;font-family:'DejaVu Sans',sans-serif;}"
        "#hdr{background:#ff9900;color:#000;padding:12px;font-size:22px;font-weight:bold;text-align:center;}"
        "#status{background:#00ddff;color:#002244;padding:10px;margin:10px auto;width:560px;text-align:center;font-weight:bold;}"
        "video{display:block;margin:8px auto;width:320px;height:240px;background:#111;}"
        "</style></head><body>"
        "<div id='hdr'>FipSOs v10.10.0 H.264 + AAC + WASM</div>"
        "<div id='status'>INIT</div>"
        "<video id='vid' preload='auto' playsinline></video>"
        "<script>\n"
        "const beacons = [];\n"
        "function report(tag, obj) {\n"
        "  const q = new URLSearchParams(obj || {}).toString();\n"
        "  const im = new Image(); beacons.push(im);\n"
        "  im.src = '/report/' + tag + (q ? '?' + q : '');\n"
        "}\n"
        "function mseSupported() {\n"
        "  if (typeof MediaSource === 'undefined') return 0;\n"
        "  return MediaSource.isTypeSupported('video/mp4; codecs=\"avc1.42E01E, mp4a.40.2\"') ? 1 : 0;\n"
        "}\n"
        "async function waitForCodecs() {\n"
        "  const t0 = Date.now();\n"
        "  while (!mseSupported() && Date.now() - t0 < 210000) {\n"
        "    await new Promise(r => setTimeout(r, 1000));\n"
        "  }\n"
        "  return {\n"
        "    mse: mseSupported(),\n"
        "    mseV: (typeof MediaSource !== 'undefined' && MediaSource.isTypeSupported('video/mp4; codecs=\"avc1.42E01E\"')) ? 1 : 0,\n"
        "    mseA: (typeof MediaSource !== 'undefined' && MediaSource.isTypeSupported('audio/mp4; codecs=\"mp4a.40.2\"')) ? 1 : 0,\n"
        "    waitMs: Date.now() - t0,\n"
        "  };\n"
        "}\n"
        "async function runCompute() {\n"
        "  try {\n"
        "    let sum = 0;\n"
        "    for (let i = 1; i <= 20000; i++) sum = (sum + (i ^ (i >> 3))) | 0;\n"
        "    const re = /^fipsos-(\\d+)-([a-z]+)$/.exec('fipsos-1010-streaming');\n"
        "    const resp = await fetch('/test.wasm');\n"
        "    const bytes = await resp.arrayBuffer();\n"
        "    const { instance } = await WebAssembly.instantiate(bytes, {});\n"
        "    const e = instance.exports;\n"
        "    const addMul = e.add_mul(19, 23);\n"
        "    const fib20 = e.fib(20);\n"
        "    const memSum = e.mem_sum(100);\n"
        "    const inBounds = e.oob_load(0);\n"
        "    let oobCaught = 0;\n"
        "    try { e.oob_load(0x20000); } catch (err) { if (err instanceof WebAssembly.RuntimeError) oobCaught = 1; }\n"
        "    const c = await waitForCodecs();\n"
        "    document.getElementById('status').textContent = 'WASM_OK ' + addMul + '/' + fib20 + '/' + memSum + ' MSE=' + c.mse;\n"
        "    report('wasm', { addMul, fib20, memSum, inBounds, oobCaught, jsSum: sum, reOk: re ? (re[1] + re[2]) : '', mse: c.mse, mseV: c.mseV, mseA: c.mseA, waitMs: c.waitMs });\n"
        "    vid.src = '/sample.mp4';\n"
        "    vid.load();\n"
        "  } catch (err) {\n"
        "    report('wasm_err', { msg: String(err) });\n"
        "  }\n"
        "}\n"
        "const vid = document.getElementById('vid');\n"
        "let videoReported = false;\n"
        "function checkVideo() {\n"
        "  if (videoReported) return;\n"
        "  const q = vid.getVideoPlaybackQuality ? vid.getVideoPlaybackQuality() : null;\n"
        "  const frames = q ? q.totalVideoFrames : (vid.mozPaintedFrames || 0);\n"
        "  if (vid.videoWidth > 0 && vid.currentTime > 0.25 && frames > 0) {\n"
        "    videoReported = true;\n"
        "    report('video_ok', { w: vid.videoWidth, h: vid.videoHeight, t: vid.currentTime.toFixed(3), frames });\n"
        "  }\n"
        "}\n"
        "vid.addEventListener('timeupdate', checkVideo);\n"
        "vid.addEventListener('ended', () => { checkVideo(); report('video_ended', { t: vid.currentTime.toFixed(3) }); });\n"
        "vid.addEventListener('error', () => report('video_err', { code: vid.error ? vid.error.code : -1, msg: vid.error ? (vid.error.message || '') : '' }));\n"
        "vid.addEventListener('loadedmetadata', () => report('video_meta', { w: vid.videoWidth, h: vid.videoHeight, d: (vid.duration || 0).toFixed(2) }));\n"
        "document.addEventListener('click', () => {\n"
        "  report('clicked', {});\n"
        "  vid.play().then(() => report('play_started', {})).catch(e => report('play_err', { name: e.name, msg: String(e) }));\n"
        "});\n"
        "window.addEventListener('load', () => { runCompute(); report('loaded', {}); });\n"
        "</script></body></html>"
    ).encode("utf-8")

    gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ua = self.headers.get("User-Agent", "")
            requests_log.append((self.path, ua))
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.startswith("/report/"):
                tag = parsed.path[len("/report/"):]
                params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                if "Firefox/" in ua:
                    events[tag] = params
                self.send_response(200)
                self.send_header("Content-Type", "image/gif")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(gif)))
                self.end_headers()
                self.wfile.write(gif)
            elif parsed.path == "/test.wasm":
                self.send_response(200)
                self.send_header("Content-Type", "application/wasm")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(wasm_bytes)))
                self.end_headers()
                self.wfile.write(wasm_bytes)
            elif parsed.path == "/sample.mp4":
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    spec = rng[6:].split(",")[0]
                    lo_s, hi_s = spec.split("-", 1)
                    lo = int(lo_s) if lo_s else 0
                    hi = int(hi_s) if hi_s else len(mp4_bytes) - 1
                    hi = min(hi, len(mp4_bytes) - 1)
                    chunk = mp4_bytes[lo:hi + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "video/mp4")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {lo}-{hi}/{len(mp4_bytes)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "video/mp4")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(len(mp4_bytes)))
                    self.end_headers()
                    self.wfile.write(mp4_bytes)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    port = ff.pick_free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port, events, requests_log


def check_hda_440hz(wav_path: str) -> int:
    with wave.open(wav_path, "rb") as audio:
        assert audio.getparams()[:3] == (2, 2, 48000), audio.getparams()
        window = 2400
        basis = [
            complex(math.cos(i * 2 * math.pi * 440 / 48000), math.sin(i * 2 * math.pi * 440 / 48000))
            for i in range(window)
        ]
        audible = 0
        while data := audio.readframes(window):
            if not any(data):
                continue
            stereo = struct.iter_unpack("<hh", data)
            amp = abs(sum((l + r) * z for (l, r), z in zip(stereo, basis))) / window
            if amp > 80:
                audible += 1
        assert audible >= 5, f"Expected audible 440 Hz AAC->HDA output, got only {audible} windows"
        return audible


def run_phase(mode: str, iso_path: str, nvme_disk: str, mp4_bytes: bytes, wasm_bytes: bytes, tmp: str) -> None:
    print(f"\n=== Phase [{mode}] (ISO={os.path.basename(iso_path)}) ===")
    live_ro = (mode == "live_ro")
    serial_log = os.path.join(ff.BUILD_DIR, f"v1010_streaming_{mode}_serial.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)
    sata_img = os.path.join(tmp, f"sata_{mode}.img")
    v73.create_raw_disk(sata_img, 2048)
    wav_path = os.path.join(tmp, f"hda_{mode}.wav")
    qmp_port = ff.pick_free_port()

    base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = serial_log
    base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port
    base.DISK_PATH = v73.DISK_PATH = ff.SATA_IMG = sata_img
    v72.ARTIFACT_DIR = v73.ARTIFACT_DIR = ff.BUILD_DIR

    nvme_before = digest(Path(nvme_disk)) if live_ro else ""
    sata_before = digest(Path(sata_img)) if live_ro else ""

    srv, http_port, events, reqs = start_streaming_server(mp4_bytes, wasm_bytes)
    url = f"http://10.0.2.2:{http_port}/"
    cmd = [
        "qemu-system-x86_64", "-M", "q35", "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-drive", f"id=satadisk,file={sata_img},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={nvme_disk},format=raw,if=none",
        "-device", "nvme,serial=FIPS1010NVME,drive=nvmedisk",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
        "-audiodev", f"wav,id=audio0,out.frequency=48000,path={wav_path}",
        "-device", "intel-hda", "-device", "hda-duplex,audiodev=audio0",
        "-boot", "d", "-cdrom", iso_path,
    ]
    proc = subprocess.Popen(cmd)
    qmp = None
    ppm_files: list[str] = []
    try:
        assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
        qmp = base.QmpClient(qmp_port)
        cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

        uname_out = cli("uname -a", "10.10.0-FipSOs")
        assert "10.10.0-FipSOs" in uname_out, uname_out
        print(f"[INFO] [{mode}] uname: {uname_out.splitlines()[0] if uname_out else uname_out}")
        expected_mnt = "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" if live_ro else "/dev/nvme0n1p2 /mnt/ext2 ext2 rw"
        cli("cat /proc/mounts", expected_mnt)
        ff.assert_quarantine_zero(qmp, f"{mode}-boot")

        # Warm up ext2 + desktop_ui once before baseline UsedFr
        cli("ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/lib", "libavcodec.so.62")
        off_w = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_w)[0]
        time.sleep(0.5)
        off_we = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_we)[0]
        time.sleep(0.5)

        used_base = v73.parse_used_frames(qmp)
        hw_before = cli("cat /sys/fipsos/hwmon", "DMA_Bytes=")
        dma_before = int(re.search(r"DMA_Bytes=(\d+)", hw_before)[1])
        perf_before = cli("cat /proc/perf", "seccomp_traps:")
        traps_before = int(re.search(r"seccomp_traps:\s+(\d+)", perf_before)[1])

        # Launch Wayland desktop + Firefox 160
        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_gui)[0]
        time.sleep(0.5)
        w, h, _ = ff.dump_rgb(qmp, f"shot_v1010_{mode}_pre", ppm_files, save_png=False)
        qmp.mouse_x, qmp.mouse_y = w // 2, h // 2
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.6)

        off_ff = len(base.read_serial())
        v73.send_text_ext(qmp, f"/bin/fips_firefox --window-size 960,620 {url} & > /dev/tty0\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff)[0], (
            base.read_serial()[off_ff:][-2500:]
        )
        win = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
        assert win, "Missing Wayland PID"
        ff_pid = win.group(1)

        def wait_ev(name: str, timeout: float = 240.0) -> dict[str, str]:
            dl = time.monotonic() + timeout
            while time.monotonic() < dl:
                log = base.read_serial()[off_ff:]
                assert "Tab crash reporter" not in log, f"Tab crashed waiting for {name}:\n{log[-2000:]}"
                assert "[USER FAULT" not in log, f"USER FAULT waiting for {name}:\n{log[-2000:]}"
                if "wasm_err" in events:
                    raise AssertionError(f"WASM error: {events['wasm_err']}")
                if "video_err" in events:
                    raise AssertionError(f"Video error: {events['video_err']}")
                if name in events:
                    return events[name]
                time.sleep(0.5)
            raise AssertionError(f"Timeout waiting for {name}; events={events}; reqs={reqs[-20:]}\n{base.read_serial()[off_ff:][-2500:]}")

        # 1. Verify WebAssembly + JS JIT + OOB guard-page SIGSEGV recovery + MSE H.264/AAC
        wasm_res = wait_ev("wasm", 260.0)
        print(f"[PASS] [{mode}] WebAssembly + JS JIT + MSE result: {wasm_res}")
        assert wasm_res.get("addMul") == "294", wasm_res
        assert wasm_res.get("fib20") == "6765", wasm_res
        assert wasm_res.get("memSum") == "5050", wasm_res
        assert wasm_res.get("inBounds") == "1", wasm_res
        assert wasm_res.get("oobCaught") == "1", f"WASM OOB guard-page SIGSEGV not caught: {wasm_res}"
        assert wasm_res.get("reOk") == "1010streaming", wasm_res
        assert wasm_res.get("mse") == "1", f"MSE H.264+AAC not supported: {wasm_res}"

        # 2. Verify H.264/AAC MP4 metadata loaded
        meta = wait_ev("video_meta", 180.0)
        print(f"[PASS] [{mode}] MP4 metadata: {meta}")
        assert meta.get("w") == "320" and meta.get("h") == "240", meta

        # 3. Click page to start unmuted H.264 + AAC playback through Intel HDA
        v72.move_mouse_to(qmp, w // 2, h // 2)
        for down in (True, False):
            qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": down}}]})
            time.sleep(0.5)
        wait_ev("clicked", 60.0)
        wait_ev("play_started", 90.0)
        vid_ok = wait_ev("video_ok", 180.0)
        print(f"[PASS] [{mode}] Real H.264+AAC playback verified: {vid_ok}")
        assert int(vid_ok["w"]) == 320 and int(vid_ok["h"]) == 240
        assert float(vid_ok["t"]) > 0.0 and int(vid_ok["frames"]) > 0

        _, _, rgb = ff.dump_rgb(qmp, f"shot_v1010_streaming_{mode}", ppm_files, save_png=True)
        assert not has_yellow_sandbox_banner(rgb, w, h), "Yellow disabled-sandbox banner detected!"
        wait_ev("video_ended", 180.0)
        time.sleep(1.5)

        # 4. Clean shutdown via Ctrl+Q
        off_cls = len(base.read_serial())
        qmp.send_combo(["ctrl", "q"])
        assert base.wait_for_serial(f"Cliente pid={ff_pid} desconectado (EOF)", timeout=240.0, offset=off_cls)[0], (
            base.read_serial()[off_cls:][-2000:]
        )
        assert base.wait_for_serial("[fips_firefox] Firefox exit=0", timeout=120.0, offset=off_cls)[0], (
            base.read_serial()[off_cls:][-2000:]
        )
        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=45.0, offset=off_exit)[0]
        time.sleep(1.5)

        # 5. Verify Sandbox Level 4, HDA DMA bytes, Live RO zero writes, and UsedFr delta = +0
        ff_log = base.strip_ansi(base.read_serial()[off_ff:])
        assert "[seccomp::ns] clone_ns" in ff_log and "[seccomp::ns] unshare" in ff_log
        assert re.search(r"\[seccomp\] filter installed pid=\d+ .*tsync=true", ff_log)
        if live_ro:
            assert "Live RO perfil RAM /tmp/fips_live_profile" in ff_log
        perf_after = cli("cat /proc/perf", "seccomp_traps:")
        traps_after = int(re.search(r"seccomp_traps:\s+(\d+)", perf_after)[1])
        assert traps_after > traps_before, f"Expected SIGSYS broker traps > 0 ({traps_before} -> {traps_after})"

        hw_after = cli("cat /sys/fipsos/hwmon", "DMA_Bytes=")
        dma_after = int(re.search(r"DMA_Bytes=(\d+)", hw_after)[1])
        assert dma_after - dma_before >= 48000 * 4, f"HDA DMA_Bytes too small: {dma_before} -> {dma_after}"
        print(f"[PASS] [{mode}] Intel HDA DMA_Bytes=+{dma_after - dma_before}, seccomp_traps=+{traps_after - traps_before}")

        if live_ro:
            cli("sync")
            no_internal_writes(qmp, ("satadisk", "nvmedisk"))

        used_after = v73.parse_used_frames(qmp)
        ff.assert_quarantine_zero(qmp, f"{mode}-post")
        delta = used_after - used_base
        assert delta == 0, f"[{mode}] Frame leak: UsedFr delta={delta:+d}"
        full_log = base.strip_ansi(base.read_serial())
        assert "[ENOSYS]" not in full_log and "[USER FAULT" not in full_log, full_log[-2500:]
        assert "[FipSOs PANIC]" not in full_log and "UNRECOVERABLE RING 0" not in full_log
        print(f"[PASS] [{mode}] UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0, 0 ENOSYS/FAULT")
    finally:
        srv.shutdown()
        srv.server_close()
        v73.stop_qemu(proc, qmp)
        for p in ppm_files:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    audible = check_hda_440hz(wav_path)
    print(f"[PASS] [{mode}] QEMU HDA WAV verified: 440 Hz AAC audio detected in {audible} windows of 50 ms")

    if live_ro:
        assert digest(Path(nvme_disk)) == nvme_before, "Live RO modified NVMe disk!"
        assert digest(Path(sata_img)) == sata_before, "Live RO modified SATA disk!"
        print(f"[PASS] [{mode}] Live RO zero-write verified (NVMe & SATA SHA-256 unchanged)")
    else:
        part = os.path.join(tmp, "ext2_rw.img")
        subprocess.run(
            ["dd", f"if={nvme_disk}", f"of={part}", "bs=1M", "skip=9", "count=2048", "conv=sparse", "status=none"],
            check=True,
        )
        subprocess.run(["e2fsck", "-fn", part], check=True)
        print(f"[PASS] [{mode}] e2fsck -fn clean after persistent streaming session")


def main() -> int:
    print("=== FipSOs v10.10.0 Real Firefox 160 Streaming (H.264 + AAC + WASM + JIT) E2E Suite ===")
    if not os.path.isfile(ff.NVME_IMG) or os.path.getsize(ff.NVME_IMG) <= 512 * 1024 * 1024:
        raise FileNotFoundError(ff.NVME_IMG)
    rw_iso = os.environ.get("FIPSOS_RW_ISO", os.path.join(ff.BUILD_DIR, "v106_qa_rw.iso"))
    live_iso = os.environ.get("FIPSOS_LIVE_ISO", base.ISO_PATH)
    assert os.path.isfile(live_iso), f"Missing Live ISO: {live_iso}"
    assert os.path.isfile(rw_iso), f"Missing RW QA ISO: {rw_iso} (run make PROFILE=release qa-rw-iso)"

    wasm_bytes = build_test_wasm()
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        mp4_path = os.path.join(tmp, "sample.mp4")
        mp4_bytes = generate_h264_aac_mp4(mp4_path)

        rw_disk = os.path.join(tmp, "firefox_rw.img")
        shutil.copyfile(ff.NVME_IMG, rw_disk)
        run_phase("persistent_rw", rw_iso, rw_disk, mp4_bytes, wasm_bytes, tmp)

        ro_disk = os.path.join(tmp, "firefox_ro.img")
        shutil.copyfile(ff.NVME_IMG, ro_disk)
        run_phase("live_ro", live_iso, ro_disk, mp4_bytes, wasm_bytes, tmp)

    print("=== ALL FipSOs v10.10.0 FIREFOX STREAMING + WASM + JIT TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
