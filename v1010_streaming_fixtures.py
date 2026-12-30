#!/usr/bin/env python3
"""Fixtures for FipSOs v10.15.0 Firefox 160 Streaming, Dual-Stream Audio & 2-Tab Stress Suite:
  - WebAssembly 1.0 test module (add_mul, fib, mem_sum, oob_load guard-page SIGSEGV).
  - Real H.264 Baseline + 440 Hz AAC MP4 at 44100 Hz stereo (AnimeFLV/YouTube AAC rate).
  - Real H.264 Baseline + 523 Hz AAC MP4 at 22050 Hz mono for rapid ad -> video reopen tests.
  - Real fragmented fMP4 (H.264 Main Profile + 660 Hz AAC at 48000 Hz stereo) for unmuted MSE.
  - 3-port concurrent HTTP test rig (Port A = Tab 1 heavy JS+WASM+44.1kHz MP4+iframe,
    Port B = Tab 2 unmuted 48kHz fMP4/MSE player, Port C = cross-origin CDN segments & iframe).
"""

from __future__ import annotations

import concurrent.futures
import http.server
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import threading
import urllib.parse
import wave

import test_v102_firefox_wayland as ff
import v102_firefox_disk as disk_mod

FFMPEG_HOST_DIR = os.path.join(ff.BUILD_DIR, "cache", "alpine_ffmpeg_tool")
GIF_1X1 = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01"
    b"\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)

TMP_PAGED_TEST_C = (
    b"#include <fcntl.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <unistd.h>\n"
    b"static long s6(long n,long a1,long a2,long a3,long a4,long a5,long a6){\n"
    b"  long r; register long r10 __asm__(\"r10\")=a4; register long r8 __asm__(\"r8\")=a5;\n"
    b"  register long r9 __asm__(\"r9\")=a6;\n"
    b"  __asm__ volatile(\"syscall\":\"=a\"(r):\"a\"(n),\"D\"(a1),\"S\"(a2),\"d\"(a3),\"r\"(r10),\"r\"(r8),\"r\"(r9):\"rcx\",\"r11\",\"memory\");\n"
    b"  return r;\n}\n"
    b"int main(void){\n"
    b"  int fd=open(\"/tmp/v10101_p\",O_RDWR|O_CREAT|O_TRUNC,0600);\n"
    b"  if(fd<0||ftruncate(fd,262144)!=0)return 1;\n"
    b"  long p=s6(9,0,4096,3,1,fd,0); if(p<0&&p>-4096)return 2;\n"
    b"  volatile uint8_t *m=(volatile uint8_t*)(uintptr_t)p; m[0]=0x5A; m[4095]=0xA5;\n"
    b"  if(ftruncate(fd,4096)!=0)return 3;\n"
    b"  int f2=open(\"/tmp/v10101_p\",O_WRONLY|O_TRUNC,0600);\n"
    b"  if(f2<0)return 4; close(f2);\n"
    b"  if(m[0]!=0||m[4095]!=0)return 5;\n"
    b"  if(unlink(\"/tmp/v10101_p\")!=0)return 6;\n"
    b"  if(ftruncate(fd,8192)!=0)return 7;\n"
    b"  lseek(fd,0,SEEK_SET); if(write(fd,\"OK99\",4)!=4)return 8;\n"
    b"  char b[8]={0}; lseek(fd,0,SEEK_SET); if(read(fd,b,4)!=4||b[0]!='O'||b[3]!='9')return 9;\n"
    b"  s6(11,p,4096,0,0,0,0); close(fd); printf(\"TMP_PAGED_RING0_OK\\n\"); return 0;\n}\n"
)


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
        0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,
        0x60, 0x01, 0x7F, 0x01, 0x7F,
    ])
    funcs = bytes([0x04, 0x00, 0x01, 0x01, 0x01])
    mems = bytes([0x01, 0x01, 0x01, 0x02])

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
        0x41, 0x00, 0x21, 0x01, 0x41, 0x01, 0x21, 0x02,
        0x02, 0x40, 0x03, 0x40,
        0x20, 0x00, 0x45, 0x0D, 0x01,
        0x20, 0x01, 0x20, 0x02, 0x6A, 0x21, 0x03,
        0x20, 0x02, 0x21, 0x01, 0x20, 0x03, 0x21, 0x02,
        0x20, 0x00, 0x41, 0x01, 0x6B, 0x21, 0x00,
        0x0C, 0x00, 0x0B, 0x0B, 0x20, 0x01, 0x0B,
    ])
    body_mem_sum = bytes([
        0x01, 0x02, 0x7F,
        0x02, 0x40, 0x03, 0x40,
        0x20, 0x01, 0x20, 0x00, 0x4E, 0x0D, 0x01,
        0x20, 0x01, 0x41, 0x02, 0x74, 0x20, 0x01, 0x41, 0x01, 0x6A, 0x36, 0x02, 0x00,
        0x20, 0x02, 0x20, 0x01, 0x41, 0x02, 0x74, 0x28, 0x02, 0x00, 0x6A, 0x21, 0x02,
        0x20, 0x01, 0x41, 0x01, 0x6A, 0x21, 0x01,
        0x0C, 0x00, 0x0B, 0x0B, 0x20, 0x02, 0x0B,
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
        "-f", "lavfi", "-i", "testsrc2=duration=3:size=320x240:rate=15",
        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100:duration=3",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "baseline", "-level", "3.0",
        "-preset", "ultrafast", "-g", "15",
        "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "2",
        "-movflags", "+faststart", "-shortest", out_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"ffmpeg failed: {res.stderr}"
    data = Path(out_path).read_bytes()
    assert len(data) > 8192 and b"ftyp" in data[:32] and b"avc1" in data and b"mp4a" in data
    print(f"[PASS] Generated H.264 Baseline + 44.1kHz AAC MP4 ({len(data)} bytes, 320x240@15fps + 440Hz)")
    return data


def generate_ad_mono_mp4(out_path: str) -> bytes:
    """Generates a short 22050 Hz mono H.264+AAC clip to exercise rapid ad -> video reopens."""
    ff_cmd = ensure_host_ffmpeg()
    cmd = ff_cmd + [
        "-y", "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", "color=c=blue:s=320x240:r=15:d=1",
        "-f", "lavfi", "-i", "sine=frequency=523:sample_rate=22050:duration=1",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "baseline", "-level", "3.0",
        "-preset", "ultrafast", "-g", "15",
        "-c:a", "aac", "-b:a", "64k", "-ar", "22050", "-ac", "1",
        "-movflags", "+faststart", "-shortest", out_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"ffmpeg ad clip failed: {res.stderr}"
    data = Path(out_path).read_bytes()
    assert len(data) > 4096 and b"ftyp" in data[:32]
    print(f"[PASS] Generated 22.05kHz mono ad clip ({len(data)} bytes, 523Hz)")
    return data


def _split_fmp4_boxes(raw: bytes) -> tuple[bytes, list[bytes], str]:
    """Splits an fMP4 stream into (init_bytes, [media_fragment_bytes...], avc1_codec_str)."""
    boxes: list[tuple[bytes, bytes]] = []
    pos = 0
    n = len(raw)
    while pos + 8 <= n:
        sz, fcc = struct.unpack(">I4s", raw[pos:pos + 8])
        if sz == 1 and pos + 16 <= n:
            sz = struct.unpack(">Q", raw[pos + 8:pos + 16])[0]
        elif sz == 0:
            sz = n - pos
        assert sz >= 8 and pos + sz <= n, f"Malformed ISO BMFF box at {pos}: sz={sz}"
        boxes.append((fcc, raw[pos:pos + sz]))
        pos += sz

    init = bytearray()
    frags: list[bytes] = []
    cur = bytearray()
    for fcc, chunk in boxes:
        if fcc in (b"ftyp", b"moov"):
            init.extend(chunk)
        elif fcc == b"moof":
            if cur:
                frags.append(bytes(cur))
                cur = bytearray()
            cur.extend(chunk)
        elif fcc == b"mdat":
            cur.extend(chunk)
            frags.append(bytes(cur))
            cur = bytearray()
    if cur:
        frags.append(bytes(cur))

    avcc_pos = init.find(b"avcC")
    assert avcc_pos > 0 and avcc_pos + 8 <= len(init), "Missing avcC in fMP4 init segment"
    p, c, lvl = init[avcc_pos + 5], init[avcc_pos + 6], init[avcc_pos + 7]
    avc1_codec = f"avc1.{p:02X}{c:02X}{lvl:02X}"
    assert len(init) > 256 and len(frags) >= 2, f"Invalid fMP4 split: init={len(init)} frags={len(frags)}"
    return bytes(init), frags, avc1_codec


def generate_fmp4_mse_segments(out_path: str) -> tuple[bytes, list[bytes], str]:
    """Generates a real H.264 Main Profile + AAC fragmented MP4 stream for HLS-style MSE."""
    ff_cmd = ensure_host_ffmpeg()
    cmd = ff_cmd + [
        "-y", "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", "smptebars=duration=3:size=320x240:rate=15",
        "-f", "lavfi", "-i", "sine=frequency=660:sample_rate=48000:duration=3",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "main", "-level", "3.1",
        "-preset", "ultrafast", "-g", "15", "-keyint_min", "15", "-sc_threshold", "0",
        "-c:a", "aac", "-b:a", "96k", "-ar", "48000", "-ac", "2",
        "-movflags", "+frag_keyframe+empty_moov+default_base_moof", "-shortest", out_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"ffmpeg fMP4 failed: {res.stderr}"
    init_seg, frags, avc1 = _split_fmp4_boxes(Path(out_path).read_bytes())
    print(
        f"[PASS] Generated fMP4/MSE H.264 Main ({avc1}) + AAC: "
        f"init={len(init_seg)} B, {len(frags)} fragments ({sum(len(f) for f in frags)} B)"
    )
    return init_seg, frags, avc1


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


def check_hda_dual_tones(wav_path: str) -> tuple[int, int, int]:
    """Verifies 440 Hz (44.1 kHz resampled), 660 Hz (48 kHz MSE), and simultaneous mixed windows."""
    with wave.open(wav_path, "rb") as audio:
        assert audio.getparams()[:3] == (2, 2, 48000), audio.getparams()
        window = 2400
        b440 = [
            complex(math.cos(i * 2 * math.pi * 440 / 48000), math.sin(i * 2 * math.pi * 440 / 48000))
            for i in range(window)
        ]
        b660 = [
            complex(math.cos(i * 2 * math.pi * 660 / 48000), math.sin(i * 2 * math.pi * 660 / 48000))
            for i in range(window)
        ]
        w440 = w660 = wboth = 0
        while data := audio.readframes(window):
            if not any(data):
                continue
            frames = list(struct.iter_unpack("<hh", data))
            a440 = abs(sum((l + r) * z for (l, r), z in zip(frames, b440))) / window
            a660 = abs(sum((l + r) * z for (l, r), z in zip(frames, b660))) / window
            if a440 > 80:
                w440 += 1
            if a660 > 80:
                w660 += 1
            if a440 > 80 and a660 > 80:
                wboth += 1
        assert w440 >= 5, f"Expected >=5 audible 440 Hz (44.1kHz) windows, got {w440}"
        assert w660 >= 4, f"Expected >=4 audible 660 Hz (48kHz) windows, got {w660}"
        assert wboth >= 2, f"Expected >=2 simultaneous mixed 440+660 Hz windows, got {wboth} (440={w440}, 660={w660})"
        return w440, w660, wboth


def _make_tab1_html(port_b: int, port_c: int) -> bytes:
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>FipSOs v10.15.0 Tab1</title>"
        "<style>"
        "html,body{margin:0;padding:0;width:100%;height:100vh;background:#00cc66;font-family:'DejaVu Sans',sans-serif;}"
        "#hdr{background:#ff9900;color:#000;padding:10px;font-size:20px;font-weight:bold;text-align:center;}"
        "#status{background:#00ddff;color:#002244;padding:8px;margin:8px auto;width:580px;text-align:center;font-weight:bold;}"
        "video{display:block;margin:6px auto;width:320px;height:240px;background:#111;}"
        "iframe{display:block;margin:4px auto;width:320px;height:48px;border:1px solid #004422;}"
        "</style></head><body>"
        "<div id='hdr'>FipSOs v10.15.0 H.264 + 44.1kHz/48kHz Dual Audio + WASM</div>"
        "<div id='status'>INIT</div>"
        "<video id='vid' preload='auto' playsinline></video>"
        "<div id='frameHost'></div>"
        "<script>\n"
        f"const TAB2_URL = 'http://10.0.2.2:{port_b}/tab2';\n"
        f"const CDN_ORIGIN = 'http://10.0.2.2:{port_c}';\n"
        "const beacons = [];\n"
        "let wasmExports = null, tab2Win = null, clickCount = 0, videoReported = false, stage1Done = false;\n"
        "function report(tag, obj) {\n"
        "  const q = new URLSearchParams(obj || {}).toString();\n"
        "  const im = new Image(); beacons.push(im);\n"
        "  im.src = '/report/' + tag + (q ? '?' + q : '');\n"
        "}\n"
        "function mseSupported() {\n"
        "  return typeof MediaSource !== 'undefined' && MediaSource.isTypeSupported('video/mp4; codecs=\"avc1.42E01E, mp4a.40.2\"') ? 1 : 0;\n"
        "}\n"
        "async function waitForCodecs() {\n"
        "  const t0 = Date.now();\n"
        "  while (!mseSupported() && Date.now() - t0 < 210000) await new Promise(r => setTimeout(r, 500));\n"
        "  return { mse: mseSupported(), waitMs: Date.now() - t0 };\n"
        "}\n"
        "async function runCompute() {\n"
        "  try {\n"
        "    let sum = 0;\n"
        "    for (let i = 1; i <= 20000; i++) sum = (sum + (i ^ (i >> 3))) | 0;\n"
        "    const re = /^fipsos-(\\d+)-([a-z]+)$/.exec('fipsos-1010-streaming');\n"
        "    const bytes = await (await fetch('/test.wasm')).arrayBuffer();\n"
        "    const { instance } = await WebAssembly.instantiate(bytes, {});\n"
        "    const e = wasmExports = instance.exports;\n"
        "    const addMul = e.add_mul(19, 23), fib20 = e.fib(20), memSum = e.mem_sum(100), inBounds = e.oob_load(0);\n"
        "    let oobCaught = 0;\n"
        "    try { e.oob_load(0x20000); } catch (err) { if (err instanceof WebAssembly.RuntimeError) oobCaught = 1; }\n"
        "    const c = await waitForCodecs();\n"
        "    document.getElementById('status').textContent = 'WASM_OK ' + addMul + '/' + fib20 + '/' + memSum + ' MSE=' + c.mse;\n"
        "    report('wasm', { addMul, fib20, memSum, inBounds, oobCaught, jsSum: sum, reOk: re ? (re[1] + re[2]) : '', mse: c.mse, waitMs: c.waitMs });\n"
        "    vid.src = '/sample.mp4'; vid.load();\n"
        "  } catch (err) { report('wasm_err', { msg: String(err) }); }\n"
        "}\n"
        "async function runAdToVideoReopens() {\n"
        "  try {\n"
        "    const seq = ['/ad.mp4', '/sample.mp4', '/ad.mp4', '/sample.mp4'];\n"
        "    for (let i = 0; i < seq.length - 1; i++) {\n"
        "      vid.pause(); vid.src = seq[i]; vid.load();\n"
        "      await vid.play();\n"
        "      const dl = Date.now() + 30000;\n"
        "      while (vid.currentTime < 0.25 && !vid.ended && Date.now() < dl) await new Promise(r => setTimeout(r, 60));\n"
        "    }\n"
        "    vid.pause(); vid.src = '/sample.mp4'; vid.loop = false; vid.load();\n"
        "    await vid.play();\n"
        "    report('play_started', { reopens: seq.length });\n"
        "  } catch (e) { report('video_err', { code: -2, msg: String(e) }); }\n"
        "}\n"
        "async function runHeavyStress() {\n"
        "  const t0 = Date.now();\n"
        "  const ifr = document.createElement('iframe');\n"
        "  ifr.src = CDN_ORIGIN + '/iframe_cdn';\n"
        "  document.getElementById('frameHost').appendChild(ifr);\n"
        "  let acc = 0, iters = 0, fetchOk = 0;\n"
        "  const reqs = [];\n"
        "  for (let k = 0; k < 8; k++) {\n"
        "    reqs.push(fetch(CDN_ORIGIN + '/cdn_chunk/' + k).then(r => r.arrayBuffer()).then(b => { if (b.byteLength === 16384) fetchOk++; }));\n"
        "  }\n"
        "  for (let round = 0; round < 14; round++) {\n"
        "    for (let j = 0; j < 2500; j++) {\n"
        "      acc = (acc + ((j * 31) ^ (j >> 2))) | 0;\n"
        "      if ((j & 63) === 0 && wasmExports) acc = (acc + wasmExports.fib(16) + wasmExports.mem_sum(64)) | 0;\n"
        "    }\n"
        "    const m = /^seg-(\\d+)-([a-z0-9]+)$/.exec('seg-' + round + '-h264aac');\n"
        "    if (m) iters++;\n"
        "    await new Promise(r => setTimeout(r, 40));\n"
        "  }\n"
        "  await Promise.all(reqs);\n"
        "  report('tab1_stress_ok', { iters, fetchOk, acc, elapsedMs: Date.now() - t0 });\n"
        "  const waitClose = Date.now();\n"
        "  while (tab2Win && !tab2Win.closed && Date.now() - waitClose < 180000) await new Promise(r => setTimeout(r, 250));\n"
        "  const tBefore = vid.currentTime;\n"
        "  const postDl = Date.now() + 20000;\n"
        "  let adv = 0;\n"
        "  while (Date.now() < postDl) {\n"
        "    await new Promise(r => setTimeout(r, 200));\n"
        "    const cur = vid.currentTime;\n"
        "    adv = cur >= tBefore ? (cur - tBefore) : ((vid.duration || 3) - tBefore + cur);\n"
        "    if (adv >= 0.25) break;\n"
        "  }\n"
        "  const vidAlive = (!vid.paused && !vid.error && adv >= 0.25) ? 1 : 0;\n"
        "  const tAfter = vid.currentTime;\n"
        "  vid.pause();\n"
        "  const postFib = wasmExports ? wasmExports.fib(20) : 0;\n"
        "  const postFetch = (await (await fetch(CDN_ORIGIN + '/cdn_chunk/99')).arrayBuffer()).byteLength;\n"
        "  report('post_close_ok', { closed: tab2Win ? (tab2Win.closed ? 1 : 0) : 1, postFib, postFetch, vidAlive, tBefore: tBefore.toFixed(2), tAfter: tAfter.toFixed(2), paused: vid.paused ? 1 : 0 });\n"
        "}\n"
        "const vid = document.getElementById('vid');\n"
        "function checkVideo() {\n"
        "  if (videoReported || !vid.src.endsWith('/sample.mp4')) return;\n"
        "  const q = vid.getVideoPlaybackQuality ? vid.getVideoPlaybackQuality() : null;\n"
        "  const frames = q ? q.totalVideoFrames : (vid.mozPaintedFrames || 0);\n"
        "  if (vid.videoWidth > 0 && vid.currentTime > 0.25 && frames > 0) {\n"
        "    videoReported = true;\n"
        "    report('video_ok', { w: vid.videoWidth, h: vid.videoHeight, t: vid.currentTime.toFixed(3), frames });\n"
        "  }\n"
        "}\n"
        "vid.addEventListener('timeupdate', checkVideo);\n"
        "vid.addEventListener('ended', () => { if (vid.src.endsWith('/sample.mp4') && !stage1Done) { stage1Done = true; checkVideo(); report('video_ended', { t: vid.currentTime.toFixed(3) }); } });\n"
        "vid.addEventListener('error', () => report('video_err', { code: vid.error ? vid.error.code : -1, msg: vid.error ? (vid.error.message || '') : '' }));\n"
        "let metaSent = false;\n"
        "vid.addEventListener('loadedmetadata', () => { if (!metaSent && vid.src.endsWith('/sample.mp4')) { metaSent = true; report('video_meta', { w: vid.videoWidth, h: vid.videoHeight, d: (vid.duration || 0).toFixed(2) }); } });\n"
        "document.addEventListener('click', () => {\n"
        "  clickCount++;\n"
        "  if (clickCount === 1) {\n"
        "    report('clicked', {});\n"
        "    runAdToVideoReopens();\n"
        "  } else if (clickCount === 2) {\n"
        "    vid.loop = true; vid.muted = false; vid.currentTime = 0;\n"
        "    vid.play().catch(e => report('video_err', { code: -3, msg: String(e) }));\n"
        "    tab2Win = window.open(TAB2_URL, '_blank');\n"
        "    report('tab2_opened', { ok: tab2Win ? 1 : 0 });\n"
        "    runHeavyStress();\n"
        "  }\n"
        "});\n"
        "window.addEventListener('load', () => { runCompute(); report('loaded', {}); });\n"
        "</script></body></html>"
    ).encode("utf-8")


def _make_tab2_html(port_a: int, port_b: int, port_c: int, avc1_codec: str, frag_count: int) -> bytes:
    mime = f'video/mp4; codecs="{avc1_codec}, mp4a.40.2"'
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>FipSOs v10.15.0 Tab2 fMP4 MSE</title>"
        "<style>html,body{margin:0;width:100%;height:100vh;background:#102030;color:#fff;font-family:'DejaVu Sans',sans-serif;text-align:center;}"
        "video{display:block;margin:12px auto;width:320px;height:240px;background:#000;}</style></head><body>"
        "<h3>Tab 2: Concurrent Unmuted 48kHz fMP4/MSE H.264 Main + 660Hz AAC</h3>"
        "<video id='msevid' playsinline></video>"
        "<script>\n"
        f"const REPORT_ORIGIN = 'http://10.0.2.2:{port_a}';\n"
        f"const ORIGIN_B = 'http://10.0.2.2:{port_b}';\n"
        f"const ORIGIN_C = 'http://10.0.2.2:{port_c}';\n"
        f"const MIME = '{mime}';\n"
        f"const FRAG_COUNT = {frag_count};\n"
        "const beacons = [];\n"
        "let mseReady = false, playTriggered = false, bgReqs = [], t0 = Date.now();\n"
        "function report(tag, obj) {\n"
        "  const q = new URLSearchParams(obj || {}).toString();\n"
        "  const im = new Image(); beacons.push(im);\n"
        "  im.src = REPORT_ORIGIN + '/report/' + tag + (q ? '?' + q : '');\n"
        "}\n"
        "let lastTick = Date.now(), maxLagMs = 0;\n"
        "const lagTimer = setInterval(() => {\n"
        "  const now = Date.now(), d = now - lastTick - 100;\n"
        "  if (d > maxLagMs) maxLagMs = d;\n"
        "  lastTick = now;\n"
        "}, 100);\n"
        "async function appendOne(sb, buf) {\n"
        "  await new Promise((res, rej) => {\n"
        "    sb.addEventListener('updateend', res, { once: true });\n"
        "    sb.addEventListener('error', rej, { once: true });\n"
        "    sb.appendBuffer(buf);\n"
        "  });\n"
        "}\n"
        "async function prepareMse() {\n"
        "  t0 = Date.now();\n"
        "  try {\n"
        "    if (typeof MediaSource === 'undefined' || !MediaSource.isTypeSupported(MIME)) {\n"
        "      report('tab2_err', { msg: 'MSE unsupported: ' + MIME }); return;\n"
        "    }\n"
        "    const vid = document.getElementById('msevid');\n"
        "    vid.addEventListener('error', () => report('tab2_err', { msg: 'mse_vid_err:' + (vid.error ? vid.error.code : -1) }));\n"
        "    const ms = new MediaSource();\n"
        "    vid.src = URL.createObjectURL(ms);\n"
        "    await new Promise(res => ms.addEventListener('sourceopen', res, { once: true }));\n"
        "    const sb = ms.addSourceBuffer(MIME);\n"
        "    const initBuf = await (await fetch(ORIGIN_B + '/mse/init.mp4')).arrayBuffer();\n"
        "    await appendOne(sb, initBuf);\n"
        "    const parallelReqs = [];\n"
        "    for (let i = 0; i < FRAG_COUNT; i++) {\n"
        "      const host = (i % 2 === 0) ? ORIGIN_B : ORIGIN_C;\n"
        "      parallelReqs.push(fetch(host + '/mse/seg_' + i + '.m4s').then(r => r.arrayBuffer()));\n"
        "    }\n"
        "    for (let k = 0; k < 6; k++) bgReqs.push(fetch(ORIGIN_C + '/cdn_chunk/' + (20 + k)).then(r => r.arrayBuffer()));\n"
        "    const segBufs = await Promise.all(parallelReqs);\n"
        "    for (const seg of segBufs) await appendOne(sb, seg);\n"
        "    ms.endOfStream();\n"
        "    mseReady = true;\n"
        "    report('tab2_ready', {});\n"
        "  } catch (err) {\n"
        "    clearInterval(lagTimer);\n"
        "    report('tab2_err', { msg: String(err) });\n"
        "  }\n"
        "}\n"
        "document.addEventListener('click', async () => {\n"
        "  if (!mseReady || playTriggered) return; playTriggered = true;\n"
        "  try {\n"
        "    const vid = document.getElementById('msevid');\n"
        "    await vid.play();\n"
        "    await Promise.all(bgReqs);\n"
        "    const deadline = Date.now() + 90000;\n"
        "    let frames = 0;\n"
        "    while (Date.now() < deadline) {\n"
        "      const q = vid.getVideoPlaybackQuality ? vid.getVideoPlaybackQuality() : null;\n"
        "      frames = q ? q.totalVideoFrames : (vid.mozPaintedFrames || 0);\n"
        "      if (vid.videoWidth > 0 && vid.currentTime > 1.1 && frames > 0) break;\n"
        "      await new Promise(r => setTimeout(r, 150));\n"
        "    }\n"
        "    clearInterval(lagTimer);\n"
        "    const qs = new URLSearchParams({\n"
        "      w: vid.videoWidth, h: vid.videoHeight, t: vid.currentTime.toFixed(3),\n"
        "      frames, frags: FRAG_COUNT, maxLagMs, elapsedMs: Date.now() - t0,\n"
        "    }).toString();\n"
        "    await fetch(REPORT_ORIGIN + '/report/tab2_mse_ok?' + qs, { mode: 'no-cors' });\n"
        "    setTimeout(() => { try { window.close(); } catch (_) {} }, 250);\n"
        "  } catch (err) {\n"
        "    clearInterval(lagTimer);\n"
        "    report('tab2_err', { msg: String(err) });\n"
        "  }\n"
        "});\n"
        "window.addEventListener('load', () => { report('tab2_loaded', {}); prepareMse(); });\n"
        "</script></body></html>"
    ).encode("utf-8")


def _make_iframe_html(port_a: int) -> bytes:
    return (
        "<!doctype html><html><body style='margin:0;background:#223;color:#0f8;font-size:12px;'>"
        "<div id='m'>IFRAME_CDN</div><script>\n"
        "Promise.all([fetch('/cdn_chunk/50'), fetch('/cdn_chunk/51'), fetch('/cdn_chunk/52')])\n"
        ".then(rs => Promise.all(rs.map(r => r.arrayBuffer())))\n"
        ".then(bs => {\n"
        "  const bytes = bs.reduce((a, b) => a + b.byteLength, 0);\n"
        "  document.getElementById('m').textContent = 'IFRAME_OK ' + bytes;\n"
        f"  const im = new Image(); im.src = 'http://10.0.2.2:{port_a}/report/iframe_ok?bytes=' + bytes;\n"
        "});\n"
        "</script></body></html>"
    ).encode("utf-8")


class MultiEndpointRig:
    """Hosts 3 concurrent HTTP endpoints on 127.0.0.1 (visible as 10.0.2.2 in QEMU)."""

    def __init__(
        self,
        mp4_bytes: bytes,
        ad_bytes: bytes,
        wasm_bytes: bytes,
        init_seg: bytes,
        frags: list[bytes],
        avc1_codec: str,
    ) -> None:
        self.events: dict[str, dict[str, str]] = {}
        self.requests_log: list[tuple[str, str]] = []
        self.lock = threading.Lock()
        self.port_a = ff.pick_free_port()
        self.port_b = ff.pick_free_port()
        self.port_c = ff.pick_free_port()
        cdn_blob = bytes((i * 37) & 0xFF for i in range(16384))
        tab1_html = _make_tab1_html(self.port_b, self.port_c)
        tab2_html = _make_tab2_html(self.port_a, self.port_b, self.port_c, avc1_codec, len(frags))
        iframe_html = _make_iframe_html(self.port_a)
        rig = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, code: int, ctype: str, body: bytes, extra: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Cache-Control", "no-store")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                ua = self.headers.get("User-Agent", "")
                with rig.lock:
                    rig.requests_log.append((f":{self.server.server_port}{self.path}", ua))
                parsed = urllib.parse.urlsplit(self.path)
                p = parsed.path
                if p.startswith("/report/"):
                    tag = p[len("/report/"):]
                    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                    if "Firefox/" in ua:
                        with rig.lock:
                            rig.events[tag] = params
                    self._send(200, "image/gif", GIF_1X1)
                elif p == "/test.wasm":
                    self._send(200, "application/wasm", wasm_bytes)
                elif p == "/t.c":
                    self._send(200, "text/plain", TMP_PAGED_TEST_C)
                elif p in ("/sample.mp4", "/ad.mp4"):
                    media = mp4_bytes if p == "/sample.mp4" else ad_bytes
                    rng = self.headers.get("Range")
                    if rng and rng.startswith("bytes="):
                        lo_s, hi_s = rng[6:].split(",")[0].split("-", 1)
                        lo = int(lo_s) if lo_s else 0
                        hi = min(int(hi_s) if hi_s else len(media) - 1, len(media) - 1)
                        chunk = media[lo:hi + 1]
                        self._send(206, "video/mp4", chunk, {
                            "Accept-Ranges": "bytes",
                            "Content-Range": f"bytes {lo}-{hi}/{len(media)}",
                        })
                    else:
                        self._send(200, "video/mp4", media, {"Accept-Ranges": "bytes"})
                elif p == "/mse/init.mp4":
                    self._send(200, "video/mp4", init_seg)
                elif p.startswith("/mse/seg_") and p.endswith(".m4s"):
                    idx = int(p[len("/mse/seg_"):-len(".m4s")])
                    self._send(200, "video/iso.segment", frags[idx])
                elif p.startswith("/cdn_chunk/"):
                    self._send(200, "application/octet-stream", cdn_blob)
                elif p == "/tab2":
                    self._send(200, "text/html; charset=utf-8", tab2_html)
                elif p == "/iframe_cdn":
                    self._send(200, "text/html; charset=utf-8", iframe_html)
                else:
                    self._send(200, "text/html; charset=utf-8", tab1_html)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        self.servers = [
            http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
            for port in (self.port_a, self.port_b, self.port_c)
        ]
        for srv in self.servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()
