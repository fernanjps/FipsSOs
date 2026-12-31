#!/usr/bin/env python3
"""FipSOs v10.17.0 Live RO USB Firefox Profile Persistence + Sustained MSE Pause/Seek Suite."""

from __future__ import annotations
import http.server, os, re, shutil, struct, subprocess, tempfile, threading, time, urllib.parse
from pathlib import Path
import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73
from test_v104_firefox_sandbox import has_yellow_sandbox_banner
from test_v106_baremetal_readiness import digest, no_internal_writes
from v1010_streaming_fixtures import GIF_1X1, _split_fmp4_boxes, check_hda_440hz, ensure_host_ffmpeg

EXPECTED_VERSION, COOKIE_NAME, COOKIE_VAL = "10.17.0-FipSOs", "fips_persist", "usb_ok_1013"
LS_KEY, LS_VAL = "fips_ls", "persist_v1013"


def create_fat32_usb_128m(path: str) -> None:
    """Creates a clean 128 MiB MBR + FAT32 (4 KiB cluster) raw USB disk image."""
    total_sectors = 262_144  # 128 MiB
    part_start = 2048
    part_sectors = total_sectors - part_start  # 260096
    spc = 8  # 4 KiB clusters
    reserved = 32
    num_fats = 2
    max_clus = (part_sectors - reserved) // spc
    fat_sectors = ((max_clus + 2) * 4 + 511) // 512
    data_clusters = (part_sectors - reserved - num_fats * fat_sectors) // spc

    with open(path, "wb") as f:
        f.truncate(total_sectors * 512)
        # MBR with partition 1 type 0x0C (FAT32 LBA)
        mbr = bytearray(512)
        struct.pack_into("<BBBBBBBBII", mbr, 446, 0x00, 0, 0, 0, 0x0C, 0, 0, 0, part_start, part_sectors)
        mbr[510:512] = b"\x55\xAA"
        f.seek(0)
        f.write(mbr)

        # VBR + backup VBR
        vbr = bytearray(512)
        vbr[0:3] = b"\xEB\x58\x90"
        vbr[3:11] = b"FIPS1013"
        struct.pack_into("<H", vbr, 11, 512)
        vbr[13] = spc
        struct.pack_into("<H", vbr, 14, reserved)
        vbr[16] = num_fats
        vbr[21] = 0xF8
        struct.pack_into("<HH", vbr, 24, 63, 255)
        struct.pack_into("<III", vbr, 28, part_start, part_sectors, fat_sectors)
        struct.pack_into("<IHH", vbr, 44, 2, 1, 6)
        vbr[64], vbr[66] = 0x80, 0x29
        struct.pack_into("<I", vbr, 67, 0x2026_1013)
        vbr[71:82] = b"FIPSOS_USB0"
        vbr[82:90] = b"FAT32   "
        vbr[510:512] = b"\x55\xAA"

        fsi = bytearray(512)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<III", fsi, 484, 0x61417272, data_clusters - 1, 3)
        fsi[510:512] = b"\x55\xAA"

        for off in (0, 6):
            f.seek((part_start + off) * 512)
            f.write(vbr)
            f.write(fsi)

        fat0 = bytearray(512)
        struct.pack_into("<III", fat0, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)
        for idx in range(num_fats):
            f.seek((part_start + reserved + idx * fat_sectors) * 512)
            f.write(fat0)

        root_lba = part_start + reserved + num_fats * fat_sectors
        root = bytearray(spc * 512)
        root[0:11] = b"FIPSOS_USB0"
        root[11] = 0x08
        f.seek(root_lba * 512)
        f.write(root)


def generate_5s_fmp4_440hz(out_path: str) -> tuple[bytes, list[bytes], str]:
    """Generates a 5-second H.264 Main + 440 Hz AAC fMP4 stream with 5 keyframe fragments."""
    ff_cmd = ensure_host_ffmpeg()
    cmd = ff_cmd + [
        "-y", "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", "smptebars=duration=5:size=320x240:rate=15",
        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=5",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "main", "-level", "3.1",
        "-preset", "ultrafast", "-g", "15", "-keyint_min", "15", "-sc_threshold", "0",
        "-c:a", "aac", "-b:a", "128k", "-ar", "48000", "-ac", "2",
        "-movflags", "+frag_keyframe+empty_moov+default_base_moof", "-shortest", out_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"ffmpeg 5s fMP4 failed: {res.stderr}"
    init_seg, frags, avc1 = _split_fmp4_boxes(Path(out_path).read_bytes())
    assert len(frags) >= 4, f"Expected >=4 fMP4 fragments, got {len(frags)}"
    print(f"[PASS] Generated 5s fMP4/MSE ({avc1} + 440Hz AAC): init={len(init_seg)}B, {len(frags)} frags")
    return init_seg, frags, avc1


def _boot1_html(avc1: str, frag_count: int) -> bytes:
    mime = f'video/mp4; codecs="{avc1}, mp4a.40.2"'
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>FipSOs v10.17.0 Boot1</title>"
        "<style>html,body{margin:0;width:100%;height:100vh;background:#0b3b2e;color:#fff;"
        "font-family:'DejaVu Sans',sans-serif;text-align:center;}"
        "video{display:block;margin:12px auto;width:320px;height:240px;background:#000;}</style></head><body>"
        "<h3>FipSOs v10.17.0 Live RO USB Profile + MSE Pause/Seek/Resume</h3>"
        "<video id='vid' playsinline></video>"
        "<script>\n"
        f"const MIME = '{mime}', FRAGS = {frag_count};\n"
        f"const LS_KEY = '{LS_KEY}', LS_VAL = '{LS_VAL}', CK = '{COOKIE_NAME}={COOKIE_VAL}';\n"
        "const beacons = []; let started = false;\n"
        "function rep(tag, obj) {\n"
        "  const q = new URLSearchParams(obj || {}).toString();\n"
        "  const im = new Image(); beacons.push(im);\n"
        "  im.src = '/report/' + tag + (q ? '?' + q : '');\n"
        "}\n"
        "async function fetchRange(url) {\n"
        "  const r = await fetch(url, { headers: { Range: 'bytes=0-1048575' }, cache: 'no-store' });\n"
        "  if (r.status !== 206 && r.status !== 200) throw new Error('HTTP ' + r.status);\n"
        "  return await r.arrayBuffer();\n"
        "}\n"
        "async function appendBuf(sb, buf) {\n"
        "  await new Promise((res, rej) => {\n"
        "    sb.addEventListener('updateend', res, { once: true });\n"
        "    sb.addEventListener('error', rej, { once: true });\n"
        "    sb.appendBuffer(buf);\n"
        "  });\n"
        "}\n"
        "window.addEventListener('load', async () => {\n"
        "  try {\n"
        "    localStorage.setItem(LS_KEY, LS_VAL);\n"
        "    const t0 = Date.now();\n"
        "    while (!(typeof MediaSource !== 'undefined' && MediaSource.isTypeSupported(MIME)) && Date.now() - t0 < 180000)\n"
        "      await new Promise(r => setTimeout(r, 400));\n"
        "    rep('boot1_ready', {\n"
        "      cookieOk: document.cookie.includes(CK) ? 1 : 0,\n"
        "      lsOk: localStorage.getItem(LS_KEY) === LS_VAL ? 1 : 0,\n"
        "      mseOk: (typeof MediaSource !== 'undefined' && MediaSource.isTypeSupported(MIME)) ? 1 : 0\n"
        "    });\n"
        "  } catch (e) { rep('err', { msg: String(e) }); }\n"
        "});\n"
        "document.addEventListener('click', async () => {\n"
        "  if (started) return; started = true;\n"
        "  try {\n"
        "    const vid = document.getElementById('vid');\n"
        "    vid.addEventListener('error', () => rep('err', { msg: 'video_err:' + (vid.error ? vid.error.code : -1) }));\n"
        "    const ms = new MediaSource();\n"
        "    vid.src = URL.createObjectURL(ms);\n"
        "    await new Promise(res => ms.addEventListener('sourceopen', res, { once: true }));\n"
        "    const sb = ms.addSourceBuffer(MIME);\n"
        "    await appendBuf(sb, await fetchRange('/init.mp4'));\n"
        "    await appendBuf(sb, await fetchRange('/seg_0.m4s'));\n"
        "    await appendBuf(sb, await fetchRange('/seg_1.m4s'));\n"
        "    await appendBuf(sb, await fetchRange('/seg_2.m4s'));\n"
        "    await vid.play();\n"
        "    const t1 = Date.now();\n"
        "    while (vid.currentTime < 0.5 && Date.now() - t1 < 150000) await new Promise(r => setTimeout(r, 150));\n"
        "    const q1 = vid.getVideoPlaybackQuality ? vid.getVideoPlaybackQuality() : null;\n"
        "    rep('mse_playing', { t: vid.currentTime.toFixed(2), frames: q1 ? q1.totalVideoFrames : 1, w: vid.videoWidth, h: vid.videoHeight });\n"
        "    vid.pause();\n"
        "    rep('mse_paused', { t: vid.currentTime.toFixed(2) });\n"
        "    await new Promise(r => setTimeout(r, 3000));\n"
        "    for (let i = 3; i < FRAGS; i++) await appendBuf(sb, await fetchRange('/seg_' + i + '.m4s'));\n"
        "    ms.endOfStream();\n"
        "    vid.currentTime = 2.6;\n"
        "    await new Promise(res => vid.addEventListener('seeked', res, { once: true }));\n"
        "    await vid.play();\n"
        "    rep('mse_resumed', { t: vid.currentTime.toFixed(2) });\n"
        "    const t2 = Date.now();\n"
        "    while (!vid.ended && vid.currentTime < 3.5 && Date.now() - t2 < 120000) await new Promise(r => setTimeout(r, 150));\n"
        "    const q2 = vid.getVideoPlaybackQuality ? vid.getVideoPlaybackQuality() : null;\n"
        "    rep('mse_done', { t: vid.currentTime.toFixed(2), ended: vid.ended ? 1 : 0, frames: q2 ? q2.totalVideoFrames : 1 });\n"
        "  } catch (e) { rep('err', { msg: String(e) }); }\n"
        "});\n"
        "</script></body></html>"
    ).encode("utf-8")


def _probe_persist_html(tag: str) -> bytes:
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><title>FipSOs v10.17.0 {tag}</title></head>"
        "<body style='background:#10243a;color:#fff;font-family:sans-serif;text-align:center'>"
        f"<h3>FipSOs v10.17.0 Persistence Probe ({tag})</h3><script>\n"
        f"const CK = '{COOKIE_NAME}={COOKIE_VAL}', K = '{LS_KEY}', V = '{LS_VAL}';\n"
        "window.addEventListener('load', () => {\n"
        "  const q = new URLSearchParams({\n"
        "    cookieOk: document.cookie.includes(CK) ? 1 : 0,\n"
        "    lsOk: localStorage.getItem(K) === V ? 1 : 0\n"
        "  }).toString();\n"
        f"  new Image().src = '/report/{tag}?' + q;\n"
        "});\n"
        "</script></body></html>"
    ).encode("utf-8")


class DailyRig:
    def __init__(self, port: int, init_seg: bytes, frags: list[bytes], avc1: str):
        self.port = port
        self.lock = threading.Lock()
        self.events: dict[str, dict[str, str]] = {}
        self.seen_cookies: dict[str, str] = {}
        self.range_requests = 0
        self.boot1_page = _boot1_html(avc1, len(frags))
        self.boot2_page = _probe_persist_html("boot2_persist")
        self.eph_page = _probe_persist_html("eph_clean")
        self.init_seg = init_seg
        self.frags = frags
        rig = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send(self, status: int, ctype: str, body: bytes, extra: dict[str, str] | None = None):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.send_header("Accept-Ranges", "bytes")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_media(self, data: bytes, ctype: str):
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    with rig.lock:
                        rig.range_requests += 1
                    a, _, b = rng[6:].partition("-")
                    start = int(a) if a else 0
                    end = min(int(b), len(data) - 1) if b else len(data) - 1
                    chunk = data[start:end + 1]
                    self._send(206, ctype, chunk, {"Content-Range": f"bytes {start}-{end}/{len(data)}"})
                    return
                self._send(200, ctype, data)

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                ck = self.headers.get("Cookie", "")
                if path in ("/boot1", "/boot2", "/ephemeral"):
                    with rig.lock:
                        rig.seen_cookies[path] = ck
                if path == "/boot1":
                    self._send(
                        200,
                        "text/html; charset=utf-8",
                        rig.boot1_page,
                        {"Set-Cookie": f"{COOKIE_NAME}={COOKIE_VAL}; Path=/; Max-Age=86400; SameSite=Lax"},
                    )
                elif path == "/boot2":
                    self._send(200, "text/html; charset=utf-8", rig.boot2_page)
                elif path == "/ephemeral":
                    self._send(200, "text/html; charset=utf-8", rig.eph_page)
                elif path == "/init.mp4":
                    self._send_media(rig.init_seg, "video/mp4")
                elif path.startswith("/seg_") and path.endswith(".m4s"):
                    idx = int(path[5:-4])
                    self._send_media(rig.frags[idx], "video/iso.segment")
                elif path.startswith("/report/"):
                    tag = path[len("/report/"):]
                    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                    with rig.lock:
                        rig.events[tag] = q
                    self._send(200, "image/gif", GIF_1X1, {"Cache-Control": "no-store"})
                else:
                    self._send(404, "text/plain", b"not found")

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def clear_events(self) -> None:
        with self.lock:
            self.events.clear()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _qemu_cmd(iso: str, sata: str, nvme: str, usb: str, serial: str, qmp_port: int, wav: str) -> list[str]:
    return [
        "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-no-shutdown",
        "-serial", f"file:{serial}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-device", "qemu-xhci,id=xhci",
        "-drive", f"id=usbstick,file={usb},format=raw,if=none",
        "-device", "usb-storage,id=usb0,bus=xhci.0,drive=usbstick",
        "-drive", f"id=satadisk,file={sata},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={nvme},format=raw,if=none",
        "-device", "nvme,serial=FIPS1013NVME,drive=nvmedisk",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
        "-audiodev", f"wav,id=audio0,out.frequency=48000,path={wav}",
        "-device", "intel-hda", "-device", "hda-duplex,audiodev=audio0",
        "-boot", "d", "-cdrom", iso,
    ]


def _wait_ev(rig: DailyRig, off_ff: int, name: str, timeout: float = 240.0) -> dict[str, str]:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        log = base.read_serial()[off_ff:]
        assert "Tab crash reporter" not in log, f"Tab crashed waiting for {name}:\n{log[-2000:]}"
        assert "[USER FAULT" not in log, f"USER FAULT waiting for {name}:\n{log[-2000:]}"
        with rig.lock:
            if "err" in rig.events:
                raise AssertionError(f"Page error: {rig.events['err']}")
            if name in rig.events:
                return dict(rig.events[name])
        time.sleep(0.4)
    raise AssertionError(f"Timeout waiting for {name}; events={rig.events}\n{base.read_serial()[off_ff:][-2500:]}")


def _close_firefox_and_gui(qmp: base.QmpClient, off_ff: int, ff_pid: str) -> None:
    off_q = len(base.read_serial())
    qmp.send_combo(["ctrl", "q"])
    assert base.wait_for_serial(f"Cliente pid={ff_pid} desconectado (EOF)", timeout=240.0, offset=off_q)[0], (
        base.read_serial()[off_q:][-2000:]
    )
    assert base.wait_for_serial("[fips_firefox] Firefox exit=", timeout=120.0, offset=off_q)[0], (
        base.read_serial()[off_q:][-2000:]
    )
    off_g = len(base.read_serial())
    qmp.send_combo(["meta_l", "q"])
    assert base.wait_for_serial("fipsos:/#", timeout=45.0, offset=off_g)[0]
    time.sleep(1.0)
    # Collect guest diagnostics before the disposable VM goes away on failure.
    shutdown = base.read_serial()[off_q:]
    if not re.search(r"\[fips_firefox\] Firefox exit=0\r?\n", shutdown):
        audit = v73.run_cli_cmd(qmp, "/bin/fips_sec_audit --crashes", "fipsos:/#", timeout=45)
        raise AssertionError(f"Firefox PID {ff_pid} did not exit cleanly\n{shutdown[-2000:]}\n{audit}")


def run_suite() -> None:
    print("=== FipSOs v10.17.0 Live RO USB Profile Persistence + Sustained MSE Pause/Seek Suite ===")
    iso = base.ISO_PATH
    assert os.path.isfile(iso), f"Missing ISO: {iso}"
    assert os.path.isfile(ff.NVME_IMG), f"Missing NVMe template: {ff.NVME_IMG}"

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fips_v1013_") as tmp:
        init_seg, frags, avc1 = generate_5s_fmp4_440hz(os.path.join(tmp, "daily_5s.mp4"))
        usb_img = os.path.join(tmp, "usb_persist_128m.img")
        create_fat32_usb_128m(usb_img)
        nvme_img = os.path.join(tmp, "nvme_ro.img")
        shutil.copyfile(ff.NVME_IMG, nvme_img)
        sata_img = os.path.join(tmp, "sata_ro.img")
        v73.create_raw_disk(sata_img, 2048)

        nvme_sha0 = digest(Path(nvme_img))
        sata_sha0 = digest(Path(sata_img))
        http_port = ff.pick_free_port()
        rig = DailyRig(http_port, init_seg, frags, avc1)
        ppm_files: list[str] = []

        try:
            # --- BOOT 1: Live RO + USB RW profile creation + MSE pause/seek/resume + 440Hz HDA ---
            print("\n=== Boot 1: Live RO + USB RW Profile + Multi-Segment MSE Pause/Seek/Resume ===")
            ser1 = os.path.join(ff.BUILD_DIR, "v10151_daily_boot1_serial.log")
            if os.path.exists(ser1):
                os.remove(ser1)
            wav1 = os.path.join(tmp, "hda_boot1.wav")
            qmp_port1 = ff.pick_free_port()
            base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = ser1
            base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port1
            base.DISK_PATH = v73.DISK_PATH = ff.SATA_IMG = sata_img
            v72.ARTIFACT_DIR = v73.ARTIFACT_DIR = ff.BUILD_DIR

            proc1 = subprocess.Popen(_qemu_cmd(iso, sata_img, nvme_img, usb_img, ser1, qmp_port1, wav1))
            qmp1 = None
            try:
                assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
                qmp1 = base.QmpClient(qmp_port1)
                cli1 = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp1, c, pat, timeout=t)

                cli1("uname -a", EXPECTED_VERSION)
                mounts = cli1("cat /proc/mounts", "/mnt/usb0 vfat rw")
                assert "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" in mounts, mounts
                assert "/dev/usb0" in mounts and "/mnt/usb0 vfat rw" in mounts, mounts
                ff.assert_quarantine_zero(qmp1, "boot1-init")

                # Negative Live RO & path-traversal security checks
                bad_ro = cli1("/bin/fips_firefox --profile /mnt/ext2/bad_ro")
                assert "Live RO" in bad_ro or "rechazada" in bad_ro or "solo lectura" in bad_ro, bad_ro
                bad_trav = cli1("/bin/fips_firefox --profile /mnt/usb0/../ext2/bad")
                assert "invalido" in bad_trav or "Uso:" in bad_trav or "Argumento" in bad_trav, bad_trav
                bad_rw = cli1("/bin/fips_firefox --rw-profile")
                assert "Live RO" in bad_rw or "rechazada" in bad_rw or "solo lectura" in bad_rw, bad_rw
                print("[PASS] Boot 1 rejected internal RO --profile, traversal .., and --rw-profile")

                # Optional for runs on the production USB, which excludes QA binaries.
                if os.getenv("FIPSOS_FAT_PROBE") == "1":
                    result = cli1("/bin/v10131_fat_probe.elf")
                    assert "[PASS] FAT32 ABI" in result, result
                    print("[PASS] FAT32 ABI on disposable USB")

                hw0 = cli1("cat /sys/fipsos/hwmon", "DMA_Bytes=")
                dma0 = int(re.search(r"DMA_Bytes=(\d+)", hw0)[1])
                perf0 = cli1("cat /proc/perf", "seccomp_traps:")
                sec0 = int(re.search(r"seccomp_traps:\s+(\d+)", perf0)[1])
                bans0 = int(re.search(r"firewall_auto_bans:\s+(\d+)", perf0)[1])

                off_gui = len(base.read_serial())
                v73.send_text_ext(qmp1, "gui\n")
                assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_gui)[0]
                time.sleep(0.5)
                w, h, _ = ff.dump_rgb(qmp1, "shot_v1013_pre1", ppm_files, save_png=False)
                qmp1.mouse_x, qmp1.mouse_y = w // 2, h // 2
                qmp1.send_combo(["meta_l", "t"])
                time.sleep(0.6)

                off_ff = len(base.read_serial())
                v73.send_text_ext(
                    qmp1,
                    f"/bin/fips_firefox --window-size 960,620 http://10.0.2.2:{http_port}/boot1 & > /dev/tty0\n",
                )
                assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff)[0], (
                    base.read_serial()[off_ff:][-2500:]
                )
                win1 = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
                assert win1, "Missing Boot 1 Wayland PID"
                assert "Live RO perfil USB persistente /mnt/usb0/fipsos_firefox_profile" in base.read_serial()[off_ff:]

                b1 = _wait_ev(rig, off_ff, "boot1_ready", 240.0)
                assert b1 == {"cookieOk": "1", "lsOk": "1", "mseOk": "1"}, b1
                print(f"[PASS] Boot 1 USB profile ready (cookie + localStorage + MSE): {b1}")

                # Click to start unmuted fMP4/MSE + pause 3s + Range fetch + seek + resume
                v72.move_mouse_to(qmp1, w // 2, h // 2)
                for down in (True, False):
                    qmp1.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": down}}]})
                    time.sleep(0.35)

                p_play = _wait_ev(rig, off_ff, "mse_playing", 180.0)
                _, _, rgb = ff.dump_rgb(qmp1, "shot_v1013_boot1_mse", ppm_files, save_png=True)
                assert not has_yellow_sandbox_banner(rgb, w, h), "Yellow sandbox banner detected!"
                p_pause = _wait_ev(rig, off_ff, "mse_paused", 60.0)
                p_res = _wait_ev(rig, off_ff, "mse_resumed", 90.0)
                p_done = _wait_ev(rig, off_ff, "mse_done", 150.0)
                print(
                    f"[PASS] Boot 1 MSE pause/seek/resume OK: play={p_play} pause={p_pause} "
                    f"resume={p_res} done={p_done} range_reqs={rig.range_requests}"
                )
                assert rig.range_requests >= 5, f"Expected >=5 HTTP Range fetches, got {rig.range_requests}"
                assert float(p_play["t"]) >= 0.4 and int(p_play["frames"]) > 0, p_play
                assert float(p_done["t"]) >= 3.4 and int(p_done["frames"]) > int(p_play["frames"]), (p_play, p_done)

                _close_firefox_and_gui(qmp1, off_ff, win1.group(1))

                ls_usb = cli1("ls /mnt/usb0/fipsos_firefox_profile", "user.js")
                assert "cookies.sqlite" in ls_usb and "user.js" in ls_usb, ls_usb
                hw1 = cli1("cat /sys/fipsos/hwmon", "DMA_Bytes=")
                dma1 = int(re.search(r"DMA_Bytes=(\d+)", hw1)[1])
                perf1 = cli1("cat /proc/perf", "seccomp_traps:")
                sec1 = int(re.search(r"seccomp_traps:\s+(\d+)", perf1)[1])
                bans1 = int(re.search(r"firewall_auto_bans:\s+(\d+)", perf1)[1])
                assert dma1 > dma0 + 32768, f"Expected HDA DMA growth: {dma0} -> {dma1}"
                assert sec1 > sec0, f"Expected Sandbox Level 4 seccomp activity: {sec0} -> {sec1}"
                assert bans1 == bans0, f"Unexpected firewall auto-bans: {bans0} -> {bans1}"
                b1_log = base.strip_ansi(base.read_serial())
                assert "OpenCubeb() failed" not in b1_log and "[OnMediaSinkAudioError]" not in b1_log, b1_log[-2000:]
                assert "[alsa] fips_pcm err" not in b1_log, b1_log[-2000:]
                ff.assert_quarantine_zero(qmp1, "boot1-end")
                no_internal_writes(qmp1, ("satadisk", "nvmedisk"))
                cli1("sync")
            finally:
                if qmp1 is not None:
                    try:
                        qmp1.cmd("quit")
                    except Exception:
                        pass
                    qmp1.close()
                proc1.wait(timeout=30)

            audible = check_hda_440hz(wav1)
            print(f"[PASS] Boot 1 HDA 440Hz WAV verified ({audible} audible windows), DMA +{dma1 - dma0} B")
            assert digest(Path(nvme_img)) == nvme_sha0, "Boot 1 modified internal NVMe!"
            assert digest(Path(sata_img)) == sata_sha0, "Boot 1 modified internal SATA!"

            # --- BOOT 2: Full Reboot into Live RO with SAME USB image -> cookie + localStorage survive ---
            print("\n=== Boot 2: Full Reboot Persistence Verification + --ephemeral RAM Isolation ===")
            rig.clear_events()
            ser2 = os.path.join(ff.BUILD_DIR, "v10151_daily_boot2_serial.log")
            if os.path.exists(ser2):
                os.remove(ser2)
            wav2 = os.path.join(tmp, "hda_boot2.wav")
            qmp_port2 = ff.pick_free_port()
            base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = ser2
            base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port2

            proc2 = subprocess.Popen(_qemu_cmd(iso, sata_img, nvme_img, usb_img, ser2, qmp_port2, wav2))
            qmp2 = None
            try:
                assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
                qmp2 = base.QmpClient(qmp_port2)
                cli2 = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp2, c, pat, timeout=t)

                cli2("uname -a", EXPECTED_VERSION)
                cli2("cat /proc/mounts", "/mnt/usb0 vfat rw")

                # 2A: Default launch auto-uses USB profile -> cookie & localStorage survived full reboot!
                off_g2 = len(base.read_serial())
                v73.send_text_ext(qmp2, "gui\n")
                assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g2)[0]
                time.sleep(0.5)
                qmp2.send_combo(["meta_l", "t"])
                time.sleep(0.6)

                off_ff2 = len(base.read_serial())
                v73.send_text_ext(
                    qmp2,
                    f"/bin/fips_firefox --window-size 960,620 http://10.0.2.2:{http_port}/boot2 & > /dev/tty0\n",
                )
                assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff2)[0], (
                    base.read_serial()[off_ff2:][-2500:]
                )
                win2 = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff2:])
                assert win2, "Missing Boot 2 Wayland PID"
                assert "Live RO perfil USB persistente /mnt/usb0/fipsos_firefox_profile" in base.read_serial()[off_ff2:]
                b2 = _wait_ev(rig, off_ff2, "boot2_persist", 240.0)
                http_ck2 = rig.seen_cookies.get("/boot2", "")
                print(f"[PASS] Boot 2 reboot persistence: HTTP Cookie='{http_ck2}' JS={b2}")
                assert f"{COOKIE_NAME}={COOKIE_VAL}" in http_ck2, f"Cookie lost across reboot: '{http_ck2}'"
                assert b2 == {"cookieOk": "1", "lsOk": "1"}, f"USB profile state lost across reboot: {b2}"
                _close_firefox_and_gui(qmp2, off_ff2, win2.group(1))

                # 2B: --ephemeral while USB is mounted -> RAM profile isolated + UsedFr delta == +0
                used_eph0 = v73.parse_used_frames(qmp2)
                off_g3 = len(base.read_serial())
                v73.send_text_ext(qmp2, "gui\n")
                assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g3)[0]
                time.sleep(0.5)
                qmp2.send_combo(["meta_l", "t"])
                time.sleep(0.6)

                off_eph = len(base.read_serial())
                v73.send_text_ext(
                    qmp2,
                    f"/bin/fips_firefox --ephemeral --window-size 960,620 http://10.0.2.2:{http_port}/ephemeral & > /dev/tty0\n",
                )
                assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_eph)[0], (
                    base.read_serial()[off_eph:][-2500:]
                )
                win3 = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_eph:])
                assert win3, "Missing Ephemeral Wayland PID"
                assert "Live RO perfil RAM /tmp/fips_live_profile" in base.read_serial()[off_eph:]
                eph = _wait_ev(rig, off_eph, "eph_clean", 240.0)
                http_eph = rig.seen_cookies.get("/ephemeral", "")
                print(f"[PASS] Boot 2 --ephemeral isolation: HTTP Cookie='{http_eph}' JS={eph}")
                assert COOKIE_VAL not in http_eph and eph == {"cookieOk": "0", "lsOk": "0"}, (http_eph, eph)
                _close_firefox_and_gui(qmp2, off_eph, win3.group(1))

                used_eph1 = v73.parse_used_frames(qmp2)
                eph_delta = used_eph1 - used_eph0
                print(f"[PASS] Boot 2 --ephemeral UsedFr: {used_eph0} -> {used_eph1} (delta={eph_delta:+d})")
                assert eph_delta == 0, f"Ephemeral Live RO leaked frames: {eph_delta:+d}"
                ff.assert_quarantine_zero(qmp2, "boot2-end")
                no_internal_writes(qmp2, ("satadisk", "nvmedisk"))
            finally:
                if qmp2 is not None:
                    try:
                        qmp2.cmd("quit")
                    except Exception:
                        pass
                    qmp2.close()
                proc2.wait(timeout=30)

            assert digest(Path(nvme_img)) == nvme_sha0, "Boot 2 modified internal NVMe!"
            assert digest(Path(sata_img)) == sata_sha0, "Boot 2 modified internal SATA!"
            print("[PASS] Live RO verified across BOTH reboots: 0 bytes written to SATA/NVMe (QMP + SHA-256)")
            print("=== ALL FipSOs v10.17.0 DAILY FIREFOX USB PERSISTENCE & MSE TESTS PASSED ===")
        finally:
            rig.close()
            for p in ppm_files:
                if os.path.exists(p):
                    os.remove(p)


if __name__ == "__main__":
    run_suite()
