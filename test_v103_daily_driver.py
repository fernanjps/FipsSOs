"""v10.3 — run real Gecko against a disposable, writable copy of the v102 fixture."""
import http.server
import io
import math
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import wave

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73

ROOT = "/mnt/ext2/containers/alpine_firefox-rootfs"
PROFILE = ROOT + "/root/.mozilla/firefox/fipsos.default"
events = []
page = b"""<!doctype html><meta charset="utf-8"><body style="min-height:100vh">
<textarea id="field">FIPS103</textarea>
<audio id="song" preload="auto" src="/pcm.wav"></audio>
<script>
function report(x){new Image().src='/event/'+x}
document.cookie='fips103=ok; max-age=86400';
song.onended=()=>report('ended');
song.onerror=()=>report('audio-error');
document.onclick=()=>{
  if (!song.ended) song.play().catch(e=>report(e.name));
  field.focus(); field.select(); report('clicked');
};
field.onpaste=e=>{
  report('paste-'+e.clipboardData.getData('text/plain'));
  let a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob(['FIPS103-DOWNLOAD'],{type:'application/octet-stream'}));
  a.download='fips103.bin';
  a.onclick=e=>e.stopPropagation();
  a.click();
};
window.onload=()=>report('cpu-'+navigator.hardwareConcurrency);
</script>"""
tone = io.BytesIO()
with wave.open(tone, "wb") as f:
    f.setparams((2, 2, 48000, 0, "NONE", ""))
    f.writeframes(b"".join(struct.pack("<h", int(3000 * math.sin(2*math.pi*i*440/48000))) * 2
                           for i in range(48000)))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/event/") and "Firefox/" in self.headers.get("User-Agent", ""):
            events.append(self.path[7:])
        if self.path == "/reopen" and "Firefox/" in self.headers.get("User-Agent", ""):
            if "fips103=ok" in self.headers.get("Cookie", "").split("; "):
                events.append("cookie-restored")
        wav = self.path == "/pcm.wav"
        data = tone.getvalue() if wav else page if self.path == "/" else b"<body>ok</body>"
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "audio/wav" if wav else "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def wait(event, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end and event not in events:
        if event == "ended" and "audio-error" in events: break
        time.sleep(.2)
    assert event in events, (event, events)


def serial(marker, offset, seconds=40):
    assert base.wait_for_serial(marker, timeout=seconds, offset=offset)[0], (
        marker, base.read_serial()[offset:][-1800:])


def boot(disk, port, reopen=False):
    ff.QMP_PORT = 4633
    ff.SERIAL_LOG = os.path.join(ff.BUILD_DIR, "v103_reboot.log" if reopen else "v103_firefox_serial.log")
    v73.SERIAL_LOG = ff.SERIAL_LOG
    v73.QMP_PORT = ff.QMP_PORT
    v73.create_raw_disk(ff.SATA_IMG, 2048)
    proc = ff.launch_qemu(disk, 4096, 4, daily_copy=True)
    q = None
    try:
        q = base.QmpClient(ff.QMP_PORT)
        serial("fipsos:/#", 0, 90)
        cli = lambda cmd: v73.run_cli_cmd(q, cmd, timeout=45)
        ff.assert_quarantine_zero(q, "boot")
        if reopen:
            assert "FIPS103-DOWNLOAD" in cli("cat /mnt/ext2/Downloads/fips103.bin")
            listing = cli("ls " + PROFILE)
            for name in ["cookies.sqlite", "places.sqlite", "prefs.js", "sessionstore"]:
                assert name in listing, listing
            cmd = ("/bin/fips_firefox --headless --window-size 800,600 "
                   f"--screenshot /tmp/reopen.png http://10.0.2.2:{port}/reopen")
            out = v73.run_cli_cmd(q, cmd, timeout=300)
            assert "[fips_firefox] Firefox exit=0" in out, out[-1400:]
            wait("cookie-restored", 3)
            ff.assert_quarantine_zero(q, "after reopening")
            print("[PASS] profile, HTTP cookie and Downloads after reboot")
            return
        assert "10.3.0-FipSOs" in cli("uname -a")
        run = "/bin/docker run --wayland " + ROOT + " /bin/busybox "
        cpus = cli(run + "nproc")
        assert re.search(r"(?m)^\s*4\s*$", cpus), cpus
        for name in ("online", "possible"):
            assert "0-3" in cli(run + "cat /sys/devices/system/cpu/" + name)
        print("[PASS] nproc=4 online=0-3")
        assert re.search(r"DMA_Bytes=0\b", cli("/bin/beep --status"))
        for warmup in (True, False):
            off = len(base.read_serial())
            v73.send_text_ext(q, "gui\n")
            serial("activo en /run/user/0/wayland-0", off)
            time.sleep(1)
            if warmup:
                off = len(base.read_serial())
                q.send_combo(["meta_l", "q"])
                serial("fipsos:/#", off)
                before = v73.parse_used_frames(q)
        q.mouse_x, q.mouse_y = 640, 400
        q.send_combo(["meta_l", "t"])
        time.sleep(1)
        off = len(base.read_serial())
        v73.send_text_ext(q, f"/bin/fips_firefox http://10.0.2.2:{port}/ & > /dev/tty0\n")
        deadline = time.monotonic() + 300
        while "[wayland] Ventana Wayland wid=" not in base.read_serial()[off:]:
            assert time.monotonic() < deadline and "Firefox exit=" not in base.read_serial()[off:], base.read_serial()[-1800:]
            time.sleep(1)
        wait("cpu-4", 240)
        time.sleep(3)
        def click_page(x):
            v72.move_mouse_to(q, x, 405)
            for down in (True, False):
                q.cmd("input-send-event", {"events": [
                    {"type": "btn", "data": {"button": "left", "down": down}}]})
                time.sleep(.65)
        click_page(650)
        wait("clicked")
        time.sleep(2)
        q.send_combo(["ctrl", "a"])
        time.sleep(.8)
        off = len(base.read_serial())
        q.send_combo(["ctrl", "c"])
        serial("[ui_clipboard] set len=7", off)
        wait("ended", 180)
        # Round-trip via the native terminal and shell. A Gecko-local paste
        # cannot supply the suffix added in the other process.
        q.send_combo(["meta_l", "t"])
        time.sleep(1)
        v73.send_text_ext(q, "echo ")
        q.send_combo(["ctrl", "v"])
        serial("[ui_clipboard] get len=7", off)
        v73.send_text_ext(q, "term\n")
        time.sleep(2)
        q.send_combo(["ctrl", "shift", "c"])
        serial("[ui_clipboard] set len=11", off)
        events.remove("clicked")
        click_page(965)  # outside the terminal, within the Firefox content area
        wait("clicked")
        time.sleep(1)
        q.send_combo(["ctrl", "v"])
        wait("paste-FIPS103term")
        print("[PASS] Firefox -> Terminal -> Firefox clipboard")
        time.sleep(8)
        print("[PASS] HTML5 ended")
        q.send_combo(["ctrl", "q"])
        serial("[fips_firefox] Firefox exit=0", off, 360)
        off = len(base.read_serial())
        q.send_combo(["meta_l", "q"])
        serial("fipsos:/#", off, 60)
        time.sleep(2)
        hw = cli("cat /sys/fipsos/hwmon")
        dma = re.search(r"DMA_Bytes=(\d+)", hw)
        assert dma and int(dma[1]) > 0, hw
        status = cli("/bin/beep --status")
        assert re.search(r"DMA_Bytes=" + dma[1] + r"\b", status) and "PLAYED" in status, status
        print("[PASS] /dev/audio", dma[0])
        ff.assert_quarantine_zero(q, "after audio")
        delta = v73.parse_used_frames(q) - before
        assert delta == 0, delta
        print("[PASS] UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0")
    finally:
        v73.stop_qemu(proc, q)


def check_profile(part, tmp):
    # Read the files after both QEMU processes have released the disk.
    profile = PROFILE.removeprefix("/mnt/ext2")
    for db in ("cookies.sqlite", "places.sqlite"):
        dest = os.path.join(tmp, db)
        for suffix in ("", "-wal"):
            name = db + suffix
            subprocess.run(["debugfs", "-R", f"dump {profile}/{name} {dest}{suffix}", part],
                           capture_output=True, check=True)
        conn = sqlite3.connect("file:" + dest + "?mode=ro", uri=True)
        try:
            assert conn.execute("PRAGMA quick_check").fetchone() == ("ok",)
            if db == "cookies.sqlite":
                row = conn.execute("SELECT value FROM moz_cookies WHERE name='fips103'").fetchone()
                assert row == ("ok",), row
            else:
                assert conn.execute("SELECT 1 FROM moz_places WHERE url LIKE 'http://10.0.2.2:%'").fetchone()
        finally:
            conn.close()
    print("[PASS] reopened Firefox history and cookie databases")


def main():
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        disk = os.path.join(tmp, "daily.img")
        shutil.copyfile(ff.NVME_IMG, disk)
        ff.SATA_IMG = os.path.join(tmp, "sata.img")
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                boot(disk, httpd.server_port)
                boot(disk, httpd.server_port, True)
            finally:
                httpd.shutdown()
        part = os.path.join(tmp, "ext2.img")
        subprocess.run(["dd", "if="+disk, "of="+part, "bs=1M", "skip=9", "count=2048",
                        "conv=sparse", "status=none"], check=True)
        subprocess.run(["e2fsck", "-fn", part], check=True)
        print("[PASS] clean ext2")
        check_profile(part, tmp)


if __name__ == "__main__":
    main()
