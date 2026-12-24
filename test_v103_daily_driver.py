"""v10.8.0 — exercise cyclic HDA and Gecko against a disposable copy of the v102 fixture."""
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
const reports = [];
function report(x){
  const img=new Image(); reports.push(img); img.src='/event/'+x;
}
song.onloadedmetadata=()=>report('metadata');
song.oncanplay=()=>report('canplay');
song.onwaiting=()=>report('waiting');
document.cookie='fips103=ok; max-age=86400';
document.addEventListener('DOMContentLoaded',()=>report('dom-ready'));
song.onplaying=()=>report('playing');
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
        if event in ("cpu-4", "playing", "ended") and "audio-error" in events: break
        time.sleep(.2)
    if event not in events:
        audio = [line for line in base.read_serial().splitlines()
                 if re.search("alsa|HDA|DMA timeout|cubeb|seccomp|Sandbox: bad read", line, re.I)]
        raise AssertionError((event, events, audio[-12:]))


def serial(marker, offset, seconds=40):
    assert base.wait_for_serial(marker, timeout=seconds, offset=offset)[0], (
        marker, base.read_serial()[offset:][-1800:])


def audio_snapshot(cli, starts):
    hw = cli("cat /sys/fipsos/hwmon")
    counters = {k: int(v) for k, v in re.findall(r"(DMA_Bytes|OSD0_\w+)=(\d+)", hw)}
    assert counters["OSD0_Starts"] == counters["OSD0_Resets"] == starts, counters
    assert counters["OSD0_RUN"] == 0, counters
    status = cli("/bin/beep --status")
    assert "PLAYED" in status and f"OSD0_Starts={starts}" in status, status
    dma = counters["DMA_Bytes"]
    assert re.search(rf"DMA_Bytes={dma}\b", status), (status, counters)
    assert "DMA timeout" not in base.read_serial()
    return dma, counters["OSD0_Writes"]


def check_cyclic_dma(cli):
    assert re.search(r"DMA_Bytes=0\b", cli("/bin/beep --status"))
    output = cli("/bin/beep --check-dsp")
    assert "DSP checks passed" in output, output
    samples = re.findall(r"blocks=(\d+) DMA_Bytes=(\d+) OSD0_Starts=(\d+)", output)
    assert [int(n) for n, _, _ in samples] == [24, 48, 72], output
    counts = [int(n) for _, n, _ in samples]
    assert 0 < counts[0] < counts[1] < counts[2], samples
    assert all(int(starts) == 1 for _, _, starts in samples), samples
    time.sleep(1)
    dma, writes = audio_snapshot(cli, 1)
    assert dma >= 72 * 480 * 4 and dma >= counts[-1] and writes >= 72, (dma, writes)
    print(f"[PASS] OSD0 DMA_Bytes={counts} -> {dma}, {writes} writes, one SRST/RUN, idle stop")
    return dma, writes


def check_audio_signal(path):
    # Measure the actual HDA output, excluding the silent DSP checks and preroll.
    # A 50 ms window spans 22 whole cycles at 440 Hz, independent of phase.
    with wave.open(path, "rb") as audio:
        assert audio.getparams()[:3] == (2, 2, 48000), audio.getparams()
        window = 2400
        basis = [complex(math.cos(i * 2*math.pi*440/48000), math.sin(i * 2*math.pi*440/48000))
                 for i in range(window)]
        audible = 0
        while data := audio.readframes(window):
            if not any(data):
                continue
            stereo = struct.iter_unpack("<hh", data)
            amplitude = abs(sum((l + r) * z for (l, r), z in zip(stereo, basis))) / window
            if amplitude > 100:
                audible += 1
        assert audible >= 10, f"Only {audible} windows with the Firefox 440 Hz signal"
        print(f"[PASS] QEMU HDA output contains 440 Hz in {audible} windows of 50 ms")
        return audible


def boot(disk, port, reopen=False, audio_path=None):
    ff.QMP_PORT = 4633
    ff.SERIAL_LOG = os.path.join(ff.BUILD_DIR, "v1071_daily_reboot.log" if reopen else "v1071_daily_serial.log")
    v73.SERIAL_LOG = ff.SERIAL_LOG
    v73.QMP_PORT = ff.QMP_PORT
    v73.create_raw_disk(ff.SATA_IMG, 2048)
    proc = ff.launch_qemu(disk, 4096, 4, daily_copy=True, audio_path=audio_path)
    q = None
    try:
        # Wait for the guest before starting the short QMP socket handshake.
        serial("fipsos:/#", 0, 90)
        q = base.QmpClient(ff.QMP_PORT)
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
            assert "failed with error 10" not in base.read_serial()
            wait("cookie-restored", 3)
            ff.assert_quarantine_zero(q, "after reopening")
            print("[PASS] profile, HTTP cookie and Downloads after reboot")
            return
        assert "10.8.0-FipSOs" in cli("uname -a")
        run = "/bin/docker run --wayland " + ROOT + " /bin/busybox "
        cpus = cli(run + "nproc")
        assert re.search(r"(?m)^\s*4\s*$", cpus), cpus
        for name in ("online", "possible"):
            assert "0-3" in cli(run + "cat /sys/devices/system/cpu/" + name)
        print("[PASS] nproc=4 online=0-3")
        initial_dma, initial_writes = check_cyclic_dma(cli)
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
        # TCG can spend minutes initializing Gecko and its sandboxed decoder.
        # Track DOM readiness separately from window.onload (includes WAV preload).
        wait("dom-ready", 240)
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
        # Require both HTMLMediaElement events and verify the captured PCM below.
        wait("playing", 300)
        wait("ended", 300)
        # Round-trip via the native terminal and shell. A Gecko-local paste
        # cannot supply the suffix added in the other process.
        q.send_combo(["meta_l", "t"])
        time.sleep(1)
        v73.send_text_ext(q, "echo ")
        q.send_combo(["ctrl", "v"])
        serial("[ui_clipboard] get len=7", off)
        echo_off = len(base.read_serial())
        v73.send_text_ext(q, "term\n")
        serial("[ui_terminal::exec] echo", echo_off)
        # Wait for the PTY to render the echoed value. Under TCG the command
        # line itself may still be the last visible line when Enter returns.
        for _ in range(8):
            time.sleep(1)
            copied = len(base.read_serial())
            q.send_combo(["ctrl", "shift", "c"])
            if base.wait_for_serial("[ui_clipboard] set len=11", timeout=3, offset=copied)[0]:
                break
        else:
            raise AssertionError(base.read_serial()[echo_off:][-1200:])
        events.remove("clicked")
        click_page(965)  # outside the terminal, within the Firefox content area
        wait("clicked")
        time.sleep(1)
        q.send_combo(["ctrl", "v"])
        wait("paste-FIPS103term")
        print("[PASS] Firefox -> Terminal -> Firefox clipboard")
        print("[PASS] HTML5 ended")
        # Ctrl+Q during an outstanding download opens a modal dialog under TCG.
        # Observe the completed file through the native shell before quitting.
        q.send_combo(["meta_l", "t"])
        time.sleep(1)
        for _ in range(10):
            saved = len(base.read_serial())
            v73.send_text_ext(q, "cat /mnt/ext2/Downloads/fips103.bin > /dev/tty0\n")
            if base.wait_for_serial("FIPS103-DOWNLOAD", timeout=6, offset=saved)[0]:
                break
        else:
            raise AssertionError(base.read_serial()[-1400:])
        events.remove("clicked")
        click_page(965)
        wait("clicked")
        time.sleep(1)
        off = len(base.read_serial())
        q.send_combo(["ctrl", "q"])
        serial("[fips_firefox] Firefox exit=0", off, 360)
        off = len(base.read_serial())
        q.send_combo(["meta_l", "q"])
        serial("fipsos:/#", off, 60)
        time.sleep(2)
        assert "failed with error 10" not in base.read_serial()
        dma, writes = audio_snapshot(cli, 2)
        assert dma - initial_dma >= 48000 * 4 and writes - initial_writes >= 100, (dma, writes)
        print(f"[PASS] Firefox /dev/audio DMA_Bytes=+{dma-initial_dma}, "
              f"{writes-initial_writes} writes, one new SRST/RUN, no DMA timeout")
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
                audio_path = os.path.join(tmp, "hda.wav")
                boot(disk, httpd.server_port, audio_path=audio_path)
                audible = check_audio_signal(audio_path)
                boot(disk, httpd.server_port, True)
            finally:
                httpd.shutdown()
        part = os.path.join(tmp, "ext2.img")
        subprocess.run(["dd", "if="+disk, "of="+part, "bs=1M", "skip=9", "count=2048",
                        "conv=sparse", "status=none"], check=True)
        subprocess.run(["e2fsck", "-fn", part], check=True)
        print("[PASS] clean ext2")
        check_profile(part, tmp)
        print(f"[PASS] HDA 440 Hz in {audible} windows, UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0")


if __name__ == "__main__":
    main()
