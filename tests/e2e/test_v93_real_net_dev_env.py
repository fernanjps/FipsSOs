#!/usr/bin/env python3
"""FipSOs v9.3 E2E Verification: Real e1000/e1000e, Routed External IPv4 + CNAME DNS, & Native fips-cc."""

import os
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import http.server

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73


def create_blank_disk(path: str, mb: int = 32):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(mb * 1024 * 1024)

LOG_PREFIX = os.path.join("build", os.environ.get("FIPSOS_V93_LOG_PREFIX", "v931_v93"))
SATA_DISK = f"{LOG_PREFIX}_disk.img"
MIN_VERSION = (9, 3, 1)

GW_MAC = bytes.fromhex("02aabbcc8802")
DNS_MAC = bytes.fromhex("02aabbcc8803")
CLIENT_IP = socket.inet_aton("192.168.88.15")
MASK_IP = socket.inet_aton("255.255.255.0")
GW_IP = socket.inet_aton("192.168.88.2")
DNS_IP = socket.inet_aton("192.168.88.3")
EXT_IP = socket.inet_aton("203.0.113.10")


def ip_csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def l4_csum(src: bytes, dst: bytes, proto: int, l4: bytes) -> int:
    pseudo = src + dst + struct.pack("!BBH", 0, proto, len(l4))
    return ip_csum(pseudo + l4)


def build_ipv4(src_mac: bytes, dst_mac: bytes, src_ip: bytes, dst_ip: bytes, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, 64, proto, 0, src_ip, dst_ip)
    hdr = hdr[:10] + struct.pack("!H", ip_csum(hdr)) + hdr[12:]
    return dst_mac + src_mac + b"\x08\x00" + hdr + payload


def encode_dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"


class VirtualRoutedNet:
    """Minimal L2 Ethernet + DHCP + ARP + ICMP + DNS(CNAME->A) + TCP SYN-ACK router for QEMU -netdev socket."""

    def __init__(self, port: int):
        self.port = port
        self.stop_ev = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(1)
        self.srv.settimeout(0.2)
        self.sock = None
        self.client_mac = None
        self.ext_via_gw_seen = False
        self.burst_sent = False
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        for s in (self.sock, self.srv):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self.thread.join(timeout=3.0)

    def _send(self, frame: bytes):
        if len(frame) < 60:
            frame += b"\x00" * (60 - len(frame))
        self.sock.sendall(struct.pack("!I", len(frame)) + frame)

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n and not self.stop_ev.is_set():
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _run(self):
        while not self.stop_ev.is_set() and not self.sock:
            try:
                conn, _ = self.srv.accept()
                conn.settimeout(0.2)
                self.sock = conn
            except socket.timeout:
                continue
            except OSError:
                return
        if not self.sock:
            return

        while not self.stop_ev.is_set():
            try:
                hdr = self._recv_exact(4)
                flen = struct.unpack("!I", hdr)[0]
                if flen == 0 or flen > 2048:
                    continue
                frame = self._recv_exact(flen)
                self._handle(frame)
            except socket.timeout:
                continue
            except (EOFError, OSError):
                break

    def _handle(self, frame: bytes):
        if len(frame) < 14:
            return
        dst_mac, src_mac, eth = frame[0:6], frame[6:12], struct.unpack("!H", frame[12:14])[0]
        if eth == 0x0806 and len(frame) >= 42:
            op = struct.unpack("!H", frame[20:22])[0]
            spa, tpa = frame[28:32], frame[38:42]
            if op == 1 and tpa in (GW_IP, DNS_IP):
                mac = GW_MAC if tpa == GW_IP else DNS_MAC
                arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, mac, tpa, src_mac, spa)
                self._send(src_mac + mac + b"\x08\x06" + arp)
            return

        if eth != 0x0800 or len(frame) < 34:
            return
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        src_ip, dst_ip = frame[26:30], frame[30:34]
        l4 = frame[14 + ihl:]

        if proto == 17 and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            if sport == 68 and dport == 67 and len(l4) >= 8 + 240:
                self._handle_dhcp(src_mac, l4[8:])
            elif dport == 53 and dst_ip == DNS_IP:
                self._handle_dns(src_mac, src_ip, sport, l4[8:])
        elif proto == 1 and len(l4) >= 8 and dst_ip == EXT_IP:
            if dst_mac == GW_MAC:
                self.ext_via_gw_seen = True
            if l4[0] == 8:
                rep = struct.pack("!BBH", 0, 0, 0) + l4[4:]
                rep = rep[:2] + struct.pack("!H", ip_csum(rep)) + rep[4:]
                self._send(build_ipv4(GW_MAC, src_mac, EXT_IP, src_ip, 1, rep))
        elif proto == 6 and len(l4) >= 20 and dst_ip == EXT_IP:
            if dst_mac == GW_MAC:
                self.ext_via_gw_seen = True
            sport, dport, seq, ack, doff, flags = struct.unpack("!HHIIBB", l4[:14])
            if (flags & 0x02) and dport == 80:
                tcp = struct.pack("!HHIIBBHHH", 80, sport, 0x10203040, seq + 1, 5 << 4, 0x12, 65535, 0, 0)
                tcp = tcp[:16] + struct.pack("!H", l4_csum(EXT_IP, src_ip, 6, tcp)) + tcp[18:]
                self._send(build_ipv4(GW_MAC, src_mac, EXT_IP, src_ip, 6, tcp))

    def _handle_dhcp(self, cmac: bytes, bootp: bytes):
        xid = bootp[4:8]
        opts = bootp[240:]
        mtype = None
        i = 0
        while i < len(opts):
            c = opts[i]
            if c == 255:
                break
            if c == 0:
                i += 1
                continue
            l = opts[i + 1]
            if c == 53 and l == 1:
                mtype = opts[i + 2]
            i += 2 + l
        if mtype not in (1, 3):
            return
        reply_type = 2 if mtype == 1 else 5
        self.client_mac = cmac
        hdr = bytearray(240)
        hdr[0:3] = b"\x02\x01\x06"
        hdr[4:8] = xid
        hdr[10:12] = b"\x80\x00"
        hdr[16:20] = CLIENT_IP
        hdr[20:24] = GW_IP
        hdr[28:34] = cmac
        hdr[236:240] = bytes([0x63, 0x82, 0x53, 0x63])
        ropts = bytes([
            53, 1, reply_type,
            54, 4, *GW_IP,
            51, 4, 0, 0, 0x0E, 0x10,
            1, 4, *MASK_IP,
            3, 4, *GW_IP,
            6, 4, *DNS_IP,
            255,
        ])
        pkt = bytes(hdr) + ropts
        udp = struct.pack("!HHHH", 67, 68, 8 + len(pkt), 0) + pkt
        udp = udp[:6] + struct.pack("!H", l4_csum(GW_IP, b"\xff\xff\xff\xff", 17, udp)) + udp[8:]
        self._send(build_ipv4(GW_MAC, b"\xff" * 6, GW_IP, b"\xff\xff\xff\xff", 17, udp))
        if reply_type == 5 and not self.burst_sent:
            self.burst_sent = True
            for n in range(64):
                noise = b"\xff\xff\xff\xff\xff\xff" + GW_MAC + b"\x88\xb5" + f"BURST_{n:03d}".ljust(46, ".").encode()
                self._send(noise)

    def _handle_dns(self, cmac: bytes, cip: bytes, sport: int, dns: bytes):
        if len(dns) < 12:
            return
        txid = dns[0:2]
        q_end = 12
        while q_end < len(dns) and dns[q_end] != 0:
            q_end += 1 + dns[q_end]
        q_end += 5
        question = dns[12:q_end]
        cname_wire = encode_dns_name("cdn.fipsos.test")
        ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_wire)) + cname_wire
        ans2 = cname_wire + struct.pack("!HHIH", 1, 1, 60, 4) + EXT_IP
        resp = txid + struct.pack("!HHHHH", 0x8180, 1, 2, 0, 0) + question + ans1 + ans2
        udp = struct.pack("!HHHH", 53, sport, 8 + len(resp), 0) + resp
        udp = udp[:6] + struct.pack("!H", l4_csum(DNS_IP, cip, 17, udp)) + udp[8:]
        self._send(build_ipv4(DNS_MAC, cmac, DNS_IP, cip, 17, udp))


def detect_host_ext_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127.") and not ip.startswith("192.168.88."):
            return ip
    except OSError:
        pass
    finally:
        s.close()
    return "192.168.88.2"


def generate_tls_fixture(tmpdir: str, ext_ip: str):
    ca_key = os.path.join(tmpdir, "ca.key")
    ca_crt = os.path.join(tmpdir, "ca.pem")
    srv_key = os.path.join(tmpdir, "srv.key")
    srv_csr = os.path.join(tmpdir, "srv.csr")
    srv_crt = os.path.join(tmpdir, "srv.crt")
    ext_cfg = os.path.join(tmpdir, "ext.cnf")
    with open(ext_cfg, "w", encoding="utf-8") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=IP:{ext_ip},IP:192.168.88.2,IP:127.0.0.1\n"
        )
    for cmd in (
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key],
        ["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", "/CN=FipSOs-v93-CA", "-days", "30", "-sha256", "-out", ca_crt],
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key],
        ["openssl", "req", "-new", "-key", srv_key, "-subj", f"/CN={ext_ip}", "-out", srv_csr],
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", srv_crt, "-days", "30", "-sha256", "-extfile", ext_cfg],
    ):
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ca_crt, srv_crt, srv_key


def start_https_server(srv_crt: str, srv_key: str):
    html = b"<html><head><title>FipSOs v9.3 Routed</title></head><body><h1>HTTPS Externo OK</h1></body></html>"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, *_args):
            pass

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(srv_crt, srv_key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def parse_version(text: str):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", text)
    assert m, f"No se encontro version en: {text!r}"
    return tuple(int(g) for g in m.groups())


def run_phase_a_e1000_routed():
    print("[v9.3] === Fase A: e1000 + Router L2 Virtual (192.168.88.0/24 -> 203.0.113.10 + CNAME) ===")
    create_blank_disk(SATA_DISK, 32)
    sock_port = 4581
    qmp_port = 4582
    serial_log = f"{LOG_PREFIX}_phase_a_serial.log"
    base.SERIAL_LOG = v73.SERIAL_LOG = serial_log
    if os.path.exists(serial_log):
        os.remove(serial_log)

    router = VirtualRoutedNet(sock_port)
    router.start()
    cmd = [
        "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-boot", "order=d", "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_DISK},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"socket,id=net0,connect=127.0.0.1:{sock_port}",
        "-device", "e1000,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none", "-no-reboot", "-no-shutdown",
    ]
    with open(f"{LOG_PREFIX}_phase_a_qemu.log", "wb") as qlog:
        proc = subprocess.Popen(cmd, stdout=qlog, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    try:
        qmp = base.QmpClient(qmp_port)
        booted, _ = base.wait_for_serial("fipsos:/#", timeout=35.0)
        assert booted, base.read_serial()[-1200:]
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "9.3.1-FipSOs")
        assert parse_version(uname_out) >= MIN_VERSION
        status = v73.run_cli_cmd(qmp, "netcfg status", "Link=UP")
        assert "NIC=e1000 |" in status and re.search(r"LEASE=[1-9]\d*s", status), status

        before = v73.parse_used_frames(qmp)
        sys_net = v73.run_cli_cmd(qmp, "cat /sys/fipsos/net", "STATE=DHCP_OK")
        assert "IP=192.168.88.15" in sys_net and "GW=192.168.88.2" in sys_net
        rx_m = re.search(r"RX=(\d+)", sys_net)
        assert rx_m and int(rx_m.group(1)) > 50, f"RX esperado > 50 tras rafaga: {sys_net}"

        ping_out = v73.run_cli_cmd(qmp, "ping 203.0.113.10 2", "2 received")
        assert "2 packets transmitted, 2 received" in ping_out
        assert router.ext_via_gw_seen, "La trama hacia IP externa 203.0.113.10 no uso MAC del gateway"

        diag_out = v73.run_cli_cmd(qmp, "netcfg diag www.fipsos.test 80", "CONECTADO")
        assert "eth0 (e1000)" in diag_out and "Link=UP" in diag_out, diag_out
        assert re.search(r"\bTX=[1-9]\d* RX=[1-9]\d*\b", diag_out), diag_out
        assert "CNAME cdn.fipsos.test -> A 203.0.113.10" in diag_out, diag_out
        assert "TCP 203.0.113.10:80: CONECTADO" in diag_out, diag_out

        # Measure steady-state UsedFr delta across routed ping + netcfg diag (after shell stack warmup)
        before2 = v73.parse_used_frames(qmp)
        v73.run_cli_cmd(qmp, "ping 203.0.113.10 1", "1 received")
        v73.run_cli_cmd(qmp, "netcfg diag www.fipsos.test 80", "CONECTADO")
        after = v73.parse_used_frames(qmp)
        assert after - before2 == 0, f"Phase A UsedFr delta={after - before2} != 0 (raw={after - before})"
        print("[v9.3.1] Fase A OK (e1000 Link=UP, DHCP, TX/RX, ruteo y DNS), UsedFr delta = +0 frames")
    finally:
        router.stop()
        proc.terminate()
        proc.wait(timeout=5)


def run_phase_b_e1000e_and_fips_cc():
    print("[v9.3] === Fase B: e1000e + HTTPS Externo + FipSBrowser + fips-cc Nativo ===")
    create_blank_disk(SATA_DISK, 32)
    ext_ip = detect_host_ext_ip()
    serial_log = f"{LOG_PREFIX}_phase_b_serial.log"
    base.SERIAL_LOG = v73.SERIAL_LOG = serial_log
    if os.path.exists(serial_log):
        os.remove(serial_log)

    with tempfile.TemporaryDirectory() as tmpdir:
        ca_crt, srv_crt, srv_key = generate_tls_fixture(tmpdir, ext_ip)
        srv = start_https_server(srv_crt, srv_key)
        https_port = srv.server_address[1]
        with open(ca_crt, "r", encoding="utf-8") as f:
            ca_pem = f.read()

        cmd = [
            "qemu-system-x86_64", "-M", "q35", "-cpu", "EPYC,+hypervisor,+avx2", "-smp", "2", "-m", "512M",
            "-boot", "order=d", "-cdrom", base.ISO_PATH,
            "-drive", f"id=satadisk,file={SATA_DISK},format=raw,if=none",
            "-device", "ide-hd,drive=satadisk,bus=ide.0",
            "-netdev", "user,id=net0,net=192.168.88.0/24,dhcpstart=192.168.88.15",
            "-device", "e1000e,netdev=net0",
            "-serial", f"file:{serial_log}",
            "-qmp", "tcp:127.0.0.1:4583,server,nowait",
            "-display", "none", "-no-reboot", "-no-shutdown",
        ]
        with open(f"{LOG_PREFIX}_phase_b_qemu.log", "wb") as qlog:
            proc = subprocess.Popen(cmd, stdout=qlog, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        try:
            qmp = base.QmpClient(4583)
            booted, _ = base.wait_for_serial("fipsos:/#", timeout=35.0)
            assert booted, base.read_serial()[-1200:]
            sys_net = v73.run_cli_cmd(qmp, "cat /sys/fipsos/net", "STATE=DHCP_OK")
            assert "IP=192.168.88.15" in sys_net and "NIC=e1000e" in sys_net

            # Stage CA pem in /tmp/v93-ca.pem
            for line in ca_pem.strip().splitlines():
                v73.run_cli_cmd(qmp, f"echo '{line}' >> /tmp/v93-ca.pem", "fipsos:/#", timeout=5.0)

            before = v73.parse_used_frames(qmp)
            fetch_out = v73.run_cli_cmd(
                qmp, f"/bin/fips_fetch.elf https://{ext_ip}:{https_port}/ --ca /tmp/v93-ca.pem",
                "HTTPS Externo OK", timeout=20.0
            )
            assert "HTTPS Externo OK" in fetch_out

            # Native fips-cc workflow: copy example, edit one line, compile with fips-cc, run
            v73.run_cli_cmd(qmp, "cat /usr/share/examples/hello_sdk.c > /tmp/user_app.c", "salida redirigida")
            edited_lines = [
                "#include <stdio.h>",
                "#include <fipsos/fips_str.h>",
                "#include <fipsos/fips_json.h>",
                "#include <fipsos/fips_sys.h>",
                "int main(void) {",
                "    char msg[64]; fips_buf_t b; fips_buf_init(&b, msg, sizeof(msg));",
                '    fips_buf_append_cstr(&b, "Hola v9.3 desde fips-cc!");',
                "    char jbuf[128]; fips_json_writer_t jw; fips_json_w_init(&jw, jbuf, sizeof(jbuf));",
                '    fips_json_w_begin_obj(&jw); fips_json_w_key(&jw, "app"); fips_json_w_str(&jw, "hello_sdk");',
                '    fips_json_w_key(&jw, "msg"); fips_json_w_str(&jw, msg);',
                '    fips_json_w_key(&jw, "ms"); fips_json_w_i64(&jw, (int64_t)fips_monotonic_ms());',
                "    fips_json_w_end_obj(&jw);",
                '    printf("%s\\nJSON=%s\\n", msg, jbuf);',
                "    return 0;",
                "}",
            ]
            v73.run_cli_cmd(qmp, f"echo '{edited_lines[0]}' > /tmp/user_app.c", "salida redirigida")
            for ln in edited_lines[1:]:
                v73.run_cli_cmd(qmp, f"echo '{ln}' >> /tmp/user_app.c", "salida redirigida")
            v73.run_cli_cmd(qmp, "fips-cc /tmp/user_app.c -o /tmp/user_app.elf", "fipsos:/#", timeout=25.0)
            app_out = v73.run_cli_cmd(qmp, "/tmp/user_app.elf", "Hola v9.3 desde fips-cc!", timeout=15.0)
            assert '"app":"hello_sdk"' in app_out

            # Browser auto-test with external HTTPS URL
            v73.run_cli_cmd(qmp, "cat /tmp/v93-ca.pem > /mnt/fat0/ca.pem", "salida redirigida")
            qmp.send_text(f"/bin/fips_browser.elf --auto-test --url https://{ext_ip}:{https_port}/ ")
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
            qmp.send_text("\n")
            time.sleep(0.4)
            qmp.send_text("gui\n")
            for marker in ("title=FipSOs v9.3 Routed", "BROWSER_AUTOTEST_PASS", "BROWSER_CLOSED_OK"):
                ok, _ = base.wait_for_serial(marker, timeout=30.0)
                assert ok, f"Missing {marker}:\n{base.read_serial()[-1500:]}"
            time.sleep(0.4)
            offset = len(base.read_serial())
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=20.0, offset=offset)
            assert ok

            after = v73.parse_used_frames(qmp)
            assert after - before == 0, f"Phase B UsedFr delta={after - before} != 0"
            print("[v9.3.1] Fase B OK (e1000e DHCP, HTTPS, FipSBrowser y fips-cc), UsedFr delta = +0 frames")
        finally:
            srv.shutdown()
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    run_phase_a_e1000_routed()
    run_phase_b_e1000e_and_fips_cc()
    print("[v9.3] ALL TESTS PASSED!")
