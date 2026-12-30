"""Local HTTP fixture used by the Firefox integration suites."""
import http.server
import socket
import struct
import threading

from v108_firefox_popup import IMAGE_MENU_JS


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
        "<script>" + IMAGE_MENU_JS +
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
