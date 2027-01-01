"""Fixtures for FipSOs v10.19.0 Userland Shell & /bin/fips_pkg E2E Suite:
  - Compiles real x86_64 CLI binary (`fips_hello`) and real Wayland GUI client (`wl_demo`)
  - Packages them into genuine multi-member gzip+tar Alpine `.apk` archives + `APKINDEX.tar.gz`
  - Includes a direct `D:` dependency package (`fips-data`), a SHA-256-tampered package (`bad-sha`),
    a path-traversal package (`bad-trav`), and a symlink-escape package (`bad-sym`)
  - Serves the repository over a local HTTP server for QEMU SLIRP (`10.0.2.2:<port>`).
"""

from __future__ import annotations

import gzip
import hashlib
import http.server
import io
import os
import subprocess
import tarfile
import threading

CLI_HELLO_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *tag = (argc > 1) ? argv[1] : "default";
    const char *paths[] = {
        "/mnt/usb0/fips_apps/usr/share/fips_hello/greeting.txt",
        "/tmp/fips_apps/usr/share/fips_hello/greeting.txt",
        NULL
    };
    char line[128] = "NO_DEP";
    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "r");
        if (fp) {
            if (fgets(line, sizeof(line), fp)) {
                size_t l = strlen(line);
                while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            }
            fclose(fp);
            break;
        }
    }
    printf("FIPS_HELLO_CLI_OK arg=%s dep=%s\n", tag, line);
    return 0;
}
"""

WL_DEMO_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

enum {
    ID_DISPLAY = 1, ID_REGISTRY = 2, ID_SYNC1 = 3,
    ID_COMP = 4, ID_SHM = 5, ID_XDG = 6, ID_SYNC2 = 7,
    ID_POOL = 8, ID_BUF = 9, ID_SURF = 10, ID_XSURF = 11, ID_XTOP = 12,
    ID_CB = 13, ID_SYNC3 = 14
};

typedef struct {
    int fd;
    uint8_t rx[4096];
    uint32_t rx_len;
    uint32_t g_comp, g_shm, g_xdg;
    uint32_t cfg_serial;
    int got_cfg, got_done, got_rel, got_close;
    int sync_hit[20];
} WlApp;

static void p32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t g32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint32_t pad4(uint32_t n) { return (n + 3U) & ~3U; }

static int send_raw(int fd, const void *buf, size_t len, int attach_fd) {
    struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov; mh.msg_iovlen = 1;
    if (attach_fd >= 0) {
        mh.msg_control = ctrl.b; mh.msg_controllen = sizeof(ctrl.b);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
    }
    return sendmsg(fd, &mh, MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}

static int send_msg(int fd, uint32_t obj, uint16_t op, const uint32_t *w, uint32_t nw, int afd) {
    uint8_t pkt[128];
    uint32_t sz = 8U + nw * 4U;
    p32(pkt, obj); p32(pkt + 4, (sz << 16) | op);
    for (uint32_t i = 0; i < nw; i++) p32(pkt + 8 + i * 4, w[i]);
    return send_raw(fd, pkt, sz, afd);
}

static int send_bind(int fd, uint32_t name, const char *iface, uint32_t ver, uint32_t nid) {
    uint8_t pkt[128];
    uint32_t sl = (uint32_t)strlen(iface) + 1U, sp = pad4(sl);
    uint32_t sz = 8U + 4U + 4U + sp + 4U + 4U;
    memset(pkt, 0, sz);
    p32(pkt, ID_REGISTRY); p32(pkt + 4, (sz << 16) | 0U);
    p32(pkt + 8, name); p32(pkt + 12, sl);
    memcpy(pkt + 16, iface, sl);
    p32(pkt + 16 + sp, ver); p32(pkt + 20 + sp, nid);
    return send_raw(fd, pkt, sz, -1);
}

static int send_str(int fd, uint32_t obj, uint16_t op, const char *s) {
    uint8_t pkt[128];
    uint32_t sl = (uint32_t)strlen(s) + 1U, sp = pad4(sl), sz = 8U + 4U + sp;
    memset(pkt, 0, sz);
    p32(pkt, obj); p32(pkt + 4, (sz << 16) | op);
    p32(pkt + 8, sl); memcpy(pkt + 12, s, sl);
    return send_raw(fd, pkt, sz, -1);
}

static void on_ev(WlApp *a, uint32_t id, uint16_t op, const uint8_t *pay, uint32_t plen) {
    if (id == ID_REGISTRY && op == 0U && plen >= 16U) {
        uint32_t nm = g32(pay), sl = g32(pay + 4);
        if (sl > 0 && 8U + pad4(sl) + 4U <= plen) {
            const char *ifn = (const char *)(pay + 8);
            if (!strcmp(ifn, "wl_compositor")) a->g_comp = nm;
            else if (!strcmp(ifn, "wl_shm")) a->g_shm = nm;
            else if (!strcmp(ifn, "xdg_wm_base")) a->g_xdg = nm;
        }
    } else if (id == ID_XDG && op == 0U && plen >= 4U) {
        uint32_t ser = g32(pay);
        (void)send_msg(a->fd, ID_XDG, 3U, &ser, 1U, -1);
    } else if (id == ID_XSURF && op == 0U && plen >= 4U) {
        a->cfg_serial = g32(pay); a->got_cfg = 1;
    } else if (id == ID_XTOP && op == 1U) {
        a->got_close = 1;
    } else if (id == ID_BUF && op == 0U) {
        a->got_rel = 1;
    } else if (id < 20U && op == 0U) {
        a->sync_hit[id] = 1;
        if (id == ID_CB) a->got_done = 1;
    }
}

static int pump(WlApp *a, int ms) {
    struct pollfd pf = { .fd = a->fd, .events = POLLIN };
    int pr = poll(&pf, 1, ms);
    if (pr <= 0) return pr;
    ssize_t n = recv(a->fd, a->rx + a->rx_len, sizeof(a->rx) - a->rx_len, MSG_DONTWAIT);
    if (n <= 0) return -1;
    a->rx_len += (uint32_t)n;
    uint32_t off = 0;
    while (a->rx_len - off >= 8U) {
        uint32_t id = g32(a->rx + off), w1 = g32(a->rx + off + 4);
        uint16_t op = (uint16_t)(w1 & 0xFFFFU), sz = (uint16_t)(w1 >> 16);
        if (sz < 8U || a->rx_len - off < sz) break;
        on_ev(a, id, op, a->rx + off + 8, (uint32_t)(sz - 8U));
        off += sz;
    }
    if (off > 0) { memmove(a->rx, a->rx + off, a->rx_len - off); a->rx_len -= off; }
    return 1;
}

static int rtrip(WlApp *a, uint32_t sid) {
    a->sync_hit[sid] = 0;
    if (send_msg(a->fd, ID_DISPLAY, 0U, &sid, 1U, -1) != 0) return -1;
    for (int i = 0; i < 60 && !a->sync_hit[sid]; i++) if (pump(a, 100) < 0) return -1;
    return a->sync_hit[sid] ? 0 : -1;
}

int main(void) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    const char *dp = getenv("WAYLAND_DISPLAY");
    if (!rt || !*rt) rt = "/run/user/0";
    if (!dp || !*dp) dp = "wayland-0";
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/%s", rt, dp);
    if (connect(fd, (struct sockaddr *)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sa.sun_path) + 1)) != 0) {
        fprintf(stderr, "[wl_demo] connect failed errno=%d\n", errno);
        close(fd);
        return 1;
    }
    WlApp a;
    memset(&a, 0, sizeof(a));
    a.fd = fd;
    uint32_t reg = ID_REGISTRY;
    if (send_msg(fd, ID_DISPLAY, 1U, &reg, 1U, -1) != 0 || rtrip(&a, ID_SYNC1) != 0) return 2;
    if (!a.g_comp || !a.g_shm || !a.g_xdg) return 3;
    (void)send_bind(fd, a.g_comp, "wl_compositor", 4U, ID_COMP);
    (void)send_bind(fd, a.g_shm, "wl_shm", 1U, ID_SHM);
    (void)send_bind(fd, a.g_xdg, "xdg_wm_base", 3U, ID_XDG);
    if (rtrip(&a, ID_SYNC2) != 0) return 4;

    const int W = 280, H = 160;
    const size_t sz = (size_t)W * (size_t)H * 4U;
    int mfd = (int)syscall(SYS_memfd_create, "wl-demo", (unsigned long)MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, (off_t)sz) != 0) return 5;
    uint32_t *px = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (px == MAP_FAILED) return 6;
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++)
            px[y * W + x] = (y < 32) ? 0x0000D4FFU : 0x00112233U;

    uint32_t pargs[2] = { ID_POOL, (uint32_t)sz };
    (void)send_msg(fd, ID_SHM, 0U, pargs, 2U, mfd);
    uint32_t bargs[6] = { ID_BUF, 0U, (uint32_t)W, (uint32_t)H, (uint32_t)(W * 4), 1U };
    (void)send_msg(fd, ID_POOL, 0U, bargs, 6U, -1);
    uint32_t sid = ID_SURF;
    (void)send_msg(fd, ID_COMP, 0U, &sid, 1U, -1);
    uint32_t xs[2] = { ID_XSURF, ID_SURF };
    (void)send_msg(fd, ID_XDG, 2U, xs, 2U, -1);
    uint32_t xt = ID_XTOP;
    (void)send_msg(fd, ID_XSURF, 1U, &xt, 1U, -1);
    (void)send_str(fd, ID_XTOP, 2U, "FipSOs Pkg Wayland App");
    (void)send_str(fd, ID_XTOP, 3U, "fipsos.pkg.wldemo");

    for (int i = 0; i < 60 && !a.got_cfg; i++) if (pump(&a, 50) < 0) break;
    if (!a.got_cfg) return 7;
    (void)send_msg(fd, ID_XSURF, 4U, &a.cfg_serial, 1U, -1);
    uint32_t att[3] = { ID_BUF, 0U, 0U }, dmg[4] = { 0U, 0U, (uint32_t)W, (uint32_t)H }, cb = ID_CB;
    (void)send_msg(fd, ID_SURF, 1U, att, 3U, -1);
    (void)send_msg(fd, ID_SURF, 9U, dmg, 4U, -1);
    (void)send_msg(fd, ID_SURF, 3U, &cb, 1U, -1);
    (void)send_msg(fd, ID_SURF, 6U, NULL, 0U, -1);
    for (int i = 0; i < 80 && !(a.got_done && a.got_rel); i++) if (pump(&a, 50) < 0) break;
    if (!a.got_done || !a.got_rel) return 8;
    puts("[wl_demo] WINDOW_ACTIVE_OK");
    fflush(stdout);

    /* Keep window visible briefly or until compositor sends xdg_toplevel.close. */
    for (int i = 0; i < 15 && !a.got_close; i++) {
        if (pump(&a, 80) < 0) break;
    }

    (void)send_msg(fd, ID_XTOP, 0U, NULL, 0U, -1);
    (void)send_msg(fd, ID_XSURF, 0U, NULL, 0U, -1);
    (void)send_msg(fd, ID_SURF, 0U, NULL, 0U, -1);
    (void)send_msg(fd, ID_BUF, 0U, NULL, 0U, -1);
    (void)send_msg(fd, ID_POOL, 1U, NULL, 0U, -1);
    (void)rtrip(&a, ID_SYNC3);
    munmap(px, sz);
    close(mfd);
    close(fd);
    puts("[wl_demo] CLEAN_EXIT");
    fflush(stdout);
    return 0;
}
"""

LOCAL_TCC_C = r"""
#include <stdio.h>
int main(void) {
    int sum = 0;
    for (int i = 1; i <= 10; i++) sum += i;
    printf("TCC_LOCAL_V1018_OK sum=%d\n", sum);
    return 0;
}
"""


def _gzip_tar(entries: list[tuple[str, bytes, int, str | None]]) -> bytes:
    """Builds a gzip-compressed ustar tar stream. link_target!=None makes a symlink."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, mode, link in entries:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 1735600000
            if link is not None:
                ti.type = tarfile.SYMTYPE
                ti.linkname = link
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def _make_apk(name: str, ver: str, desc: str, data_entries: list[tuple[str, bytes, int, str | None]]) -> bytes:
    pkginfo = (
        f"pkgname = {name}\npkgver = {ver}\npkgdesc = {desc}\n"
        f"arch = x86_64\nsize = {sum(len(e[1]) for e in data_entries)}\n"
    ).encode("utf-8")
    ctrl_gz = _gzip_tar([(".PKGINFO", pkginfo, 0o644, None)])
    data_gz = _gzip_tar(data_entries)
    return ctrl_gz + data_gz


def build_apk_repo(work_dir: str) -> dict[str, bytes]:
    """Compiles real x86_64 CLI & Wayland binaries and builds an Alpine-compatible HTTP repo."""
    hello_c = os.path.join(work_dir, "fips_hello.c")
    hello_bin = os.path.join(work_dir, "fips_hello")
    wl_c = os.path.join(work_dir, "wl_demo.c")
    wl_bin = os.path.join(work_dir, "wl_demo")

    with open(hello_c, "w", encoding="utf-8") as f:
        f.write(CLI_HELLO_C)
    with open(wl_c, "w", encoding="utf-8") as f:
        f.write(WL_DEMO_C)

    cc_flags = ["-std=c11", "-D_DEFAULT_SOURCE", "-static", "-O2", "-fno-stack-protector", "-no-pie", "-Wall", "-Werror"]
    subprocess.run(["gcc", *cc_flags, hello_c, "-o", hello_bin], check=True)
    subprocess.run(["strip", hello_bin], check=True)
    subprocess.run(["gcc", *cc_flags, wl_c, "-o", wl_bin], check=True)
    subprocess.run(["strip", wl_bin], check=True)

    with open(hello_bin, "rb") as f:
        hello_bytes = f.read()
    with open(wl_bin, "rb") as f:
        wl_bytes = f.read()

    dep_apk = _make_apk(
        "fips-data", "1.0.0-r0", "Shared data dependency for fips-hello",
        [("usr/share/fips_hello/greeting.txt", b"FIPS_DEP_DATA_1018\n", 0o644, None)],
    )
    cli_apk = _make_apk(
        "fips-hello", "1.2.0-r0", "Real x86_64 CLI test package",
        [("usr/bin/fips_hello", hello_bytes, 0o755, None)],
    )
    desktop_txt = (
        "[Desktop Entry]\nType=Application\nName=WL Demo App\n"
        "Exec=wl_demo\nKeywords=wldemo;wayland;pkg;\n"
    ).encode("utf-8")
    gui_apk = _make_apk(
        "fips-wldemo", "1.0.0-r0", "Real x86_64 Wayland GUI client package",
        [
            ("usr/bin/wl_demo", wl_bytes, 0o755, None),
            ("usr/share/applications/wl_demo.desktop", desktop_txt, 0o644, None),
        ],
    )

    bad_sha_orig = _make_apk(
        "bad-sha", "1.0.0-r0", "Tampered SHA-256 package",
        [("usr/bin/bad_sha_bin", b"SHOULD_NOT_INSTALL", 0o755, None)],
    )
    bad_sha_served = bytearray(bad_sha_orig)
    bad_sha_served[-1] ^= 0xFF

    bad_trav_apk = _make_apk(
        "bad-trav", "1.0.0-r0", "Malicious path traversal package",
        [
            ("usr/bin/trap_partial", b"NO_PARTIAL", 0o755, None),
            ("../escape_v1018.txt", b"EVIL", 0o644, None),
        ],
    )
    bad_sym_apk = _make_apk(
        "bad-sym", "1.0.0-r0", "Malicious symlink escape package",
        [
            ("usr/bin/trap_sym_partial", b"NO_PARTIAL", 0o755, None),
            ("usr/bin/evil_link", b"", 0o777, "../../../etc/passwd"),
        ],
    )

    def stanza(pkg: str, ver: str, desc: str, blob_for_hash: bytes, deps: str = "") -> str:
        sha = hashlib.sha256(blob_for_hash).hexdigest()
        lines = [
            f"C:sha256:{sha}", f"P:{pkg}", f"V:{ver}", "A:x86_64",
            f"S:{len(blob_for_hash)}", f"I:{len(blob_for_hash)}", f"T:{desc}",
        ]
        if deps:
            lines.append(f"D:{deps}")
        return "\n".join(lines) + "\n\n"

    index_txt = (
        stanza("fips-data", "1.0.0-r0", "Shared data dependency for fips-hello", dep_apk)
        + stanza("fips-hello", "1.2.0-r0", "Real x86_64 CLI test package", cli_apk, "fips-data>=1.0")
        + stanza("fips-wldemo", "1.0.0-r0", "Real x86_64 Wayland GUI client package", gui_apk)
        + stanza("bad-sha", "1.0.0-r0", "Tampered SHA-256 package", bad_sha_orig)
        + stanza("bad-trav", "1.0.0-r0", "Malicious path traversal package", bad_trav_apk)
        + stanza("bad-sym", "1.0.0-r0", "Malicious symlink escape package", bad_sym_apk)
    ).encode("utf-8")

    apkindex_tgz = _gzip_tar([("APKINDEX", index_txt, 0o644, None)])
    return {
        "/APKINDEX.tar.gz": apkindex_tgz,
        "/fips-data-1.0.0-r0.apk": dep_apk,
        "/fips-hello-1.2.0-r0.apk": cli_apk,
        "/fips-wldemo-1.0.0-r0.apk": gui_apk,
        "/bad-sha-1.0.0-r0.apk": bytes(bad_sha_served),
        "/bad-trav-1.0.0-r0.apk": bad_trav_apk,
        "/bad-sym-1.0.0-r0.apk": bad_sym_apk,
        "/local_tcc.c": LOCAL_TCC_C.encode("utf-8"),
    }


def start_repo_server(files: dict[str, bytes]) -> tuple[http.server.ThreadingHTTPServer, int]:
    class RepoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            body = files.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RepoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_port
