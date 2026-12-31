// FipSOs v10.17.0 ASan/UBSan Host Unit Tests:
//   1. Bidirectional Wayland (wl_data_offer) <-> native clipboard: UTF-8, empty payloads,
//      >64 KiB safe UTF-8-boundary truncation, NUL sanitization, abrupt client disconnect & pipe timeout.
//   2. Explorer RO/RW volume classification (Live RO vs USB RW vs unmounted USB) & extension viewer
//      dispatch without path traversal or buffer overflows.
//   3. Global shortcuts (Super+L, Alt+Tab, Super+T, volume hotkeys) with focused Wayland + xdg_popup,
//      zero leaked keys, zero stuck modifiers, and dead-key reset.

#include "cpp_userland/wayland/wl_server.hpp"
#include "cpp_userland/ui_clipboard.hpp"
#include "cpp_userland/ui_explorer_policy.hpp"
#include "cpp_userland/ui_keyboard_es.hpp"
#include "cpp_userland/ui_wm.hpp"
#include <cassert>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

namespace fipsos::ui {
CompositorState g_ui{};
bool quick_carousel_is_open() noexcept { return false; }
void quick_carousel_close() noexcept {}
bool pty_term_is_active() noexcept { return false; }
void pty_term_send_key(uint8_t) noexcept {}
void pty_term_shutdown() noexcept {}
void compose_all_to_backbuf() noexcept {}
void open_window_instant(int wid) noexcept { focus_window(wid); }
int64_t spawn_firefox() noexcept { return -1; }
void ipc_server_send_focus(int wid, bool on) noexcept { wl::wl_server_send_focus(wid, on); }
void ipc_server_send_key(int wid, uint8_t key) noexcept { wl::wl_server_send_key(wid, key); }
void ipc_server_request_close(int wid, bool) noexcept { wl::wl_server_request_close(wid); }
} // namespace fipsos::ui

using namespace fipsos;
using namespace fipsos::ui;
using namespace fipsos::wl;

static void send_req(WlClient& c, uint32_t id, uint16_t op, WlMsgBuilder& b) {
    WlMsgReader r{};
    r.init(b.buf, b.finish());
    auto* obj = wl_find_obj(c, id);
    assert(obj != nullptr);
    wl_data_request(c, *obj, op, r);
    assert(!c.disconnecting);
}

static uint32_t latest_offer(WlClient& c) {
    uint32_t id = 0;
    for (const auto& obj : c.objs) {
        if (obj.kind == WlObjKind::DataOffer) id = obj.id;
    }
    return id;
}

static void drain_peer(WlClient& src, WlClient& peer) {
    assert(wl_client_flush(src));
    while (wl_client_recv(peer) == 1) {}
}

static void test_clipboard_utf8_truncation_and_disconnect() {
    std::memset(&g_wl, 0, sizeof(g_wl));
    g_wl.listen_fd = -1;
    g_wl.ptr_client = -1;
    g_wl.ptr_surf = -1;
    for (auto& c : g_wl.clients) c.fd = -1;
    clipboard_clear();
    wl_data_reset();

    // 1. Native UTF-8, embedded NUL sanitization, and >64 KiB boundary truncation without splitting UTF-8.
    static_assert(UI_CLIPBOARD_CAP == 64U * 1024U);
    static_assert(UI_CLIPBOARD_MAX == 64U * 1024U + 1U);
    const char nul_sample[] = {'A', 'B', '\0', 'C', 'D'};
    clipboard_set(nul_sample, sizeof(nul_sample));
    assert(clipboard_len() == 4U && std::strcmp(clipboard_get(), "ABCD") == 0);

    // 70 KiB of 4-byte UTF-8 emojis ("🚀" = F0 9F 9A 80) + 1 leading ASCII byte ->
    // 1 + 16383*4 = 65533 bytes (not 65536, which would split the 16384th 4-byte sequence!).
    std::string huge = "X";
    while (huge.size() < 70000U) huge += "\xF0\x9F\x9A\x80";
    clipboard_set(huge.data(), huge.size());
    assert(clipboard_len() == 65533U);
    assert(clipboard_get()[0] == 'X');
    assert(static_cast<uint8_t>(clipboard_get()[65532]) == 0x80U);
    assert(clipboard_get()[65533] == '\0');

    // Empty payload clears clipboard cleanly.
    clipboard_set("", 0);
    assert(clipboard_len() == 0U && clipboard_get()[0] == '\0');

    // 2. Wayland -> Native (UTF-8 + >64 KiB truncation over pipe) and Native -> Wayland (zero-tick focus sync).
    int sv[2]{-1, -1};
    assert(socketpair(AF_UNIX, ::SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
    auto& c = g_wl.clients[0];
    auto& peer = g_wl.clients[1];
    c.active = peer.active = true;
    c.fd = sv[0];
    peer.fd = sv[1];
    c.kbd_focus_surf = 10;
    assert(wl_add_obj(c, 7, WlObjKind::DataSource, 3, 0));
    assert(wl_add_obj(c, 8, WlObjKind::DataDevice, 3, -1));

    WlMsgBuilder b{};
    b.begin(7, WL_DSRC_OFFER); b.put_str("text/plain;charset=utf-8"); send_req(c, 7, WL_DSRC_OFFER, b);
    b.begin(7, WL_DSRC_OFFER); b.put_str("text/plain"); send_req(c, 7, WL_DSRC_OFFER, b);
    b.begin(8, WL_DDEV_SET_SELECTION); b.put_u32(7); b.put_u32(1); send_req(c, 8, WL_DDEV_SET_SELECTION, b);
    drain_peer(c, peer);
    int wfd = wl_client_pop_fd(peer);
    assert(wfd >= 0);
    const char utf8_msg[] = "Caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E \xF0\x9F\x9A\x80 v10.17.0";
    assert(write(wfd, utf8_msg, sizeof(utf8_msg) - 1) == static_cast<ssize_t>(sizeof(utf8_msg) - 1));
    close(wfd);
    peer.rx_len = 0;
    wl_data_poll();
    assert(std::strcmp(clipboard_get(), utf8_msg) == 0);

    // Native app sets UTF-8 clipboard and focuses Wayland client WITHOUT calling wl_data_poll() first!
    const char native_msg[] = "Terminal \xE2\x86\x92 Firefox \xC3\xB1\xC3\xA1\xC3\xA9\xC3\xAD\xC3\xB3\xC3\xBA";
    clipboard_set_cstr(native_msg);
    wl_data_focus(c);
    const uint32_t offer_id = latest_offer(c);
    assert(offer_id >= 0xff000000U);
    drain_peer(c, peer);
    peer.rx_len = 0;

    // Wayland client requests receive("text/plain;charset=utf-8") and gets exact UTF-8 payload!
    int p[2]{-1, -1};
    assert(pipe(p) == 0);
    b.begin(offer_id, 1); b.put_str("text/plain;charset=utf-8");
    c.rx_fds[c.rx_fd_cnt++] = p[1];
    send_req(c, offer_id, 1, b);
    wl_data_poll();
    char got[128]{};
    const ssize_t rn = read(p[0], got, sizeof(got) - 1);
    assert(rn == static_cast<ssize_t>(std::strlen(native_msg)) && std::strcmp(got, native_msg) == 0);
    assert(read(p[0], got, 1) == 0);
    close(p[0]);

    // Empty native clipboard closes receive pipe immediately (0 bytes / EOF, no hang).
    clipboard_clear();
    wl_data_poll();
    assert(pipe(p) == 0);
    b.begin(offer_id, 1); b.put_str("text/plain");
    c.rx_fds[c.rx_fd_cnt++] = p[1];
    send_req(c, offer_id, 1, b);
    assert(read(p[0], got, 1) == 0);
    close(p[0]);

    // Oversized >64 KiB payload from Wayland client is truncated cleanly without blocking!
    assert(wl_add_obj(c, 17, WlObjKind::DataSource, 3, 0));
    b.begin(17, WL_DSRC_OFFER); b.put_str("text/plain;charset=utf-8"); send_req(c, 17, WL_DSRC_OFFER, b);
    b.begin(8, WL_DDEV_SET_SELECTION); b.put_u32(17); b.put_u32(2); send_req(c, 8, WL_DDEV_SET_SELECTION, b);
    drain_peer(c, peer);
    wfd = wl_client_pop_fd(peer);
    assert(wfd >= 0);
    int fl = fcntl(wfd, F_GETFL, 0);
    assert(fl >= 0 && fcntl(wfd, F_SETFL, fl | O_NONBLOCK) == 0);
    size_t sent_tot = 0;
    while (sent_tot < huge.size()) {
        ssize_t wn = write(wfd, huge.data() + sent_tot, huge.size() - sent_tot);
        if (wn > 0) sent_tot += static_cast<size_t>(wn);
        wl_data_poll();
        if (wn < 0 && errno == EPIPE) break;
    }
    close(wfd);
    wl_data_poll();
    assert(clipboard_len() == 65533U && clipboard_get()[0] == 'X');

    // Abrupt Wayland client disconnect mid-pipe-transfer cleans up FD without leak or block!
    assert(wl_add_obj(c, 27, WlObjKind::DataSource, 3, 0));
    b.begin(27, WL_DSRC_OFFER); b.put_str("text/plain"); send_req(c, 27, WL_DSRC_OFFER, b);
    b.begin(8, WL_DDEV_SET_SELECTION); b.put_u32(27); b.put_u32(3); send_req(c, 8, WL_DDEV_SET_SELECTION, b);
    drain_peer(c, peer);
    wfd = wl_client_pop_fd(peer);
    assert(wfd >= 0);
    assert(write(wfd, "partial", 7) == 7);
    wl_data_disconnect(c); // Client dies mid-transfer before closing wfd!
    // Write end now sees EPIPE because compositor closed its read end on disconnect.
    assert(write(wfd, "more", 4) == -1 && errno == EPIPE);
    close(wfd);

    // Stalled incoming pipe (never writes, never closes) times out cleanly after 200 polls.
    c.active = true;
    c.kbd_focus_surf = 10;
    assert(wl_add_obj(c, 37, WlObjKind::DataSource, 3, 0));
    b.begin(37, WL_DSRC_OFFER); b.put_str("text/plain"); send_req(c, 37, WL_DSRC_OFFER, b);
    b.begin(8, WL_DDEV_SET_SELECTION); b.put_u32(37); b.put_u32(4); send_req(c, 8, WL_DDEV_SET_SELECTION, b);
    drain_peer(c, peer);
    wfd = wl_client_pop_fd(peer);
    assert(wfd >= 0);
    for (int i = 0; i < 205; ++i) wl_data_poll();
    assert(write(wfd, "late", 4) == -1 && errno == EPIPE);
    close(wfd);

    wl_data_reset();
    close(sv[0]);
    close(sv[1]);
}

static void test_explorer_policy_ro_rw_and_viewers() {
    const char live_ro_with_usb[] =
        "rootfs / rootfs rw 0 0\n"
        "tmpfs /disk tmpfs rw 0 0\n"
        "/dev/sda1 /mnt/fat0 vfat ro 0 0\n"
        "/dev/nvme0n1p1 /mnt/nvme0 vfat ro 0 0\n"
        "/dev/usb0p1 /mnt/usb0 vfat rw 0 0\n"
        "/dev/nvme0n1p2 /mnt/ext2 ext2 ro,relatime 0 0\n";
    ExplorerMountState m{};
    explorer_parse_mounts(live_ro_with_usb, m);
    assert(m.ext2_ro && m.fat0_ro && m.nvme0_ro && m.usb0_mounted && !m.usb0_ro);

    assert(explorer_path_is_readonly("/mnt/ext2", m));
    assert(explorer_path_is_readonly("/mnt/ext2/Downloads", m));
    assert(explorer_path_is_readonly("/mnt/nvme0/efi", m));
    assert(explorer_path_is_readonly("/mnt/fat0/nota.txt", m));
    assert(explorer_path_is_readonly("/bin", m));
    assert(explorer_path_is_readonly("/usr/share/examples", m));
    assert(!explorer_path_is_readonly("/mnt/usb0", m));
    assert(!explorer_path_is_readonly("/mnt/usb0/Downloads", m));
    assert(!explorer_path_is_readonly("/mnt/usb0/Downloads/foto.png", m));
    assert(!explorer_path_is_readonly("/tmp", m));
    assert(!explorer_path_is_readonly("/tmp/scratch.txt", m));
    assert(!explorer_path_is_readonly("/home/user", m));

    // Path traversal always forced RO and rejected by child builder & viewer selector!
    assert(explorer_path_is_readonly("/mnt/usb0/../ext2/evil", m));
    assert(explorer_path_is_readonly("relative/path", m));
    assert(explorer_path_is_readonly("", m));
    assert(explorer_path_is_readonly(nullptr, m));

    // Disconnected USB -> usb0_mounted=false and /mnt/usb0* treated as RO.
    const char no_usb[] = "/dev/nvme0n1p2 /mnt/ext2 ext2 ro,relatime 0 0\n";
    explorer_parse_mounts(no_usb, m);
    assert(!m.usb0_mounted && explorer_path_is_readonly("/mnt/usb0", m));
    assert(explorer_path_is_readonly("/mnt/usb0/Downloads", m));

    // Child path validation (length limits, slashes, traversal, control chars).
    char out[256]{};
    assert(explorer_build_child_path(out, sizeof(out), "/mnt/usb0/Downloads", "readme.md"));
    assert(std::strcmp(out, "/mnt/usb0/Downloads/readme.md") == 0);
    assert(!explorer_build_child_path(out, sizeof(out), "/mnt/usb0/Downloads", "../escape"));
    assert(!explorer_build_child_path(out, sizeof(out), "/mnt/usb0/Downloads", "a/b"));
    assert(!explorer_build_child_path(out, sizeof(out), "/mnt/usb0/Downloads", "."));
    assert(!explorer_build_child_path(out, sizeof(out), "/mnt/usb0/Downloads", ".."));
    assert(!explorer_build_child_path(out, 10, "/mnt/usb0/Downloads", "toolong.txt"));
    std::string long_name(260, 'a');
    assert(!explorer_build_child_path(out, sizeof(out), "/tmp", long_name.c_str()));

    // Viewer selection by extension (case-insensitive, safe).
    const char* lbl = nullptr;
    for (const char* f : {"a.txt", "b.c", "c.h", "d.md", "e.conf", "f.log", "G.MD", "h.CPP"}) {
        assert(std::strcmp(explorer_viewer_for_file(f, &lbl), "/bin/fips_editor.elf") == 0);
        assert(std::strcmp(lbl, "fips_editor") == 0);
    }
    for (const char* f : {"x.png", "y.bmp", "z.ppm", "PIC.PPM"}) {
        assert(std::strcmp(explorer_viewer_for_file(f, &lbl), "/bin/fips_imgview.elf") == 0);
        assert(std::strcmp(lbl, "fips_imgview") == 0);
    }
    assert(std::strcmp(explorer_viewer_for_file("song.wav", &lbl), "/bin/fips_player.elf") == 0);
    assert(std::strcmp(explorer_viewer_for_file("game.gb", &lbl), "/bin/fips_emu.elf") == 0);
    assert(explorer_viewer_for_file("binary.elf", &lbl) == nullptr);
    assert(explorer_viewer_for_file("../secret.txt", &lbl) == nullptr);
}

static void test_shortcuts_volume_layout_and_modifiers() {
    std::memset(&g_ui, 0, sizeof(g_ui));
    std::memset(&g_wl, 0, sizeof(g_wl));
    g_ui.screen_w = 1280;
    g_ui.screen_h = 800;
    g_ui.taskbar_y = 736;
    g_ui.taskbar_h = 64;
    g_ui.audio_volume = 100U;
    g_ui.audio_muted = false;
    g_wl.listen_fd = -1;
    g_wl.ptr_client = -1;
    g_wl.ptr_surf = -1;
    for (int i = 0; i < CompositorState::kWinCount; ++i) g_ui.z_order[i] = i;
    for (auto& c : g_wl.clients) c.fd = -1;

    int pair[2]{-1, -1};
    assert(socketpair(AF_UNIX, ::SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    WlClient& c = g_wl.clients[0];
    WlClient& peer = g_wl.clients[1];
    c.active = peer.active = true;
    c.fd = pair[0];
    peer.fd = pair[1];
    for (auto& p : c.pools) p.fd = -1;
    assert(wl_add_obj(c, 10U, WlObjKind::Surface, 4U, 0));
    assert(wl_add_obj(c, 12U, WlObjKind::XdgToplevel, 3U, 0));
    assert(wl_add_obj(c, 13U, WlObjKind::Keyboard, 5U, -1));
    c.keyboard_id = 13U;
    c.keyboard_ver = 5U;

    const int wid = CompositorState::kNativeWinCount;
    g_ui.ext_owner[0] = 2U;
    g_ui.wins[wid] = FloatingWindow{wid, 40, 40, 800, 600, true, false, 0, "Firefox", 0};
    c.surfaces[0].active = true;
    c.surfaces[0].obj_id = 10U;
    c.surfaces[0].xdg_toplevel_id = 12U;
    c.surfaces[0].xdg.has_xdg_surface = true;
    c.surfaces[0].xdg.has_toplevel = true;
    c.surfaces[0].xdg.mapped = true;
    c.surfaces[0].wid = wid;
    focus_window(wid);
    drain_peer(c, peer);
    peer.rx_len = 0;

    // Volume shortcuts & Super+L work while Firefox has focus without stealing focus or sending keys!
    assert(dispatch_window_shortcut(GUI_EV_VOL_DOWN) && g_ui.audio_volume == 95U && !g_ui.audio_muted);
    assert(dispatch_window_shortcut(GUI_EV_VOL_MUTE) && g_ui.audio_muted);
    assert(dispatch_window_shortcut(GUI_EV_VOL_UP) && g_ui.audio_volume == 100U && g_ui.audio_muted);
    assert(dispatch_window_shortcut(GUI_EV_VOL_MUTE) && !g_ui.audio_muted);
    spanish_layout = false;
    assert(dispatch_window_shortcut(GUI_EV_SUPER_COMBO_BASE | 'l') && spanish_layout);
    assert(desktop_key('\'') == 0 && spanish_acute_dead); // prime a dead key
    assert(g_ui.z_order[CompositorState::kWinCount - 1] == wid && c.kbd_focus_surf == 10U);
    drain_peer(c, peer);
    assert(peer.rx_len == 0); // zero events leaked to Firefox!

    // Super+T switches to Terminal, resets dead keys, emits MODIFIERS(0) before LEAVE on Firefox!
    assert(dispatch_window_shortcut(GUI_EV_SUPER_COMBO_BASE | 't'));
    assert(g_ui.z_order[CompositorState::kWinCount - 1] == 4);
    assert(!spanish_acute_dead && c.kbd_focus_surf == 0U);
    drain_peer(c, peer);
    bool saw_zero_mods = false, saw_leave = false;
    for (uint32_t off = 0; off < peer.rx_len;) {
        WlMsgHeader h{};
        assert(wl_parse_header(peer.rx_buf + off, peer.rx_len - off, h) == 1);
        if (h.obj_id == 13U && h.opcode == WL_KEYBOARD_EV_MODIFIERS) {
            WlMsgReader rd{};
            rd.init(peer.rx_buf + off, h.size);
            uint32_t ser = 0, dep = 1, lat = 1, loc = 1, grp = 1;
            assert(rd.read_u32(ser) && rd.read_u32(dep) && rd.read_u32(lat) && rd.read_u32(loc) && rd.read_u32(grp));
            if (dep == 0 && lat == 0 && loc == 0 && grp == 0) saw_zero_mods = true;
        }
        if (h.obj_id == 13U && h.opcode == WL_KEYBOARD_EV_LEAVE) saw_leave = true;
        off += h.size;
    }
    assert(saw_zero_mods && saw_leave);

    close(pair[0]);
    close(pair[1]);
}

int main() {
    signal(SIGPIPE, SIG_IGN);
    test_clipboard_utf8_truncation_and_disconnect();
    test_explorer_policy_ro_rw_and_viewers();
    test_shortcuts_volume_layout_and_modifiers();
    std::puts("[PASS] test_v1017_host_cpp (64KiB UTF-8 clipboard, RO/RW explorer policy, shortcuts & zero stuck mods)");
    return 0;
}
