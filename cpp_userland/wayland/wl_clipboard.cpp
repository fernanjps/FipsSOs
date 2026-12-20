#include "wl_server.hpp"
#include "../ui_clipboard.hpp"

namespace fipsos::wl {
namespace {
constexpr const char* types[] = {"text/plain;charset=utf-8", "UTF8_STRING", "text/plain"};
constexpr int nonblock = 0x800;
struct Transfer {
    WlClient* client;
    int fd;
    size_t pos, len;
    char bytes[UI_CLIPBOARD_MAX];
};
Transfer incoming{}, outgoing[kWlMaxClients]{};
WlClient* owner;
uint32_t source, sequence, generation;
int formats;

int type_bit(const char* name) {
    for (int i = 0; i < 3; ++i) {
        const char* a = name;
        const char* b = types[i];
        while (*a && *a == *b) { ++a; ++b; }
        if (!*a && !*b) return 1 << i;
    }
    return 0;
}

void finish(Transfer& t) {
    if (t.client) fipsos::sys_close(t.fd);
    t.client = nullptr;
}

void send_to_source(const char* mime, int fd) {
    WlMsgBuilder msg{};
    msg.begin(source, 1); // wl_data_source.send
    msg.put_str(mime);
    if (!wl_client_queue_msg(*owner, msg, fd)) fipsos::sys_close(fd);
}

void announce() {
    ++generation;
    for (auto& c : g_wl.clients) wl_data_focus(c);
}

void replace_owner(WlClient* next, uint32_t id, int mask, bool cancel) {
    finish(incoming);
    if (cancel && owner) {
        WlMsgBuilder msg{};
        msg.begin(source, 2); // cancelled
        (void)wl_client_queue_msg(*owner, msg);
    }
    owner = next;
    source = id;
    formats = mask;
    sequence = clipboard_seq();
    announce();
}

void mirror_selection() {
    clipboard_clear();
    sequence = clipboard_seq();
    if (!formats) return;
    int fd[2];
    if (fipsos::syscall3(293, reinterpret_cast<uint64_t>(fd), 0x80000, 0) < 0) return;
    if (wl_sys_fcntl(fd[0], 4, nonblock) < 0) {
        fipsos::sys_close(fd[0]);
        fipsos::sys_close(fd[1]);
        return;
    }
    incoming.client = owner;
    incoming.fd = fd[0];
    incoming.pos = 0;
    send_to_source(types[(formats & 1) ? 0 : (formats & 2) ? 1 : 2], fd[1]);
}

void receive(WlClient& c, const WlObject& offer, const char* mime, int fd) {
    if (offer.generation == generation && c.kbd_focus_surf && (formats & type_bit(mime))) {
        if (owner) {
            // Pass through the receiver's pipe. The wire queue owns it until sendmsg.
            send_to_source(mime, fd);
            return;
        }
        for (auto& t : outgoing) {
            if (t.client) continue;
            const auto flags = wl_sys_fcntl(fd, 3, 0);
            if (flags < 0 || wl_sys_fcntl(fd, 4, flags | nonblock) < 0) break;
            t.fd = fd;
            t.client = &c;
            t.len = clipboard_len();
            t.pos = 0;
            for (size_t i = 0; i < t.len; ++i) t.bytes[i] = clipboard_get()[i];
            return;
        }
    }
    fipsos::sys_close(fd);
}
} // namespace

void wl_data_poll() noexcept {
    if (sequence != clipboard_seq())
        replace_owner(nullptr, 0, clipboard_len() ? 7 : 0, true);
    auto& t = incoming;
    if (t.client) {
        auto n = fipsos::sys_read(t.fd, t.bytes + t.pos, sizeof(t.bytes) - t.pos);
        if (n > 0) t.pos += static_cast<size_t>(n);
        if (!n || t.pos >= sizeof(t.bytes) || (n < 0 && n != -11 && n != -4)) {
            if (n >= 0 && t.pos) clipboard_set(t.bytes, t.pos);
            sequence = clipboard_seq();
            finish(t);
        }
    }
    for (auto& out : outgoing) {
        if (!out.client) continue;
        auto n = fipsos::sys_write(out.fd, out.bytes + out.pos, out.len - out.pos);
        if (n == -11 || n == -4) continue;
        if (n > 0) out.pos += static_cast<size_t>(n);
        if (n <= 0 || out.pos == out.len) finish(out);
    }
}

void wl_data_disconnect(WlClient& c) noexcept {
    for (auto& t : outgoing) if (t.client == &c) finish(t);
    c.kbd_focus_surf = 0;
    if (&c == owner) replace_owner(nullptr, 0, clipboard_len() ? 7 : 0, false);
}

void wl_data_focus(WlClient& c, uint32_t device) noexcept {
    if (!c.active || !c.kbd_focus_surf || c.disconnecting) return;
    for (const auto& obj : c.objs) {
        if (obj.kind != WlObjKind::DataDevice || (device && device != obj.id)) continue;
        WlMsgBuilder msg{};
        uint32_t id = 0;
        if (formats) {
            do { id = 0xff000000U | (c.next_offer++ & 0xffffffU); } while (wl_find_obj(c, id));
            if (!wl_add_obj(c, id, WlObjKind::DataOffer, obj.version, -1)) {
                wl_send_error(c, obj.id, WL_ERR_NO_MEMORY, "too many offers");
                return;
            }
            wl_find_obj(c, id)->generation = generation;
            msg.begin(obj.id, 0); // data_offer
            msg.put_u32(id);
            (void)wl_client_queue_msg(c, msg);
            for (int i = 0; i < 3; ++i) if (formats & (1 << i)) {
                msg.begin(id, 0);
                msg.put_str(types[i]);
                (void)wl_client_queue_msg(c, msg);
            }
        }
        msg.begin(obj.id, 5); // selection
        msg.put_u32(id);
        (void)wl_client_queue_msg(c, msg);
    }
}

void wl_data_request(WlClient& c, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    uint32_t id, serial, len;
    const char* mime;
    if (obj.kind == WlObjKind::DataSource) {
        if (op == WL_DSRC_OFFER && rd.read_str(mime, len) && rd.at_end()) {
            wl_find_obj(c, obj.id)->slot |= type_bit(mime);
            return;
        }
        if (op == WL_DSRC_DESTROY && rd.at_end()) {
            if (&c == owner && source == obj.id)
                replace_owner(nullptr, 0, clipboard_len() ? 7 : 0, false);
            wl_remove_obj(c, obj.id, true);
            return;
        }
        if (op == WL_DSRC_SET_ACTIONS && rd.read_u32(id) && rd.at_end()) return;
    } else if (obj.kind == WlObjKind::DataDevice) {
        if (op == WL_DDEV_RELEASE && rd.at_end()) { wl_remove_obj(c, obj.id, true); return; }
        if (op == WL_DDEV_START_DRAG) return;
        if (op == WL_DDEV_SET_SELECTION && rd.read_u32(id) && rd.read_u32(serial) && rd.at_end()) {
            if (!c.kbd_focus_surf || (&c == owner && source == id)) return;
            if (!id || wl_is_obj(c, id, WlObjKind::DataSource)) {
                replace_owner(id ? &c : nullptr, id, id ? wl_find_obj(c, id)->slot : 0, true);
                mirror_selection();
                return;
            }
        }
    } else {
        if (op == 2 && rd.at_end()) { wl_remove_obj(c, obj.id, false); return; }
        if (op == 0 && rd.read_u32(serial)) return; // accept is advisory for selection
        if (op == 1 && rd.read_str(mime, len) && rd.at_end()) {
            int fd = wl_client_pop_fd(c);
            if (fd >= 0) { receive(c, obj, mime, fd); return; }
        }
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "invalid clipboard request");
}
} // namespace fipsos::wl
