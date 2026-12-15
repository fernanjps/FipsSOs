#include "wl_proto.hpp"
#include "wl_abi.hpp"
#include "wl_keymap.hpp"

#ifndef FIPSOS_WL_HOST_TEST
#include "wl_server.hpp"
#endif

namespace fipsos::wl {

namespace {

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

inline uint32_t pad4(uint32_t n) noexcept {
    return (n + 3U) & ~3U;
}

} // namespace

void WlMsgReader::init(const uint8_t* buf, uint32_t msg_len) noexcept {
    data = buf;
    len  = msg_len;
    pos  = kWlHeaderSize;
}

bool WlMsgReader::read_u32(uint32_t& out) noexcept {
    if (pos + 4U > len || data == nullptr) return false;
    out = load_le32(data + pos);
    pos += 4U;
    return true;
}

bool WlMsgReader::read_i32(int32_t& out) noexcept {
    uint32_t raw = 0U;
    if (!read_u32(raw)) return false;
    out = static_cast<int32_t>(raw);
    return true;
}

bool WlMsgReader::read_str(const char*& out, uint32_t& out_str_len) noexcept {
    uint32_t n = 0U;
    if (!read_u32(n)) return false;
    if (n == 0U) {
        out = "";
        out_str_len = 0U;
        return true;
    }
    const uint32_t aligned = pad4(n);
    if (aligned < n || pos + aligned > len) return false;
    if (data[pos + n - 1U] != '\0') return false;
    out = reinterpret_cast<const char*>(data + pos);
    out_str_len = n - 1U;
    pos += aligned;
    return true;
}

bool WlMsgReader::read_array(const uint8_t*& out, uint32_t& out_len) noexcept {
    uint32_t n = 0U;
    if (!read_u32(n)) return false;
    const uint32_t aligned = pad4(n);
    if (aligned < n || pos + aligned > len) return false;
    out = data + pos;
    out_len = n;
    pos += aligned;
    return true;
}

void WlMsgBuilder::begin(uint32_t id, uint16_t op) noexcept {
    obj_id   = id;
    opcode   = op;
    pos      = kWlHeaderSize;
    overflow = false;
}

void WlMsgBuilder::put_u32(uint32_t v) noexcept {
    if (overflow || pos + 4U > kWlMaxMsgSize) { overflow = true; return; }
    store_le32(buf + pos, v);
    pos += 4U;
}

void WlMsgBuilder::put_i32(int32_t v) noexcept {
    put_u32(static_cast<uint32_t>(v));
}

void WlMsgBuilder::put_fixed_px(int32_t px) noexcept {
    put_i32(static_cast<int32_t>(static_cast<uint32_t>(px) << 8));
}

void WlMsgBuilder::put_str(const char* s) noexcept {
    if (s == nullptr) {
        put_u32(0U);
        return;
    }
    uint32_t slen = 0U;
    while (slen < kWlMaxMsgSize && s[slen] != '\0') ++slen;
    const uint32_t with_nul = slen + 1U;
    const uint32_t aligned  = pad4(with_nul);
    if (overflow || aligned < with_nul || pos + 4U + aligned > kWlMaxMsgSize) {
        overflow = true;
        return;
    }
    store_le32(buf + pos, with_nul);
    pos += 4U;
    for (uint32_t i = 0; i < slen; ++i) buf[pos + i] = static_cast<uint8_t>(s[i]);
    for (uint32_t i = slen; i < aligned; ++i) buf[pos + i] = 0U;
    pos += aligned;
}

void WlMsgBuilder::put_array(const void* data_ptr, uint32_t byte_len) noexcept {
    const uint32_t aligned = pad4(byte_len);
    if (overflow || aligned < byte_len || pos + 4U + aligned > kWlMaxMsgSize) {
        overflow = true;
        return;
    }
    store_le32(buf + pos, byte_len);
    pos += 4U;
    const auto* src = reinterpret_cast<const uint8_t*>(data_ptr);
    for (uint32_t i = 0; i < byte_len; ++i) buf[pos + i] = src[i];
    for (uint32_t i = byte_len; i < aligned; ++i) buf[pos + i] = 0U;
    pos += aligned;
}

uint32_t WlMsgBuilder::finish() noexcept {
    if (overflow || pos < kWlHeaderSize || pos > kWlMaxMsgSize || (pos & 3U) != 0U) return 0U;
    store_le32(buf, obj_id);
    store_le32(buf + 4U, (pos << 16) | static_cast<uint32_t>(opcode));
    return pos;
}

int wl_parse_header(const uint8_t* buf, size_t avail, WlMsgHeader& out) noexcept {
    if (buf == nullptr || avail < kWlHeaderSize) return 0;
    const uint32_t id    = load_le32(buf);
    const uint32_t word1 = load_le32(buf + 4U);
    const uint16_t op    = static_cast<uint16_t>(word1 & 0xFFFFU);
    const uint16_t sz    = static_cast<uint16_t>((word1 >> 16) & 0xFFFFU);
    if (id == 0U || sz < kWlHeaderSize || sz > kWlMaxMsgSize || (sz & 3U) != 0U) {
        return -1;
    }
    out = WlMsgHeader{id, op, sz};
    return (avail >= static_cast<size_t>(sz)) ? 1 : 0;
}

bool wl_validate_shm_buffer(int32_t pool_size, int32_t offset, int32_t width,
                            int32_t height, int32_t stride, uint32_t format) noexcept {
    if (format != WL_SHM_FORMAT_ARGB8888 && format != WL_SHM_FORMAT_XRGB8888) return false;
    if (pool_size <= 0 || pool_size > kWlMaxShmPoolBytes) return false;
    if (offset < 0 || (offset & 3) != 0) return false;
    if (width <= 0 || height <= 0 || width > kWlMaxBufferDim || height > kWlMaxBufferDim) return false;
    if (stride <= 0 || (stride & 3) != 0) return false;
    const uint64_t min_stride = static_cast<uint64_t>(width) * 4ULL;
    if (static_cast<uint64_t>(stride) < min_stride) return false;
    const uint64_t rows_bytes = static_cast<uint64_t>(stride) * static_cast<uint64_t>(height);
    if (rows_bytes / static_cast<uint64_t>(height) != static_cast<uint64_t>(stride)) return false;
    const uint64_t end = static_cast<uint64_t>(offset) + rows_bytes;
    if (end < static_cast<uint64_t>(offset)) return false;
    return end <= static_cast<uint64_t>(pool_size);
}

bool wl_validate_shm_pool_resize(int32_t cur_size, int32_t new_size, int64_t fd_size) noexcept {
    if (cur_size <= 0 || new_size < cur_size || new_size > kWlMaxShmPoolBytes) return false;
    return fd_size >= static_cast<int64_t>(new_size);
}

bool wl_xdg_bind_surface(WlXdgState& st) noexcept {
    if (st.has_xdg_surface) return false;
    st.has_xdg_surface = true;
    return true;
}

bool wl_xdg_bind_toplevel(WlXdgState& st, uint32_t serial) noexcept {
    if (!st.has_xdg_surface || st.has_toplevel || serial == 0U) return false;
    st.has_toplevel = true;
    st.configure_sent = true;
    st.last_configure_serial = serial;
    return true;
}

bool wl_xdg_ack_configure(WlXdgState& st, uint32_t serial) noexcept {
    if (!st.has_xdg_surface || !st.configure_sent || serial == 0U || serial > st.last_configure_serial) {
        return false;
    }
    st.configure_acked = true;
    st.acked_serial = serial;
    return true;
}

bool wl_xdg_commit_buffer(WlXdgState& st, bool has_buffer) noexcept {
    if (!st.has_toplevel) return false;
    if (!has_buffer) {
        st.mapped = false;
        return true;
    }
    st.mapped = true;
    return true;
}

#ifndef FIPSOS_WL_HOST_TEST

bool wl_client_queue_msg(WlClient& c, const WlMsgBuilder& b, int32_t attach_fd) noexcept {
    if (!c.active || c.fd < 0) return false;
    WlMsgBuilder tmp = b;
    const uint32_t sz = tmp.finish();
    if (sz == 0U) return false;
    if (attach_fd >= 0) {
        // Flush any pending bytes first so SCM_RIGHTS aligns with this message's first byte.
        if (c.tx_len > 0U && !wl_client_flush(c)) return false;
        if (c.tx_fd_cnt >= kWlMaxTxFds) return false;
    }
    if (c.tx_len + sz > kWlTxBufCap) {
        if (!wl_client_flush(c)) return false;
        if (c.tx_len + sz > kWlTxBufCap) return false;
    }
    for (uint32_t i = 0; i < sz; ++i) c.tx_buf[c.tx_len + i] = tmp.buf[i];
    c.tx_len += sz;
    if (attach_fd >= 0) {
        c.tx_fds[c.tx_fd_cnt++] = attach_fd;
        (void)wl_client_flush(c);
    }
    return true;
}

bool wl_client_flush(WlClient& c) noexcept {
    if (!c.active || c.fd < 0) return false;
    while (c.tx_len > 0U) {
        IoVec iov{c.tx_buf, c.tx_len};
        alignas(8) uint8_t cbuf[wl_cmsg_space(kWlMaxTxFds * sizeof(int32_t))]{};
        MsgHdr mh{};
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1U;
        if (c.tx_fd_cnt > 0U) {
            const size_t data_len = static_cast<size_t>(c.tx_fd_cnt) * sizeof(int32_t);
            const size_t clen = wl_cmsg_len(data_len);
            const size_t cspace = wl_cmsg_space(data_len);
            auto* ch = reinterpret_cast<CMsgHdr*>(cbuf);
            ch->cmsg_len   = clen;
            ch->cmsg_level = WL_SOL_SOCKET;
            ch->cmsg_type  = WL_SCM_RIGHTS;
            auto* fd_dst = reinterpret_cast<int32_t*>(cbuf + sizeof(CMsgHdr));
            for (uint32_t i = 0; i < c.tx_fd_cnt; ++i) fd_dst[i] = c.tx_fds[i];
            mh.msg_control    = cbuf;
            mh.msg_controllen = cspace;
        }
        const int64_t n = wl_sys_sendmsg(c.fd, &mh, WL_MSG_DONTWAIT | WL_MSG_NOSIGNAL);
        if (n == -11) return true; // -EAGAIN: keep remaining bytes/fds queued
        if (n <= 0) return false;  // -EPIPE / disconnect
        if (c.tx_fd_cnt > 0U) {
            for (uint32_t i = 0; i < c.tx_fd_cnt; ++i) {
                if (c.tx_fds[i] >= 0) fipsos::sys_close(static_cast<uint64_t>(c.tx_fds[i]));
                c.tx_fds[i] = -1;
            }
            c.tx_fd_cnt = 0U;
        }
        const uint32_t sent = static_cast<uint32_t>(n);
        if (sent < c.tx_len) {
            const uint32_t rem = c.tx_len - sent;
            for (uint32_t i = 0; i < rem; ++i) c.tx_buf[i] = c.tx_buf[sent + i];
            c.tx_len = rem;
        } else {
            c.tx_len = 0U;
        }
    }
    return true;
}

int wl_client_recv(WlClient& c) noexcept {
    if (!c.active || c.fd < 0) return -1;
    if (c.rx_len >= kWlRxBufCap) return 0;
    IoVec iov{c.rx_buf + c.rx_len, kWlRxBufCap - c.rx_len};
    alignas(8) uint8_t cbuf[wl_cmsg_space(16U * sizeof(int32_t))]{};
    MsgHdr mh{};
    mh.msg_iov        = &iov;
    mh.msg_iovlen     = 1U;
    mh.msg_control    = cbuf;
    mh.msg_controllen = sizeof(cbuf);

    const int64_t n = wl_sys_recvmsg(c.fd, &mh, WL_MSG_DONTWAIT | WL_MSG_CMSG_CLOEXEC);
    if (n == -11) return 0; // -EAGAIN
    if (n <= 0) return -1;  // EOF or error
    c.rx_len += static_cast<uint32_t>(n);

    size_t off = 0U;
    while (off + sizeof(CMsgHdr) <= mh.msg_controllen) {
        const auto* ch = reinterpret_cast<const CMsgHdr*>(cbuf + off);
        if (ch->cmsg_len < sizeof(CMsgHdr) || off + ch->cmsg_len > mh.msg_controllen) break;
        if (ch->cmsg_level == WL_SOL_SOCKET && ch->cmsg_type == WL_SCM_RIGHTS) {
            const size_t cnt = (ch->cmsg_len - sizeof(CMsgHdr)) / sizeof(int32_t);
            const auto* fds = reinterpret_cast<const int32_t*>(cbuf + off + sizeof(CMsgHdr));
            for (size_t i = 0; i < cnt; ++i) {
                if (c.rx_fd_cnt < kWlMaxRxFds) {
                    c.rx_fds[c.rx_fd_cnt++] = fds[i];
                } else {
                    if (fds[i] >= 0) fipsos::sys_close(static_cast<uint64_t>(fds[i]));
                    return -1;
                }
            }
        }
        const size_t step = wl_cmsg_align(ch->cmsg_len);
        if (step == 0U) break;
        off += step;
    }
    return 1;
}

int32_t wl_client_pop_fd(WlClient& c) noexcept {
    if (c.rx_fd_cnt == 0U) return -1;
    const int32_t fd = c.rx_fds[0];
    for (uint32_t i = 1U; i < c.rx_fd_cnt; ++i) c.rx_fds[i - 1U] = c.rx_fds[i];
    c.rx_fd_cnt -= 1U;
    return fd;
}

#endif // !FIPSOS_WL_HOST_TEST

} // namespace fipsos::wl

#ifdef FIPSOS_WL_HOST_TEST
extern "C" {

int wl_host_parse_header(const uint8_t* buf, size_t avail, uint32_t* id, uint16_t* op, uint16_t* sz) {
    fipsos::wl::WlMsgHeader h{};
    int r = fipsos::wl::wl_parse_header(buf, avail, h);
    if (id) *id = h.obj_id;
    if (op) *op = h.opcode;
    if (sz) *sz = h.size;
    return r;
}

uint32_t wl_host_encode_roundtrip(uint32_t id, uint16_t op, int32_t a, uint32_t b,
                                  const char* s, const uint8_t* arr, uint32_t arr_len,
                                  uint8_t* out_buf, uint32_t out_cap) {
    fipsos::wl::WlMsgBuilder mb{};
    mb.begin(id, op);
    mb.put_i32(a);
    mb.put_u32(b);
    mb.put_str(s);
    mb.put_array(arr, arr_len);
    uint32_t n = mb.finish();
    if (n == 0U || n > out_cap) return 0U;
    for (uint32_t i = 0; i < n; ++i) out_buf[i] = mb.buf[i];
    return n;
}

int wl_host_decode_check(const uint8_t* buf, uint32_t len, int32_t* out_a, uint32_t* out_b,
                         char* out_s, uint32_t s_cap, uint8_t* out_arr, uint32_t* out_arr_len) {
    fipsos::wl::WlMsgReader rd{};
    rd.init(buf, len);
    int32_t a = 0;
    uint32_t b = 0, sl = 0, al = 0;
    const char* sp = nullptr;
    const uint8_t* ap = nullptr;
    if (!rd.read_i32(a) || !rd.read_u32(b) || !rd.read_str(sp, sl) || !rd.read_array(ap, al) || !rd.at_end()) {
        return 0;
    }
    if (out_a) *out_a = a;
    if (out_b) *out_b = b;
    if (out_s && s_cap > 0U) {
        uint32_t cp = (sl < s_cap - 1U) ? sl : (s_cap - 1U);
        for (uint32_t i = 0; i < cp; ++i) out_s[i] = sp[i];
        out_s[cp] = '\0';
    }
    if (out_arr && out_arr_len) {
        uint32_t cp = (al < *out_arr_len) ? al : *out_arr_len;
        for (uint32_t i = 0; i < cp; ++i) out_arr[i] = ap[i];
        *out_arr_len = al;
    }
    return 1;
}

int wl_host_validate_shm_buffer(int32_t pool_sz, int32_t off, int32_t w, int32_t h, int32_t stride, uint32_t fmt) {
    return fipsos::wl::wl_validate_shm_buffer(pool_sz, off, w, h, stride, fmt) ? 1 : 0;
}

int wl_host_validate_shm_resize(int32_t cur_sz, int32_t new_sz, int64_t fd_sz) {
    return fipsos::wl::wl_validate_shm_pool_resize(cur_sz, new_sz, fd_sz) ? 1 : 0;
}

int wl_host_xdg_fsm_test(void) {
    fipsos::wl::WlXdgState st{};
    if (fipsos::wl::wl_xdg_bind_toplevel(st, 1U)) return 0; // needs xdg_surface first
    if (!fipsos::wl::wl_xdg_bind_surface(st)) return 0;
    if (fipsos::wl::wl_xdg_bind_surface(st)) return 0;      // duplicate rejected
    if (!fipsos::wl::wl_xdg_bind_toplevel(st, 5U)) return 0;
    if (fipsos::wl::wl_xdg_ack_configure(st, 0U)) return 0; // serial 0 rejected
    if (fipsos::wl::wl_xdg_ack_configure(st, 6U)) return 0; // future serial rejected
    if (!fipsos::wl::wl_xdg_ack_configure(st, 5U)) return 0;
    if (!fipsos::wl::wl_xdg_commit_buffer(st, true) || !st.mapped) return 0;
    if (!fipsos::wl::wl_xdg_commit_buffer(st, false) || st.mapped) return 0;
    return 1;
}

int wl_host_validate_keymap(void) {
    return fipsos::wl::wl_validate_xkb_keymap_text(
        fipsos::wl::kFipsosXkbKeymap, fipsos::wl::kFipsosXkbKeymapSize
    ) ? 1 : 0;
}

uint32_t wl_host_map_key(uint8_t ascii, uint32_t* out_mods) {
    auto m = fipsos::wl::map_key_to_evdev(ascii);
    if (out_mods) *out_mods = m.mods_depressed;
    return m.evdev_code;
}

} // extern "C"
#endif // FIPSOS_WL_HOST_TEST
