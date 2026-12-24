#include "wl_server.hpp"
#include "../ui_wm.hpp"
#include "../ui_theme.hpp"

namespace fipsos::wl {

namespace {

uint32_t premul_blend_px(uint32_t dst_rgb, uint32_t src_argb) noexcept {
    const uint32_t a = (src_argb >> 24) & 0xFFU;
    if (a == 0xFFU) return src_argb & 0x00FFFFFFU;
    if (a == 0U) return dst_rgb & 0x00FFFFFFU;
    const uint32_t inv = 255U - a;
    const uint32_t sr = (src_argb >> 16) & 0xFFU;
    const uint32_t sg = (src_argb >> 8) & 0xFFU;
    const uint32_t sb = src_argb & 0xFFU;
    const uint32_t dr = (dst_rgb >> 16) & 0xFFU;
    const uint32_t dg = (dst_rgb >> 8) & 0xFFU;
    const uint32_t db = dst_rgb & 0xFFU;
    const uint32_t or_ = sr + ((dr * inv + 127U) / 255U);
    const uint32_t og  = sg + ((dg * inv + 127U) / 255U);
    const uint32_t ob  = sb + ((db * inv + 127U) / 255U);
    return ((or_ > 255U ? 255U : or_) << 16)
         | ((og  > 255U ? 255U : og)  << 8)
         | (ob   > 255U ? 255U : ob);
}

void free_pool_slot(WlShmPool& p) noexcept {
    if (p.map_addr != nullptr && p.size > 0) {
        wl_sys_munmap(p.map_addr, static_cast<size_t>(p.size));
    }
    if (p.fd >= 0) {
        fipsos::sys_close(static_cast<uint64_t>(p.fd));
    }
    p.active    = false;
    p.destroyed = false;
    p.fd        = -1;
    p.map_addr  = nullptr;
    p.size      = 0;
    p.buf_refs  = 0U;
}

} // namespace

void wl_shm_send_formats(WlClient& c, uint32_t shm_id) noexcept {
    WlMsgBuilder b{};
    b.begin(shm_id, WL_SHM_EV_FORMAT);
    b.put_u32(WL_SHM_FORMAT_ARGB8888);
    (void)wl_client_queue_msg(c, b);

    b.begin(shm_id, WL_SHM_EV_FORMAT);
    b.put_u32(WL_SHM_FORMAT_XRGB8888);
    (void)wl_client_queue_msg(c, b);
}

void wl_shm_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op != WL_SHM_CREATE_POOL) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_shm opcode");
        return;
    }
    uint32_t pool_id = 0U;
    int32_t size = 0;
    if (!rd.read_u32(pool_id) || !rd.read_i32(size) || !rd.at_end()) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed create_pool");
        return;
    }
    const int32_t fd = wl_client_pop_fd(c);
    if (fd < 0) {
        wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "missing shm fd");
        return;
    }
    if (size <= 0 || size > kWlMaxShmPoolBytes) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_STRIDE, "invalid shm pool size");
        return;
    }
    StatBuf st{};
    if (wl_sys_fstat(fd, &st) != 0 || (st.st_mode() & 0170000U) != 0100000U || st.st_size() < static_cast<int64_t>(size)) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "shm fd smaller than pool size");
        return;
    }
    int pidx = -1;
    for (int i = 0; i < kWlMaxClientPools; ++i) {
        if (!c.pools[i].active) { pidx = i; break; }
    }
    if (pidx < 0) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "shm pool limit reached");
        return;
    }
    if (!wl_add_obj(c, pool_id, WlObjKind::ShmPool, 1U, static_cast<int16_t>(pidx))) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "invalid pool object id");
        return;
    }
    const int64_t mapped = wl_sys_mmap(nullptr, static_cast<size_t>(size),
                                       WL_PROT_READ, WL_MAP_SHARED, fd, 0U);
    if (mapped <= 0) {
        wl_remove_obj(c, pool_id, false);
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "shm pool mmap failed");
        return;
    }
    WlShmPool& p = c.pools[pidx];
    p.active    = true;
    p.destroyed = false;
    p.fd        = fd;
    p.map_addr  = reinterpret_cast<uint8_t*>(mapped);
    p.size      = size;
    p.buf_refs  = 0U;
}

void wl_shm_pool_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (obj.slot < 0 || obj.slot >= kWlMaxClientPools || !c.pools[obj.slot].active) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid shm pool slot");
        return;
    }
    WlShmPool& p = c.pools[obj.slot];

    if (op == WL_SHM_POOL_CREATE_BUFFER) {
        uint32_t buf_id = 0U, fmt = 0U;
        int32_t off = 0, w = 0, h = 0, stride = 0;
        if (!rd.read_u32(buf_id) || !rd.read_i32(off) || !rd.read_i32(w) ||
            !rd.read_i32(h) || !rd.read_i32(stride) || !rd.read_u32(fmt) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed create_buffer");
            return;
        }
        if (fmt != WL_SHM_FORMAT_ARGB8888 && fmt != WL_SHM_FORMAT_XRGB8888) {
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FMT, "unsupported shm format");
            return;
        }
        if (p.destroyed || !wl_validate_shm_buffer(p.size, off, w, h, stride, fmt)) {
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_STRIDE, "invalid shm buffer bounds");
            return;
        }
        int bidx = -1;
        for (int i = 0; i < kWlMaxClientBuffers; ++i) {
            if (!c.buffers[i].active) { bidx = i; break; }
        }
        if (bidx < 0) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "buffer table full");
            return;
        }
        if (!wl_add_obj(c, buf_id, WlObjKind::Buffer, 1U, static_cast<int16_t>(bidx))) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate buffer id");
            return;
        }
        WlBuffer& b = c.buffers[bidx];
        b.active   = true;
        b.obj_id   = buf_id;
        b.pool_idx = obj.slot;
        b.offset   = off;
        b.width    = w;
        b.height   = h;
        b.stride   = stride;
        b.format   = fmt;
        p.buf_refs = static_cast<uint16_t>(p.buf_refs + 1U);
        return;
    }

    if (op == WL_SHM_POOL_DESTROY) {
        if (!rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed pool destroy");
            return;
        }
        if (p.fd >= 0) {
            fipsos::sys_close(static_cast<uint64_t>(p.fd));
            p.fd = -1;
        }
        p.destroyed = true;
        if (p.buf_refs == 0U) {
            free_pool_slot(p);
        }
        wl_remove_obj(c, obj.id, true);
        return;
    }

    if (op == WL_SHM_POOL_RESIZE) {
        int32_t new_size = 0;
        if (!rd.read_i32(new_size) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed pool resize");
            return;
        }
        if (p.destroyed || p.fd < 0) {
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "pool fd unavailable");
            return;
        }
        StatBuf st{};
        if (wl_sys_fstat(p.fd, &st) != 0 || !wl_validate_shm_pool_resize(p.size, new_size, st.st_size())) {
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_STRIDE, "invalid pool resize");
            return;
        }
        if (new_size == p.size) return;
        const int64_t new_map = wl_sys_mmap(nullptr, static_cast<size_t>(new_size),
                                            WL_PROT_READ, WL_MAP_SHARED, p.fd, 0U);
        if (new_map <= 0) {
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "pool resize mmap failed");
            return;
        }
        if (wl_sys_munmap(p.map_addr, static_cast<size_t>(p.size)) != 0) {
            wl_sys_munmap(reinterpret_cast<void*>(new_map), static_cast<size_t>(new_size));
            wl_send_error(c, obj.id, WL_SHM_ERR_INVALID_FD, "pool resize unmap failed");
            return;
        }
        p.map_addr = reinterpret_cast<uint8_t*>(new_map);
        p.size     = new_size;
        return;
    }

    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_shm_pool opcode");
}

void wl_buffer_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op != WL_BUFFER_DESTROY || !rd.at_end()) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_buffer opcode");
        return;
    }
    const int16_t bidx = obj.slot;
    if (bidx >= 0 && bidx < kWlMaxClientBuffers && c.buffers[bidx].active) {
        for (int s = 0; s < kWlMaxClientSurfaces; ++s) {
            if (!c.surfaces[s].active) continue;
            if (c.surfaces[s].cur_buf_idx == bidx) {
                c.surfaces[s].cur_buf_idx = -1;
                c.surfaces[s].pending_release = false;
            }
            if (c.surfaces[s].pending_buf_idx == bidx) {
                c.surfaces[s].pending_buf_idx = -1;
                c.surfaces[s].has_pending_buf = false;
            }
        }
        const int16_t pidx = c.buffers[bidx].pool_idx;
        c.buffers[bidx].active = false;
        c.buffers[bidx].obj_id = 0U;
        if (pidx >= 0 && pidx < kWlMaxClientPools && c.pools[pidx].active) {
            if (c.pools[pidx].buf_refs > 0U) c.pools[pidx].buf_refs -= 1U;
            if (c.pools[pidx].destroyed && c.pools[pidx].buf_refs == 0U) {
                free_pool_slot(c.pools[pidx]);
            }
        }
    }
    wl_remove_obj(c, obj.id, true);
}

void wl_shm_release_all(WlClient& c) noexcept {
    for (int i = 0; i < kWlMaxClientBuffers; ++i) {
        c.buffers[i].active = false;
        c.buffers[i].obj_id = 0U;
    }
    for (int i = 0; i < kWlMaxClientPools; ++i) {
        if (c.pools[i].active || c.pools[i].map_addr != nullptr || c.pools[i].fd >= 0) {
            free_pool_slot(c.pools[i]);
        }
    }
}

void wl_shm_drop_snapshot(WlSnapshot& s) noexcept {
    if (s.pixels) wl_sys_munmap(s.pixels, s.pixel_bytes);
    s.pixels = nullptr;
    s.pixel_bytes = 0;
    s.width = s.height = 0;
}

// The owner may overwrite or destroy a released buffer. Retain only visible
// content, independent of the pool and its object ID.
bool wl_shm_snapshot(WlClient& c, WlSnapshot& s, const WlBuffer& buf) noexcept {
    const WlShmPool& pool = c.pools[buf.pool_idx];
    int max_cw = 1264, max_ch = 704;
    wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, max_cw, max_ch);
    const int width = ui::min_i(buf.width, max_cw + 256), height = ui::min_i(buf.height, max_ch + 256);
    const size_t bytes = static_cast<size_t>(width) * height * 4U;
    if (bytes != s.pixel_bytes) {
        const auto map = wl_sys_mmap(nullptr, bytes, WL_PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map <= 0) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "surface snapshot failed");
            return false;
        }
        wl_shm_drop_snapshot(s);
        s.pixels = reinterpret_cast<uint32_t*>(map);
        s.pixel_bytes = bytes;
    }
    s.width = width;
    s.height = height;
    s.opaque = (buf.format == WL_SHM_FORMAT_XRGB8888);
    const uint32_t alpha = s.opaque ? 0xff000000U : 0U;
    for (int y = 0; y < height; ++y) {
        const auto* row = reinterpret_cast<const uint32_t*>(
            pool.map_addr + buf.offset + static_cast<size_t>(y) * buf.stride);
        uint32_t* dst = s.pixels + static_cast<size_t>(y) * width;
        for (int x = 0; x < width; ++x) dst[x] = row[x] | alpha;
    }
    return true;
}

void wl_shm_release_buffer(WlClient& c, WlSurface& s) noexcept {
    if (!s.pending_release || s.cur_buf_idx < 0) return;
    WlMsgBuilder b{};
    b.begin(c.buffers[s.cur_buf_idx].obj_id, WL_BUFFER_EV_RELEASE);
    (void)wl_client_queue_msg(c, b);
    s.pending_release = false;
}

// The child origin is signed and client-controlled. Keep it wide until
// intersection with the window, so even nested INT_MIN offsets are safe.
static void draw_snapshot(const WlSnapshot& s, const ui::Rect& w,
                          int64_t x, int64_t y) noexcept {
    if (x < w.w && y < w.h && x + s.width > 0 && y + s.height > 0) {
        const int cx0 = w.x + static_cast<int>(x);
        const int cy0 = w.y + static_cast<int>(y);
        const int left = ui::max_i(0, ui::max_i(w.x, ui::g_ui.clip.x));
        const int top = ui::max_i(0, ui::max_i(w.y, ui::g_ui.clip.y));
        const int right = ui::min_i(w.x + w.w, ui::min_i(ui::g_ui.screen_w, ui::g_ui.clip.x + ui::g_ui.clip.w));
        const int bottom = ui::min_i(w.y + w.h, ui::min_i(ui::g_ui.screen_h, ui::g_ui.clip.y + ui::g_ui.clip.h));
        const int x0 = ui::max_i(cx0, left), y0 = ui::max_i(cy0, top);
        const int x1 = ui::min_i(cx0 + s.width, right), y1 = ui::min_i(cy0 + s.height, bottom);
        if (x0 < x1 && y0 < y1) {
            const int fb_stride = ui::g_ui.fb_pitch / 4;
            if (s.opaque) {
                for (int py = y0; py < y1; ++py) {
                    const auto* src_row = s.pixels + (py - cy0) * s.width;
                    uint32_t* dst_row = ui::g_ui.backbuf + py * fb_stride;
                    for (int px = x0; px < x1; ++px) {
                        dst_row[px] = src_row[px - cx0] & 0x00FFFFFFU;
                    }
                }
            } else {
                for (int py = y0; py < y1; ++py) {
                    const auto* src_row = s.pixels + (py - cy0) * s.width;
                    uint32_t* dst_row = ui::g_ui.backbuf + py * fb_stride;
                    for (int px = x0; px < x1; ++px) {
                        const uint32_t spx = src_row[px - cx0];
                        dst_row[px] = premul_blend_px(dst_row[px], spx);
                    }
                }
            }
        }
    }

}

static void draw_tree(const WlClient& c, const WlSurface& s, const ui::Rect& w,
                      int64_t x, int64_t y) noexcept {
    if (!s.pixels) return;
    constexpr int n = kWlMaxClientSurfaces;
    const WlSurface* layers[2 * n + 1]{};
    for (const auto& child : c.surfaces) {
        if (child.active && child.parent_id == s.obj_id && child.layer >= -n && child.layer <= n)
            layers[n + child.layer] = &child;
    }
    for (int i = 0; i <= 2 * n; ++i) {
        if (i == n) draw_snapshot(s, w, x, y);
        else if (const auto* child = layers[i])
            draw_tree(c, *child, w, x + child->sub_x, y + child->sub_y);
    }
}

// Draw independently of the toplevel's shadow rectangle: the only damaged
// pixels may belong to a submenu entirely outside the decorated window.
void wl_popup_draw(int wid) noexcept {
    int ci, root;
    if (!wl_find_wid(wid, ci, root)) return;
    const auto& c = g_wl.clients[ci];
    for (int i = 0; i < c.popup_count; ++i) {
        const auto& s = c.surfaces[c.popup_order[i]];
        if (s.popup.root == root && s.xdg.mapped && ui::rects_intersect(ui::g_ui.clip, s.popup.bounds))
            draw_tree(c, s, s.popup.bounds, -s.geometry_x, -s.geometry_y);
    }
}

void wl_server_draw_window(int wid, bool focused) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    const WlClient& c = g_wl.clients[cidx];
    const WlSurface& s = c.surfaces[sidx];
    const ui::FloatingWindow& w = ui::g_ui.wins[wid];
    ui::draw_window_chrome(w, focused);

    draw_tree(c, s, {w.x + 1, w.y + 34, w.w - 2, w.h - 35}, -s.geometry_x, -s.geometry_y);
    const ui::UiThemePalette& pal = ui::current_theme();
    ui::stroke_round_rect(w.x, w.y, w.w, w.h, 10, focused ? pal.win_border_focused : pal.win_border_unfocused);
    if (ui::g_ui.resizing_win == wid && ui::g_ui.resize_preview_w > 0 && ui::g_ui.resize_preview_h > 0) {
        ui::stroke_round_rect(w.x, w.y, ui::g_ui.resize_preview_w + 2,
                              ui::g_ui.resize_preview_h + 35, 10, pal.accent_bright);
    }
}

} // namespace fipsos::wl
