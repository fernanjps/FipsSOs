#include "wl_server.hpp"

namespace fipsos::wl {
namespace {

WlSurface* surface(WlClient& c, uint32_t id) noexcept {
    const auto* obj = wl_find_obj(c, id);
    if (!obj || obj->kind != WlObjKind::Surface ||
        obj->slot < 0 || obj->slot >= kWlMaxClientSurfaces) return nullptr;
    auto& s = c.surfaces[obj->slot];
    return s.active && s.obj_id == id ? &s : nullptr;
}

void apply_cache(WlSurface& s, bool& compose) noexcept {
    if (s.input_cached) {
        compose |= s.input_empty != s.cached_input_empty;
        s.input_empty = s.cached_input_empty;
        s.input_cached = false;
    }
    if (!s.cached) return;
    wl_shm_drop_snapshot(s);
    static_cast<WlSnapshot&>(s) = s.cache;
    s.cache = {};
    s.cached = false;
    compose = true;
}

// Keep a compact signed order, with the parent at layer zero.
void place(WlClient& c, WlSurface& s, int relative, bool above) noexcept {
    int order[kWlMaxClientSurfaces]{};
    int count = 0;
    for (int i = 0; i < kWlMaxClientSurfaces; ++i) {
        const auto& other = c.surfaces[i];
        if (!other.active || other.parent_id != s.parent_id || &other == &s) continue;
        int j = count++;
        while (j && c.surfaces[order[j-1]].layer > other.layer) {
            order[j] = order[j-1];
            --j;
        }
        order[j] = i;
    }
    int rank = 0, middle = 0;
    for (int i = 0; i < count; ++i) {
        int layer = c.surfaces[order[i]].layer;
        if (layer < relative || (above && layer == relative)) ++rank;
        if (layer < 0) ++middle;
    }
    const bool under = relative < 0 || (relative == 0 && !above);
    if (under) ++middle;
    for (int i = 0; i <= count; ++i) {
        auto& item = i == rank ? s : c.surfaces[order[i - (i > rank)]];
        item.layer = i - middle + (i >= middle);
    }
}

} // namespace

// Reverse the paint order, including children outside their parent's bounds.
// Only convert to wl_fixed coordinates once the point is inside a snapshot.
static int hit(const WlClient& c, int index, int64_t x, int64_t y,
               int& rx, int& ry, int depth) noexcept {
    constexpr int n = kWlMaxClientSurfaces;
    if (depth >= n || index < 0 || index >= n) return -1;
    const auto& s = c.surfaces[index];
    if (!s.active || !s.pixels) return -1;
    int layers[2*n+1]{};
    for (int i = 0; i < n; ++i) {
        const auto& child = c.surfaces[i];
        if (child.active && child.parent_id == s.obj_id && child.layer >= -n && child.layer <= n)
            layers[n + child.layer] = i + 1;
    }
    for (int i = 2*n; i >= 0; --i) {
        if (i == n) {
            if (!s.input_empty && x >= 0 && y >= 0 && x < s.width && y < s.height) {
                rx = static_cast<int>(x);
                ry = static_cast<int>(y);
                return index;
            }
        } else if (layers[i]) {
            const int child = layers[i] - 1;
            int found = hit(c, child, x - c.surfaces[child].sub_x, y - c.surfaces[child].sub_y,
                            rx, ry, depth + 1);
            if (found >= 0) return found;
        }
    }
    return -1;
}

int wl_sub_hit(const WlClient& c, int root, int& x, int& y) noexcept {
    return hit(c, root, x, y, x, y, 0);
}

bool wl_sub_synced(WlClient& c, const WlSurface& s) noexcept {
    for (const WlSurface* p = &s; p && p->sub_id; p = surface(c, p->parent_id))
        if (!p->desync) return true;
    return false;
}

void wl_commit_input(WlClient& c, WlSurface& s, bool synced, bool& compose) noexcept {
    if (synced) {
        s.input_cached = true;
        s.cached_input_empty = s.next_input_empty;
    } else {
        compose |= s.input_empty != s.next_input_empty;
        s.input_empty = s.next_input_empty;
        wl_sub_apply_children(c, s, compose);
    }
}

void wl_sub_apply_children(WlClient& c, WlSurface& s, bool& compose) noexcept {
    for (auto& child : c.surfaces) {
        if (!child.active || child.parent_id != s.obj_id) continue;
        if (child.sub_x != child.next_x || child.sub_y != child.next_y) {
            child.sub_x = child.next_x;
            child.sub_y = child.next_y;
            compose |= child.pixels != nullptr;
        }
        if (wl_sub_synced(c, child)) {
            apply_cache(child, compose);
            wl_sub_apply_children(c, child, compose);
        }
    }
}

void wl_sub_detach(WlClient& c, WlSurface& s) noexcept {
    // Clear focus before IDs can be reused, even if the target is a descendant.
    for (auto* target = surface(c, c.ptr_focus_surf); target; target = surface(c, target->parent_id)) {
        if (target == &s) {
            c.ptr_focus_surf = 0;
            if (g_wl.ptr_client >= 0 && g_wl.ptr_client < kWlMaxClients &&
                &g_wl.clients[g_wl.ptr_client] == &c) wl_input_on_client_teardown(g_wl.ptr_client);
            break;
        }
    }
    // Destroying a wl_surface makes its role object inert. Do not let a
    // recycled object ID or surface slot inherit a previous association.
    if (s.sub_id) {
        if (auto* role = wl_find_obj(c, s.sub_id)) role->slot = -1;
        wl_shm_drop_snapshot(s.cache);
        s.sub_id = s.parent_id = 0;
        s.input_cached = s.cached = s.desync = false;
        s.next_x = s.next_y = s.sub_x = s.sub_y = s.layer = 0;
    }
    for (auto& child : c.surfaces)
        if (child.active && child.parent_id == s.obj_id) child.parent_id = 0;
}

void wl_sub_request(WlClient& c, const WlObject& obj, uint16_t op,
                    WlMsgReader& rd, bool& compose) noexcept {
    if (obj.kind == WlObjKind::Subcompositor) {
        if (op == WL_SUBCOMP_DESTROY && rd.at_end()) {
            wl_remove_obj(c, obj.id, true);
            return;
        }
        uint32_t id, child_id, parent_id;
        if (op != WL_SUBCOMP_GET_SUBSURF || !rd.read_u32(id) || !rd.read_u32(child_id) ||
            !rd.read_u32(parent_id) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad get_subsurface");
            return;
        }
        auto* child = surface(c, child_id);
        auto* parent = surface(c, parent_id);
        if (!parent || !child || child->xdg_surface_id || child->sub_id) {
            wl_send_error(c, obj.id, 0, "invalid subsurface role");
            return;
        }
        for (auto* p = parent; p; p = surface(c, p->parent_id)) {
            if (p == child) {
                wl_send_error(c, obj.id, 0, "subsurface cycle");
                return;
            }
        }
        if (!wl_add_obj(c, id, WlObjKind::Subsurface, 1, static_cast<int16_t>(child - c.surfaces))) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid subsurface id");
            return;
        }
        child->sub_id = id;
        child->parent_id = parent_id;
        place(c, *child, kWlMaxClientSurfaces, true);
        return;
    }
    if (obj.slot < 0 || obj.slot >= kWlMaxClientSurfaces) {
        if (op == WL_SUBSURF_DESTROY) wl_remove_obj(c, obj.id, true);
        return;
    }
    auto& s = c.surfaces[obj.slot];
    if (!s.active || s.sub_id != obj.id) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "stale subsurface");
        return;
    }
    if (op == WL_SUBSURF_DESTROY && rd.at_end()) {
        wl_sub_detach(c, s);
        wl_shm_drop_snapshot(s);
        wl_remove_obj(c, obj.id, true);
        compose = true;
        return;
    }
    int32_t x, y;
    if (op == WL_SUBSURF_POSITION && rd.read_i32(x) && rd.read_i32(y) && rd.at_end()) {
        s.next_x = x;
        s.next_y = y;
        return;
    }
    if ((op == WL_SUBSURF_SYNC || op == WL_SUBSURF_DESYNC) && rd.at_end()) {
        s.desync = op == WL_SUBSURF_DESYNC;
        if (!wl_sub_synced(c, s)) apply_cache(s, compose);
        return;
    }
    uint32_t sibling;
    if ((op == WL_SUBSURF_ABOVE || op == WL_SUBSURF_BELOW) && rd.read_u32(sibling) && rd.at_end()) {
        auto* ref = surface(c, sibling);
        if (ref && ref != &s && s.parent_id && (sibling == s.parent_id || ref->parent_id == s.parent_id)) {
            place(c, s, sibling == s.parent_id ? 0 : ref->layer, op == WL_SUBSURF_ABOVE);
            compose = true;
            return;
        }
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad subsurface request");
}

} // namespace fipsos::wl
