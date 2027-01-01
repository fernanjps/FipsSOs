#include "ui_app_manifest.hpp"

namespace fipsos::ui {

namespace {

StartAppEntry g_apps[kMaxStartApps]{};
int           g_app_count  = 0;
bool          g_app_loaded = false;
constexpr size_t kMaxManifestBytes = 16U * 1024U;

void add_native_app(const char* title, const char* kw, int wid, int kind) noexcept {
    if (g_app_count >= kMaxStartApps) return;
    StartAppEntry& e = g_apps[g_app_count++];
    set_cstr(e.title, sizeof(e.title), title);
    set_cstr(e.keywords, sizeof(e.keywords), kw);
    e.exec_path[0] = '\0';
    e.wid          = wid;
    e.kind         = kind;
    e.cap_mask     = fipsos::CAP_ALL;
    e.has_cap_mask = false;
    e.profile_valid = true;
}

int parse_icon_kind(const char* icon) noexcept {
    if (str_eq(icon, "tty"))      return 0;
    if (str_eq(icon, "folder"))   return 1;
    if (str_eq(icon, "pulse"))    return 2;
    if (str_eq(icon, "docker"))   return 3;
    if (str_eq(icon, "editor"))   return 4;
    if (str_eq(icon, "orb3d"))    return 5;
    if (str_eq(icon, "shield"))   return 6;
    if (str_eq(icon, "settings")) return 7;
    if (str_eq(icon, "calc"))     return 8;
    if (str_eq(icon, "browser"))  return 10;
    if (str_eq(icon, "player"))   return 11;
    if (str_eq(icon, "imgview"))  return 12;
    if (str_eq(icon, "emu"))      return 13;
    return 9;
}

bool parse_cap_list(const char* spec, uint64_t& out_mask) noexcept {
    uint64_t mask = 0;
    const char* p = spec;
    for (;;) {
        while (*p == ' ' || *p == '\t') ++p;
        const char* start = p;
        while (*p != '\0' && *p != ',') ++p;
        const char* end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
        char tok[16]{};
        const size_t len = static_cast<size_t>(end - start);
        if (len == 0 || len >= sizeof(tok)) return false;
        for (size_t i = 0; i < len; ++i) tok[i] = start[i];
        if (str_eq(tok, "all") || str_eq(tok, "none")) {
            if (start != spec || *p != '\0') return false;
            out_mask = str_eq(tok, "all") ? fipsos::CAP_ALL : 0;
            return true;
        }
        if (str_eq(tok, "gui"))        mask |= fipsos::CAP_GUI;
        else if (str_eq(tok, "fs_ro")) mask |= fipsos::CAP_FS_RO;
        else if (str_eq(tok, "fs_rw")) mask |= fipsos::CAP_FS_RW;
        else if (str_eq(tok, "net"))   mask |= fipsos::CAP_NET;
        else if (str_eq(tok, "spawn")) mask |= fipsos::CAP_SPAWN;
        else if (str_eq(tok, "fb"))    mask |= fipsos::CAP_RAW_FB;
        else return false;
        if (*p == '\0') break;
        ++p;
    }
    out_mask = mask;
    return true;
}

void add_external_app(
    const char* title, const char* exec_path, const char* icon, const char* kw,
    uint64_t cap_mask, bool has_cap_mask, bool profile_valid
) noexcept {
    for (int i = 0; i < g_app_count; ++i) {
        if (g_apps[i].wid < 0 && str_eq(g_apps[i].exec_path, exec_path)) {
            set_cstr(g_apps[i].title, sizeof(g_apps[i].title), title);
            set_cstr(g_apps[i].keywords, sizeof(g_apps[i].keywords), kw[0] ? kw : title);
            g_apps[i].kind         = parse_icon_kind(icon);
            if (has_cap_mask || !profile_valid) {
                g_apps[i].cap_mask      = cap_mask;
                g_apps[i].has_cap_mask  = has_cap_mask;
                g_apps[i].profile_valid = profile_valid;
            }
            return;
        }
    }
    if (g_app_count >= kMaxStartApps) return;
    StartAppEntry& e = g_apps[g_app_count++];
    set_cstr(e.title, sizeof(e.title), title);
    set_cstr(e.exec_path, sizeof(e.exec_path), exec_path);
    set_cstr(e.keywords, sizeof(e.keywords), kw[0] ? kw : title);
    e.wid          = -1;
    e.kind         = parse_icon_kind(icon);
    e.cap_mask     = cap_mask;
    e.has_cap_mask = has_cap_mask;
    e.profile_valid = profile_valid;
}

void parse_manifest_line(const char* line, bool truncated, const char* root) noexcept {
    while (*line == ' ' || *line == '\t') ++line;
    if (*line == '\0' || *line == '#') return;

    char title[sizeof(StartAppEntry::title)]{};
    char path[sizeof(StartAppEntry::exec_path)]{};
    char icon[32]{};
    char keywords[sizeof(StartAppEntry::keywords)]{};
    char caps_str[64]{};
    char* const fields[] = {title, path, icon, keywords, caps_str};
    constexpr size_t caps[] = {sizeof(title), sizeof(path), sizeof(icon), sizeof(keywords), sizeof(caps_str)};
    size_t count = 0;
    bool malformed = truncated;
    for (;;) {
        if (count == sizeof(fields) / sizeof(fields[0])) {
            malformed = true;
            break;
        }
        while (*line == ' ' || *line == '\t') ++line;
        const char* end = line;
        while (*end != '\0' && *end != '|') ++end;
        const char* tail = end;
        while (tail > line && (tail[-1] == ' ' || tail[-1] == '\t')) --tail;
        const size_t len = static_cast<size_t>(tail - line);
        if (len >= caps[count]) {
            malformed = true;
            break;
        }
        bool field_valid = true;
        for (size_t i = 0; i < len; ++i) {
            const auto ch = static_cast<unsigned char>(line[i]);
            if ((ch < 0x20U && !(count == 4 && ch == '\t')) || ch == 0x7FU) {
                field_valid = false;
                break;
            }
            fields[count][i] = line[i];
        }
        if (!field_valid) {
            malformed = true;
            if (count == 1) return;
        }
        ++count;
        if (*end == '\0') break;
        line = end + 1;
    }
    if (count < 2 || title[0] == '\0' || path[0] != '/' || path[1] == '\0') return;
    uint64_t cap_mask = 0;
    const bool has_cap_mask = count == 5;
    const bool profile_valid = !malformed && (!has_cap_mask || parse_cap_list(caps_str, cap_mask));
    if (root) {
        constexpr uint64_t allowed = fipsos::CAP_GUI | fipsos::CAP_FS_RO |
                                     fipsos::CAP_FS_RW | fipsos::CAP_SPAWN;
        if (!profile_valid || !has_cap_mask || (cap_mask & ~allowed) ||
            !within_package_root(path, root)) return;
        for (int i = 0; i < g_app_count; ++i)
            if (str_eq(g_apps[i].exec_path, path)) return;
    }
    add_external_app(title, path, icon, keywords, cap_mask, has_cap_mask, profile_valid);
}

void parse_manifest_file(const char* path, const char* root = nullptr) noexcept {
    const int64_t fd = fipsos::sys_open(path, fipsos::O_RDONLY);
    if (fd < 0) return;
    char buf[512];
    char line[256];
    size_t lp = 0;
    bool discard = false;
    auto finish_line = [&]() {
        if (lp > 0 && line[lp - 1] == '\r') --lp;
        line[lp] = '\0';
        parse_manifest_line(line, discard, root);
        lp = 0;
        discard = false;
    };
    for (size_t bytes = 0; bytes <= kMaxManifestBytes;) {
        const size_t limit = kMaxManifestBytes + 1U - bytes;
        const size_t request = limit < sizeof(buf) ? limit : sizeof(buf);
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, request);
        // Package manifests are newline-terminated. A short final write can
        // end on a valid capability token while still missing the rest.
        if (n == 0 && !root) finish_line();
        if (n <= 0 || static_cast<uint64_t>(n) > request) break;
        for (int64_t i = 0; i < n && bytes < kMaxManifestBytes; ++i, ++bytes) {
            const char c = buf[i];
            if (c == '\n') finish_line();
            else if (lp == sizeof(line) - 1) discard = true;
            else line[lp++] = c == '\0' ? '\x01' : c;
        }
        if (static_cast<size_t>(n) == limit) {
            discard = true;
            finish_line();
            break;
        }
    }
    fipsos::sys_close(static_cast<uint64_t>(fd));
}

} // namespace

void app_manifest_load() noexcept {
    if (g_app_loaded) return;
    g_app_loaded = true;
    g_app_count  = 0;

    // Built-in compositor windows
    add_native_app("Terminal",  "terminal tty consola shell sh",     4, 0);
    add_native_app("Archivos",  "archivos explorador ext2 fat0 vfs", 2, 1);
    add_native_app("Monitor",   "monitor kernel hw cpu perf ram",    0, 2);
    add_native_app("Docker",    "docker contenedores network red",   3, 3);
    add_native_app("Esfera 3D", "esfera 3d phong sse2 visor",        1, 5);
    add_native_app("Seguridad", "seguridad ia firewall guard",       6, 6);
    add_native_app("Ajustes",   "ajustes tema config prefs dock",    7, 7);

    const int native_cnt = g_app_count;
    parse_manifest_file("/etc/fipsos/apps.conf");
    parse_manifest_file("/mnt/ext2/etc/fipsos/apps.conf");
    parse_manifest_file("/disk/apps.conf");
    parse_manifest_file("/mnt/usb0/fips_apps/apps.conf", "/mnt/usb0/fips_apps/");
    parse_manifest_file("/tmp/fips_apps/apps.conf", "/tmp/fips_apps/");

    const int ext_cnt = g_app_count - native_cnt;
    char log[112]{};
    size_t p = fmt_str_cap(log, sizeof(log), 0, "[ui_start_menu] Manifiesto cargado: ");
    p = fmt_u32(log, p, static_cast<uint32_t>(ext_cnt), sizeof(log));
    p = fmt_str_cap(log, sizeof(log), p, " apps externas (total=");
    p = fmt_u32(log, p, static_cast<uint32_t>(g_app_count), sizeof(log));
    p = fmt_str_cap(log, sizeof(log), p, ")\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log, p);
}

void app_manifest_reload() noexcept {
    g_app_loaded = false;
    app_manifest_load();
}

int app_manifest_count() noexcept {
    if (!g_app_loaded) app_manifest_load();
    return g_app_count;
}

const StartAppEntry& app_manifest_get(int idx) noexcept {
    if (!g_app_loaded) app_manifest_load();
    return g_apps[clamp_i(idx, 0, max_i(0, g_app_count - 1))];
}

bool app_manifest_spawn_flags_for_path(const char* exec_path, uint64_t& flags) noexcept {
    if (!g_app_loaded) app_manifest_load();
    if (exec_path != nullptr) {
        for (int i = 0; i < g_app_count; ++i) {
            if (g_apps[i].wid < 0 && str_eq(g_apps[i].exec_path, exec_path)) {
                if (!g_apps[i].profile_valid) return false;
                flags = g_apps[i].has_cap_mask
                    ? fipsos::spawn_flags_with_caps(g_apps[i].cap_mask, true)
                    : fipsos::SPAWN_AUTO_REAP;
                return true;
            }
        }
    }
    return false;
}

} // namespace fipsos::ui
