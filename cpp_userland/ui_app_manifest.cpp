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
    e.wid  = wid;
    e.kind = kind;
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
    return 9;
}

void add_external_app(const char* title, const char* exec_path, const char* icon, const char* kw) noexcept {
    for (int i = 0; i < g_app_count; ++i) {
        if (g_apps[i].wid < 0 && str_eq(g_apps[i].exec_path, exec_path)) {
            set_cstr(g_apps[i].title, sizeof(g_apps[i].title), title);
            set_cstr(g_apps[i].keywords, sizeof(g_apps[i].keywords), kw[0] ? kw : title);
            g_apps[i].kind = parse_icon_kind(icon);
            return;
        }
    }
    if (g_app_count >= kMaxStartApps) return;
    StartAppEntry& e = g_apps[g_app_count++];
    set_cstr(e.title, sizeof(e.title), title);
    set_cstr(e.exec_path, sizeof(e.exec_path), exec_path);
    set_cstr(e.keywords, sizeof(e.keywords), kw[0] ? kw : title);
    e.wid  = -1;
    e.kind = parse_icon_kind(icon);
}

void parse_manifest_line(const char* line) noexcept {
    while (*line == ' ' || *line == '\t') ++line;
    if (*line == '\0' || *line == '#') return;

    char title[sizeof(StartAppEntry::title)]{};
    char path[sizeof(StartAppEntry::exec_path)]{};
    char icon[32]{};
    char keywords[sizeof(StartAppEntry::keywords)]{};
    char* const fields[] = {title, path, icon, keywords};
    constexpr size_t caps[] = {sizeof(title), sizeof(path), sizeof(icon), sizeof(keywords)};
    size_t count = 0;
    for (;;) {
        if (count == sizeof(fields) / sizeof(fields[0])) return;
        while (*line == ' ' || *line == '\t') ++line;
        const char* end = line;
        while (*end != '\0' && *end != '|') ++end;
        const char* tail = end;
        while (tail > line && (tail[-1] == ' ' || tail[-1] == '\t')) --tail;
        const size_t len = static_cast<size_t>(tail - line);
        if (len >= caps[count]) return;
        for (size_t i = 0; i < len; ++i) {
            const auto ch = static_cast<unsigned char>(line[i]);
            if (ch < 0x20U || ch == 0x7FU) return;
            fields[count][i] = line[i];
        }
        ++count;
        if (*end == '\0') break;
        line = end + 1;
    }
    if (count < 2 || title[0] == '\0' || path[0] != '/' || path[1] == '\0') return;
    add_external_app(title, path, icon, keywords);
}

void parse_manifest_file(const char* path) noexcept {
    const int64_t fd = fipsos::sys_open(path, fipsos::O_RDONLY);
    if (fd < 0) return;
    char buf[512];
    char line[256];
    size_t lp = 0;
    bool discard = false;
    auto finish_line = [&]() {
        if (!discard) {
            if (lp > 0 && line[lp - 1] == '\r') --lp;
            line[lp] = '\0';
            parse_manifest_line(line);
        }
        lp = 0;
        discard = false;
    };
    for (size_t bytes = 0; bytes <= kMaxManifestBytes;) {
        const size_t limit = kMaxManifestBytes + 1U - bytes;
        const size_t request = limit < sizeof(buf) ? limit : sizeof(buf);
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, request);
        if (n == 0) finish_line();
        if (n <= 0 || static_cast<uint64_t>(n) > request) break;
        for (int64_t i = 0; i < n && bytes < kMaxManifestBytes; ++i, ++bytes) {
            const char c = buf[i];
            if (c == '\n') finish_line();
            else if (c == '\0' || lp == sizeof(line) - 1) discard = true;
            else if (!discard) line[lp++] = c;
        }
        if (static_cast<size_t>(n) == limit) break;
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

    const int ext_cnt = g_app_count - native_cnt;
    char log[112]{};
    size_t p = fmt_str_cap(log, sizeof(log), 0, "[ui_start_menu] Manifiesto cargado: ");
    p = fmt_u32(log, p, static_cast<uint32_t>(ext_cnt), sizeof(log));
    p = fmt_str_cap(log, sizeof(log), p, " apps externas (total=");
    p = fmt_u32(log, p, static_cast<uint32_t>(g_app_count), sizeof(log));
    p = fmt_str_cap(log, sizeof(log), p, ")\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log, p);
}

int app_manifest_count() noexcept {
    if (!g_app_loaded) app_manifest_load();
    return g_app_count;
}

const StartAppEntry& app_manifest_get(int idx) noexcept {
    if (!g_app_loaded) app_manifest_load();
    return g_apps[clamp_i(idx, 0, max_i(0, g_app_count - 1))];
}

} // namespace fipsos::ui
