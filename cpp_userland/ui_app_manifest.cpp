#include "ui_app_manifest.hpp"

namespace fipsos::ui {

namespace {

StartAppEntry g_apps[kMaxStartApps]{};
int           g_app_count  = 0;
bool          g_app_loaded = false;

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
    if (title[0] == '\0' || exec_path[0] != '/') return;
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

    char fields[4][64]{};
    int fidx = 0;
    size_t pos = 0;
    for (const char* p = line; *p != '\0' && *p != '\r' && *p != '\n'; ++p) {
        if (*p == '|') {
            if (fidx < 3) {
                fields[fidx][pos] = '\0';
                fidx++;
                pos = 0;
            }
        } else if (pos + 1 < sizeof(fields[0])) {
            fields[fidx][pos++] = *p;
        }
    }
    fields[fidx][pos] = '\0';
    if (fidx >= 1) {
        add_external_app(fields[0], fields[1], (fidx >= 2) ? fields[2] : "ext", (fidx >= 3) ? fields[3] : "");
    }
}

int parse_manifest_file(const char* path) noexcept {
    const int64_t fd = fipsos::sys_open(path, fipsos::O_RDONLY);
    if (fd < 0) return 0;
    char buf[2048]{};
    const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, sizeof(buf) - 1U);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (n <= 0) return 0;
    buf[n] = '\0';

    const int before = g_app_count;
    char line[192]{};
    size_t lp = 0;
    for (int64_t i = 0; i <= n; ++i) {
        const char c = buf[i];
        if (c == '\n' || c == '\0') {
            line[lp] = '\0';
            parse_manifest_line(line);
            lp = 0;
        } else if (c != '\r' && lp + 1 < sizeof(line)) {
            line[lp++] = c;
        }
    }
    return g_app_count - before;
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
    (void)parse_manifest_file("/etc/fipsos/apps.conf");
    (void)parse_manifest_file("/mnt/ext2/etc/fipsos/apps.conf");
    (void)parse_manifest_file("/disk/apps.conf");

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
