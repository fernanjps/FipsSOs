#pragma once
#include "ui_renderer.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

struct AppCenterPkgItem {
    char name[48];
    char version[24];
    char desc[96];
    char bin_path[192];
    bool installed;
};

struct AppCenterPkgState {
    AppCenterPkgItem items[8];
    int count;
    char repo_url[256];
    char apps_root[64];
    bool loaded;
};

inline AppCenterPkgState& appcenter_pkg_state() noexcept {
    static AppCenterPkgState s{};
    return s;
}

inline bool read_file_text(const char* path, char* out, size_t cap, size_t* out_len) noexcept {
    const int64_t fd = fipsos::sys_open(path, fipsos::O_RDONLY);
    if (fd < 0) return false;
    size_t total = 0;
    bool complete = false;
    while (total < cap) {
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), out + total, cap - total);
        if (n == -4) continue;
        if (n <= 0) {
            complete = n == 0;
            break;
        }
        total += static_cast<size_t>(n);
    }
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (!complete || total == 0) return false;
    out[total] = '\0';
    if (out_len) *out_len = total;
    return true;
}

inline bool cstr_eq(const char* a, const char* b) noexcept {
    while (*a && *b) {
        if (*a != *b) return false;
        ++a; ++b;
    }
    return *a == *b;
}

inline void appcenter_refresh_catalog() noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    st.loaded = true;
    st.count = 0;
    set_cstr(st.repo_url, sizeof(st.repo_url), "https://10.0.2.2:8443/index.json");
    set_cstr(st.apps_root, sizeof(st.apps_root), "/mnt/fat0/apps");

    static const char* const kRoots[] = { "/mnt/fat0/apps", "/mnt/ext2/apps", "/tmp/apps" };
    char buf[8192];
    size_t len = 0;
    bool got_index = false;
    for (int r = 0; r < 3; ++r) {
        char path[96];
        size_t p = 0;
        p = fmt_str_cap(path, sizeof(path), p, kRoots[r]);
        fmt_str_cap(path, sizeof(path), p, "/index.cfg");
        if (read_file_text(path, buf, sizeof(buf), &len)) {
            set_cstr(st.apps_root, sizeof(st.apps_root), kRoots[r]);
            got_index = true;
            break;
        }
    }

    if (got_index) {
        size_t pos = 0;
        while (pos < len && st.count < 8) {
            size_t eol = pos;
            while (eol < len && buf[eol] != '\n' && buf[eol] != '\r') ++eol;
            if (eol > pos) {
                buf[eol] = '\0';
                char* fields[5] = {};
                int f = 0;
                fields[f++] = buf + pos;
                for (size_t i = pos; i < eol && f < 5; ++i) {
                    if (buf[i] == '|') {
                        buf[i] = '\0';
                        fields[f++] = buf + i + 1;
                    }
                }
                if (f >= 3 && fields[0][0] != '\0') {
                    AppCenterPkgItem& it = st.items[st.count++];
                    set_cstr(it.name, sizeof(it.name), fields[0]);
                    set_cstr(it.version, sizeof(it.version), fields[1]);
                    set_cstr(it.desc, sizeof(it.desc), fields[2]);
                    size_t bp = 0;
                    bp = fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, st.apps_root);
                    bp = fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, "/");
                    fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, it.name);
                    it.installed = false;
                }
            }
            pos = eol + 1;
        }
    }

    if (st.count == 0) {
        static const char* const kDefNames[3] = { "sample_tool.elf", "benchmark_simd.elf", "editor_kilo.elf" };
        static const char* const kDefDescs[3] = {
            "Diagnostico del sistema y llamadas POSIX",
            "Calculo vectorial FP32 SSE2 (128 bits)",
            "Editor de texto modal en consola TTY"
        };
        for (int i = 0; i < 3; ++i) {
            AppCenterPkgItem& it = st.items[st.count++];
            set_cstr(it.name, sizeof(it.name), kDefNames[i]);
            set_cstr(it.version, sizeof(it.version), "1.0");
            set_cstr(it.desc, sizeof(it.desc), kDefDescs[i]);
            size_t bp = 0;
            bp = fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, st.apps_root);
            bp = fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, "/");
            fmt_str_cap(it.bin_path, sizeof(it.bin_path), bp, it.name);
            it.installed = false;
        }
    }

    char inst_path[96], repo_path[96];
    size_t ip = fmt_str_cap(inst_path, sizeof(inst_path), 0, st.apps_root);
    fmt_str_cap(inst_path, sizeof(inst_path), ip, "/installed.cfg");
    size_t rp = fmt_str_cap(repo_path, sizeof(repo_path), 0, st.apps_root);
    fmt_str_cap(repo_path, sizeof(repo_path), rp, "/repo.cfg");

    char rbuf[256];
    if (read_file_text(repo_path, rbuf, sizeof(rbuf), &len)) {
        while (len > 0 && (rbuf[len - 1] == '\n' || rbuf[len - 1] == '\r')) rbuf[--len] = '\0';
        if (rbuf[0] != '\0') set_cstr(st.repo_url, sizeof(st.repo_url), rbuf);
    }

    if (read_file_text(inst_path, buf, sizeof(buf), &len)) {
        size_t pos = 0;
        while (pos < len) {
            size_t eol = pos;
            while (eol < len && buf[eol] != '\n' && buf[eol] != '\r') ++eol;
            if (eol > pos) {
                buf[eol] = '\0';
                char* c1 = nullptr;
                char* c2 = nullptr;
                char* c3 = nullptr;
                for (size_t i = pos; i < eol; ++i) {
                    if (buf[i] == '|') {
                        buf[i] = '\0';
                        if (!c1) c1 = buf + i + 1;
                        else if (!c2) c2 = buf + i + 1;
                        else if (!c3) { c3 = buf + i + 1; break; }
                    }
                }
                if (c1 && c2 && c3) {
                    for (int k = 0; k < st.count; ++k) {
                        if (cstr_eq(st.items[k].name, buf + pos) && cstr_eq(st.items[k].bin_path, c3)) {
                            st.items[k].installed = true;
                        }
                    }
                }
            }
            pos = eol + 1;
        }
    }
    if (g_ui.appcenter_selected >= st.count) g_ui.appcenter_selected = 0;
}

inline int64_t appcenter_run_pkg(const char* subcmd, const char* arg) noexcept {
    const char* argv[4] = { "/bin/pkg.elf", subcmd, arg, nullptr };
    const int64_t rc = exec_child_capturing("/bin/pkg.elf", argv, "/tmp/pkg_ui.log", false, true);
    fipsos::sys_unlink("/tmp/pkg_ui.log");
    appcenter_refresh_catalog();
    return rc;
}

} // namespace fipsos::ui
