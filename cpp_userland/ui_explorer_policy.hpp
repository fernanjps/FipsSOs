#pragma once
#include <stddef.h>
#include <stdint.h>

namespace fipsos::ui {

struct ExplorerMountState {
    bool ext2_ro;
    bool fat0_ro;
    bool nvme0_ro;
    bool disk_ro;
    bool usb0_mounted;
    bool usb0_ro;
};

inline ExplorerMountState explorer_default_mounts() noexcept {
    return ExplorerMountState{true, true, true, true, false, true};
}

namespace exp_pol_detail {

inline size_t cstr_len(const char* s) noexcept {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

inline bool str_eq_n(const char* a, size_t alen, const char* b) noexcept {
    const size_t blen = cstr_len(b);
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

inline bool ends_ci(const char* name, size_t n, const char* suf) noexcept {
    const size_t m = cstr_len(suf);
    if (n < m || m == 0) return false;
    for (size_t i = 0; i < m; ++i) {
        char a = name[n - m + i];
        char b = suf[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
        if (a != b) return false;
    }
    return true;
}

inline bool opts_is_ro(const char* opts, size_t len) noexcept {
    bool has_ro = false;
    bool has_rw = false;
    size_t i = 0;
    while (i < len) {
        while (i < len && opts[i] == ',') ++i;
        const size_t start = i;
        while (i < len && opts[i] != ',') ++i;
        const size_t tlen = i - start;
        if (str_eq_n(opts + start, tlen, "ro")) has_ro = true;
        else if (str_eq_n(opts + start, tlen, "rw")) has_rw = true;
    }
    return has_ro || !has_rw;
}

} // namespace exp_pol_detail

// Only canonical absolute paths cross the launcher boundary. Reject
// ambiguous components instead of classifying a different spelling as RW.
inline bool explorer_valid_path(const char* path) noexcept {
    if (!path || path[0] != '/') return false;
    if (!path[1]) return true;
    size_t start = 1;
    for (size_t i = 1; i < 256U; ++i) {
        const auto ch = static_cast<uint8_t>(path[i]);
        if (ch == '/' || !ch) {
            const size_t n = i - start;
            if (!n || (path[start] == '.' && (n == 1 || (n == 2 && path[start + 1] == '.'))))
                return false;
            if (!ch) return true;
            start = i + 1;
        } else if (ch < 0x20U || ch == 0x7fU) return false;
    }
    return false;
}

inline bool explorer_valid_name(const char* name, size_t available = 256U) noexcept {
    if (!name || !available || !name[0]) return false;
    for (size_t i = 0; i < available && i < 256U; ++i) {
        const auto ch = static_cast<uint8_t>(name[i]);
        if (!ch) return !(name[0] == '.' && (i == 1 || (i == 2 && name[1] == '.')));
        if (ch == '/' || ch < 0x20U || ch == 0x7fU) return false;
    }
    return false;
}

inline bool explorer_matches_file(const char* path, const char* name) noexcept {
    if (!explorer_valid_path(path) || !explorer_valid_name(name)) return false;
    const char* base = path;
    for (const char* p = path; *p; ++p) if (*p == '/') base = p + 1;
    return exp_pol_detail::str_eq_n(base, exp_pol_detail::cstr_len(base), name);
}

inline bool explorer_path_is_prefix(const char* path, const char* prefix) noexcept {
    if (!path || !prefix) return false;
    const size_t plen = exp_pol_detail::cstr_len(prefix);
    if (plen == 0) return false;
    for (size_t i = 0; i < plen; ++i) {
        if (path[i] != prefix[i]) return false;
    }
    return path[plen] == '\0' || path[plen] == '/';
}

inline void explorer_parse_mounts(const char* mounts_text, ExplorerMountState& out) noexcept {
    out = explorer_default_mounts();
    if (!mounts_text) return;
    const char* points[] = {"/mnt/ext2", "/mnt/fat0", "/mnt/nvme0", "/disk", "/mnt/usb0"};
    bool* modes[] = {&out.ext2_ro, &out.fat0_ro, &out.nvme0_ro, &out.disk_ro, &out.usb0_ro};
    bool seen[5]{};
    const char* p = mounts_text;
    while (*p != '\0') {
        while (*p == '\n' || *p == '\r') ++p;
        if (*p == '\0') break;
        const char* line_end = p;
        while (*line_end != '\0' && *line_end != '\n' && *line_end != '\r') ++line_end;

        const char* f_ptr[6]{};
        size_t f_len[6]{};
        int nf = 0;
        const char* q = p;
        while (q < line_end && nf < 6) {
            while (q < line_end && (*q == ' ' || *q == '\t')) ++q;
            if (q >= line_end) break;
            f_ptr[nf] = q;
            while (q < line_end && *q != ' ' && *q != '\t') ++q;
            f_len[nf] = static_cast<size_t>(q - f_ptr[nf]);
            ++nf;
        }
        while (q < line_end && (*q == ' ' || *q == '\t')) ++q;
        // /proc/mounts emits six fields. A short read ending just after
        // "rw" or an ambiguous duplicate must never grant write access.
        if (nf >= 2) {
            bool complete = nf == 6 && q == line_end;
            for (int field = 4; complete && field < 6; ++field) {
                for (size_t i = 0; i < f_len[field]; ++i)
                    if (f_ptr[field][i] < '0' || f_ptr[field][i] > '9') complete = false;
            }
            for (size_t i = 0; i < 5; ++i) {
                if (!exp_pol_detail::str_eq_n(f_ptr[1], f_len[1], points[i])) continue;
                *modes[i] = seen[i] || !complete || exp_pol_detail::opts_is_ro(f_ptr[3], f_len[3]);
                if (i == 4) out.usb0_mounted = complete;
                seen[i] = true;
            }
        }
        p = line_end;
    }
}

inline bool explorer_path_is_readonly(const char* path, const ExplorerMountState& m) noexcept {
    if (!explorer_valid_path(path)) return true;
    if (explorer_path_is_prefix(path, "/mnt/usb0"))  return !m.usb0_mounted || m.usb0_ro;
    if (explorer_path_is_prefix(path, "/tmp"))       return false;
    if (explorer_path_is_prefix(path, "/home/user")) return false;
    if (explorer_path_is_prefix(path, "/mnt/ext2"))  return m.ext2_ro;
    if (explorer_path_is_prefix(path, "/mnt/nvme0")) return m.nvme0_ro;
    if (explorer_path_is_prefix(path, "/mnt/fat0"))  return m.fat0_ro;
    if (explorer_path_is_prefix(path, "/disk"))      return m.disk_ro;
    return true;
}

inline bool explorer_build_child_path(char* dst, size_t cap, const char* dir, const char* name) noexcept {
    if (!dst || !explorer_valid_path(dir) || !explorer_valid_name(name)) return false;
    const size_t dlen = exp_pol_detail::cstr_len(dir);
    const size_t nlen = exp_pol_detail::cstr_len(name);
    const bool need_slash = dlen > 1;
    const size_t total = dlen + (need_slash ? 1U : 0U) + nlen;
    if (total >= cap || total >= 256U) return false;
    size_t pos = 0;
    for (size_t i = 0; i < dlen; ++i) dst[pos++] = dir[i];
    if (need_slash) dst[pos++] = '/';
    for (size_t i = 0; i < nlen; ++i) dst[pos++] = name[i];
    dst[pos] = '\0';
    return true;
}

inline const char* explorer_viewer_for_file(const char* name, const char** out_label = nullptr) noexcept {
    if (out_label) *out_label = nullptr;
    if (!explorer_valid_name(name)) return nullptr;
    const char* base = name;
    const size_t n = exp_pol_detail::cstr_len(base);
    if (exp_pol_detail::ends_ci(base, n, ".png") ||
        exp_pol_detail::ends_ci(base, n, ".bmp") ||
        exp_pol_detail::ends_ci(base, n, ".ppm")) {
        if (out_label) *out_label = "fips_imgview";
        return "/bin/fips_imgview.elf";
    }
    if (exp_pol_detail::ends_ci(base, n, ".wav")) {
        if (out_label) *out_label = "fips_player";
        return "/bin/fips_player.elf";
    }
    if (exp_pol_detail::ends_ci(base, n, ".gb")) {
        if (out_label) *out_label = "fips_emu";
        return "/bin/fips_emu.elf";
    }
    if (exp_pol_detail::ends_ci(base, n, ".txt") ||
        exp_pol_detail::ends_ci(base, n, ".c") ||
        exp_pol_detail::ends_ci(base, n, ".h") ||
        exp_pol_detail::ends_ci(base, n, ".cpp") ||
        exp_pol_detail::ends_ci(base, n, ".hpp") ||
        exp_pol_detail::ends_ci(base, n, ".md") ||
        exp_pol_detail::ends_ci(base, n, ".conf") ||
        exp_pol_detail::ends_ci(base, n, ".cfg") ||
        exp_pol_detail::ends_ci(base, n, ".log")) {
        if (out_label) *out_label = "fips_editor";
        return "/bin/fips_editor.elf";
    }
    return nullptr;
}

} // namespace fipsos::ui
