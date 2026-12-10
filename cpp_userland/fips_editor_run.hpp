#pragma once
#include "fipsos_abi.hpp"
#include "fips_editor_ui.hpp"

namespace fipsos::edrun {

struct RunResult {
    bool has_output;
    bool ok;
    char text[256];
};

inline int64_t ed_exec_to_log(const char* bin, const char* const* argv, const char* log_path) noexcept {
    const int64_t pid = fipsos::syscall3(57ULL /* SYS_FORK */, 0, 0, 0);
    if (pid < 0) return -1;
    if (pid == 0) {
        const int64_t fd = fipsos::sys_openat(
            fipsos::AT_FDCWD, log_path,
            fipsos::O_WRONLY | fipsos::O_CREAT | fipsos::O_TRUNC, 0644);
        if (fd < 0) fipsos::sys_exit(126);
        const int64_t out = fipsos::sys_dup2(static_cast<uint64_t>(fd), fipsos::FD_STDOUT);
        const int64_t err = fipsos::sys_dup2(static_cast<uint64_t>(fd), fipsos::FD_STDERR);
        if (fd > 2) fipsos::sys_close(static_cast<uint64_t>(fd));
        if (out < 0 || err < 0) fipsos::sys_exit(126);
        fipsos::sys_execve_args(bin, argv);
        fipsos::sys_exit(127);
    }
    int32_t st = 0;
    for (;;) {
        const int64_t r = fipsos::syscall6(
            61ULL /* SYS_WAIT4 */, static_cast<uint64_t>(pid),
            reinterpret_cast<uint64_t>(&st), 0, 0, 0, 0);
        if (r == -4) continue;
        if (r < 0) return -1;
        break;
    }
    if ((st & 0x7F) == 0) return (st >> 8) & 0xFF;
    return -1;
}

inline void ed_read_log(const char* log_path, char* out, size_t cap) noexcept {
    if (cap == 0) return;
    out[0] = '\0';
    const int64_t fd = fipsos::sys_open(log_path, fipsos::O_RDONLY);
    if (fd < 0) return;
    size_t pos = 0;
    while (pos + 1 < cap) {
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), out + pos, cap - 1 - pos);
        if (n == -4) continue;
        if (n <= 0) break;
        pos += static_cast<size_t>(n);
    }
    fipsos::sys_close(static_cast<uint64_t>(fd));
    for (size_t i = 0; i < pos; ++i) {
        if (out[i] == '\n' || out[i] == '\r') out[i] = ' ';
    }
    out[pos] = '\0';
}

inline void run_c_file(const char* src_path, RunResult* res) noexcept {
    res->has_output = true;
    res->ok = false;
    res->text[0] = '\0';

    char output[48] = "/tmp/ed-";
    size_t end = 8;
    uint64_t pid = static_cast<uint64_t>(fipsos::sys_getpid());
    for (int shift = 60; shift >= 0; shift -= 4) {
        output[end++] = "0123456789abcdef"[(pid >> shift) & 15U];
    }
    char log[sizeof(output)]{};
    for (size_t i = 0; i < end; ++i) log[i] = output[i];
    constexpr char elf_suffix[] = ".elf";
    constexpr char log_suffix[] = ".log";
    for (size_t i = 0; i < sizeof(elf_suffix); ++i) output[end + i] = elf_suffix[i];
    for (size_t i = 0; i < sizeof(log_suffix); ++i) log[end + i] = log_suffix[i];

    const char* cc_argv[] = {"/bin/fips-cc", src_path, "-o", output, nullptr};
    const int64_t cc_rc = ed_exec_to_log("/bin/fips-cc", cc_argv, log);
    if (cc_rc != 0) {
        ed_read_log(log, res->text, sizeof(res->text));
        fipsos::sys_unlink(log);
        fipsos::sys_unlink(output);
        if (res->text[0] == '\0') {
            const char* err = "Error compilando con /bin/fips-cc";
            size_t i = 0;
            while (err[i] && i + 1 < sizeof(res->text)) { res->text[i] = err[i]; ++i; }
            res->text[i] = '\0';
        }
        return;
    }

    const char* run_argv[] = {output, nullptr};
    const int64_t run_rc = ed_exec_to_log(output, run_argv, log);
    ed_read_log(log, res->text, sizeof(res->text));
    fipsos::sys_unlink(log);
    fipsos::sys_unlink(output);
    res->ok = (run_rc == 0);
    if (res->text[0] == '\0') {
        const char* ok_msg = res->ok ? "Ejecutado OK (sin salida)" : "Fallo al ejecutar el programa";
        size_t i = 0;
        while (ok_msg[i] && i + 1 < sizeof(res->text)) { res->text[i] = ok_msg[i]; ++i; }
        res->text[i] = '\0';
    }
}

} // namespace fipsos::edrun
