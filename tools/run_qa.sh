#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/sbin:/usr/sbin:$PATH"

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p build

run_matrix() {
    local version=$1
    shift
    local test id log rc=0
    for test in "$@"; do
        id=${test%%_*}
        log="build/${version}_qemu_$id.log"
        if env PROFILE=release PYTHONOPTIMIZE=0 "FIPSOS_${id^^}_LOG_PREFIX=${version}_$id" python3 -u "tests/e2e/test_$test.py" > "$log" 2>&1; then
            echo "[PASS] $test"
        else
            tail -n 25 "$log"
            rc=1
        fi
    done
    return "$rc"
}

run_v9101_matrix() {
    run_matrix v9101 v910_net_tcp_posix v99_storage_vfs_posix v98_mm_fd_hardening \
        v96_alpine_netsurf v88_git_posix_compat v87_docker_firewall_panel v84_pty_termios_interactive
}

run_v9131_matrix() {
    run_matrix v9131 v913_layers12_closure v912_baremetal_hda_ipc v911_linux_concurrency_elf \
        v910_net_tcp_posix v99_storage_vfs_posix v96_alpine_netsurf v88_git_posix_compat \
        v87_docker_firewall_panel v84_pty_termios_interactive
}

if [[ "${1:-}" == "--v9131-matrix" ]]; then
    run_v9131_matrix
    exit 0
fi

run_v9121_matrix() {
    run_matrix v9121 v912_baremetal_hda_ipc v911_linux_concurrency_elf v910_net_tcp_posix \
        v99_storage_vfs_posix v96_alpine_netsurf v87_docker_firewall_panel v85_desktop_pty_hda
}

if [[ "${1:-}" == "--v9121-matrix" ]]; then
    run_v9121_matrix
    exit 0
fi

run_v9111_matrix() {
    run_matrix v9111 v911_linux_concurrency_elf v910_net_tcp_posix v99_storage_vfs_posix \
        v98_mm_fd_hardening v97_security_ring0_hardening v96_alpine_netsurf \
        v88_git_posix_compat v85_desktop_pty_hda v84_pty_termios_interactive
}

if [[ "${1:-}" == "--v9111-matrix" ]]; then
    run_v9111_matrix
    exit 0
fi

if [[ "${1:-}" == "--v9101-matrix" ]]; then
    run_v9101_matrix
    exit 0
fi

run_v1001_matrix() {
    run_matrix v1001 v100_ipc_apk_git_disk v913_layers12_closure v912_baremetal_hda_ipc \
        v911_linux_concurrency_elf v910_net_tcp_posix v96_alpine_netsurf \
        v88_git_posix_compat v84_pty_termios_interactive
}

if [[ "${1:-}" == "--v1001-matrix" ]]; then
    run_v1001_matrix
    exit 0
fi

if [[ "${1:-}" == "--v1011-matrix" ]]; then
    run_matrix v1011 v101_wayland_compositor v100_ipc_apk_git_disk v913_layers12_closure \
        v96_alpine_netsurf v95_ui_clipboard_linux_bridge v89_native_sdk
    exit
fi

run_v101_matrix() {
    run_matrix v101 v101_wayland_compositor v100_ipc_apk_git_disk \
        v95_ui_clipboard_linux_bridge v89_native_sdk v96_alpine_netsurf
}

if [[ "${1:-}" == "--v101-matrix" ]]; then
    run_v101_matrix
    exit 0
fi

# Includes v101_host_san and the Rust production-module suite.
make qa-fast > build/v101_qa_fast.log 2>&1
if [[ "${1:-}" == "--fast" ]]; then
    tail -n 25 build/v101_qa_fast.log
    exit 0
fi

make -j4 PROFILE=release usb-slim > build/v1001_usb_slim.log 2>&1
tar tf build/initramfs.tar > build/v1001_slim_entries.log
if grep -E '^bin/.*(probe|c_std_app|v105_security_lab)' build/v1001_slim_entries.log; then exit 1; fi
make -j4 PROFILE=release WITH_PROBES=1 usb > build/v1001_usb_release.log 2>&1
tar tf build/initramfs.tar > build/v1001_full_entries.log
grep -qx bin/v105_security_lab.elf build/v1001_full_entries.log
grep -qx bin/v99_storage_vfs_probe.elf build/v1001_full_entries.log
make netsurf_disk > build/v1001_netsurf_disk.log 2>&1
export PROFILE=release
grep -qx bin/v910_net_posix_probe.elf build/v1001_full_entries.log
if [[ "${1:-}" == "--v101" ]]; then
    grep -qx bin/v101_wayland_client_probe.elf build/v1001_full_entries.log
    run_v101_matrix
    echo "[PASS] v10.1 release matrix (5/5)"
    exit 0
fi
if [[ "${1:-}" == "--v1001" ]]; then
    grep -qx bin/v100_ipc_modern_probe.elf build/v1001_full_entries.log
    run_v1001_matrix
    echo "[PASS] v10.0.1 release matrix (8/8)"
    exit 0
fi
if [[ "${1:-}" == "--v9131" ]]; then
    grep -qx bin/v913_abi_closure_probe.elf build/v1001_full_entries.log
    run_v9131_matrix
    echo "[PASS] v9.13.1 release matrix (9/9)"
    exit 0
fi
if [[ "${1:-}" == "--v9121" ]]; then
    grep -qx bin/v912_baremetal_ipc_probe.elf build/v1001_full_entries.log
    run_v9121_matrix
    echo "[PASS] v9.12.1 release matrix (7/7)"
    exit 0
fi
if [[ "${1:-}" == "--v9111" ]]; then
    grep -qx bin/v911_linux_concurrency_probe.elf build/v1001_full_entries.log
    run_v9111_matrix
    echo "[PASS] v9.11.1 release matrix (9/9)"
    exit 0
fi
if [[ "${1:-}" == "--v9101" ]]; then
    run_v9101_matrix
    echo "[PASS] v9.10.1 release matrix (7/7)"
    exit 0
fi
FIPSOS_V99_LOG_PREFIX=v991_v99 python3 -u tests/e2e/test_v99_storage_vfs_posix.py > build/v991_qemu_v99.log 2>&1
FIPSOS_V98_LOG_PREFIX=v991_v98 python3 -u tests/e2e/test_v98_mm_fd_hardening.py > build/v991_qemu_v98.log 2>&1
FIPSOS_V97_LOG_PREFIX=v991_v97 python3 -u tests/e2e/test_v97_security_ring0_hardening.py > build/v991_qemu_v97.log 2>&1
FIPSOS_V96_LOG_PREFIX=v991_v96 python3 -u tests/e2e/test_v96_alpine_netsurf.py > build/v991_qemu_v96.log 2>&1
FIPSOS_V94_LOG_PREFIX=v991_v94 python3 -u tests/e2e/test_v94_disk_installer.py > build/v991_qemu_v94.log 2>&1
FIPSOS_V88_LOG_PREFIX=v991_v88 python3 -u tests/e2e/test_v88_git_posix_compat.py > build/v991_qemu_v88.log 2>&1
FIPSOS_V85_LOG_PREFIX=v991_v85 python3 -u tests/e2e/test_v85_desktop_pty_hda.py > build/v991_qemu_v85.log 2>&1
if [[ "${1:-}" == "--v991" ]]; then
    echo "[PASS] v9.9.1 release matrix (7/7)"
    exit 0
fi

FIPSOS_V95_LOG_PREFIX=v991_v95 python3 -u tests/e2e/test_v95_ui_clipboard_linux_bridge.py > build/v991_qemu_v95.log 2>&1
FIPSOS_V93_LOG_PREFIX=v931_v93 python3 -u tests/e2e/test_v93_real_net_dev_env.py > build/v931_qemu_v93.log 2>&1
FIPSOS_V92_LOG_PREFIX=v921_v92 python3 -u tests/e2e/test_v92_media_gamepad_emu.py > build/v921_qemu_v92.log 2>&1
FIPSOS_V91_LOG_PREFIX=v931_v91 python3 -u tests/e2e/test_v91_internet_https_pkg.py > build/v931_qemu_v91.log 2>&1
FIPSOS_V90_LOG_PREFIX=v911_v90 python3 -u tests/e2e/test_v90_native_browser.py > build/v911_qemu_v90.log 2>&1
FIPSOS_V895_LOG_PREFIX=v951_v895 python3 -u tests/e2e/test_v895_dock_carousel_relief.py > build/v951_qemu_v895.log 2>&1
FIPSOS_V89_LOG_PREFIX=v901_v89 python3 -u tests/e2e/test_v89_native_sdk.py > build/v901_qemu_v89.log 2>&1
FIPSOS_V87_LOG_PREFIX=v991_v87 python3 -u tests/e2e/test_v87_docker_firewall_panel.py > build/v991_qemu_v87.log 2>&1
FIPSOS_V86_LOG_PREFIX=v911_v86 python3 -u tests/e2e/test_v86_pthreads_nonblock_tls13.py > build/v911_qemu_v86.log 2>&1
FIPSOS_V79_LOG_PREFIX=v921_v79 python3 -u tests/e2e/test_v79_xhci_hid_multi_nic.py > build/v921_qemu_v79.log 2>&1
FIPSOS_V84_LOG_PREFIX=v991_v84 python3 -u tests/e2e/test_v84_pty_termios_interactive.py > build/v991_qemu_v84.log 2>&1
FIPSOS_V83_LOG_PREFIX=v991_v83 python3 -u tests/e2e/test_v83_splash_persist_icmp.py > build/v991_qemu_v83.log 2>&1
FIPSOS_V821_LOG_PREFIX=v931_v82 python3 -u tests/e2e/test_v82_dhcp_dynamic_net.py > build/v931_qemu_v82.log 2>&1
python3 -u tests/e2e/test_v81_release_acpi_baremetal.py  | tee build/qa_v81.log

make -j4 PROFILE=release WITH_PROBES=1 usb > build/qa_usb.log 2>&1
python3 -u tests/e2e/test_v80_usb_storage_r8169.py       | tee build/qa_v80.log
python3 -u tests/e2e/test_v78_hybrid_web_panel.py        | tee build/qa_v78.log
FIPSOS_V77_LOG_PREFIX=v991_v77 python3 -u tests/e2e/test_v77_ext2_256_app_caps.py > build/v991_qemu_v77.log 2>&1
python3 -u tests/e2e/test_v101_wayland_compositor.py     | tee build/qa_v101.log
python3 -u tests/e2e/test_v75_async_fork_net_apk.py      | tee build/qa_v75.log
