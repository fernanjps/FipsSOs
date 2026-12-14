#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/sbin:/usr/sbin:$PATH"

RUSTFLAGS="-D warnings" cargo check --workspace --target x86_64-unknown-none
RUSTFLAGS="-D warnings" cargo check --release --workspace --target x86_64-unknown-none

mkdir -p build
for suite in sdk_host_san web_host_san v911_host_san v921_host_san v931_host_san v941_host_san v951_host_san v961_host_san v971_host_san v981_host_san; do
    make -j4 "$suite" > "build/v981_${suite}.log" 2>&1
done

make -j4 PROFILE=release usb > build/v981_usb_release.log 2>&1
make netsurf_disk > build/v981_netsurf_disk.log 2>&1
export PROFILE=release
FIPSOS_V98_LOG_PREFIX=v981_v98 python3 -u test_v98_mm_fd_hardening.py > build/v981_qemu_v98.log 2>&1
FIPSOS_V97_LOG_PREFIX=v981_v97 python3 -u test_v97_security_ring0_hardening.py > build/v981_qemu_v97.log 2>&1
FIPSOS_V96_LOG_PREFIX=v981_v96 python3 -u test_v96_alpine_netsurf.py > build/v981_qemu_v96.log 2>&1
FIPSOS_V95_LOG_PREFIX=v981_v95 python3 -u test_v95_ui_clipboard_linux_bridge.py > build/v981_qemu_v95.log 2>&1
FIPSOS_V94_LOG_PREFIX=v941_v94 python3 -u test_v94_disk_installer.py > build/v941_qemu_v94.log 2>&1
FIPSOS_V93_LOG_PREFIX=v931_v93 python3 -u test_v93_real_net_dev_env.py > build/v931_qemu_v93.log 2>&1
FIPSOS_V92_LOG_PREFIX=v921_v92 python3 -u test_v92_media_gamepad_emu.py > build/v921_qemu_v92.log 2>&1
FIPSOS_V91_LOG_PREFIX=v931_v91 python3 -u test_v91_internet_https_pkg.py > build/v931_qemu_v91.log 2>&1
FIPSOS_V90_LOG_PREFIX=v911_v90 python3 -u test_v90_native_browser.py > build/v911_qemu_v90.log 2>&1
FIPSOS_V895_LOG_PREFIX=v951_v895 python3 -u test_v895_dock_carousel_relief.py > build/v951_qemu_v895.log 2>&1
FIPSOS_V89_LOG_PREFIX=v901_v89 python3 -u test_v89_native_sdk.py > build/v901_qemu_v89.log 2>&1
FIPSOS_V88_LOG_PREFIX=v981_v88 python3 -u test_v88_git_posix_compat.py > build/v981_qemu_v88.log 2>&1
FIPSOS_V87_LOG_PREFIX=v981_v87 python3 -u test_v87_docker_firewall_panel.py > build/v981_qemu_v87.log 2>&1
FIPSOS_V86_LOG_PREFIX=v911_v86 python3 -u test_v86_pthreads_nonblock_tls13.py > build/v911_qemu_v86.log 2>&1
FIPSOS_V85_LOG_PREFIX=v981_v85 python3 -u test_v85_desktop_pty_hda.py > build/v981_qemu_v85.log 2>&1
FIPSOS_V79_LOG_PREFIX=v921_v79 python3 -u test_v79_xhci_hid_multi_nic.py > build/v921_qemu_v79.log 2>&1
FIPSOS_V84_LOG_PREFIX=v981_v84 python3 -u test_v84_pty_termios_interactive.py > build/v981_qemu_v84.log 2>&1
FIPSOS_V83_LOG_PREFIX=v981_v83 python3 -u test_v83_splash_persist_icmp.py > build/v981_qemu_v83.log 2>&1
FIPSOS_V821_LOG_PREFIX=v931_v82 python3 -u test_v82_dhcp_dynamic_net.py > build/v931_qemu_v82.log 2>&1
python3 -u test_v81_release_acpi_baremetal.py  | tee build/qa_v81.log

make -j4 usb > build/qa_usb.log 2>&1
python3 -u test_v80_usb_storage_r8169.py       | tee build/qa_v80.log
python3 -u test_v78_hybrid_web_panel.py        | tee build/qa_v78.log
FIPSOS_V77_LOG_PREFIX=v981_v77 python3 -u test_v77_ext2_256_app_caps.py > build/v981_qemu_v77.log 2>&1
python3 -u test_v76_libfipsos_v2_decouple.py   | tee build/qa_v76.log
python3 -u test_v74_window_server_ipc.py       | tee build/qa_v74.log
python3 -u test_v75_async_fork_net_apk.py      | tee build/qa_v75.log
