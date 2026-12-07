#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

RUSTFLAGS="-D warnings" cargo check --workspace --target x86_64-unknown-none
RUSTFLAGS="-D warnings" cargo check --release --workspace --target x86_64-unknown-none

mkdir -p build
make -j4 sdk_host_san > build/v921_sdk_host_san.log 2>&1
make -j4 web_host_san > build/v921_web_host_san.log 2>&1
make -j4 v911_host_san > build/v921_v911_host_san.log 2>&1
make -j4 v921_host_san > build/v921_v921_host_san.log 2>&1

make -j4 PROFILE=release usb > build/v921_usb_release.log 2>&1
FIPSOS_V92_LOG_PREFIX=v921_v92 python3 -u test_v92_media_gamepad_emu.py > build/v921_qemu_v92.log 2>&1
FIPSOS_V91_LOG_PREFIX=v911_v91 python3 -u test_v91_internet_https_pkg.py > build/v911_qemu_v91.log 2>&1
FIPSOS_V90_LOG_PREFIX=v911_v90 python3 -u test_v90_native_browser.py > build/v911_qemu_v90.log 2>&1
FIPSOS_V895_LOG_PREFIX=v901_v895 python3 -u test_v895_dock_carousel_relief.py > build/v901_qemu_v895.log 2>&1
FIPSOS_V89_LOG_PREFIX=v901_v89 python3 -u test_v89_native_sdk.py > build/v901_qemu_v89.log 2>&1
python3 -u test_v88_git_posix_compat.py        | tee build/qa_v88.log
python3 -u test_v87_docker_firewall_panel.py   | tee build/qa_v87.log
FIPSOS_V86_LOG_PREFIX=v911_v86 python3 -u test_v86_pthreads_nonblock_tls13.py > build/v911_qemu_v86.log 2>&1
FIPSOS_V85_LOG_PREFIX=v921_v85 python3 -u test_v85_desktop_pty_hda.py > build/v921_qemu_v85.log 2>&1
FIPSOS_V79_LOG_PREFIX=v921_v79 python3 -u test_v79_xhci_hid_multi_nic.py > build/v921_qemu_v79.log 2>&1
python3 -u test_v84_pty_termios_interactive.py | tee build/qa_v84.log
python3 -u test_v83_splash_persist_icmp.py     | tee build/qa_v83.log
python3 -u test_v82_dhcp_dynamic_net.py        | tee build/qa_v82.log
python3 -u test_v81_release_acpi_baremetal.py  | tee build/qa_v81.log

make -j4 usb > build/qa_usb.log 2>&1
python3 -u test_v80_usb_storage_r8169.py       | tee build/qa_v80.log
python3 -u test_v78_hybrid_web_panel.py        | tee build/qa_v78.log
python3 -u test_v77_ext2_256_app_caps.py       | tee build/qa_v77.log
python3 -u test_v76_libfipsos_v2_decouple.py   | tee build/qa_v76.log
python3 -u test_v74_window_server_ipc.py       | tee build/qa_v74.log
python3 -u test_v75_async_fork_net_apk.py      | tee build/qa_v75.log
