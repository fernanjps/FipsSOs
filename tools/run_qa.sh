#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

RUSTFLAGS="-D warnings" cargo check --workspace --target x86_64-unknown-none
RUSTFLAGS="-D warnings" cargo check --release --workspace --target x86_64-unknown-none

python3 -u test_v891_sdk_host.py               | tee build/qa_v891_host.log

make -j4 PROFILE=release usb > build/qa_usb_release.log 2>&1
python3 -u test_v895_dock_carousel_relief.py   | tee build/qa_v895.log
python3 -u test_v89_native_sdk.py              | tee build/qa_v89.log
python3 -u test_v88_git_posix_compat.py        | tee build/qa_v88.log
python3 -u test_v87_docker_firewall_panel.py   | tee build/qa_v87.log
python3 -u test_v86_pthreads_nonblock_tls13.py | tee build/qa_v86.log
python3 -u test_v85_desktop_pty_hda.py         | tee build/qa_v85.log
python3 -u test_v84_pty_termios_interactive.py | tee build/qa_v84.log
python3 -u test_v83_splash_persist_icmp.py     | tee build/qa_v83.log
python3 -u test_v82_dhcp_dynamic_net.py        | tee build/qa_v82.log
python3 -u test_v81_release_acpi_baremetal.py  | tee build/qa_v81.log

make -j4 usb > build/qa_usb.log 2>&1
python3 -u test_v80_usb_storage_r8169.py       | tee build/qa_v80.log
python3 -u test_v79_xhci_hid_multi_nic.py      | tee build/qa_v79.log
python3 -u test_v78_hybrid_web_panel.py        | tee build/qa_v78.log
python3 -u test_v77_ext2_256_app_caps.py       | tee build/qa_v77.log
python3 -u test_v76_libfipsos_v2_decouple.py   | tee build/qa_v76.log
python3 -u test_v74_window_server_ipc.py       | tee build/qa_v74.log
python3 -u test_v75_async_fork_net_apk.py      | tee build/qa_v75.log
