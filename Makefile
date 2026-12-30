# FipSOs - Makefile (Polyglot x86_64 Limine Framekernel: ASM + C11 + Rust + C++20)

TARGET         := x86_64-unknown-none
PROFILE        ?= debug
WITH_PROBES    ?= 1
CARGO_FLAGS    := $(if $(filter release,$(PROFILE)),--release,)
QA_PATH        := $(HOME)/.cargo/bin:/sbin:/usr/sbin:$(PATH)
HOST_SAN_SUITES := sdk_host_san web_host_san v911_host_san v921_host_san v931_host_san v941_host_san v951_host_san v961_host_san v971_host_san v981_host_san v991_host_san v9101_host_san v9111_host_san v9_11_host_san v912_host_san v9121_host_san v913_host_san v9131_host_san v100_host_san v1001_host_san v101_host_san v102_host_san v103_host_san v104_host_san v105_host_san v106_host_san v107_host_san v109_host_san v1091_host_san v1010_host_san v1011_host_san v1012_host_san v1013_host_san v1014_host_san v1015_host_san
KERNEL_ELF     := target/$(TARGET)/$(PROFILE)/fipsos-kernel
NPU_INFER_ELF  := target/$(TARGET)/$(PROFILE)/npu_infer

BUILD_DIR      := build
AVATAR_CPP_ELF := $(BUILD_DIR)/avatar_cpp.elf
DESKTOP_UI_ELF := $(BUILD_DIR)/desktop_ui.elf
LIBFIPSOS_WM_O := $(BUILD_DIR)/libfipsos_wm.o
FIPS_CALC_ELF  := $(BUILD_DIR)/fips_calc.elf
FIPS_HELLO_ELF := $(BUILD_DIR)/fips_hello_win.elf
FIPS_SDK_DEMO_ELF := $(BUILD_DIR)/fips_sdk_demo.elf
FIPS_EDITOR_ELF := $(BUILD_DIR)/fips_editor.elf
FIPS_C_DEMO_ELF := $(BUILD_DIR)/fips_c_demo.elf
C_STD_APP_ELF  := $(BUILD_DIR)/c_std_app.elf
PKG_ELF        := $(BUILD_DIR)/pkg.elf
FIPSOS_SH_ELF  := $(BUILD_DIR)/fipsos_sh.elf
KILO_ELF       := $(BUILD_DIR)/kilo.elf
HTTPD_ELF      := $(BUILD_DIR)/fipsos_httpd.elf
BEEP_ELF       := $(BUILD_DIR)/beep.elf
IWCTL_ELF      := $(BUILD_DIR)/iwctl_fips.elf
SANDBOX_PROBE  := $(BUILD_DIR)/sandbox_probe.elf
SAMPLE_ELF     := $(BUILD_DIR)/sample_tool.elf
BENCHMARK_ELF  := $(BUILD_DIR)/benchmark_simd.elf
VM_COW_PROBE   := $(BUILD_DIR)/vm_cow_probe.elf
SMP_TH_PROBE   := $(BUILD_DIR)/smp_thread_probe.elf
IO_NET_PROBE   := $(BUILD_DIR)/io_net_probe.elf
CACHE_GPT_PRB  := $(BUILD_DIR)/cache_gpt_epoll_probe.elf
V70_PROBE_ELF  := $(BUILD_DIR)/ext2_pc_perf_probe.elf
AVX_SMP_PROBE  := $(BUILD_DIR)/avx_smp_probe.elf
V71_PROBE_ELF  := $(BUILD_DIR)/v71_soundness_probe.elf
V77_PROBE_ELF  := $(BUILD_DIR)/v77_caps_probe.elf
V84_PROBE_ELF  := $(BUILD_DIR)/v84_pty_probe.elf
V86_PROBE_ELF  := $(BUILD_DIR)/v86_thread_net_probe.elf
V871_PROBE_ELF := $(BUILD_DIR)/v871_sendfile_probe.elf
V88_PROBE_ELF  := $(BUILD_DIR)/v88_git_posix_probe.elf
V89_PROBE_ELF  := $(BUILD_DIR)/v89_sdk_probe.elf
V90_PROBE_ELF  := $(BUILD_DIR)/v90_web_probe.elf
V91_PROBE_ELF  := $(BUILD_DIR)/v91_inet_pkg_probe.elf
V92_PROBE_ELF  := $(BUILD_DIR)/v92_media_emu_probe.elf
V95_PROBE_ELF  := $(BUILD_DIR)/v95_linux_bridge_probe.elf
V97_PROBE_ELF  := $(BUILD_DIR)/v97_hardening_probe.elf
V98_PROBE_ELF  := $(BUILD_DIR)/v98_mm_fd_probe.elf
V99_PROBE_ELF  := $(BUILD_DIR)/v99_storage_vfs_probe.elf
V910_PROBE_ELF := $(BUILD_DIR)/v910_net_posix_probe.elf
V911_PROBE_ELF := $(BUILD_DIR)/v911_linux_concurrency_probe.elf
V912_PROBE_ELF := $(BUILD_DIR)/v912_baremetal_ipc_probe.elf
V913_PROBE_ELF := $(BUILD_DIR)/v913_abi_closure_probe.elf
V100_PROBE_ELF := $(BUILD_DIR)/v100_ipc_modern_probe.elf
V1032_PROBE_ELF := $(BUILD_DIR)/v1032_stability_probe.elf
V105_PROBE_ELF := $(BUILD_DIR)/v105_security_lab.elf
V1011_PROBE_ELF := $(BUILD_DIR)/v1011_redteam_probe.elf
V10131_PROBE_ELF := $(BUILD_DIR)/v10131_fat_probe.elf
V104_PROBE_ELF := $(BUILD_DIR)/v104_seccomp_probe.elf
V102_PROBE_ELF := $(BUILD_DIR)/v102_private_probe.elf
V101_PROBE_ELF := $(BUILD_DIR)/v101_wayland_client_probe.elf
WAYLAND_SRCS   := cpp_userland/wayland/wl_clipboard.cpp cpp_userland/wayland/wl_wire.cpp cpp_userland/wayland/wl_server.cpp cpp_userland/wayland/wl_subsurface.cpp cpp_userland/wayland/wl_shm.cpp cpp_userland/wayland/wl_xdg.cpp cpp_userland/wayland/wl_xdg_popup.cpp cpp_userland/wayland/wl_popup_tree.cpp cpp_userland/wayland/wl_input.cpp
FIPS_FETCH_ELF := $(BUILD_DIR)/fips_fetch.elf
FIPS_CC_ELF    := $(BUILD_DIR)/fips_cc.elf
FIPS_BROWSER_ELF := $(BUILD_DIR)/fips_browser.elf
FIPS_PLAYER_ELF  := $(BUILD_DIR)/fips_player.elf
FIPS_IMGVIEW_ELF := $(BUILD_DIR)/fips_imgview.elf
FIPS_EMU_ELF     := $(BUILD_DIR)/fips_emu.elf
FIPS_INSTALL_ELF := $(BUILD_DIR)/fips_install.elf
FIPS_INSTALLER_UI_ELF := $(BUILD_DIR)/fips_installer_ui.elf
FIPS_NETSURF_ELF := $(BUILD_DIR)/fips_netsurf.elf
FIPS_FIREFOX_ELF := $(BUILD_DIR)/fips_firefox
FIPS_SEC_AUDIT_ELF := $(BUILD_DIR)/fips_sec_audit
FIPS_PONG_GB     := $(BUILD_DIR)/fips_pong.gb
LIBFIPS_C_A    := $(BUILD_DIR)/libfips_c.a
LIBFIPS_TLS_A  := $(BUILD_DIR)/libfips_tls.a
LIBFIPS_NET_A  := $(BUILD_DIR)/libfips_net.a
LIBFIPS_GFX_A  := $(BUILD_DIR)/libfips_gfx.a
LIBFIPS_WEB_A  := $(BUILD_DIR)/libfips_web.a
LIBFIPS_MEDIA_A := $(BUILD_DIR)/libfips_media.a
LIBFIPS_GB_A   := $(BUILD_DIR)/libfips_gb.a
LIBFIPS_C_SRCS := libs/libfips_c/fips_str.c libs/libfips_c/fips_sys.c libs/libfips_c/fips_thread.c
LIBFIPS_NET_SRCS := libs/libfips_net/fips_dns.c libs/libfips_net/fips_http_url.c libs/libfips_net/fips_http.c libs/libfips_net/fips_http_gzip.c libs/libfips_net/fips_json.c
LIBFIPS_GFX_SRCS := libs/libfips_gfx/fips_inflate.c libs/libfips_gfx/fips_png.c libs/libfips_gfx/fips_surface.c
LIBFIPS_WEB_SRCS := libs/libfips_web/web_url.c libs/libfips_web/web_html.c libs/libfips_web/web_css.c libs/libfips_web/web_layout.c
LIBFIPS_MEDIA_SRCS := libs/libfips_media/wav_pcm.c
LIBFIPS_GB_SRCS  := libs/libfips_gb/gb_mmu.c libs/libfips_gb/gb_ppu.c libs/libfips_gb/gb_apu.c libs/libfips_gb/gb_cpu_cb.c libs/libfips_gb/gb_cpu.c
TLS13_SRCS     := libs/libfips_tls/sha256_hkdf.c libs/libfips_tls/chacha20_poly1305.c libs/libfips_tls/aes_gcm.c libs/libfips_tls/x25519.c libs/libfips_tls/rsa_verify.c libs/libfips_tls/ecdsa_p256.c libs/libfips_tls/x509_verify.c libs/libfips_tls/tls13_record.c libs/libfips_tls/tls13_client.c
PKG_SRCS       := c_std_userland/pkg_https.c c_std_userland/pkg_storage.c
INSTALLER_SRCS := c_std_userland/installer/install_gpt.c c_std_userland/installer/install_fat32.c c_std_userland/installer/install_fs.c c_std_userland/installer/install_limine.c
PERF_ELF       := $(BUILD_DIR)/perf
DOCKER_ELF     := $(BUILD_DIR)/docker
LD_FIPSOS_SO   := $(BUILD_DIR)/ld-fipsos.so
DYN_LIB_SO     := $(BUILD_DIR)/libfips_dyn.so
DYN_HELLO_ELF  := $(BUILD_DIR)/dyn_hello.elf
SDL12_FBDEV_SO := $(BUILD_DIR)/libSDL-1.2.so.0
SDL12_FBDEV_HELPERS := c_std_userland/sdl12_fbdev_pixels.c c_std_userland/sdl12_fbdev_input.c
NETSURF_CONFIG := c_std_userland/netsurf_config.c
NETSURF_DISK   := $(BUILD_DIR)/v96_netsurf_disk.img
GOOSE_MON      := $(BUILD_DIR)/goose_mon
GOOSE_AUDIT    := $(BUILD_DIR)/goose_audit
FIPS_AI        := $(BUILD_DIR)/fips_ai
LUA_ELF        := $(BUILD_DIR)/lua
TCC_ELF        := $(BUILD_DIR)/tcc
ISO_ROOT       := $(BUILD_DIR)/iso_root
ISO_IMAGE      := $(BUILD_DIR)/fipsos-x86_64.iso
USB_IMAGE      := $(BUILD_DIR)/fipsos-baremetal-usb.img
DISK_IMAGE     := $(BUILD_DIR)/fipsos_disk.img
INITRAMFS_ROOT := $(BUILD_DIR)/initramfs_root
INITRAMFS_TAR  := $(BUILD_DIR)/initramfs.tar
LIMINE_DIR     := $(BUILD_DIR)/limine-ro

CC             := gcc
CFLAGS         := -std=c11 -D_DEFAULT_SOURCE -static -O2 -fno-stack-protector -no-pie -Wall -Wextra -Werror

CXX            := g++
CXXFLAGS       := -std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector -mno-red-zone -msse2 -mfpmath=sse -fno-pic -fno-pie -no-pie -nostdlib -O2 -Wall -Wextra -Werror

QEMU           := qemu-system-x86_64
QEMU_FLAGS     := -M q35 -cpu max -smp 2 -m 512M -serial stdio -no-reboot -no-shutdown -drive id=satadisk,file=$(DISK_IMAGE),format=raw,if=none -device ide-hd,drive=satadisk,bus=ide.0 -netdev user,id=net0 -device e1000e,netdev=net0

.PHONY: all build sdk_libs static_audit qa-fast $(HOST_SAN_SUITES) cpp_user c_user goose_user tcc_user initramfs iso usb usb-slim run netsurf_disk clean remote

all: build sdk_libs cpp_user c_user goose_user tcc_user

build:
	cargo build --workspace --target $(TARGET) $(CARGO_FLAGS)

$(DISK_IMAGE):
	mkdir -p $(BUILD_DIR)
	test -f $(DISK_IMAGE) || truncate -s 16M $(DISK_IMAGE)

sdk_libs:
	mkdir -p $(BUILD_DIR)/sdk_obj
	set -e; for f in $(LIBFIPS_C_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_c -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_C_A) $(BUILD_DIR)/sdk_obj/fips_str.o $(BUILD_DIR)/sdk_obj/fips_sys.o $(BUILD_DIR)/sdk_obj/fips_thread.o
	set -e; for f in $(TLS13_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_tls -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_TLS_A) $(BUILD_DIR)/sdk_obj/sha256_hkdf.o $(BUILD_DIR)/sdk_obj/chacha20_poly1305.o $(BUILD_DIR)/sdk_obj/aes_gcm.o $(BUILD_DIR)/sdk_obj/x25519.o $(BUILD_DIR)/sdk_obj/rsa_verify.o $(BUILD_DIR)/sdk_obj/ecdsa_p256.o $(BUILD_DIR)/sdk_obj/x509_verify.o $(BUILD_DIR)/sdk_obj/tls13_record.o $(BUILD_DIR)/sdk_obj/tls13_client.o
	set -e; for f in $(LIBFIPS_NET_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_c -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ilibs/libfips_net -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_NET_A) $(BUILD_DIR)/sdk_obj/fips_dns.o $(BUILD_DIR)/sdk_obj/fips_http_url.o $(BUILD_DIR)/sdk_obj/fips_http.o $(BUILD_DIR)/sdk_obj/fips_http_gzip.o $(BUILD_DIR)/sdk_obj/fips_json.o
	set -e; for f in $(LIBFIPS_GFX_SRCS); do $(CC) -std=c11 -ffreestanding -fno-stack-protector -mno-red-zone -fno-pic -fno-pie -O2 -Wall -Wextra -Werror -Ilibs/libfips_gfx -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_GFX_A) $(BUILD_DIR)/sdk_obj/fips_inflate.o $(BUILD_DIR)/sdk_obj/fips_png.o $(BUILD_DIR)/sdk_obj/fips_surface.o
	set -e; for f in $(LIBFIPS_WEB_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_c -Ilibs/libfips_web -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_WEB_A) $(BUILD_DIR)/sdk_obj/web_url.o $(BUILD_DIR)/sdk_obj/web_html.o $(BUILD_DIR)/sdk_obj/web_css.o $(BUILD_DIR)/sdk_obj/web_layout.o
	set -e; for f in $(LIBFIPS_MEDIA_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_media -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_MEDIA_A) $(BUILD_DIR)/sdk_obj/wav_pcm.o
	set -e; for f in $(LIBFIPS_GB_SRCS); do $(CC) $(CFLAGS) -Ilibs/libfips_gb -c $$f -o $(BUILD_DIR)/sdk_obj/$$(basename $$f .c).o; done
	ar rcs $(LIBFIPS_GB_A) $(BUILD_DIR)/sdk_obj/gb_mmu.o $(BUILD_DIR)/sdk_obj/gb_ppu.o $(BUILD_DIR)/sdk_obj/gb_apu.o $(BUILD_DIR)/sdk_obj/gb_cpu_cb.o $(BUILD_DIR)/sdk_obj/gb_cpu.o

sdk_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx \
		test_v891_sdk_host.c $(LIBFIPS_C_SRCS) $(LIBFIPS_NET_SRCS) $(TLS13_SRCS) $(LIBFIPS_GFX_SRCS) \
		-Wl,--wrap=fips_mmap_anon -o $(BUILD_DIR)/test_v891_sdk_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		python3 -u test_v891_sdk_host.py

web_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ilibs/libfips_web \
		test_v901_web_host.c $(LIBFIPS_C_SRCS) $(LIBFIPS_NET_SRCS) $(TLS13_SRCS) $(LIBFIPS_WEB_SRCS) libs/libfips_gfx/fips_inflate.c \
		-Wl,--wrap=fips_read_file,--wrap=sendto,--wrap=recvfrom,--wrap=__recvfrom_chk,--wrap=calloc \
		-o $(BUILD_DIR)/test_v901_web_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		python3 -u test_v901_web_host.py $(BUILD_DIR)/test_v901_web_host

v911_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ic_std_userland \
		test_v911_host.c $(PKG_SRCS) $(LIBFIPS_C_SRCS) $(LIBFIPS_NET_SRCS) $(TLS13_SRCS) libs/libfips_gfx/fips_inflate.c \
		-Wl,--wrap=pkg_select_root,--wrap=mkstemp -o $(BUILD_DIR)/test_v911_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		python3 -u test_v911_host.py $(BUILD_DIR)/test_v911_host

v921_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Ilibs/libfips_media -Ilibs/libfips_gb test_v921_host.c $(LIBFIPS_MEDIA_SRCS) $(LIBFIPS_GB_SRCS) \
		-o $(BUILD_DIR)/test_v921_host
	python3 tools/build_homebrew_gb.py $(BUILD_DIR)/v921_host.gb
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(BUILD_DIR)/test_v921_host $(BUILD_DIR)/v921_host.gb

v931_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test test_v931_host.rs -o $(BUILD_DIR)/test_v931_route
	$(BUILD_DIR)/test_v931_route
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Ilibs/libfips_c -Ilibs/libfips_net test_v931_host.c libs/libfips_c/fips_str.c \
		libs/libfips_c/fips_sys.c libs/libfips_net/fips_dns.c libs/libfips_net/fips_http_url.c \
		-Wl,--wrap=fips_read_file,--wrap=sendto,--wrap=recvfrom,--wrap=__recvfrom_chk -o $(BUILD_DIR)/test_v931_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v931_host

v941_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer -Ic_std_userland/installer \
		test_v941_host.c $(INSTALLER_SRCS) -Wl,--wrap=write -o $(BUILD_DIR)/test_v941_host
	set -e; ext2=$$(mktemp $(BUILD_DIR)/v941_ext2.XXXXXX); trap 'rm -f "$$ext2"' EXIT; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
			$(BUILD_DIR)/test_v941_host "$$ext2"; \
		e2fsck -fn "$$ext2"

v951_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer -Ilibs/libfipsos \
		test_v951_host.c -o $(BUILD_DIR)/test_v951_host_c
	$(CXX) -std=c++20 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections \
		-Ilibs/libfipsos -Icpp_userland test_v951_host.cpp cpp_userland/ui_launcher_search.cpp \
		cpp_userland/ui_renderer.cpp -Wl,--gc-sections -o $(BUILD_DIR)/test_v951_host_cpp
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v951_host_c
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v951_host_cpp

v961_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer -Ic_std_userland \
		test_v961_host.c $(SDL12_FBDEV_HELPERS) $(NETSURF_CONFIG) -o $(BUILD_DIR)/test_v961_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v961_host

v971_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		test_v971_host.c ostd/c_src/panic_decoder.c -o $(BUILD_DIR)/test_v971_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v971_host

v981_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		test_v981_host.c c_std_userland/v98_fd_pc_checks.c -o $(BUILD_DIR)/test_v981_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v981_host

v991_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer -Ic_std_userland/installer \
		test_v991_host.c $(INSTALLER_SRCS) -Wl,--wrap=write -o $(BUILD_DIR)/test_v991_host
	set -e; img=$$(mktemp); trap 'rm -f "$$img"' EXIT; \
		for blocks in 32769 49152 4195328; do \
			ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
			$(BUILD_DIR)/test_v991_host "$$img" "$$blocks"; \
			e2fsck -fn "$$img"; \
		done
	rustc --edition=2021 -D warnings --test test_v991_host.rs -o $(BUILD_DIR)/test_v991_ext2
	$(BUILD_DIR)/test_v991_ext2 --test-threads=1

.PHONY: v910_host_san
v910_host_san: v9101_host_san

v9101_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		test_v9101_host.c c_std_userland/v9101_net_edges.c -o $(BUILD_DIR)/test_v9101_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(BUILD_DIR)/test_v9101_host
	rustc --edition=2021 -D warnings --test test_v910_host.rs -o $(BUILD_DIR)/test_v910_tcp
	$(BUILD_DIR)/test_v910_tcp
	rustc --edition=2021 -D warnings --test test_v9101_timers.rs -o $(BUILD_DIR)/test_v9101_timers
	$(BUILD_DIR)/test_v9101_timers

v9111_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -g -O1 -Wall -Wextra -Werror -no-pie \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		test_v9111_host.c c_std_userland/v9111_vm_edges.c -o $(BUILD_DIR)/test_v9111_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(BUILD_DIR)/test_v9111_host

v9_11_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test test_v9_11_host.rs -o $(BUILD_DIR)/test_v9_11_host
	$(BUILD_DIR)/test_v9_11_host

v9121_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer test_v9121_host.c -o $(BUILD_DIR)/test_v9121_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v9121_host
v9131_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer test_v9131_host.c -o $(BUILD_DIR)/test_v9131_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v9131_host
v1001_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer test_v1001_host.c -o $(BUILD_DIR)/test_v1001_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1001_host
v912_host_san v913_host_san v100_host_san v104_host_san v105_host_san v106_host_san v107_host_san: %_host_san: test_%_host.rs
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test $< -o $(BUILD_DIR)/test_$*_host
	$(BUILD_DIR)/test_$*_host --test-threads=1

v105_host_san: v105_http_san
.PHONY: v105_http_san
v105_http_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer test_v105_host.c -o $(BUILD_DIR)/test_v105_http
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v105_http

SH_EDITOR_SRCS := c_std_userland/sh/sh_readline.c c_std_userland/sh/sh_history.c c_std_userland/sh/sh_complete.c
include tools/wayland_host.mk

$(BUILD_DIR)/fips_pcm.so: c_std_userland/fips_pcm.c c_std_userland/fips_pcm_ctl.h
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -shared -fPIC -nostdlib -fno-stack-protector -O2 -Wall -Wextra -Werror c_std_userland/fips_pcm.c -l:libasound.so.2 -o $(BUILD_DIR)/fips_pcm.so

c_user: sdk_libs $(SDL12_FBDEV_SO) $(BUILD_DIR)/fips_pcm.so
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ic_std_userland c_std_userland/pkg.c $(PKG_SRCS) $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(PKG_ELF)
	$(CC) $(CFLAGS) -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls c_std_userland/fipsos_sh.c $(SH_EDITOR_SRCS) c_std_userland/sh/sh_builtins.c c_std_userland/sh/sh_help.c c_std_userland/sh/sh_webpanel.c c_std_userland/sh/sh_netcfg.c c_std_userland/sh/sh_netdiag.c c_std_userland/sh/sh_bootcfg.c c_std_userland/sh/sh_fw.c $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPSOS_SH_ELF)
	$(CC) $(CFLAGS) c_std_userland/kilo_editor.c -o $(KILO_ELF)
	$(CC) $(CFLAGS) -msse2 -Ic_std_userland c_std_userland/fipsos_httpd.c -o $(HTTPD_ELF)
	$(CC) $(CFLAGS) c_std_userland/beep.c -o $(BEEP_ELF)
	$(CC) $(CFLAGS) c_std_userland/iwctl_fips.c -o $(IWCTL_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/docker_fips.c c_std_userland/docker_build.c c_std_userland/docker_ops.c -o $(DOCKER_ELF)
	$(CC) $(CFLAGS) c_std_userland/netsurf_launcher.c $(NETSURF_CONFIG) c_std_userland/docker_build.c c_std_userland/docker_ops.c -o $(FIPS_NETSURF_ELF)
	$(CC) $(CFLAGS) c_std_userland/firefox_launcher.c c_std_userland/firefox_config.c -o $(FIPS_FIREFOX_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/fips_sec_audit.c -o $(FIPS_SEC_AUDIT_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/perf_cli.c -o $(PERF_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls c_std_userland/fips_fetch.c $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_FETCH_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/fips_cc.c -o $(FIPS_CC_ELF)
	$(CC) $(CFLAGS) -Ic_std_userland/installer c_std_userland/installer/install_main.c $(INSTALLER_SRCS) -o $(FIPS_INSTALL_ELF)
	strip $(FIPS_INSTALL_ELF)
	$(CC) -shared -fPIC -nostdlib -fno-stack-protector -mno-red-zone -O2 -Wall -Wextra -Werror -Wl,-z,max-page-size=0x1000,-z,separate-code -Wl,-soname,libfips_dyn.so c_std_userland/dyn/libfips_dyn.c -o $(DYN_LIB_SO)
	$(CC) -shared -fPIC -nostdlib -fno-stack-protector -mno-red-zone -O2 -Wall -Wextra -Werror -Wl,-e,_dl_start -Wl,-Bsymbolic -Wl,-z,max-page-size=0x1000,-z,separate-code c_std_userland/dyn/ld_fipsos.c -o $(LD_FIPSOS_SO)
	$(CC) -fPIE -pie -nostdlib -fno-stack-protector -mno-red-zone -O2 -Wall -Wextra -Werror -Wl,--dynamic-linker=/lib/ld-fipsos.so -Wl,-z,max-page-size=0x1000,-z,separate-code c_std_userland/dyn/dyn_hello.c $(DYN_LIB_SO) -o $(DYN_HELLO_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/lua/*.c -o $(LUA_ELF) -lm
	strip $(LUA_ELF)
	cp -f $(KILO_ELF) $(BUILD_DIR)/editor_kilo.elf
ifneq ($(filter 1 lab,$(WITH_PROBES)),)
	$(CC) $(CFLAGS) -Werror c_std_userland/v105_security_lab.c -o $(V105_PROBE_ELF)
endif
ifeq ($(WITH_PROBES),1)
	$(CC) $(CFLAGS) c_std_userland/posix_test.c -o $(C_STD_APP_ELF)
	$(CC) $(CFLAGS) c_std_userland/sandbox_probe.c -o $(SANDBOX_PROBE)
	$(CC) $(CFLAGS) -Werror c_std_userland/vm_cow_probe.c -o $(VM_COW_PROBE)
	$(CC) $(CFLAGS) -Werror c_std_userland/smp_thread_probe.c -o $(SMP_TH_PROBE)
	$(CC) $(CFLAGS) -Werror c_std_userland/io_net_probe.c -o $(IO_NET_PROBE)
	$(CC) $(CFLAGS) -Werror c_std_userland/cache_gpt_epoll_probe.c -o $(CACHE_GPT_PRB)
	$(CC) $(CFLAGS) -Werror c_std_userland/ext2_pc_perf_probe.c -o $(V70_PROBE_ELF)
	$(CC) $(CFLAGS) -mavx2 -Werror c_std_userland/avx_smp_probe.c -o $(AVX_SMP_PROBE)
	$(CC) $(CFLAGS) -Werror c_std_userland/v71_soundness_probe.c -o $(V71_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v77_caps_probe.c -o $(V77_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v84_pty_probe.c -o $(V84_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v86_thread_net_probe.c -o $(V86_PROBE_ELF)
	$(CC) $(CFLAGS) -D_XOPEN_SOURCE=700 c_std_userland/v871_sendfile_probe.c -o $(V871_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v88_git_posix_probe.c c_std_userland/v88_posix_edges.c -o $(V88_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx c_std_userland/v89_sdk_probe.c $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(V89_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ilibs/libfips_web c_std_userland/v90_web_probe.c $(LIBFIPS_WEB_A) $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(V90_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls c_std_userland/v91_inet_pkg_probe.c $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(V91_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfips_c -Ilibs/libfips_media -Ilibs/libfips_gb c_std_userland/v92_media_emu_probe.c $(LIBFIPS_MEDIA_A) $(LIBFIPS_GB_A) $(LIBFIPS_C_A) -o $(V92_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -Ilibs/libfipsos c_std_userland/v95_linux_bridge_probe.c c_std_userland/v95_clipboard_probe.c -o $(V95_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v97_hardening_probe.c -o $(V97_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v98_mm_fd_probe.c c_std_userland/v98_fd_pc_checks.c -o $(V98_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v99_storage_vfs_probe.c c_std_userland/v991_storage_edges.c -o $(V99_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v910_net_posix_probe.c c_std_userland/v9101_net_edges.c -o $(V910_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v911_linux_concurrency_probe.c c_std_userland/v911_mmap_posix_checks.c c_std_userland/v9111_vm_edges.c -o $(V911_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v912_baremetal_ipc_probe.c -o $(V912_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v913_abi_closure_probe.c -o $(V913_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v100_ipc_modern_probe.c -o $(V100_PROBE_ELF)
	$(CC) $(CFLAGS) c_std_userland/v1032_stability_probe.c -o $(V1032_PROBE_ELF)
	$(CC) $(CFLAGS) c_std_userland/v10131_fat_probe.c -o $(V10131_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -pthread c_std_userland/v104_seccomp_probe.c c_std_userland/v104_boundary_checks.c -o $(V104_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror -pthread c_std_userland/v1011_redteam_probe.c c_std_userland/v1011_redteam_cd.c -o $(V1011_PROBE_ELF)
	$(CC) $(CFLAGS) c_std_userland/v102_private_probe.c c_std_userland/v1023_ipc.c -o $(V102_PROBE_ELF)
	$(CC) $(CFLAGS) -Werror c_std_userland/v101_wayland_client_probe.c -o $(V101_PROBE_ELF)
	$(CC) $(CFLAGS) -fno-builtin -nostdlib c_std_userland/sample_tool.c -o $(SAMPLE_ELF)
	$(CC) $(CFLAGS) -fno-builtin -msse2 -nostdlib c_std_userland/benchmark_simd.c -o $(BENCHMARK_ELF)
endif

tcc_user:
	sed -i 's/\r$$//' tools/build_tcc.sh
	bash tools/build_tcc.sh

cpp_user: sdk_libs
	mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c libs/libfipsos/fipsos_wm.cpp -o $(LIBFIPSOS_WM_O)
	$(CXX) $(CXXFLAGS) -Ilibs/libfipsos -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/fips_calc.cpp $(LIBFIPSOS_WM_O) -o $(FIPS_CALC_ELF)
	$(CXX) $(CXXFLAGS) -Ilibs/libfipsos -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/fips_hello_win.cpp $(LIBFIPSOS_WM_O) -o $(FIPS_HELLO_ELF)
	$(CXX) $(CXXFLAGS) -Ilibs/libfipsos -Icpp_userland -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/fips_editor.cpp $(LIBFIPSOS_WM_O) -o $(FIPS_EDITOR_ELF)
	$(CC) -std=c11 -ffreestanding -fno-stack-protector -mno-red-zone -fno-pic -fno-pie -no-pie -nostdlib -O2 -Wall -Wextra -Werror -Ilibs/libfipsos -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 c_std_userland/fips_c_demo.c $(LIBFIPSOS_WM_O) -o $(FIPS_C_DEMO_ELF)
	$(CXX) $(CXXFLAGS) -ffunction-sections -fdata-sections -Ilibs/libfipsos -Ilibs/libfips_gfx -T cpp_userland/linker_desktop_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/desktop_ui.cpp cpp_userland/ui_renderer.cpp cpp_userland/ui_wallpaper.cpp cpp_userland/ui_split_dock.cpp cpp_userland/ui_relief_fx.cpp cpp_userland/ui_quick_carousel.cpp cpp_userland/ui_start_menu.cpp cpp_userland/ui_launcher_search.cpp cpp_userland/ui_app_manifest.cpp cpp_userland/ui_wm.cpp cpp_userland/ui_shortcuts.cpp cpp_userland/ui_explorer.cpp cpp_userland/ui_explorer_sidebar.cpp cpp_userland/ui_apps.cpp cpp_userland/ui_live_monitor.cpp cpp_userland/ui_terminal.cpp cpp_userland/ui_pty_term.cpp cpp_userland/ui_login.cpp cpp_userland/ui_security.cpp cpp_userland/ui_ipc_server.cpp cpp_userland/ui_ipc_proto.cpp $(WAYLAND_SRCS) $(LIBFIPS_GFX_A) -o $(DESKTOP_UI_ELF)
	$(CXX) -std=c++20 -D_DEFAULT_SOURCE -static -O2 -fno-exceptions -fno-rtti -fno-stack-protector -no-pie -Wall -Wextra -Werror -Ilibs/libfipsos -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ilibs/libfips_web -Icpp_userland cpp_userland/fips_browser.cpp cpp_userland/fips_browser_net.cpp cpp_userland/fips_browser_storage.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_WEB_A) $(LIBFIPS_NET_A) $(LIBFIPS_TLS_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_BROWSER_ELF)
	$(CXX) -std=c++20 -D_DEFAULT_SOURCE -static -O2 -fno-exceptions -fno-rtti -fno-stack-protector -no-pie -Wall -Wextra -Werror -Ilibs/libfipsos -Ilibs/libfips_c -Ilibs/libfips_gfx -Ilibs/libfips_media -Icpp_userland cpp_userland/fips_player.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_MEDIA_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_PLAYER_ELF)
	$(CXX) -std=c++20 -D_DEFAULT_SOURCE -static -O2 -fno-exceptions -fno-rtti -fno-stack-protector -no-pie -Wall -Wextra -Werror -Ilibs/libfipsos -Ilibs/libfips_c -Ilibs/libfips_gfx -Icpp_userland cpp_userland/fips_imgview.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_IMGVIEW_ELF)
	$(CXX) -std=c++20 -D_DEFAULT_SOURCE -static -O2 -fno-exceptions -fno-rtti -fno-stack-protector -no-pie -Wall -Wextra -Werror -Ilibs/libfipsos -Ilibs/libfips_c -Ilibs/libfips_gfx -Ilibs/libfips_gb -Icpp_userland cpp_userland/fips_emu.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_GB_A) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_EMU_ELF)
	$(CXX) -std=c++20 -D_DEFAULT_SOURCE -static -O2 -fno-exceptions -fno-rtti -fno-stack-protector -no-pie -Wall -Wextra -Werror -Ilibs/libfipsos -Ilibs/libfips_c -Ilibs/libfips_gfx -Icpp_userland cpp_userland/fips_installer_ui.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_GFX_A) $(LIBFIPS_C_A) -o $(FIPS_INSTALLER_UI_ELF)
	strip $(FIPS_INSTALLER_UI_ELF)
ifeq ($(WITH_PROBES),1)
	$(CXX) $(CXXFLAGS) -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/avatar_cpp.cpp -o $(AVATAR_CPP_ELF)
	$(CXX) $(CXXFLAGS) -Ilibs/libfipsos -Ilibs/libfips_gfx -T cpp_userland/linker_cpp_user.ld -Wl,--gc-sections,--strip-all,--build-id=none -Wl,-z,max-page-size=0x1000 cpp_userland/fips_sdk_demo.cpp $(LIBFIPSOS_WM_O) $(LIBFIPS_GFX_A) -o $(FIPS_SDK_DEMO_ELF)
endif

goose_userland/%.gen.c: goose_userland/%.goose
	@if command -v goose >/dev/null 2>&1; then \
		goose $< > $@; \
	else \
		touch $@; \
	fi

goose_user: goose_userland/sys_mon.gen.c goose_userland/disk_audit.gen.c goose_userland/ai_infer.gen.c
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -Igoose_userland goose_userland/sys_mon.gen.c -o $(GOOSE_MON)
	$(CC) $(CFLAGS) -Igoose_userland goose_userland/disk_audit.gen.c -o $(GOOSE_AUDIT)
	$(CC) $(CFLAGS) -msse2 -Igoose_userland -Ic_std_userland goose_userland/ai_infer.gen.c -o $(FIPS_AI)

INITRAMFS_CORE_ENTRIES := home etc/motd.txt etc/fipsos/apps.conf etc/ssl/certs/ca-bundle.pem models/avatar_v1.bin \
	lib/ld-fipsos.so lib/libfips_dyn.so lib/fips_pcm.so \
	bin/npu_infer.elf bin/desktop_ui.elf bin/fips_calc.elf bin/fips_hello_win.elf bin/fips_editor.elf bin/fips_c_demo.elf \
	bin/pkg.elf bin/fipsos_sh.elf bin/kilo.elf bin/fipsos_httpd.elf bin/beep bin/iwctl_fips bin/docker bin/dyn_hello.elf \
	bin/perf bin/fips_fetch.elf bin/fips_cc.elf bin/fips-cc bin/fips_browser.elf bin/fips_player.elf bin/fips_imgview.elf \
	bin/fips_emu.elf bin/fips_install.elf bin/fips_installer_ui.elf bin/fips_netsurf.elf bin/fips_firefox bin/fips_sec_audit \
	bin/goose_mon bin/goose_audit bin/fips_ai bin/lua bin/tcc bin/busybox usr

INITRAMFS_PROBE_ENTRIES := bin/avatar_cpp.elf bin/fips_sdk_demo.elf bin/c_std_app.elf bin/sandbox_probe \
	bin/vm_cow_probe bin/smp_thread_probe bin/io_net_probe bin/cache_gpt_epoll_probe \
	bin/ext2_pc_perf_probe bin/avx_smp_probe bin/v71_soundness_probe \
	bin/v77_caps_probe.elf bin/v84_pty_probe.elf bin/v86_thread_net_probe.elf bin/v871_sendfile_probe.elf \
	bin/v88_git_posix_probe.elf bin/v89_sdk_probe.elf bin/v90_web_probe.elf bin/v91_inet_pkg_probe.elf \
	bin/v92_media_emu_probe.elf bin/v95_linux_bridge_probe.elf bin/v97_hardening_probe.elf bin/v98_mm_fd_probe.elf \
	bin/v99_storage_vfs_probe.elf bin/v910_net_posix_probe.elf bin/v911_linux_concurrency_probe.elf bin/v912_baremetal_ipc_probe.elf bin/v913_abi_closure_probe.elf bin/v100_ipc_modern_probe.elf bin/v101_wayland_client_probe.elf bin/v102_private_probe.elf bin/v1032_stability_probe.elf bin/v104_seccomp_probe.elf bin/v10131_fat_probe.elf bin/v1011_redteam_probe.elf bin/sample_tool.elf bin/benchmark_simd.elf

INITRAMFS_TAR_ENTRIES := $(INITRAMFS_CORE_ENTRIES) $(if $(filter 1 lab,$(WITH_PROBES)),bin/v105_security_lab.elf,) $(if $(filter 1,$(WITH_PROBES)),$(INITRAMFS_PROBE_ENTRIES),)

initramfs: build cpp_user c_user goose_user tcc_user build/busybox_bin/busybox $(LIMINE_DIR)/.ready
	rm -rf $(INITRAMFS_ROOT)
	mkdir -p $(INITRAMFS_ROOT)/home/user $(INITRAMFS_ROOT)/etc/fipsos $(INITRAMFS_ROOT)/etc/ssl/certs $(INITRAMFS_ROOT)/models $(INITRAMFS_ROOT)/bin $(INITRAMFS_ROOT)/lib $(INITRAMFS_ROOT)/usr/include/sys $(INITRAMFS_ROOT)/usr/include/fipsos $(INITRAMFS_ROOT)/usr/lib $(INITRAMFS_ROOT)/usr/share/roms $(INITRAMFS_ROOT)/usr/share/examples $(INITRAMFS_ROOT)/usr/share/boot
	printf "Bienvenido a FipSOs v10.15.1\nSuper+T Terminal, Super+F Firefox, Alt+Tab cambia de ventana. Super+L alterna teclado US/ES.\n" > $(INITRAMFS_ROOT)/home/user/bienvenida.txt
	printf "[MOTD] Bienvenido a FipSOs v10.15.1 Framekernel (x86_64 SMP | Wayland Compositor | seccomp-bpf | Namespaces)\n" > $(INITRAMFS_ROOT)/etc/motd.txt
	python3 tools/build_homebrew_gb.py $(FIPS_PONG_GB)
	cp -v $(FIPS_PONG_GB) $(INITRAMFS_ROOT)/usr/share/roms/fips_pong.gb
	cp etc/fipsos/apps.conf $(INITRAMFS_ROOT)/etc/fipsos/apps.conf
	cp -v assets/certs/ca-bundle.pem $(INITRAMFS_ROOT)/etc/ssl/certs/ca-bundle.pem
	printf "FIPSOS_AI_MODEL_AVATAR_V1|ARCH=NPU_INT8_TENSOR|SHARD=ZERO_COPY_DMA|DIM=512x512\n" > $(INITRAMFS_ROOT)/models/avatar_v1.bin
	cp -v $(NPU_INFER_ELF) $(INITRAMFS_ROOT)/bin/npu_infer.elf
	cp -v $(DESKTOP_UI_ELF) $(INITRAMFS_ROOT)/bin/desktop_ui.elf
	cp -v $(FIPS_CALC_ELF) $(INITRAMFS_ROOT)/bin/fips_calc.elf
	cp -v $(FIPS_HELLO_ELF) $(INITRAMFS_ROOT)/bin/fips_hello_win.elf
	cp -v $(FIPS_EDITOR_ELF) $(INITRAMFS_ROOT)/bin/fips_editor.elf
	cp -v $(FIPS_C_DEMO_ELF) $(INITRAMFS_ROOT)/bin/fips_c_demo.elf
	cp -v $(PKG_ELF) $(INITRAMFS_ROOT)/bin/pkg.elf
	cp -v $(FIPSOS_SH_ELF) $(INITRAMFS_ROOT)/bin/fipsos_sh.elf
	cp -v $(KILO_ELF) $(INITRAMFS_ROOT)/bin/kilo.elf
	cp -v $(HTTPD_ELF) $(INITRAMFS_ROOT)/bin/fipsos_httpd.elf
	cp -v $(BEEP_ELF) $(INITRAMFS_ROOT)/bin/beep
	cp -v $(IWCTL_ELF) $(INITRAMFS_ROOT)/bin/iwctl_fips
	cp -v $(DOCKER_ELF) $(INITRAMFS_ROOT)/bin/docker
	cp -v $(DYN_HELLO_ELF) $(INITRAMFS_ROOT)/bin/dyn_hello.elf
	cp -v $(BUILD_DIR)/fips_pcm.so $(INITRAMFS_ROOT)/lib/
	cp -v $(LD_FIPSOS_SO) $(INITRAMFS_ROOT)/lib/ld-fipsos.so
	cp -v $(DYN_LIB_SO) $(INITRAMFS_ROOT)/lib/libfips_dyn.so
	cp -v $(PERF_ELF) $(INITRAMFS_ROOT)/bin/perf
	cp -v $(FIPS_FETCH_ELF) $(INITRAMFS_ROOT)/bin/fips_fetch.elf
	cp -v $(FIPS_CC_ELF) $(INITRAMFS_ROOT)/bin/fips_cc.elf
	cp -v $(FIPS_CC_ELF) $(INITRAMFS_ROOT)/bin/fips-cc
	cp -v $(FIPS_BROWSER_ELF) $(INITRAMFS_ROOT)/bin/fips_browser.elf
	cp -v $(FIPS_PLAYER_ELF) $(INITRAMFS_ROOT)/bin/fips_player.elf
	cp -v $(FIPS_IMGVIEW_ELF) $(INITRAMFS_ROOT)/bin/fips_imgview.elf
	cp -v $(FIPS_EMU_ELF) $(INITRAMFS_ROOT)/bin/fips_emu.elf
	cp -v $(FIPS_INSTALL_ELF) $(INITRAMFS_ROOT)/bin/fips_install.elf
	cp -v $(FIPS_INSTALLER_UI_ELF) $(INITRAMFS_ROOT)/bin/fips_installer_ui.elf
	cp -v $(FIPS_NETSURF_ELF) $(INITRAMFS_ROOT)/bin/fips_netsurf.elf
	cp -v $(FIPS_FIREFOX_ELF) $(INITRAMFS_ROOT)/bin/fips_firefox
	cp -v $(FIPS_SEC_AUDIT_ELF) $(INITRAMFS_ROOT)/bin/fips_sec_audit
ifneq ($(filter 1 lab,$(WITH_PROBES)),)
	cp -v $(V105_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v105_security_lab.elf
endif
ifeq ($(WITH_PROBES),1)
	cp -v $(AVATAR_CPP_ELF) $(INITRAMFS_ROOT)/bin/avatar_cpp.elf
	cp -v $(FIPS_SDK_DEMO_ELF) $(INITRAMFS_ROOT)/bin/fips_sdk_demo.elf
	cp -v $(C_STD_APP_ELF) $(INITRAMFS_ROOT)/bin/c_std_app.elf
	cp -v $(SANDBOX_PROBE) $(INITRAMFS_ROOT)/bin/sandbox_probe
	cp -v $(VM_COW_PROBE) $(INITRAMFS_ROOT)/bin/vm_cow_probe
	cp -v $(SMP_TH_PROBE) $(INITRAMFS_ROOT)/bin/smp_thread_probe
	cp -v $(IO_NET_PROBE) $(INITRAMFS_ROOT)/bin/io_net_probe
	cp -v $(CACHE_GPT_PRB) $(INITRAMFS_ROOT)/bin/cache_gpt_epoll_probe
	cp -v $(V70_PROBE_ELF) $(INITRAMFS_ROOT)/bin/ext2_pc_perf_probe
	cp -v $(AVX_SMP_PROBE) $(INITRAMFS_ROOT)/bin/avx_smp_probe
	cp -v $(V71_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v71_soundness_probe
	cp -v $(V77_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v77_caps_probe.elf
	cp -v $(V84_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v84_pty_probe.elf
	cp -v $(V86_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v86_thread_net_probe.elf
	cp -v $(V871_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v871_sendfile_probe.elf
	cp -v $(V88_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v88_git_posix_probe.elf
	cp -v $(V89_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v89_sdk_probe.elf
	cp -v $(V90_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v90_web_probe.elf
	cp -v $(V91_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v91_inet_pkg_probe.elf
	cp -v $(V92_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v92_media_emu_probe.elf
	cp -v $(V95_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v95_linux_bridge_probe.elf
	cp -v $(V97_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v97_hardening_probe.elf
	cp -v $(V98_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v98_mm_fd_probe.elf
	cp -v $(V99_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v99_storage_vfs_probe.elf
	cp -v $(V910_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v910_net_posix_probe.elf
	cp -v $(V911_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v911_linux_concurrency_probe.elf
	cp -v $(V912_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v912_baremetal_ipc_probe.elf
	cp -v $(V913_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v913_abi_closure_probe.elf
	cp -v $(V100_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v100_ipc_modern_probe.elf
	cp -v $(V1032_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v1032_stability_probe.elf
	cp -v $(V1011_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v1011_redteam_probe.elf
	cp -v $(V10131_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v10131_fat_probe.elf
	cp -v $(V104_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v104_seccomp_probe.elf
	cp -v $(V102_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v102_private_probe.elf
	cp -v $(V101_PROBE_ELF) $(INITRAMFS_ROOT)/bin/v101_wayland_client_probe.elf
	cp -v $(SAMPLE_ELF) $(INITRAMFS_ROOT)/bin/sample_tool.elf
	cp -v $(BENCHMARK_ELF) $(INITRAMFS_ROOT)/bin/benchmark_simd.elf
endif
	cp -v $(LIMINE_DIR)/BOOTX64.EFI $(INITRAMFS_ROOT)/usr/share/boot/BOOTX64.EFI
	cp -v $(LIMINE_DIR)/limine-bios.sys $(INITRAMFS_ROOT)/usr/share/boot/limine-bios.sys
	cp -v assets/boot/limine_installed.conf $(INITRAMFS_ROOT)/usr/share/boot/limine.conf
	python3 tools/extract_limine_hdd.py $(LIMINE_DIR)/limine-bios-hdd.h $(INITRAMFS_ROOT)/usr/share/boot/limine-bios-hdd.bin
	cp -v $(GOOSE_MON) $(INITRAMFS_ROOT)/bin/goose_mon
	cp -v $(GOOSE_AUDIT) $(INITRAMFS_ROOT)/bin/goose_audit
	cp -v $(FIPS_AI) $(INITRAMFS_ROOT)/bin/fips_ai
	cp -v $(LUA_ELF) $(INITRAMFS_ROOT)/bin/lua
	cp -v $(TCC_ELF) $(INITRAMFS_ROOT)/bin/tcc
	cp -v c_std_userland/tcc_sysroot/include/*.h $(INITRAMFS_ROOT)/usr/include/
	cp -v c_std_userland/tcc_sysroot/include/sys/*.h $(INITRAMFS_ROOT)/usr/include/sys/
	cp -v libs/libfips_c/fips_str.h libs/libfips_c/fips_sys.h libs/libfips_net/fips_http.h libs/libfips_net/fips_json.h libs/libfips_gfx/fips_surface.h libs/libfips_gfx/fips_png.h $(INITRAMFS_ROOT)/usr/include/fipsos/
	cp -v assets/examples/hello_sdk.c $(INITRAMFS_ROOT)/usr/share/examples/hello_sdk.c
	cp -v build/tcc_sysroot/lib/crt1.o build/tcc_sysroot/lib/crti.o build/tcc_sysroot/lib/crtn.o build/tcc_sysroot/lib/libc.a build/tcc_sysroot/lib/libtcc1.a build/tcc_sysroot/lib/libfips_sdk.a $(INITRAMFS_ROOT)/usr/lib/
	cp -v build/busybox_bin/busybox $(INITRAMFS_ROOT)/bin/busybox
	tar --format=ustar -cf $(INITRAMFS_TAR) -C $(INITRAMFS_ROOT) $(INITRAMFS_TAR_ENTRIES)
	@echo "[initramfs] WITH_PROBES=$(WITH_PROBES) | $(INITRAMFS_TAR) = $$(stat -c '%s' $(INITRAMFS_TAR)) bytes"

build/busybox_bin/busybox:
	mkdir -p $(BUILD_DIR)/busybox_bin
	curl -fsSL https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox -o $(BUILD_DIR)/busybox_bin/busybox
	chmod +x $(BUILD_DIR)/busybox_bin/busybox

# Stock Limine probes media by writing LBA 0 before the kernel can enforce Live RO.
$(LIMINE_DIR)/.ready: tools/build_limine_ro.py
	python3 $< $(LIMINE_DIR)
	touch $@

include tools/iso.mk

usb: iso
	cp -v $(ISO_IMAGE) $(USB_IMAGE)
	@echo "======================================================================"
	@echo "  FipSOs Bare-Metal Hybrid USB Image Created: $(USB_IMAGE)"
	@echo "  Profile: $(PROFILE) | WITH_PROBES=$(WITH_PROBES)"
	@echo "  Sizes: initramfs.tar=$$(stat -c '%s' $(INITRAMFS_TAR)) B | iso=$$(stat -c '%s' $(ISO_IMAGE)) B"
	@echo "  Limine BIOS (MBR) + UEFI (GPT/ESP) Boot Stages Embedded"
	@echo "  To write to a real USB flash drive:"
	@echo "    sudo dd if=$(USB_IMAGE) of=/dev/sdX bs=4M status=progress conv=fdatasync"
	@echo "======================================================================"

usb-slim:
	$(MAKE) TARGET=$(TARGET) PROFILE=$(PROFILE) WITH_PROBES=0 usb

static_audit:
	python3 tools/static_audit.py

qa-fast:
	@echo "=== [qa-fast 1/4] cargo check (debug, -D warnings) ==="
	PATH="$(QA_PATH)" RUSTFLAGS="-D warnings" cargo check --workspace --target $(TARGET)
	@echo "=== [qa-fast 2/4] cargo check (--release, -D warnings) ==="
	PATH="$(QA_PATH)" RUSTFLAGS="-D warnings" cargo check --release --workspace --target $(TARGET)
	@echo "=== [qa-fast 3/4] static audit (two-tier caps & #![forbid(unsafe_code)]) ==="
	python3 tools/static_audit.py
	@echo "=== [qa-fast 4/4] host ASan/UBSan + Rust suites ($(words $(HOST_SAN_SUITES))/$(words $(HOST_SAN_SUITES))) ==="
	@mkdir -p $(BUILD_DIR)
	@set -e; for suite in $(HOST_SAN_SUITES); do \
		echo "--- [qa-fast] $$suite ---"; \
		PATH="$(QA_PATH)" $(MAKE) --no-print-directory "$$suite"; \
	done
	@echo "=== [qa-fast] ALL CHECKS PASSED (debug + release + static audit + $(words $(HOST_SAN_SUITES)) host suites) ==="

run: iso $(DISK_IMAGE)
	$(QEMU) $(QEMU_FLAGS) -cdrom $(ISO_IMAGE)

$(SDL12_FBDEV_SO): c_std_userland/sdl12_fbdev.c $(SDL12_FBDEV_HELPERS) c_std_userland/sdl12_fbdev.h
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -shared -fPIC -nostdlib -fno-stack-protector -mno-red-zone -O2 -Wall -Wextra -Werror -Wl,-z,max-page-size=0x1000,-z,separate-code -Wl,-soname,libSDL-1.2.so.0 $(filter %.c,$^) -o $@

netsurf_disk: $(SDL12_FBDEV_SO)
	python3 -u tools/stage_alpine_netsurf.py --sdl $(SDL12_FBDEV_SO) --out $(NETSURF_DISK)

remote:
	python3 tools/fipsos_remote.py

clean:
	cargo clean
	rm -rf $(BUILD_DIR)
