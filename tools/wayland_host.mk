v101_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -I. -c tests/host/test_v101_host.c -o $(BUILD_DIR)/v101_host.o
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections -Wl,--gc-sections -I. -Ilibs/libfipsos -Ilibs/libfips_gfx \
		tests/host/test_v101_host.cpp cpp_userland/ui_shortcuts.cpp cpp_userland/ui_renderer.cpp $(WAYLAND_SRCS) $(BUILD_DIR)/v101_host.o -l:libxkbcommon.so.0 -o $(BUILD_DIR)/test_v101_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v101_host
V103_SAN := -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -I.
v109_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) -DHISTORY_ROOT='"."' -DSHELL_BIN='"bin"' -DSHELL_USR_BIN='"usr/bin"' \
		tests/host/test_v109_host.c $(SH_EDITOR_SRCS) -o $(BUILD_DIR)/test_v109_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v109_host
v1091_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1091_host.rs -o $(BUILD_DIR)/test_v1091_rust
	$(BUILD_DIR)/test_v1091_rust --test-threads=1
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST $(V103_SAN) -ffunction-sections -fdata-sections -Wl,--gc-sections -Ilibs/libfipsos -Ilibs/libfips_gfx \
		tests/host/test_v1091_host.cpp cpp_userland/ui_shortcuts.cpp cpp_userland/ui_renderer.cpp $(WAYLAND_SRCS) -o $(BUILD_DIR)/test_v1091_cpp
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1091_cpp
v1010_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1010_host.rs -o $(BUILD_DIR)/test_v1010_rust
	$(BUILD_DIR)/test_v1010_rust --test-threads=1
v1011_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1011_host.rs -o $(BUILD_DIR)/test_v1011_rust
	$(BUILD_DIR)/test_v1011_rust --test-threads=1
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) tests/host/test_v1011_host.c -o $(BUILD_DIR)/test_v1011_http
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1011_http
v1012_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1012_host.rs -o $(BUILD_DIR)/test_v1012_rust
	$(BUILD_DIR)/test_v1012_rust --test-threads=1
v1013_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1013_host.rs -o $(BUILD_DIR)/test_v1013_rust
	$(BUILD_DIR)/test_v1013_rust --test-threads=1
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) tests/host/test_v1013_host.c c_std_userland/firefox_config.c -l:libasound.so.2 -lpthread -o $(BUILD_DIR)/test_v1013_c
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1013_c
	$(BUILD_DIR)/test_v1013_c --policies | python3 -c 'import json,sys; assert json.load(sys.stdin)["policies"]["SearchEngines"]["Default"] == "DuckDuckGo"'
v1014_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1014_host.rs -o $(BUILD_DIR)/test_v1014_rust
	$(BUILD_DIR)/test_v1014_rust --test-threads=1
	python3 -m json.tool $(BUILD_DIR)/v10141_security.json >/dev/null
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) tests/host/test_v10141_audit.c -o $(BUILD_DIR)/test_v10141_audit
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v10141_audit
v1015_host_san: $(BUILD_DIR)/fips_pcm.so
	python3 tools/check_pcm_imports.py $<
	rustc --edition=2021 -D warnings --test tests/host/test_v1015_host.rs -o $(BUILD_DIR)/test_v1015_rust
	$(BUILD_DIR)/test_v1015_rust --test-threads=1
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) tests/host/test_v1015_host.c -Wl,--wrap=open,--wrap=close -l:libasound.so.2 -lpthread -lm -o $(BUILD_DIR)/test_v1015_c
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1015_c
v1017_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1017_host.rs -o $(BUILD_DIR)/test_v1017_rust
	$(BUILD_DIR)/test_v1017_rust --test-threads=1
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST $(V103_SAN) -ffunction-sections -fdata-sections -Wl,--gc-sections -Ilibs/libfipsos -Ilibs/libfips_gfx \
		tests/host/test_v1017_host.cpp cpp_userland/ui_shortcuts.cpp cpp_userland/ui_renderer.cpp $(WAYLAND_SRCS) -o $(BUILD_DIR)/test_v1017_cpp
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1017_cpp
v103_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) -c tests/host/test_v103_pcm.c -o build/v103_pcm.o
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST $(V103_SAN) -ffunction-sections -fdata-sections -Wl,--gc-sections -Ilibs/libfipsos -Ilibs/libfips_gfx tests/host/test_v103_host.cpp $(WAYLAND_SRCS) build/v103_pcm.o -l:libxkbcommon.so.0 -l:libasound.so.2 -o build/test_v103_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 build/test_v103_host
	rustc --edition=2021 -D warnings --test tests/host/test_v103_host.rs -o build/test_v103_rust
	build/test_v103_rust
	rustc --edition=2021 -D warnings --test tests/host/test_v1032_host.rs -o build/test_v1032_host
	build/test_v1032_host

SH_POSIX_SRCS := c_std_userland/sh/sh_exec.c c_std_userland/sh/sh_text_cmds.c c_std_userland/sh/sh_filter_cmds.c c_std_userland/sh/sh_sys_cmds.c c_std_userland/sh/sh_ps.c
FIPS_PKG_SRCS := c_std_userland/fips_pkg/fips_pkg_txn.c c_std_userland/fips_pkg/fips_pkg_archive.c c_std_userland/fips_pkg/fips_pkg_store.c c_std_userland/fips_pkg/fips_pkg_verify.c c_std_userland/fips_pkg/fips_pkg_tar.c c_std_userland/fips_pkg/fips_pkg_index.c c_std_userland/fips_pkg/fips_pkg_run.c

v1018_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx -Ic_std_userland/fips_pkg -Ic_std_userland/sh \
		tests/host/test_v1018_host.c $(FIPS_PKG_SRCS) $(SH_POSIX_SRCS) $(LIBFIPS_C_SRCS) $(LIBFIPS_NET_SRCS) $(TLS13_SRCS) libs/libfips_gfx/fips_inflate.c \
		-ffunction-sections -fdata-sections -Wl,--gc-sections,--wrap=fork,--wrap=pipe,--wrap=write,--wrap=fips_http_stream,--wrap=rename -o $(BUILD_DIR)/test_v1018_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1018_host < /dev/null
	$(CXX) -std=c++20 $(V103_SAN) -ffunction-sections -fdata-sections -Wl,--gc-sections -Ilibs/libfipsos -Ilibs/libfips_gfx \
		tests/host/test_v1018_manifest.cpp cpp_userland/ui_renderer.cpp -o $(BUILD_DIR)/test_v1018_manifest
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1018_manifest

v1019_host_san:
	mkdir -p $(BUILD_DIR)
	rustc --edition=2021 -D warnings --test tests/host/test_v1019_host.rs -o $(BUILD_DIR)/test_v1019_rust
	$(BUILD_DIR)/test_v1019_rust --test-threads=1
	$(CC) -std=c11 -D_DEFAULT_SOURCE $(V103_SAN) -Ilibs/libfips_c -Ic_std_userland/sh \
		tests/host/test_v1019_host.c $(SH_POSIX_SRCS) $(LIBFIPS_C_SRCS) \
		-ffunction-sections -fdata-sections -Wl,--gc-sections,--wrap=opendir,--wrap=fopen -o $(BUILD_DIR)/test_v1019_c
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1019_c
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST -DFIPSOS_AUDIO_MOCK_IO $(V103_SAN) -ffunction-sections -fdata-sections -Wl,--gc-sections -Ilibs/libfipsos -Ilibs/libfips_gfx \
		tests/host/test_v1019_host.cpp cpp_userland/ui_shortcuts.cpp cpp_userland/ui_renderer.cpp $(WAYLAND_SRCS) -o $(BUILD_DIR)/test_v1019_cpp
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v1019_cpp

v102_host_san:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -I. -c tests/host/test_v102_host.c -o $(BUILD_DIR)/v102_host.o
	$(CC) -std=c11 -D_DEFAULT_SOURCE -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -I. -c c_std_userland/firefox_config.c -o $(BUILD_DIR)/v102_ff_cfg.o
	$(CXX) -std=c++20 -DFIPSOS_WL_HOST_TEST -g -O1 -Wall -Wextra -Werror -no-pie -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections -Wl,--gc-sections -I. -Ilibs/libfipsos -Ilibs/libfips_gfx tests/host/test_v102_host.cpp $(WAYLAND_SRCS) $(BUILD_DIR)/v102_host.o $(BUILD_DIR)/v102_ff_cfg.o -o $(BUILD_DIR)/test_v102_host
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/test_v102_host
	rustc --edition=2021 -D warnings --test tests/host/test_v102_host.rs -o $(BUILD_DIR)/test_v102_rust
	$(BUILD_DIR)/test_v102_rust
