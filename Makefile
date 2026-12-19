CC      ?= gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror -Icore/include -Ihook/include -Idaemon/include
TSAN_CFLAGS := -std=c11 -O1 -g -fsanitize=thread -Wall -Wextra -Werror -Icore/include -Ihook/include -Idaemon/include
LDFLAGS := -pthread

PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
PS5_CC          ?= $(PS5_PAYLOAD_SDK)/bin/prospero-clang
PS5_CFLAGS      := -std=c11 -O2 -Wall -Wextra -Werror -D__PROSPERO__ -Icore/include -Ihook/include -Idaemon/include
PS5_LDFLAGS     := -pthread

CORE_SRCS := \
	core/src/pvfs_hash.c \
	core/src/pvfs_path.c \
	core/src/pvfs_manifest.c \
	core/src/pvfs_fdtable.c \
	core/src/pvfs_dirmerge.c \
	core/src/pvfs_ps4_abi.c \
	core/src/pvfs_ring.c

HOOK_SRCS := \
	hook/src/entry.c \
	hook/src/got_walker.c \
	hook/src/ipc_client.c \
	hook/src/hooks_posix.c \
	hook/src/hooks_sce.c \
	hook/src/telemetry.c

HOOK_PRX_SRCS := \
	$(HOOK_SRCS) \
	hook/src/prx_entry.c

DAEMON_LIB_SRCS := \
	daemon/src/manifest_builder.c \
	daemon/src/fd_broker.c \
	daemon/src/cache_cas.c \
	daemon/src/watchdog.c \
	daemon/src/web_api.c \
	daemon/src/platform_ps5_sdk.c \
	daemon/src/prx_injector.c

BUILD_DIR := build
CORE_OBJS := $(patsubst core/src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))
HOOK_OBJS := $(patsubst hook/src/%.c,$(BUILD_DIR)/hook_%.o,$(HOOK_SRCS))
DAEMON_OBJS := $(patsubst daemon/src/%.c,$(BUILD_DIR)/daemon_%.o,$(DAEMON_LIB_SRCS))

RUN_TSAN := $(shell command -v setarch >/dev/null 2>&1 && echo "setarch $$(uname -m) -R" || true)

.PHONY: all ps5-prx ps5-fself ps5-daemon ps5-all \
        test-asan test-tsan test-phase1 test-phase2 test-phase3 test-phase4 \
        test-python test-selftest test-all spike-check clean

all: $(BUILD_DIR)/libphantom_core.a $(BUILD_DIR)/libphantom_hook.a $(BUILD_DIR)/hook_prx_entry.o $(BUILD_DIR)/phantom-daemon

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: core/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/hook_%.o: hook/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC -c $< -o $@

$(BUILD_DIR)/daemon_%.o: daemon/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/libphantom_core.a: $(CORE_OBJS)
	ar rcs $@ $^

$(BUILD_DIR)/libphantom_hook.a: $(HOOK_OBJS)
	ar rcs $@ $^

$(BUILD_DIR)/phantom-daemon: $(BUILD_DIR)/libphantom_core.a $(DAEMON_OBJS) daemon/src/main.c
	$(CC) $(CFLAGS) daemon/src/main.c $(DAEMON_OBJS) $(BUILD_DIR)/libphantom_core.a -o $@ $(LDFLAGS)

# ---- PS5 Cross-Compile & Standalone kstuff FSELF Targets (Zero sed, Strict -Werror) ----
ps5-prx: | $(BUILD_DIR)
	$(PS5_CC) $(PS5_CFLAGS) -fPIC -shared $(CORE_SRCS) $(HOOK_PRX_SRCS) -o $(BUILD_DIR)/phantom-hook.prx $(PS5_LDFLAGS)

ps5-fself: ps5-prx
	@if [ -x "$(PS5_PAYLOAD_SDK)/bin/make_fself" ]; then \
		"$(PS5_PAYLOAD_SDK)/bin/make_fself" -i $(BUILD_DIR)/phantom-hook.prx -o $(BUILD_DIR)/phantom-hook.fself; \
	elif command -v make_fself >/dev/null 2>&1; then \
		make_fself -i $(BUILD_DIR)/phantom-hook.prx -o $(BUILD_DIR)/phantom-hook.fself; \
	else \
		python3 tools/make_fself.py --input $(BUILD_DIR)/phantom-hook.prx --output $(BUILD_DIR)/phantom-hook.fself; \
	fi
	@python3 -c 'import sys; d=open("$(BUILD_DIR)/phantom-hook.fself","rb").read(4); assert d==b"\x4f\x15\x3d\x1d", f"Invalid FSELF magic: {d!r}"; print("[VERIFY] FSELF magic 4f153d1d OK")'
	@python3 -c 'data=open("$(BUILD_DIR)/phantom-hook.fself","rb").read(); lines=["#pragma once","static const unsigned char phantom_hook_prx[] = {"]+[",".join(f"0x{b:02x}" for b in data[i:i+16])+"," for i in range(0,len(data),16)]+["};",f"static const unsigned int phantom_hook_prx_len = {len(data)}U;"]; open("$(BUILD_DIR)/embedded_prx.h","w").write("\n".join(lines)+"\n"); print(f"[EMBED] Generated $(BUILD_DIR)/embedded_prx.h ({len(data)} bytes)")'

ps5-daemon: ps5-fself
	$(PS5_CC) $(PS5_CFLAGS) -I$(BUILD_DIR) -DPVFS_HAS_EMBEDDED_PRX \
		$(CORE_SRCS) $(DAEMON_LIB_SRCS) daemon/src/main.c \
		-o $(BUILD_DIR)/phantom-daemon.elf $(PS5_LDFLAGS)

ps5-all: ps5-daemon

# ---- Spike PoC & Host Sanitizer Test Suites ----
spike-check: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c spike_poc/test_scm_rights.c -o $(BUILD_DIR)/test_scm_rights.o
	$(CC) $(CFLAGS) -c spike_poc/test_got_mprotect.c -o $(BUILD_DIR)/test_got_mprotect.o

test-asan: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) tests/unit/test_core.c -o $(BUILD_DIR)/test_core_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_core_asan
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) tests/posix_sim/sim_e2e.c -o $(BUILD_DIR)/sim_e2e_asan $(LDFLAGS)
	./$(BUILD_DIR)/sim_e2e_asan
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) tests/unit/test_concurrency.c -o $(BUILD_DIR)/test_concurrency_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_concurrency_asan
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_stage1_regressions.c -o $(BUILD_DIR)/test_stage1_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_stage1_asan
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(HOOK_SRCS) tests/unit/test_stage2_hooks.c -o $(BUILD_DIR)/test_stage2_hooks_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_stage2_hooks_asan
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_stage2_injector_diag.c -o $(BUILD_DIR)/test_stage2_2b_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_stage2_2b_asan

test-tsan: | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) $(CORE_SRCS) tests/unit/test_concurrency.c -o $(BUILD_DIR)/test_concurrency_tsan $(LDFLAGS)
	TSAN_OPTIONS="halt_on_error=1" $(RUN_TSAN) ./$(BUILD_DIR)/test_concurrency_tsan
	$(CC) $(TSAN_CFLAGS) $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_stage1_regressions.c -o $(BUILD_DIR)/test_stage1_tsan $(LDFLAGS)
	TSAN_OPTIONS="halt_on_error=1" $(RUN_TSAN) ./$(BUILD_DIR)/test_stage1_tsan
	$(CC) $(TSAN_CFLAGS) $(CORE_SRCS) $(HOOK_SRCS) tests/unit/test_stage2_hooks.c -o $(BUILD_DIR)/test_stage2_hooks_tsan $(LDFLAGS)
	TSAN_OPTIONS="halt_on_error=1" $(RUN_TSAN) ./$(BUILD_DIR)/test_stage2_hooks_tsan
	$(CC) $(TSAN_CFLAGS) $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_stage2_injector_diag.c -o $(BUILD_DIR)/test_stage2_2b_tsan $(LDFLAGS)
	TSAN_OPTIONS="halt_on_error=1" $(RUN_TSAN) ./$(BUILD_DIR)/test_stage2_2b_tsan

test-phase1: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(HOOK_SRCS) tests/unit/test_phase1_tracer.c -o $(BUILD_DIR)/test_phase1_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase1_asan
	PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile host/pvfs_cli.py

test-phase2: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(HOOK_SRCS) $(DAEMON_LIB_SRCS) tests/posix_sim/test_phase2_layeredfs.c -o $(BUILD_DIR)/test_phase2_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase2_asan

test-phase3: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/posix_sim/test_phase3_sync_watchdog.c -o $(BUILD_DIR)/test_phase3_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase3_asan
	PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile host/pvfs_sync.py

test-phase4: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_phase4_ps4_and_delta.c -o $(BUILD_DIR)/test_phase4_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase4_asan
	PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile host/pvfs_delta_offline.py

test-python:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_host_tools.py
	PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile tools/make_fself.py

test-selftest: $(BUILD_DIR)/phantom-daemon
	@TMP_DIR=$$(mktemp -d /tmp/pvfs_selftest_XXXXXX); \
	./$(BUILD_DIR)/phantom-daemon --root "$$TMP_DIR" --selftest; \
	RC=$$?; rm -rf "$$TMP_DIR"; exit $$RC

test-all: test-asan test-tsan test-phase1 test-phase2 test-phase3 test-phase4 test-python test-selftest

clean:
	rm -rf $(BUILD_DIR)
