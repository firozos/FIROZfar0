CC      ?= gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror -Icore/include -Ihook/include -Idaemon/include
LDFLAGS := -pthread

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

DAEMON_LIB_SRCS := \
	daemon/src/manifest_builder.c \
	daemon/src/fd_broker.c \
	daemon/src/cache_cas.c \
	daemon/src/watchdog.c \
	daemon/src/web_api.c \
	daemon/src/platform_ps5_sdk.c

BUILD_DIR := build
CORE_OBJS := $(patsubst core/src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))
HOOK_OBJS := $(patsubst hook/src/%.c,$(BUILD_DIR)/hook_%.o,$(HOOK_SRCS))
DAEMON_OBJS := $(patsubst daemon/src/%.c,$(BUILD_DIR)/daemon_%.o,$(DAEMON_LIB_SRCS))

.PHONY: all test-asan test-phase1 test-phase2 test-phase3 test-phase4 test-all spike-check clean

all: $(BUILD_DIR)/libphantom_core.a $(BUILD_DIR)/libphantom_hook.a $(BUILD_DIR)/phantom-daemon

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: core/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/hook_%.o: hook/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/daemon_%.o: daemon/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/libphantom_core.a: $(CORE_OBJS)
	ar rcs $@ $^

$(BUILD_DIR)/libphantom_hook.a: $(HOOK_OBJS)
	ar rcs $@ $^

$(BUILD_DIR)/phantom-daemon: $(BUILD_DIR)/libphantom_core.a $(DAEMON_OBJS) daemon/src/main.c
	$(CC) $(CFLAGS) daemon/src/main.c $(DAEMON_OBJS) $(BUILD_DIR)/libphantom_core.a -o $@ $(LDFLAGS)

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

test-phase1: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(HOOK_SRCS) tests/unit/test_phase1_tracer.c -o $(BUILD_DIR)/test_phase1_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase1_asan
	python3 -m py_compile host/pvfs_cli.py

test-phase2: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(HOOK_SRCS) $(DAEMON_LIB_SRCS) tests/posix_sim/test_phase2_layeredfs.c -o $(BUILD_DIR)/test_phase2_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase2_asan

test-phase3: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/posix_sim/test_phase3_sync_watchdog.c -o $(BUILD_DIR)/test_phase3_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase3_asan
	python3 -m py_compile host/pvfs_sync.py

test-phase4: | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined $(CORE_SRCS) $(DAEMON_LIB_SRCS) tests/unit/test_phase4_ps4_and_delta.c -o $(BUILD_DIR)/test_phase4_asan $(LDFLAGS)
	./$(BUILD_DIR)/test_phase4_asan
	python3 -m py_compile host/pvfs_delta_offline.py

test-all: test-asan test-phase1 test-phase2 test-phase3 test-phase4

clean:
	rm -rf $(BUILD_DIR)
