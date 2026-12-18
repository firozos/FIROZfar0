/*
 * PhantomVFS v1.0 — phantom-daemon Main Entry Point
 * Runs as a universal ELF daemon on PS5 (via ps5-payload-elfldr / etaHEN / OnionHEN)
 * or natively on Linux for development & testing.
 */
#define _GNU_SOURCE
#include "pvfs_daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int create_shm_arena(size_t arena_size, void **out_map) {
#if defined(__linux__)
    int fd = memfd_create("pvfs_arena", 0);
#else
    int fd = open("/tmp/.pvfs_arena_shm", O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) unlink("/tmp/.pvfs_arena_shm");
#endif
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)arena_size) != 0) {
        close(fd);
        return -1;
    }
    void *m = mmap(NULL, arena_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        close(fd);
        return -1;
    }
    *out_map = m;
    return fd;
}

int main(int argc, char **argv) {
    const char *data_root = "/data/phantom";
    const char *title_id  = "PPSA00000";
    const char *sock_path = "/tmp/.pvfs_ipc";
    uint16_t    web_port  = 8088U;
    uint64_t    cache_mb  = 8192ULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            data_root = argv[++i];
        } else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) {
            title_id = argv[++i];
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            web_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-cache-mb") == 0 && i + 1 < argc) {
            cache_mb = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("PhantomVFS daemon v1.0.0 (Universal C11)\n");
            return 0;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    (void)mkdir(data_root, 0755);

    char staging_dir[PVFS_MAX_PATH], state_dir[PVFS_MAX_PATH], empty_dir[PVFS_MAX_PATH], mods_dir[PVFS_MAX_PATH];
    snprintf(staging_dir, sizeof(staging_dir), "%.900s/staging", data_root);
    snprintf(state_dir,   sizeof(state_dir),   "%.900s/state",   data_root);
    snprintf(empty_dir,   sizeof(empty_dir),   "%.900s/empty_vdir", data_root);
    snprintf(mods_dir,    sizeof(mods_dir),    "%.900s/mods",    data_root);

    (void)mkdir(empty_dir, 0755);
    (void)mkdir(mods_dir, 0755);

    pvfs_cache_t cache;
    if (pvfs_cache_init(&cache, staging_dir, cache_mb * 1024ULL * 1024ULL) != 0) {
        fprintf(stderr, "[PVFS-DAEMON] Failed to init CAS cache at %s\n", staging_dir);
        return 1;
    }

    pvfs_watchdog_t wd;
    if (pvfs_watchdog_init(&wd, state_dir) != 0) {
        fprintf(stderr, "[PVFS-DAEMON] Failed to init Watchdog at %s\n", state_dir);
        return 1;
    }

    size_t arena_size = 16U * 1024U * 1024U;
    void *arena_mem = NULL;
    int shm_fd = create_shm_arena(arena_size, &arena_mem);
    if (shm_fd < 0) {
        fprintf(stderr, "[PVFS-DAEMON] Failed to allocate 16MB A/B Arena\n");
        return 1;
    }
    (void)pvfs_arena_init(arena_mem, arena_size, PVFS_FLAG_TRACE);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);

    pvfs_layer_cfg_t default_layer;
    memset(&default_layer, 0, sizeof(default_layer));
    snprintf(default_layer.id, sizeof(default_layer.id), "01_default");
    snprintf(default_layer.root_dir, sizeof(default_layer.root_dir), "%.850s/%.32s", mods_dir, title_id);
    default_layer.priority = 10;
    default_layer.enabled  = true;
    (void)mkdir(default_layer.root_dir, 0755);

    (void)pvfs_manifest_build_and_publish(
        (pvfs_arena_header_t *)arena_mem, &cat, &default_layer, 1U, PVFS_FLAG_TRACE);

    pvfs_web_server_t web;
    memset(&web, 0, sizeof(web));
    web.listen_fd   = -1;
    snprintf(web.title_id, sizeof(web.title_id), "%.31s", title_id);
    snprintf(web.mods_root, sizeof(web.mods_root), "%.950s", mods_dir);
    web.arena       = (pvfs_arena_header_t *)arena_mem;
    web.catalog     = &cat;
    web.cache       = &cache;
    web.watchdog    = &wd;
    web.layers      = &default_layer;
    web.layer_count = 1U;
    web.arena_flags = PVFS_FLAG_TRACE;

    if (pvfs_web_start(&web, web_port) == 0) {
        printf("[PVFS-DAEMON] v1.0 started | Web Dashboard: http://0.0.0.0:%u | Title: %s\n",
               (unsigned)web.bound_port, title_id);
    }

    pvfs_broker_t broker;
    if (pvfs_broker_init(&broker, sock_path, shm_fd, empty_dir, &cat, PVFS_IPC_POOL_DEFAULT) == 0) {
        broker.watchdog = &wd;
        snprintf(broker.title_id, sizeof(broker.title_id), "%.31s", title_id);
        printf("[PVFS-DAEMON] FD Broker listening on %s (4-socket SOCK_SEQPACKET pool)\n", sock_path);
        while (!g_stop) {
            if (pvfs_broker_serve_one_session(&broker) != 0 && g_stop) {
                break;
            }
            if (!g_stop) {
                /* Re-bind socket for next game launch */
                pvfs_broker_close(&broker);
                if (pvfs_broker_init(&broker, sock_path, shm_fd, empty_dir, &cat, PVFS_IPC_POOL_DEFAULT) != 0) {
                    break;
                }
            }
        }
        pvfs_broker_close(&broker);
    }

    pvfs_web_stop(&web);
    pvfs_catalog_free(&cat);
    munmap(arena_mem, arena_size);
    close(shm_fd);
    return 0;
}
