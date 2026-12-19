#if defined(__linux__)
#define _GNU_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "pvfs_daemon.h"
#include "pvfs_dirmerge.h"
#include "pvfs_fdtable.h"
#include "pvfs_hash.h"
#include "pvfs_ipc.h"
#include "pvfs_manifest.h"
#include "pvfs_ps4_abi.h"

static void rm_rf(const char *path) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    int rc = system(cmd); (void)rc;
}

static int http_req(uint16_t port, const char *req, char *resp, size_t cap) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(s);
        return -1;
    }
    size_t slen = strlen(req);
    size_t sent = 0;
    while (sent < slen) {
        ssize_t w = send(s, req + sent, slen - sent, 0);
        if (w <= 0) break;
        sent += (size_t)w;
    }
    size_t rx = 0;
    while (rx + 1U < cap) {
        ssize_t r = recv(s, resp + rx, cap - 1U - rx, 0);
        if (r <= 0) break;
        rx += (size_t)r;
    }
    resp[rx] = '\0';
    close(s);
    return (int)rx;
}

static void test_xxh64_ci_streaming(void) {
    const size_t lens[] = { 0, 1, 7, 31, 32, 33, 1024, 1025, 4096 };
    char upper[4096], lower[4096];
    for (size_t i = 0; i < sizeof(upper); ++i) {
        upper[i] = (char)('A' + (i % 26U));
        lower[i] = (char)('a' + (i % 26U));
    }
    for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); ++k) {
        size_t n = lens[k];
        assert(pvfs_xxh64_ci(upper, n, PVFS_HASH_SEED) == pvfs_xxh64(lower, n, PVFS_HASH_SEED));
    }
    printf("[PASS] test_xxh64_ci_streaming (BUG-030)\n");
}

static void test_manifest_bsearch_and_caps(void) {
    size_t asz = 1024U * 1024U;
    void *mem = aligned_alloc(64U, asz);
    assert(mem != NULL && pvfs_arena_init(mem, asz, 0U) == PVFS_OK);
    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;

    /* Reject huge item_count without infinite loop (BUG-031) */
    pvfs_build_item_t dummy = {0};
    assert(pvfs_arena_publish(arena, &dummy, PVFS_MAX_BUILD_ITEMS + 1U, 0U) == PVFS_ERR_INVAL);

    /* 512 distinct directories -> verify O(log N) binary search */
    pvfs_build_item_t *items = (pvfs_build_item_t *)calloc(512U, sizeof(*items));
    char (*paths)[64] = calloc(512U, 64U);
    assert(items && paths);
    for (uint32_t i = 0; i < 512U; ++i) {
        snprintf(paths[i], 64U, "/app0/dir_%03u/file.bin", i);
        items[i].norm_path = paths[i];
        items[i].file_size = 1234U + i;
        items[i].entry_id  = i + 1U;
        items[i].mode      = 0100444U;
        items[i].type      = PVFS_ENTRY_FILE;
        items[i].layer_prio = 10U;
    }
    assert(pvfs_arena_publish(arena, items, 512U, PVFS_FLAG_CASE_INSENSITIVE) == PVFS_OK);
    assert((pvfs_manifest_get_flags(arena) & PVFS_FLAG_CASE_INSENSITIVE) != 0U);

    for (uint32_t i = 0; i < 512U; i += 37U) {
        char dpath[64];
        snprintf(dpath, sizeof(dpath), "/app0/DIR_%03u", i);
        uint32_t cur = 0U;
        pvfs_entry_snapshot_t out[2];
        int n = pvfs_manifest_list_children(arena, dpath, &cur, out, 2U);
        assert(n == 1 && strcmp(out[0].name, "file.bin") == 0);
    }

    free(paths);
    free(items);
    free(mem);
    printf("[PASS] test_manifest_bsearch_and_caps (BUG-011/029/031)\n");
}

static void test_broker_timeout_and_peer_pid(void) {
    char tmp[] = "/tmp/pvfs_s1_brk_XXXXXX";
    assert(mkdtemp(tmp) != NULL);
    char empty[256], sock[256];
    snprintf(empty, sizeof(empty), "%s/empty", tmp);
    snprintf(sock, sizeof(sock), "%s/.ipc", tmp);
    assert(mkdir(empty, 0755) == 0);

    int shm_fd = memfd_create("pvfs_s1_brk", 0);
    assert(shm_fd >= 0);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);

    /* BUG-035: NULL layers with layer_count > 0 must return PVFS_ERR_INVAL */
    size_t asz = 65536U;
    void *amem = aligned_alloc(64U, asz);
    assert(amem && pvfs_arena_init(amem, asz, 0U) == PVFS_OK);
    assert(pvfs_manifest_build_and_publish((pvfs_arena_header_t *)amem, &cat, NULL, 1U, 0U) == PVFS_ERR_INVAL);

    /* BUG-002 + BUG-005: chmod 0666 + bounded accept timeout when no client connects */
    pvfs_broker_t brk;
    assert(pvfs_broker_init(&brk, sock, shm_fd, empty, &cat, 2U) == 0);
    struct stat st;
    assert(stat(sock, &st) == 0 && ((st.st_mode & 0777) == 0666));
    brk.accept_timeout_ms = 250U;
    assert(pvfs_broker_serve_one_session(&brk) == -ETIMEDOUT);
    pvfs_broker_close(&brk);

    pvfs_catalog_free(&cat);
    free(amem);
    close(shm_fd);
    rm_rf(tmp);
    printf("[PASS] test_broker_timeout_and_peer_pid (BUG-002/005/035)\n");
}

static _Atomic int g_web_stop = 0;

static void *web_client_worker(void *arg) {
    uint16_t port = *(uint16_t *)arg;
    char resp[4096];
    const char *reqs[] = {
        "GET /api/status HTTP/1.1\r\nHost: x\r\n\r\n",
        "POST /api/layer/toggle HTTP/1.1\r\nX-PVFS-Token: secret123\r\nX-PVFS-Layer: l0\r\n\r\n",
        "POST /api/reload HTTP/1.1\r\nX-PVFS-Token: secret123\r\n\r\n",
        "POST /api/sync/upload HTTP/1.1\r\nX-PVFS-Token: secret123\r\nX-PVFS-Path: app0/live.bin\r\nX-PVFS-Layer: l0\r\nContent-Length: 4\r\n\r\nDATA"
    };
    int i = 0;
    while (!atomic_load(&g_web_stop)) {
        (void)http_req(port, reqs[i % 4], resp, sizeof(resp));
        i++;
    }
    return NULL;
}

static void test_web_tsan_and_security(void) {
    char tmp[] = "/tmp/pvfs_s1_web_XXXXXX";
    assert(mkdtemp(tmp) != NULL);
    char cache_dir[256], wd_dir[256], l0_dir[256], l1_dir[256], p[512];
    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", tmp);
    snprintf(wd_dir, sizeof(wd_dir), "%s/wd", tmp);
    snprintf(l0_dir, sizeof(l0_dir), "%s/l0", tmp);
    snprintf(l1_dir, sizeof(l1_dir), "%s/l1", tmp);
    assert(mkdir(l0_dir, 0755) == 0 && mkdir(l1_dir, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0", l0_dir); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0", l1_dir); assert(mkdir(p, 0755) == 0);

    /* Create conflicting file across l0 & l1 to test conflict_details[] */
    snprintf(p, sizeof(p), "%s/app0/conflict.bin", l0_dir);
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0 && write(fd, "L0", 2) == 2); close(fd);
    snprintf(p, sizeof(p), "%s/app0/conflict.bin", l1_dir);
    fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0 && write(fd, "L1", 2) == 2); close(fd);

    size_t asz = 256U * 1024U;
    void *mem = aligned_alloc(64U, asz);
    assert(mem && pvfs_arena_init(mem, asz, 0U) == PVFS_OK);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);
    pvfs_cache_t cache;
    assert(pvfs_cache_init(&cache, cache_dir, 1024U * 1024U) == 0);
    pvfs_watchdog_t wd;
    assert(pvfs_watchdog_init(&wd, wd_dir) == 0);

    pvfs_layer_cfg_t layers[2];
    memset(layers, 0, sizeof(layers));
    snprintf(layers[0].id, sizeof(layers[0].id), "l0");
    snprintf(layers[0].root_dir, sizeof(layers[0].root_dir), "%s", l0_dir);
    layers[0].priority = 10U; layers[0].enabled = true;
    snprintf(layers[1].id, sizeof(layers[1].id), "l1");
    snprintf(layers[1].root_dir, sizeof(layers[1].root_dir), "%s", l1_dir);
    layers[1].priority = 20U; layers[1].enabled = true;

    assert(pvfs_manifest_build_and_publish((pvfs_arena_header_t *)mem, &cat, layers, 2U, 0U) == PVFS_OK);

    pvfs_web_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = -1;
    snprintf(srv.title_id, sizeof(srv.title_id), "PPSA01234");
    snprintf(srv.mods_root, sizeof(srv.mods_root), "%s", tmp);
    snprintf(srv.auth_token, sizeof(srv.auth_token), "secret123");
    srv.arena = (pvfs_arena_header_t *)mem;
    srv.catalog = &cat;
    srv.cache = &cache;
    srv.watchdog = &wd;
    srv.layers = layers;
    srv.layer_count = 2U;

    assert(pvfs_web_start(&srv, 0U) == 0);
    uint16_t port = srv.bound_port;

    /* Verify conflict_details[] and 401 unauthorized check */
    char resp[8192];
    assert(http_req(port, "GET /api/status HTTP/1.1\r\nHost: x\r\n\r\n", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "\"conflict_details\":[") != NULL);
    assert(strstr(resp, "\"winner\":\"l1\"") != NULL);
    assert(strstr(resp, "\"loser\":\"l0\"") != NULL);

    assert(http_req(port, "POST /api/reload HTTP/1.1\r\n\r\n", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "401 Unauthorized") != NULL);

    /* Concurrent TSan stress: 4 HTTP clients + 100 locked game switches */
    atomic_store(&g_web_stop, 0);
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) pthread_create(&th[i], NULL, web_client_worker, &port);

    for (int i = 0; i < 100; ++i) {
        pvfs_web_set_session(&srv, (i & 1) ? "PPSA01234" : "CUSA00419", tmp, layers, 2U);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000L };
        nanosleep(&ts, NULL);
    }

    atomic_store(&g_web_stop, 1);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);

    pvfs_web_stop(&srv);
    pvfs_cache_destroy(&cache);
    pvfs_catalog_free(&cat);
    free(mem);
    rm_rf(tmp);
    printf("[PASS] test_web_tsan_and_security (BUG-013/019/020/037)\n");
}

int main(void) {
    test_xxh64_ci_streaming();
    test_manifest_bsearch_and_caps();
    test_broker_timeout_and_peer_pid();
    test_web_tsan_and_security();
    printf("ALL STAGE 1 REGRESSION TESTS PASSED!\n");
    return 0;
}
