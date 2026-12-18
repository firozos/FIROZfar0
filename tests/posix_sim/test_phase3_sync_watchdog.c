/*
 * PhantomVFS Phase 3 End-to-End Test:
 * 1. Atomic CAS NVMe Cache: deduplication + durability + LRU eviction under strict byte quota.
 * 2. Boot-Loop Watchdog: L1+R1 emergency bypass + 2 crashes -> auto Safe Mode + Heartbeat reset.
 * 3. Live HTTP Web API + real Python pvfs_sync.py --once syncing a mod folder over localhost HTTP
 *    -> verifies CAS blob stored, A/B Seqlock Arena epoch incremented, and PROT_READ lookup sees new file!
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pvfs_daemon.h"

static void write_str(const char *path, const char *s) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);
    assert(write(fd, s, strlen(s)) == (ssize_t)strlen(s));
    close(fd);
}

static void test_cas_cache_and_lru(const char *tmp_root) {
    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "%s/staging", tmp_root);

    pvfs_cache_t cache;
    /* Small quota: 120 bytes -> forces LRU eviction when 3x 60-byte blobs are inserted */
    assert(pvfs_cache_init(&cache, cache_dir, 120ULL) == 0);

    char b1[60], b2[60], b3[60];
    memset(b1, 'A', sizeof(b1));
    memset(b2, 'B', sizeof(b2));
    memset(b3, 'C', sizeof(b3));

    uint64_t h1 = 0, h1_dup = 0, h2 = 0, h3 = 0;
    assert(pvfs_cache_put_atomic(&cache, b1, sizeof(b1), &h1, NULL, 0U) == 0);
    /* Deduplication check */
    assert(pvfs_cache_put_atomic(&cache, b1, sizeof(b1), &h1_dup, NULL, 0U) == 0);
    assert(h1 == h1_dup);
    assert(pvfs_cache_total_bytes(&cache) == 60ULL);

    struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L }; /* 20ms distinct mtime */
    nanosleep(&ts, NULL);
    assert(pvfs_cache_put_atomic(&cache, b2, sizeof(b2), &h2, NULL, 0U) == 0);
    assert(pvfs_cache_total_bytes(&cache) == 120ULL);

    nanosleep(&ts, NULL);
    /* Inserting 3rd 60B blob exceeds 120B quota -> oldest (b1) must be LRU-evicted! */
    assert(pvfs_cache_put_atomic(&cache, b3, sizeof(b3), &h3, NULL, 0U) == 0);
    assert(pvfs_cache_total_bytes(&cache) <= 120ULL);
    assert(pvfs_cache_has_blob(&cache, h1, NULL, 0U) == false);
    assert(pvfs_cache_has_blob(&cache, h3, NULL, 0U) == true);

    printf("[PASS] test_cas_cache_and_lru\n");
}

static void test_boot_loop_watchdog(const char *tmp_root) {
    char wd_dir[256];
    snprintf(wd_dir, sizeof(wd_dir), "%s/state", tmp_root);

    pvfs_watchdog_t wd;
    assert(pvfs_watchdog_init(&wd, wd_dir) == 0);

    /* L1+R1 emergency bypass */
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", true, 1000) == PVFS_BOOT_BYPASS_EMERGENCY);

    /* Boot 1: normal, then crashes (no heartbeat!) */
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1001) == PVFS_BOOT_NORMAL);
    /* Boot 2: detects crash #1, still tries normal, crashes again (no heartbeat!) */
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1005) == PVFS_BOOT_NORMAL);
    /* Boot 3: crash #2 hits max_crashes=2 -> AUTOMATIC SAFE MODE BYPASS! */
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1010) == PVFS_BOOT_BYPASS_WATCHDOG);
    /* Subsequent boots stay in Safe Mode until user resets from Web UI */
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1020) == PVFS_BOOT_BYPASS_WATCHDOG);

    /* User clicks Reset in Mobile Dashboard */
    assert(pvfs_watchdog_reset(&wd, "PPSA01234") == 0);
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1030) == PVFS_BOOT_NORMAL);
    /* Healthy game sends heartbeat -> resets crash state */
    assert(pvfs_watchdog_on_heartbeat(&wd, "PPSA01234") == 0);
    assert(pvfs_watchdog_on_boot(&wd, "PPSA01234", false, 1040) == PVFS_BOOT_NORMAL);

    printf("[PASS] test_boot_loop_watchdog\n");
}

static void test_live_lan_sync_and_web_api(const char *tmp_root) {
    char cache_dir[256], wd_dir[256], mods_dir[256], layer_dir[256], local_src[256], p[PVFS_MAX_PATH];
    snprintf(cache_dir, sizeof(cache_dir), "%s/web_staging", tmp_root);
    snprintf(wd_dir,    sizeof(wd_dir),    "%s/web_state",   tmp_root);
    snprintf(mods_dir,  sizeof(mods_dir),  "%s/ps5_mods",    tmp_root);
    snprintf(layer_dir, sizeof(layer_dir), "%s/ps5_mods/01_live_sync", tmp_root);
    snprintf(local_src, sizeof(local_src), "%s/pc_project",  tmp_root);

    assert(mkdir(mods_dir, 0755) == 0);
    assert(mkdir(layer_dir, 0755) == 0);
    assert(mkdir(local_src, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0", local_src); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content", local_src); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/fa.locres", local_src);
    const char *sub_v1 = "LIVE_SYNCED_PERSIAN_SUBTITLE_FROM_PC!";
    write_str(p, sub_v1);

    size_t arena_size = 512U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);

    pvfs_cache_t cache;
    assert(pvfs_cache_init(&cache, cache_dir, 1024U * 1024U) == 0);

    pvfs_watchdog_t wd;
    assert(pvfs_watchdog_init(&wd, wd_dir) == 0);

    pvfs_layer_cfg_t layer;
    memset(&layer, 0, sizeof(layer));
    snprintf(layer.id, sizeof(layer.id), "01_live_sync");
    snprintf(layer.root_dir, sizeof(layer.root_dir), "%s", layer_dir);
    layer.priority = 50;
    layer.enabled  = true;

    pvfs_web_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd   = -1;
    snprintf(srv.title_id, sizeof(srv.title_id), "PPSA01234");
    snprintf(srv.mods_root, sizeof(srv.mods_root), "%s", mods_dir);
    srv.arena       = (pvfs_arena_header_t *)mem;
    srv.catalog     = &cat;
    srv.cache       = &cache;
    srv.watchdog    = &wd;
    srv.layers      = &layer;
    srv.layer_count = 1U;
    srv.arena_flags = PVFS_FLAG_TRACE;

    assert(pvfs_web_start(&srv, 0U) == 0);
    assert(srv.bound_port > 0U);

    /* Invoke real Python host/pvfs_sync.py --once against our live C HTTP server! */
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "python3 host/pvfs_sync.py --dir '%s' --ps5 127.0.0.1:%u --layer 01_live_sync --once",
             local_src, (unsigned)srv.bound_port);
    assert(system(cmd) == 0);

    /* Verify A/B Seqlock Arena now contains the live-synced file with exact size! */
    pvfs_entry_snapshot_t snap;
    assert(pvfs_manifest_lookup((const pvfs_arena_header_t *)mem, "/app0/Content/fa.locres", &snap) == PVFS_OK);
    assert(snap.file_size == strlen(sub_v1));
    assert(pvfs_cache_total_bytes(&cache) == strlen(sub_v1));

    /* Verify Mobile Dashboard GET / and GET /api/status work cleanly */
    snprintf(cmd, sizeof(cmd),
             "python3 -c \"import urllib.request,json; "
             "h=urllib.request.urlopen('http://127.0.0.1:%u/').read().decode(); assert 'PhantomVFS' in h; "
             "s=json.loads(urllib.request.urlopen('http://127.0.0.1:%u/api/status').read().decode()); "
             "assert s['title_id']=='PPSA01234' and s['epoch']>=1 and s['cache_bytes']==%zu\"",
             (unsigned)srv.bound_port, (unsigned)srv.bound_port, strlen(sub_v1));
    assert(system(cmd) == 0);

    pvfs_web_stop(&srv);
    pvfs_catalog_free(&cat);
    free(mem);
    printf("[PASS] test_live_lan_sync_and_web_api (HTTP Server + pvfs_sync.py + CAS + A/B Hot-Reload)\n");
}

int main(void) {
    char tmp_root[] = "/tmp/pvfs_p3_XXXXXX";
    assert(mkdtemp(tmp_root) != NULL);

    test_cas_cache_and_lru(tmp_root);
    test_boot_loop_watchdog(tmp_root);
    test_live_lan_sync_and_web_api(tmp_root);
    printf("ALL PHASE 3 TESTS PASSED!\n");
    return 0;
}
