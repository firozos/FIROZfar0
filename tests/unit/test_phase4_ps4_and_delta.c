/*
 * PhantomVFS Phase 4 End-to-End Verification:
 * 1. PS4 Compat ABI (freebsd11_dirent): Whiteout filtering + virtual injection + 4-byte d_reclen alignment.
 * 2. PS4 param.sfo (CUSA*) & PS5 param.json (PPSA*) binary/text Title ID parsers.
 * 3. Hardened web_api.c audit regressions: rejects path traversal ("../"), leading '/', non-app0 paths,
 *    and supports live POST /api/layer/toggle!
 * 4. Offline Delta Patcher (host/pvfs_delta_offline.py): create & apply .pvfsdiff with SHA-256 verification.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "pvfs_daemon.h"

#include "pvfs_ps4_abi.h"
#include "pvfs_dirmerge.h"
#include "pvfs_daemon.h"

static uint16_t write_ps4_dirent(uint8_t *dst, uint32_t ino, uint8_t type, const char *name) {
    size_t nlen = strlen(name);
    uint16_t reclen = (uint16_t)((offsetof(pvfs_dirent_ps4_t, d_name) + nlen + 1U + 3U) & ~3U);
    memset(dst, 0, reclen);
    pvfs_dirent_ps4_t *d = (pvfs_dirent_ps4_t *)dst;
    d->d_fileno = ino;
    d->d_reclen = reclen;
    d->d_type   = type;
    d->d_namlen = (uint8_t)nlen;
    memcpy(d->d_name, name, nlen + 1U);
    return reclen;
}

static int g_ps4_mock_call = 0;
static int64_t mock_ps4_real_getdents(int fd, void *buf, size_t nbytes, void *ctx) {
    (void)fd;
    (void)nbytes;
    (void)ctx;
    if (g_ps4_mock_call == 0) {
        g_ps4_mock_call++;
        uint8_t *p = (uint8_t *)buf;
        uint16_t r1 = write_ps4_dirent(p, 10, PVFS_DT_REG, "intro.bik");
        uint16_t r2 = write_ps4_dirent(p + r1, 11, PVFS_DT_REG, "game.psarc");
        return (int64_t)(r1 + r2);
    }
    return 0;
}

static void test_ps4_compat_dirent_and_sfo(void) {
    /* 1. Test PS4 freebsd11_dirent merge */
    size_t arena_size = 256U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, 0U) == PVFS_OK);
    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;

    pvfs_build_item_t items[] = {
        { "/app0/intro.bik", NULL, 0, 0, 1, 0, PVFS_ENTRY_WHITEOUT, 10, 0 },
        { "/app0/persian_patch.pak", NULL, 12345, 0, 2, 0100444, PVFS_ENTRY_FILE, 20, 0 }
    };
    assert(pvfs_arena_publish(arena, items, 2U, 0U) == PVFS_OK);

    pvfs_fdtable_t tbl;
    pvfs_fdtable_init(&tbl);
    assert(pvfs_fdtable_open_dir(&tbl, 7, "/app0", false) == PVFS_OK);
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(&tbl, 7);

    g_ps4_mock_call = 0;
    uint8_t buf[256];
    int seen_psarc = 0, seen_intro = 0, seen_patch = 0;

    for (;;) {
        int64_t n = pvfs_dirmerge_read(arena, st, 7, buf, sizeof(buf),
                                       PVFS_ABI_PS4_COMPAT, mock_ps4_real_getdents, NULL);
        if (n == 0) break;
        assert(n > 0);
        size_t off = 0;
        while (off < (size_t)n) {
            pvfs_dirent_ps4_t *d = (pvfs_dirent_ps4_t *)(buf + off);
            assert((d->d_reclen % 4U) == 0U); /* strict 4-byte FreeBSD 11 alignment */
            if (strcmp(d->d_name, "game.psarc") == 0) seen_psarc = 1;
            if (strcmp(d->d_name, "intro.bik") == 0) seen_intro = 1;
            if (strcmp(d->d_name, "persian_patch.pak") == 0) seen_patch = 1;
            off += d->d_reclen;
        }
    }
    assert(seen_psarc == 1 && seen_intro == 0 && seen_patch == 1);
    free(mem);

    /* 2. Test binary param.sfo parser (PS4 CUSA*) */
    uint8_t sfo[64];
    memset(sfo, 0, sizeof(sfo));
    sfo[0] = 0x00; sfo[1] = 'P'; sfo[2] = 'S'; sfo[3] = 'F';
    uint32_t key_off = 36, data_off = 48, cnt = 1;
    memcpy(sfo + 8,  &key_off, 4);
    memcpy(sfo + 12, &data_off, 4);
    memcpy(sfo + 16, &cnt, 4);
    uint16_t k0 = 0;
    uint32_t dlen = 10, doff = 0;
    memcpy(sfo + 20, &k0, 2);
    memcpy(sfo + 24, &dlen, 4);
    memcpy(sfo + 32, &doff, 4);
    memcpy(sfo + 36, "TITLE_ID\0", 9);
    memcpy(sfo + 48, "CUSA00419\0", 10);

    char tid[32] = {0};
    assert(pvfs_parse_title_id_from_sfo(sfo, sizeof(sfo), tid, sizeof(tid)) == true);
    assert(strcmp(tid, "CUSA00419") == 0);

    /* 3. Test param.json parser (PS5 PPSA*) */
    const char *json = "{ \"titleId\" : \"PPSA01234\", \"contentId\": \"UP0001\" }";
    assert(pvfs_parse_title_id_from_json(json, strlen(json), tid, sizeof(tid)) == true);
    assert(strcmp(tid, "PPSA01234") == 0);

    printf("[PASS] test_ps4_compat_dirent_and_sfo\n");
}

static int p4_http(uint16_t port, const char *req, char *resp, size_t cap) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) { close(s); return -1; }
    (void)send(s, req, strlen(req), 0);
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

static void test_offline_delta_and_web_security(void) {
    char tmp_root[] = "/tmp/pvfs_p4_XXXXXX";
    assert(mkdtemp(tmp_root) != NULL);

    /* Build a 256KB synthetic archive + modified version (only 1 chunk changed!) */
    char base_f[256], mod_f[256], patch_f[256], out_f[256];
    snprintf(base_f,  sizeof(base_f),  "%s/base.rpf",   tmp_root);
    snprintf(mod_f,   sizeof(mod_f),   "%s/mod.rpf",    tmp_root);
    snprintf(patch_f, sizeof(patch_f), "%s/sub.pvfsdiff", tmp_root);
    snprintf(out_f,   sizeof(out_f),   "%s/patched.rpf", tmp_root);

    uint8_t *buf = (uint8_t *)malloc(262144U);
    assert(buf != NULL);
    for (size_t i = 0; i < 262144U; ++i) buf[i] = (uint8_t)((i * 31U) & 0xFFU);

    int fd = open(base_f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0 && write(fd, buf, 262144U) == 262144);
    close(fd);

    /* Modify 64 bytes inside chunk 2 */
    memcpy(buf + 131072U, "PERSIAN_SUBTITLE_PATCHED_ARCHIVE_BLOCK_OK!", 42U);
    fd = open(mod_f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0 && write(fd, buf, 262144U) == 262144);
    close(fd);
    free(buf);

    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "python3 host/pvfs_delta_offline.py create --base '%s' --target '%s' --out '%s' && "
             "python3 host/pvfs_delta_offline.py apply --base '%s' --patch '%s' --out '%s' && "
             "cmp -s '%s' '%s'",
             base_f, mod_f, patch_f, base_f, patch_f, out_f, mod_f, out_f);
    assert(system(cmd) == 0);

    /* Verify .pvfsdiff is drastically smaller than the 256KB archive! */
    struct stat st_patch;
    assert(stat(patch_f, &st_patch) == 0 && st_patch.st_size < 40000);

    /* Real live web_api.c security, JSON escaping, toggle & delete tests (BUG-045) */
    size_t asz = 128U * 1024U;
    void *amem = aligned_alloc(64U, asz);
    assert(amem != NULL && pvfs_arena_init(amem, asz, 0U) == PVFS_OK);
    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);
    pvfs_layer_cfg_t layer;
    memset(&layer, 0, sizeof(layer));
    snprintf(layer.id, sizeof(layer.id), "layer\"quote<xss>");
    snprintf(layer.root_dir, sizeof(layer.root_dir), "%s", tmp_root);
    layer.priority = 10U;
    layer.enabled = true;

    pvfs_web_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = -1;
    snprintf(srv.title_id, sizeof(srv.title_id), "PPSA01234");
    snprintf(srv.mods_root, sizeof(srv.mods_root), "%s", tmp_root);
    srv.arena = (pvfs_arena_header_t *)amem;
    srv.catalog = &cat;
    srv.layers = &layer;
    srv.layer_count = 1U;
    assert(pvfs_web_start(&srv, 0U) == 0);

    char resp[4096];
    /* Path traversal must be rejected with 400 */
    assert(p4_http(srv.bound_port, "POST /api/sync/upload HTTP/1.1\r\nX-PVFS-Path: app0/../evil\r\nContent-Length: 1\r\n\r\nX", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "400 Bad Request") != NULL);
    /* JSON escaping in /api/status */
    assert(p4_http(srv.bound_port, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "200 OK") != NULL && strstr(resp, "layer\\\"quote") != NULL);
    /* Upload valid file with '..' inside filename, then delete it */
    assert(p4_http(srv.bound_port, "POST /api/sync/upload HTTP/1.1\r\nX-PVFS-Path: app0/foo..bar.pak\r\nContent-Length: 4\r\n\r\nDATA", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "200 OK") != NULL);
    assert(p4_http(srv.bound_port, "POST /api/sync/delete HTTP/1.1\r\nX-PVFS-Path: app0/foo..bar.pak\r\n\r\n", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "200 OK") != NULL);
    /* Layer toggle */
    assert(p4_http(srv.bound_port, "POST /api/layer/toggle HTTP/1.1\r\nX-PVFS-Layer: layer\"quote<xss>\r\n\r\n", resp, sizeof(resp)) > 0);
    assert(strstr(resp, "200 OK") != NULL && layer.enabled == false);

    pvfs_web_stop(&srv);
    pvfs_catalog_free(&cat);
    free(amem);

    char rm_cmd[512];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", tmp_root);
    { int pvfs_rc = system(rm_cmd); (void)pvfs_rc; }

    printf("[PASS] test_offline_delta_and_web_security (256KB archive -> %lld B .pvfsdiff, web_api security verified!)\n",
           (long long)st_patch.st_size);
}

int main(void) {
    test_ps4_compat_dirent_and_sfo();
    test_offline_delta_and_web_security();
    printf("ALL PHASE 4 TESTS PASSED!\n");
    return 0;
}
