#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pvfs_types.h"
#include "pvfs_hash.h"
#include "pvfs_path.h"
#include "pvfs_manifest.h"
#include "pvfs_fdtable.h"
#include "pvfs_dirmerge.h"
#include "pvfs_ring.h"

static void test_path_normalizer(void) {
    char out[PVFS_MAX_PATH];
    size_t len = 0;

    assert(pvfs_path_normalize("/", "/app0//Content/./Loc/../Loc/fa.locres/", out, sizeof(out), &len, false) == PVFS_OK);
    assert(strcmp(out, "/app0/Content/Loc/fa.locres") == 0);
    assert(pvfs_path_is_managed(out) == true);

    assert(pvfs_path_normalize("/app0/Content", "Paks/~mods/Persian_P.pak", out, sizeof(out), &len, false) == PVFS_OK);
    assert(strcmp(out, "/app0/Content/Paks/~mods/Persian_P.pak") == 0);

    assert(pvfs_path_normalize("/app0", "../../../../etc/passwd", out, sizeof(out), &len, false) == PVFS_OK);
    assert(strcmp(out, "/etc/passwd") == 0);
    assert(pvfs_path_is_managed(out) == false);

    assert(pvfs_path_normalize("/patch0", "UI/Font.TTF", out, sizeof(out), &len, true) == PVFS_OK);
    assert(strcmp(out, "/patch0/ui/font.ttf") == 0);
    assert(pvfs_path_is_managed(out) == true);

    char parent[PVFS_MAX_PATH];
    assert(pvfs_path_parent("/app0/Content/Paks/Persian_P.pak", parent, sizeof(parent), &len) == PVFS_OK);
    assert(strcmp(parent, "/app0/Content/Paks") == 0);
    assert(strcmp(pvfs_path_basename("/app0/Content/Paks/Persian_P.pak"), "Persian_P.pak") == 0);

    printf("[PASS] test_path_normalizer\n");
}

static void test_manifest_ab_seqlock(void) {
    size_t arena_size = 1024U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;

    pvfs_build_item_t v1[] = {
        {
            .norm_path = "/app0/Content/Loc/fa.locres",
            .staging_path = "/data/phantom/staging/ab/ab12.blob",
            .file_size = 65536,
            .mtime_sec = 1766000000,
            .entry_id = 42,
            .mode = 0100444,
            .type = PVFS_ENTRY_FILE,
            .layer_prio = 30
        },
        {
            .norm_path = "/app0/Movies/intro.mp4",
            .staging_path = NULL,
            .file_size = 0,
            .mtime_sec = 0,
            .entry_id = 43,
            .mode = 0,
            .type = PVFS_ENTRY_WHITEOUT,
            .layer_prio = 10
        }
    };

    assert(pvfs_arena_publish(arena, v1, 2U, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_entry_snapshot_t snap;
    assert(pvfs_manifest_lookup(arena, "/app0/Content/Loc/fa.locres", &snap) == PVFS_OK);
    assert(snap.entry_id == 42U);
    assert(snap.file_size == 65536ULL);
    assert(snap.type == PVFS_ENTRY_FILE);
    assert(strcmp(snap.name, "fa.locres") == 0);
    assert(strcmp(snap.staging_path, "/data/phantom/staging/ab/ab12.blob") == 0);

    assert(pvfs_manifest_lookup(arena, "/app0/Movies/intro.mp4", &snap) == PVFS_OK);
    assert(snap.type == PVFS_ENTRY_WHITEOUT);

    assert(pvfs_manifest_lookup(arena, "/app0/Unmodded/file.bin", &snap) == PVFS_ERR_PASSTHROUGH);

    /* Hot-reload into opposite slot (B) with updated size & case-insensitive flag */
    v1[0].file_size = 99999ULL;
    assert(pvfs_arena_publish(arena, v1, 2U, PVFS_FLAG_TRACE | PVFS_FLAG_CASE_INSENSITIVE) == PVFS_OK);

    assert(pvfs_manifest_lookup(arena, "/APP0/CONTENT/LOC/FA.LOCRES", &snap) == PVFS_OK);
    assert(snap.file_size == 99999ULL);

    free(mem);
    printf("[PASS] test_manifest_ab_seqlock\n");
}

static void test_fdtable_at_fdcwd_and_dup(void) {
    pvfs_fdtable_t tbl;
    pvfs_fdtable_init(&tbl);
    assert(pvfs_fdtable_set_cwd(&tbl, "/app0/Content") == PVFS_OK);

    /* Guard against negative AT_FDCWD (-100) */
    assert(strcmp(pvfs_fdtable_resolve_base(&tbl, PVFS_AT_FDCWD), "/app0/Content") == 0);
    assert(pvfs_fdtable_get_stream(&tbl, PVFS_AT_FDCWD) == NULL);

    /* Open real dir + dup refcounting */
    assert(pvfs_fdtable_open_dir(&tbl, 15, "/app0/Content/Paks", false) == PVFS_OK);
    assert(pvfs_fdtable_dup(&tbl, 15, 20) == PVFS_OK);
    assert(pvfs_fdtable_get_stream(&tbl, 15) == pvfs_fdtable_get_stream(&tbl, 20));
    assert(pvfs_fdtable_get_stream(&tbl, 15)->refcount == 2U);

    pvfs_fdtable_close(&tbl, 15);
    assert(pvfs_fdtable_get_stream(&tbl, 15) == NULL);
    assert(pvfs_fdtable_get_stream(&tbl, 20) != NULL);
    assert(pvfs_fdtable_get_stream(&tbl, 20)->refcount == 1U);

    pvfs_fdtable_close(&tbl, 20);
    assert(pvfs_fdtable_get_stream(&tbl, 20) == NULL);

    /* Purely virtual directory (~mods) */
    assert(pvfs_fdtable_open_dir(&tbl, 25, "/app0/Content/Paks/~mods", true) == PVFS_OK);
    assert(pvfs_fdtable_get_stream(&tbl, 25)->state == PVFS_DIR_STATE_VIRTUAL_ONLY);
    pvfs_fdtable_close(&tbl, 25);

    printf("[PASS] test_fdtable_at_fdcwd_and_dup\n");
}

/* Mock real OS getdents returning 2 chunks: chunk 1 has ONLY a whiteout file, chunk 2 has a real file */
typedef struct {
    int call_idx;
} mock_dir_ctx_t;

static uint16_t write_ps5_dirent(uint8_t *dst, uint64_t ino, uint8_t type, const char *name) {
    size_t nlen = strlen(name);
    uint16_t reclen = (uint16_t)((offsetof(pvfs_dirent_ps5_t, d_name) + nlen + 1U + 7U) & ~7U);
    memset(dst, 0, reclen);
    pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)dst;
    d->d_fileno = ino;
    d->d_off    = (int64_t)ino;
    d->d_reclen = reclen;
    d->d_type   = type;
    d->d_namlen = (uint16_t)nlen;
    memcpy(d->d_name, name, nlen + 1U);
    return reclen;
}

static int64_t mock_real_getdents(int dirfd, void *buf, size_t nbytes, void *user_ctx) {
    (void)dirfd;
    (void)nbytes;
    mock_dir_ctx_t *ctx = (mock_dir_ctx_t *)user_ctx;
    uint8_t *p = (uint8_t *)buf;
    if (ctx->call_idx == 0) {
        ctx->call_idx++;
        /* Chunk 1 contains ONLY the whiteout entry -> must NOT return 0! */
        return write_ps5_dirent(p, 100, PVFS_DT_REG, "intro.mp4");
    } else if (ctx->call_idx == 1) {
        ctx->call_idx++;
        return write_ps5_dirent(p, 101, PVFS_DT_REG, "base.pak");
    }
    return 0; /* Real EOF */
}

static void test_dirmerge_whiteout_and_virtual_dir(void) {
    size_t arena_size = 512U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, 0U) == PVFS_OK);
    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;

    pvfs_build_item_t items[] = {
        { "/app0/Paks/intro.mp4", NULL, 0, 0, 1, 0, PVFS_ENTRY_WHITEOUT, 10, 0 },
        { "/app0/Paks/Persian_P.pak", NULL, 4096, 0, 2, 0100444, PVFS_ENTRY_FILE, 20, 0 },
        { "/app0/Paks/~mods", NULL, 0, 0, 3, 0040555, PVFS_ENTRY_DIR, 20, 0 },
        { "/app0/Paks/~mods/Extra_P.pak", NULL, 8192, 0, 4, 0100444, PVFS_ENTRY_FILE, 20, 0 }
    };
    assert(pvfs_arena_publish(arena, items, 4U, 0U) == PVFS_OK);

    pvfs_fdtable_t tbl;
    pvfs_fdtable_init(&tbl);
    assert(pvfs_fdtable_open_dir(&tbl, 10, "/app0/Paks", false) == PVFS_OK);
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(&tbl, 10);

    mock_dir_ctx_t ctx = { .call_idx = 0 };
    uint8_t buf[512];

    /* Call 1: Chunk 1 ("intro.mp4") is filtered out, internal loop fetches Chunk 2 ("base.pak") */
    int64_t n1 = pvfs_dirmerge_read(arena, st, 10, buf, sizeof(buf), PVFS_ABI_PS5_NATIVE,
                                    mock_real_getdents, &ctx);
    assert(n1 > 0);
    pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)buf;
    assert(strcmp(d->d_name, "base.pak") == 0);

    /* Call 2: Real EOF reached -> emits virtual entries ("Persian_P.pak" and "~mods") */
    int64_t n2 = pvfs_dirmerge_read(arena, st, 10, buf, sizeof(buf), PVFS_ABI_PS5_NATIVE,
                                    mock_real_getdents, &ctx);
    assert(n2 > 0);
    int found_pak = 0, found_mods = 0;
    size_t off = 0;
    while (off < (size_t)n2) {
        pvfs_dirent_ps5_t *vd = (pvfs_dirent_ps5_t *)(buf + off);
        if (strcmp(vd->d_name, "Persian_P.pak") == 0) found_pak = 1;
        if (strcmp(vd->d_name, "~mods") == 0 && vd->d_type == PVFS_DT_DIR) found_mods = 1;
        off += vd->d_reclen;
    }
    assert(found_pak && found_mods);

    /* Call 3: True EOF */
    int64_t n3 = pvfs_dirmerge_read(arena, st, 10, buf, sizeof(buf), PVFS_ABI_PS5_NATIVE,
                                    mock_real_getdents, &ctx);
    assert(n3 == 0);

    /* Purely virtual directory (~mods) -> skips real_fn entirely */
    assert(pvfs_fdtable_open_dir(&tbl, 11, "/app0/Paks/~mods", true) == PVFS_OK);
    pvfs_dir_stream_t *vst = pvfs_fdtable_get_stream(&tbl, 11);
    int64_t vn1 = pvfs_dirmerge_read(arena, vst, 11, buf, sizeof(buf), PVFS_ABI_PS5_NATIVE,
                                     NULL, NULL);
    assert(vn1 > 0);
    int found_dot = 0, found_dotdot = 0, found_extra = 0;
    size_t voff = 0;
    while (voff < (size_t)vn1) {
        pvfs_dirent_ps5_t *vd2 = (pvfs_dirent_ps5_t *)(buf + voff);
        if (strcmp(vd2->d_name, ".") == 0 && vd2->d_type == PVFS_DT_DIR) found_dot = 1;
        if (strcmp(vd2->d_name, "..") == 0 && vd2->d_type == PVFS_DT_DIR) found_dotdot = 1;
        if (strcmp(vd2->d_name, "Extra_P.pak") == 0) found_extra = 1;
        voff += vd2->d_reclen;
    }
    assert(found_dot && found_dotdot && found_extra);

    free(mem);
    printf("[PASS] test_dirmerge_whiteout_and_virtual_dir\n");
}

static void test_ring_buffer(void) {
    pvfs_ring_t ring;
    pvfs_ring_init(&ring);

    pvfs_telemetry_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = PVFS_UDP_MAGIC;
    pkt.op = PVFS_EV_OPEN;

    /* Fill capacity completely */
    for (uint32_t i = 0; i < PVFS_RING_CAPACITY; ++i) {
        pkt.seq = i;
        assert(pvfs_ring_push(&ring, &pkt) == true);
    }
    /* Next push must drop without blocking */
    pkt.seq = 9999;
    assert(pvfs_ring_push(&ring, &pkt) == false);
    assert(pvfs_ring_dropped(&ring) == 1ULL);

    /* Pop all items in FIFO order */
    for (uint32_t i = 0; i < PVFS_RING_CAPACITY; ++i) {
        pvfs_telemetry_pkt_t out;
        assert(pvfs_ring_pop(&ring, &out) == true);
        assert(out.seq == i);
    }
    pvfs_telemetry_pkt_t empty_out;
    assert(pvfs_ring_pop(&ring, &empty_out) == false);

    printf("[PASS] test_ring_buffer\n");
}


static void test_phase0_audit_regressions(void) {
    /* 1. Untracked positive dirfd must return NULL (never fall back to cwd!) */
    pvfs_fdtable_t tbl;
    pvfs_fdtable_init(&tbl);
    assert(pvfs_fdtable_set_cwd(&tbl, "/app0/Content") == PVFS_OK);
    assert(pvfs_fdtable_resolve_base(&tbl, 99) == NULL); /* untracked dirfd */
    assert(strcmp(pvfs_fdtable_resolve_base(&tbl, PVFS_AT_FDCWD), "/app0/Content") == 0);

    /* 2. Duplicate layer paths: higher layer_prio must win cleanly without duplicates */
    size_t arena_size = 512U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, 0U) == PVFS_OK);
    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;

    pvfs_build_item_t dup_items[] = {
        { "/app0/Paks/sub.pak", "/data/stg/low.blob",  1000, 0, 10, 0100444, PVFS_ENTRY_FILE, 10, 0 },
        { "/app0/Paks/sub.pak", "/data/stg/high.blob", 2000, 0, 20, 0100444, PVFS_ENTRY_FILE, 30, 0 },
        { "/app0/Paks/sub.pak", "/data/stg/mid.blob",  1500, 0, 15, 0100444, PVFS_ENTRY_FILE, 20, 0 },
        { "/app0/Paks/hide.mp4", NULL, 0, 0, 30, 0, PVFS_ENTRY_WHITEOUT, 10, 0 },
        { "/app0/Paks/b_file.pak", NULL, 3000, 0, 31, 0100444, PVFS_ENTRY_FILE, 10, 0 }
    };
    assert(pvfs_arena_publish(arena, dup_items, 5U, 0U) == PVFS_OK);

    pvfs_entry_snapshot_t snap;
    assert(pvfs_manifest_lookup(arena, "/app0/Paks/sub.pak", &snap) == PVFS_OK);
    assert(snap.entry_id == 20U && snap.file_size == 2000ULL && snap.layer_prio == 30U);

    /* 3. Small getdents buffer rewind across WHITEOUT entries: must emit exactly 2 unique files */
    assert(pvfs_fdtable_open_dir(&tbl, 12, "/app0/Paks", true) == PVFS_OK);
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(&tbl, 12);
    uint8_t tiny_buf[48]; /* fits only 1 PS5 dirent at a time */
    int seen_count = 0, seen_dots = 0;
    for (;;) {
        int64_t n = pvfs_dirmerge_read(arena, st, 12, tiny_buf, sizeof(tiny_buf),
                                       PVFS_ABI_PS5_NATIVE, NULL, NULL);
        if (n == 0) break;
        assert(n > 0);
        size_t o = 0;
        while (o < (size_t)n) {
            pvfs_dirent_ps5_t *de = (pvfs_dirent_ps5_t *)(tiny_buf + o);
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) seen_dots++;
            else seen_count++;
            o += de->d_reclen;
        }
    }
    assert(seen_dots == 2);  /* '.' and '..' synthesized for VIRTUAL_ONLY (BUG-028) */
    assert(seen_count == 2); /* sub.pak (deduped!) + b_file.pak (hide.mp4 skipped!) */

    free(mem);
    printf("[PASS] test_phase0_audit_regressions\n");
}

int main(void) {
    test_path_normalizer();
    test_manifest_ab_seqlock();
    test_fdtable_at_fdcwd_and_dup();
    test_dirmerge_whiteout_and_virtual_dir();
    test_ring_buffer();
    test_phase0_audit_regressions();
    printf("ALL PHASE 0 CORE UNIT TESTS PASSED!\n");
    return 0;
}
