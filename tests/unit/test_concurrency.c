#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pvfs_manifest.h"
#include "pvfs_ring.h"

#define NUM_READERS 6
#define RELOAD_ITERS 200

typedef struct {
    const pvfs_arena_header_t *arena;
    pvfs_ring_t *ring;
    _Atomic int *stop_flag;
    int tid;
} reader_arg_t;

static void *reader_thread(void *arg) {
    reader_arg_t *ra = (reader_arg_t *)arg;
    pvfs_entry_snapshot_t snap;
    uint32_t seq = 0;

    while (atomic_load_explicit(ra->stop_flag, memory_order_acquire) == 0) {
        pvfs_status_t st = pvfs_manifest_lookup(ra->arena, "/app0/Content/Loc/fa.locres", &snap);
        if (st == PVFS_OK) {
            /* Size must always be a valid published epoch multiple (never torn read) */
            assert(snap.entry_id == 77U);
            assert((snap.file_size % 1024ULL) == 0ULL);
            assert(strcmp(snap.name, "fa.locres") == 0);
        }

        pvfs_telemetry_pkt_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.magic = PVFS_UDP_MAGIC;
        pkt.tid = (uint32_t)ra->tid;
        pkt.seq = seq++;
        pkt.op = PVFS_EV_STAT;
        pvfs_ring_push(ra->ring, &pkt);
    }
    return NULL;
}

static void *consumer_thread(void *arg) {
    reader_arg_t *ra = (reader_arg_t *)arg;
    pvfs_telemetry_pkt_t out;
    uint64_t popped = 0;
    while (atomic_load_explicit(ra->stop_flag, memory_order_acquire) == 0) {
        if (pvfs_ring_pop(ra->ring, &out)) {
            assert(out.magic == PVFS_UDP_MAGIC);
            popped++;
        }
    }
    while (pvfs_ring_pop(ra->ring, &out)) {
        assert(out.magic == PVFS_UDP_MAGIC);
        popped++;
    }
    printf("[TSAN] Telemetry consumer drained %llu packets (dropped=%llu)\n",
           (unsigned long long)popped, (unsigned long long)pvfs_ring_dropped(ra->ring));
    return NULL;
}

int main(void) {
    size_t arena_size = 1024U * 1024U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_arena_header_t *arena = (pvfs_arena_header_t *)mem;
    pvfs_ring_t ring;
    pvfs_ring_init(&ring);

    _Atomic int stop_flag = 0;

    /* Initial publish */
    pvfs_build_item_t item = {
        .norm_path = "/app0/Content/Loc/fa.locres",
        .staging_path = "/data/phantom/staging/00/test.blob",
        .file_size = 1024ULL,
        .mtime_sec = 1766000000,
        .entry_id = 77U,
        .mode = 0100444,
        .type = PVFS_ENTRY_FILE,
        .layer_prio = 10
    };
    assert(pvfs_arena_publish(arena, &item, 1U, PVFS_FLAG_TRACE) == PVFS_OK);

    pthread_t readers[NUM_READERS];
    reader_arg_t rargs[NUM_READERS];
    for (int i = 0; i < NUM_READERS; ++i) {
        rargs[i].arena = arena;
        rargs[i].ring = &ring;
        rargs[i].stop_flag = &stop_flag;
        rargs[i].tid = i + 1;
        assert(pthread_create(&readers[i], NULL, reader_thread, &rargs[i]) == 0);
    }

    pthread_t consumer;
    reader_arg_t carg = { .arena = arena, .ring = &ring, .stop_flag = &stop_flag, .tid = 0 };
    assert(pthread_create(&consumer, NULL, consumer_thread, &carg) == 0);

    /* Daemon continuously hot-reloads A/B arena while 6 threads read concurrently */
    for (int iter = 1; iter <= RELOAD_ITERS; ++iter) {
        item.file_size = (uint64_t)(iter + 1) * 1024ULL;
        assert(pvfs_arena_publish(arena, &item, 1U, PVFS_FLAG_TRACE) == PVFS_OK);
    }

    atomic_store_explicit(&stop_flag, 1, memory_order_release);
    for (int i = 0; i < NUM_READERS; ++i) {
        pthread_join(readers[i], NULL);
    }
    pthread_join(consumer, NULL);

    free(mem);
    printf("[PASS] test_concurrency (6 readers + A/B Seqlock hot-reload + MPSC ring)\n");
    return 0;
}
