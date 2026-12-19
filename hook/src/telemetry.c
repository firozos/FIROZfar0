#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_hook.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static pthread_t        g_telem_thread;
static _Atomic uint32_t g_telem_running = 0U;
static int              g_telem_sock    = -1;
static struct sockaddr_in g_telem_dst;

uint64_t pvfs_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void pvfs_hook_emit_event(
    pvfs_event_op_t op,
    pvfs_event_result_t result,
    const char *path,
    uint16_t latency_ns
) {
    if (atomic_load_explicit(&g_pvfs.trace_enabled, memory_order_relaxed) == 0U) {
        return;
    }

    pvfs_telemetry_pkt_t pkt;
    pkt.magic        = PVFS_UDP_MAGIC;
    pkt.seq          = atomic_fetch_add_explicit(&g_pvfs.telemetry_seq, 1U, memory_order_relaxed);
    pkt.timestamp_us = pvfs_now_ns() / 1000ULL;
    pkt.tid          = (uint32_t)((uintptr_t)pthread_self() & 0xFFFFFFFFU);
    pkt.latency_ns   = latency_ns;
    pkt.op           = (uint8_t)op;
    pkt.result       = (uint8_t)result;
    pkt.abi_profile  = (uint8_t)g_pvfs.abi;
    pkt.pad          = 0U;

    size_t plen = 0U;
    if (path) {
        plen = strlen(path);
        if (plen >= sizeof(pkt.path)) {
            plen = sizeof(pkt.path) - 1U;
        }
        memcpy(pkt.path, path, plen);
    }
    pkt.path[plen] = '\0';
    pkt.path_len   = (uint16_t)plen;

    (void)pvfs_ring_push(&g_pvfs.ring, &pkt);
}

static void *telemetry_worker(void *arg) {
    (void)arg;
    pvfs_telemetry_pkt_t pkt;
    struct timespec idle_sleep = { .tv_sec = 0, .tv_nsec = 2000000L }; /* 2ms */

    while (atomic_load_explicit(&g_telem_running, memory_order_acquire) != 0U) {
        int drained = 0;
        while (pvfs_ring_pop(&g_pvfs.ring, &pkt)) {
            if (g_telem_sock >= 0) {
                size_t wire_len = offsetof(pvfs_telemetry_pkt_t, path) + (size_t)pkt.path_len;
                (void)sendto(g_telem_sock, &pkt, wire_len, MSG_DONTWAIT,
                             (const struct sockaddr *)&g_telem_dst, sizeof(g_telem_dst));
            }
            drained++;
            if (drained >= 64) {
                break;
            }
        }
        if (drained == 0) {
            nanosleep(&idle_sleep, NULL);
        }
    }

    /* Final drain on clean shutdown */
    while (pvfs_ring_pop(&g_pvfs.ring, &pkt)) {
        if (g_telem_sock >= 0) {
            size_t wire_len = offsetof(pvfs_telemetry_pkt_t, path) + (size_t)pkt.path_len;
            (void)sendto(g_telem_sock, &pkt, wire_len, MSG_DONTWAIT,
                         (const struct sockaddr *)&g_telem_dst, sizeof(g_telem_dst));
        }
    }
    return NULL;
}

int pvfs_telemetry_start(const char *host_ip, uint16_t port) {
    if (!host_ip || port == 0U) return -1;
    if (atomic_exchange_explicit(&g_telem_running, 1U, memory_order_acq_rel) != 0U) {
        return 0; /* already running */
    }

    g_telem_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_telem_sock < 0) {
        atomic_store_explicit(&g_telem_running, 0U, memory_order_release);
        return -1;
    }

    memset(&g_telem_dst, 0, sizeof(g_telem_dst));
    g_telem_dst.sin_family = AF_INET;
    g_telem_dst.sin_port   = htons(port);
    if (inet_pton(AF_INET, host_ip, &g_telem_dst.sin_addr) != 1) {
        close(g_telem_sock);
        g_telem_sock = -1;
        atomic_store_explicit(&g_telem_running, 0U, memory_order_release);
        return -1;
    }

    if (pthread_create(&g_telem_thread, NULL, telemetry_worker, NULL) != 0) {
        close(g_telem_sock);
        g_telem_sock = -1;
        atomic_store_explicit(&g_telem_running, 0U, memory_order_release);
        return -1;
    }
    return 0;
}

void pvfs_telemetry_stop(void) {
    if (atomic_exchange_explicit(&g_telem_running, 0U, memory_order_acq_rel) == 0U) {
        return;
    }
    pthread_join(g_telem_thread, NULL);
    if (g_telem_sock >= 0) {
        close(g_telem_sock);
        g_telem_sock = -1;
    }
}
