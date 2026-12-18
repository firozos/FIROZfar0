#pragma once
#include <stdint.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_proto.h"

/* Power of 2 slot count for fast bitmasking. */
#define PVFS_RING_CAPACITY 256U
#define PVFS_RING_MASK     (PVFS_RING_CAPACITY - 1U)

typedef struct {
    _Alignas(64) _Atomic uint32_t ready; /* 0 = empty/writing, 1 = ready for consumer */
    pvfs_telemetry_pkt_t pkt;
} pvfs_ring_slot_t;

/* Lock-free MPSC (Multi-Producer, Single-Consumer) telemetry ring buffer.
 * Producers (game I/O threads) never block: if full, packet is dropped and dropped_events++.
 */
typedef struct {
    _Alignas(64) _Atomic uint64_t write_idx;
    _Alignas(64) _Atomic uint64_t read_idx;
    _Alignas(64) _Atomic uint64_t dropped_events;
    pvfs_ring_slot_t slots[PVFS_RING_CAPACITY];
} pvfs_ring_t;

void pvfs_ring_init(pvfs_ring_t *ring);

/* Non-blocking producer push (safe from any game hook thread, zero malloc). */
bool pvfs_ring_push(pvfs_ring_t *ring, const pvfs_telemetry_pkt_t *pkt);

/* Single-consumer pop (called by background UDP telemetry thread). */
bool pvfs_ring_pop(pvfs_ring_t *ring, pvfs_telemetry_pkt_t *out_pkt);

uint64_t pvfs_ring_dropped(const pvfs_ring_t *ring);
