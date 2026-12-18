#include "pvfs_ring.h"
#include <string.h>

void pvfs_ring_init(pvfs_ring_t *ring) {
    if (!ring) return;
    atomic_init(&ring->write_idx, 0ULL);
    atomic_init(&ring->read_idx, 0ULL);
    atomic_init(&ring->dropped_events, 0ULL);
    for (uint32_t i = 0; i < PVFS_RING_CAPACITY; ++i) {
        atomic_init(&ring->slots[i].ready, 0U);
    }
}

bool pvfs_ring_push(pvfs_ring_t *ring, const pvfs_telemetry_pkt_t *pkt) {
    if (!ring || !pkt) return false;

    /* Reserve a slot using CAS to prevent overwriting unread slots */
    for (;;) {
        uint64_t w = atomic_load_explicit(&ring->write_idx, memory_order_relaxed);
        uint64_t r = atomic_load_explicit(&ring->read_idx, memory_order_acquire);
        if (w - r >= PVFS_RING_CAPACITY) {
            atomic_fetch_add_explicit(&ring->dropped_events, 1ULL, memory_order_relaxed);
            return false;
        }
        if (atomic_compare_exchange_weak_explicit(
                &ring->write_idx, &w, w + 1ULL,
                memory_order_acq_rel, memory_order_relaxed)) {
            pvfs_ring_slot_t *slot = &ring->slots[w & PVFS_RING_MASK];
            /* Spin briefly only if consumer is still finishing copy from previous lap */
            while (atomic_load_explicit(&slot->ready, memory_order_acquire) != 0U) {
                /* consumer is actively draining this exact slot */
            }
            slot->pkt = *pkt;
            atomic_store_explicit(&slot->ready, 1U, memory_order_release);
            return true;
        }
    }
}

bool pvfs_ring_pop(pvfs_ring_t *ring, pvfs_telemetry_pkt_t *out_pkt) {
    if (!ring || !out_pkt) return false;

    uint64_t r = atomic_load_explicit(&ring->read_idx, memory_order_relaxed);
    uint64_t w = atomic_load_explicit(&ring->write_idx, memory_order_acquire);
    if (r >= w) {
        return false;
    }

    pvfs_ring_slot_t *slot = &ring->slots[r & PVFS_RING_MASK];
    if (atomic_load_explicit(&slot->ready, memory_order_acquire) == 0U) {
        /* Producer reserved slot but hasn't finished writing payload yet */
        return false;
    }

    *out_pkt = slot->pkt;
    atomic_store_explicit(&slot->ready, 0U, memory_order_release);
    atomic_store_explicit(&ring->read_idx, r + 1ULL, memory_order_release);
    return true;
}

uint64_t pvfs_ring_dropped(const pvfs_ring_t *ring) {
    if (!ring) return 0ULL;
    return atomic_load_explicit(&ring->dropped_events, memory_order_relaxed);
}
