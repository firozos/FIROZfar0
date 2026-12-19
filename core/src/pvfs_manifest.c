#include "pvfs_manifest.h"
#include "pvfs_hash.h"
#include "pvfs_path.h"
#include <string.h>
#include <stdlib.h>

static inline uint8_t rd_u8_relaxed(const uint8_t *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline uint16_t rd_u16_relaxed(const uint16_t *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline uint32_t rd_u32_relaxed(const uint32_t *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline uint64_t rd_u64_relaxed(const uint64_t *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline int64_t rd_i64_relaxed(const int64_t *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline void wr_u8_relaxed(uint8_t *p, uint8_t v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

static inline void wr_u16_relaxed(uint16_t *p, uint16_t v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

static inline void wr_u32_relaxed(uint32_t *p, uint32_t v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

static inline void wr_u64_relaxed(uint64_t *p, uint64_t v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

static inline void wr_i64_relaxed(int64_t *p, int64_t v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

static bool str_eq_bounded_atomic(const char *stored, size_t max_stored, const char *target, bool ci) {
    const uint8_t *sp = (const uint8_t *)stored;
    size_t i = 0;
    while (i < max_stored) {
        unsigned char ca = rd_u8_relaxed(sp + i);
        unsigned char cb = (unsigned char)target[i];
        if (ci) {
            if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + 32U);
            if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32U);
        }
        if (ca != cb) return false;
        if (ca == '\0') return true;
        i++;
    }
    return false;
}

static bool str_eq_bounded_plain(const char *stored, size_t max_stored, const char *target, bool ci) {
    size_t i = 0;
    while (i < max_stored) {
        unsigned char ca = (unsigned char)stored[i];
        unsigned char cb = (unsigned char)target[i];
        if (ci) {
            if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + 32U);
            if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32U);
        }
        if (ca != cb) return false;
        if (ca == '\0') return true;
        i++;
    }
    return false;
}

static uint32_t next_pow2_min(uint32_t n) {
    uint32_t p = 16U;
    while (p < n && p < 0x80000000U) {
        p <<= 1U;
    }
    return p;
}

static size_t align_up(size_t v, size_t a) {
    return (v + (a - 1U)) & ~(a - 1U);
}

static void copy_str_bounded_atomic(char *dst, size_t dst_cap, const char *src, size_t pool_rem) {
    if (!dst || dst_cap == 0U) return;
    if (!src || pool_rem == 0U) {
        dst[0] = '\0';
        return;
    }
    const uint8_t *sp = (const uint8_t *)src;
    size_t max_n = (pool_rem < (dst_cap - 1U)) ? pool_rem : (dst_cap - 1U);
    size_t i = 0;
    while (i < max_n) {
        uint8_t c = rd_u8_relaxed(sp + i);
        if (c == '\0') break;
        dst[i] = (char)c;
        i++;
    }
    dst[i] = '\0';
}

static void load_slot_desc_relaxed(const pvfs_slot_desc_t *src, pvfs_slot_desc_t *dst) {
    dst->slot_byte_offset   = rd_u32_relaxed(&src->slot_byte_offset);
    dst->slot_byte_size     = rd_u32_relaxed(&src->slot_byte_size);
    dst->slot_flags         = rd_u32_relaxed(&src->slot_flags);
    dst->hash_bucket_count  = rd_u32_relaxed(&src->hash_bucket_count);
    dst->entry_count        = rd_u32_relaxed(&src->entry_count);
    dst->dir_index_offset   = rd_u32_relaxed(&src->dir_index_offset);
    dst->dir_index_count    = rd_u32_relaxed(&src->dir_index_count);
    dst->child_list_offset  = rd_u32_relaxed(&src->child_list_offset);
    dst->child_list_count   = rd_u32_relaxed(&src->child_list_count);
    dst->string_pool_offset = rd_u32_relaxed(&src->string_pool_offset);
    dst->string_pool_size   = rd_u32_relaxed(&src->string_pool_size);
}

static bool validate_slot_desc(const pvfs_arena_header_t *arena, const pvfs_slot_desc_t *d) {
    if (d->slot_byte_offset == 0U || (d->slot_byte_offset & 63U) != 0U) {
        return false;
    }
    uint64_t slot_end = (uint64_t)d->slot_byte_offset + (uint64_t)d->slot_byte_size;
    if (slot_end > arena->arena_total_size || slot_end < (uint64_t)d->slot_byte_offset) {
        return false;
    }
    uint64_t slot_sz = (uint64_t)d->slot_byte_size;

    if (d->hash_bucket_count > 0U) {
        if ((d->hash_bucket_count & (d->hash_bucket_count - 1U)) != 0U) {
            return false;
        }
        uint64_t table_sz = (uint64_t)d->hash_bucket_count * (uint64_t)sizeof(pvfs_entry_t);
        if (table_sz > slot_sz) {
            return false;
        }
    }

    if (d->dir_index_count > 0U) {
        if ((d->dir_index_offset & 7U) != 0U) {
            return false;
        }
        uint64_t dir_end = (uint64_t)d->dir_index_offset +
                           (uint64_t)d->dir_index_count * (uint64_t)sizeof(pvfs_dir_index_t);
        if (dir_end > slot_sz || dir_end < (uint64_t)d->dir_index_offset) {
            return false;
        }
    }

    if (d->child_list_count > 0U) {
        if ((d->child_list_offset & 3U) != 0U) {
            return false;
        }
        uint64_t child_end = (uint64_t)d->child_list_offset +
                             (uint64_t)d->child_list_count * (uint64_t)sizeof(uint32_t);
        if (child_end > slot_sz || child_end < (uint64_t)d->child_list_offset) {
            return false;
        }
    }

    uint64_t str_end = (uint64_t)d->string_pool_offset + (uint64_t)d->string_pool_size;
    if (str_end > slot_sz || str_end < (uint64_t)d->string_pool_offset) {
        return false;
    }

    return true;
}

/* ============================================================================
 * Reader API: 100% PROT_READ, Seqlock wait-free, zero malloc, TSan-clean
 * ============================================================================ */

static pvfs_status_t lookup_in_slot(
    const uint8_t *slot_base,
    const pvfs_slot_desc_t *desc,
    const char *norm_path,
    uint64_t hash,
    bool ci,
    pvfs_entry_snapshot_t *out_snap
) {
    if (desc->hash_bucket_count == 0U || desc->entry_count == 0U) {
        return PVFS_ERR_PASSTHROUGH;
    }

    const pvfs_entry_t *table = (const pvfs_entry_t *)slot_base;
    const char *str_pool = (const char *)(slot_base + desc->string_pool_offset);
    uint32_t mask = desc->hash_bucket_count - 1U;
    uint32_t idx = (uint32_t)(hash & (uint64_t)mask);

    for (uint32_t probe = 0; probe < desc->hash_bucket_count; ++probe) {
        const pvfs_entry_t *e = &table[idx];
        uint8_t type = rd_u8_relaxed(&e->type);
        if (type == PVFS_ENTRY_EMPTY) {
            return PVFS_ERR_PASSTHROUGH;
        }
        uint64_t e_hash = rd_u64_relaxed(&e->path_hash);
        uint32_t path_off = rd_u32_relaxed(&e->path_offset);
        if (e_hash == hash && path_off < desc->string_pool_size) {
            size_t rem = (size_t)(desc->string_pool_size - path_off);
            const char *stored_path = str_pool + path_off;
            if (str_eq_bounded_atomic(stored_path, rem, norm_path, ci)) {
                if (out_snap) {
                    out_snap->file_size     = rd_u64_relaxed(&e->file_size);
                    out_snap->mtime_sec     = rd_i64_relaxed(&e->mtime_sec);
                    out_snap->entry_id      = rd_u32_relaxed(&e->entry_id);
                    out_snap->raw_child_idx = 0U;
                    out_snap->mode          = rd_u32_relaxed(&e->mode);
                    out_snap->type          = type;
                    out_snap->layer_prio    = rd_u8_relaxed(&e->layer_prio);
                    out_snap->flags         = rd_u16_relaxed(&e->flags);
                    uint32_t name_off = rd_u32_relaxed(&e->name_offset);
                    if (name_off < desc->string_pool_size) {
                        copy_str_bounded_atomic(out_snap->name, sizeof(out_snap->name),
                                                str_pool + name_off,
                                                desc->string_pool_size - name_off);
                    } else {
                        out_snap->name[0] = '\0';
                    }
                    uint32_t stg_off = rd_u32_relaxed(&e->staging_offset);
                    if (stg_off < desc->string_pool_size) {
                        copy_str_bounded_atomic(out_snap->staging_path, sizeof(out_snap->staging_path),
                                                str_pool + stg_off,
                                                desc->string_pool_size - stg_off);
                    } else {
                        out_snap->staging_path[0] = '\0';
                    }
                }
                return PVFS_OK;
            }
        }
        idx = (idx + 1U) & mask;
    }
    return PVFS_ERR_PASSTHROUGH;
}

uint32_t pvfs_manifest_get_flags(const pvfs_arena_header_t *arena) {
    if (!arena || arena->magic != PVFS_MANIFEST_MAGIC) {
        return 0U;
    }
    for (uint32_t attempt = 0; attempt < 16U; ++attempt) {
        uint64_t gen = atomic_load_explicit(&arena->active_gen, memory_order_acquire);
        uint32_t slot = (uint32_t)(gen & 1ULL);

        uint64_t s1 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }
        uint32_t sflags = rd_u32_relaxed(&arena->slots[slot].slot_flags);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if (s1 == s2) {
            return sflags;
        }
    }
    return atomic_load_explicit(&arena->flags, memory_order_acquire);
}

pvfs_status_t pvfs_manifest_lookup(
    const pvfs_arena_header_t *arena,
    const char *norm_path,
    pvfs_entry_snapshot_t *out_snap
) {
    if (!arena || !norm_path || arena->magic != PVFS_MANIFEST_MAGIC) {
        return PVFS_ERR_PASSTHROUGH;
    }

    size_t path_len = strlen(norm_path);

    for (uint32_t attempt = 0; attempt < 32U; ++attempt) {
        uint64_t gen = atomic_load_explicit(&arena->active_gen, memory_order_acquire);
        uint32_t slot = (uint32_t)(gen & 1ULL);

        uint64_t s1 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }

        pvfs_slot_desc_t desc;
        load_slot_desc_relaxed(&arena->slots[slot], &desc);
        if (!validate_slot_desc(arena, &desc)) {
            atomic_thread_fence(memory_order_acquire);
            uint64_t s2 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
            if (s1 != s2) {
                continue; /* torn descriptor during concurrent publish -> retry */
            }
            return PVFS_ERR_PASSTHROUGH;
        }

        /* Compute hash using this exact slot's case-insensitivity flag (100% atomic with slot) */
        bool ci = (desc.slot_flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U;
        uint64_t hash = ci ? pvfs_xxh64_ci(norm_path, path_len, PVFS_HASH_SEED)
                           : pvfs_xxh64(norm_path, path_len, PVFS_HASH_SEED);

        const uint8_t *slot_base = ((const uint8_t *)arena) + desc.slot_byte_offset;
        pvfs_entry_snapshot_t local_snap;
        pvfs_status_t st = lookup_in_slot(slot_base, &desc, norm_path, hash, ci,
                                          out_snap ? &local_snap : NULL);

        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if (s1 == s2) {
            if (st == PVFS_OK && out_snap) {
                *out_snap = local_snap;
            }
            return st;
        }
    }
    return PVFS_ERR_PASSTHROUGH;
}

int pvfs_manifest_list_children(
    const pvfs_arena_header_t *arena,
    const char *norm_dir_path,
    uint32_t *cursor,
    pvfs_entry_snapshot_t *out_items,
    uint32_t max_out
) {
    if (!arena || !norm_dir_path || !cursor || !out_items || max_out == 0U) {
        return PVFS_ERR_INVAL;
    }
    if (arena->magic != PVFS_MANIFEST_MAGIC) {
        return 0;
    }

    size_t dir_len = strlen(norm_dir_path);

    for (uint32_t attempt = 0; attempt < 32U; ++attempt) {
        uint64_t gen = atomic_load_explicit(&arena->active_gen, memory_order_acquire);
        uint32_t slot = (uint32_t)(gen & 1ULL);

        uint64_t s1 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) continue;

        pvfs_slot_desc_t desc;
        load_slot_desc_relaxed(&arena->slots[slot], &desc);
        if (!validate_slot_desc(arena, &desc) || desc.dir_index_count == 0U) {
            atomic_thread_fence(memory_order_acquire);
            uint64_t s2 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
            if (s1 != s2) {
                continue; /* torn descriptor -> retry */
            }
            return 0;
        }

        bool ci = (desc.slot_flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U;
        uint64_t dir_hash = ci ? pvfs_xxh64_ci(norm_dir_path, dir_len, PVFS_HASH_SEED)
                               : pvfs_xxh64(norm_dir_path, dir_len, PVFS_HASH_SEED);

        const uint8_t *slot_base = ((const uint8_t *)arena) + desc.slot_byte_offset;
        const pvfs_entry_t *table = (const pvfs_entry_t *)slot_base;
        const pvfs_dir_index_t *dir_idx = (const pvfs_dir_index_t *)(slot_base + desc.dir_index_offset);
        const uint32_t *child_list = (const uint32_t *)(slot_base + desc.child_list_offset);
        const char *str_pool = (const char *)(slot_base + desc.string_pool_offset);

        int copied = 0;
        uint32_t new_cur = *cursor;

        /* O(log N) binary search on sorted dir_idx[] */
        uint32_t lo = 0U;
        uint32_t hi = desc.dir_index_count;
        uint32_t found = desc.dir_index_count;
        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) >> 1U);
            uint64_t mh = rd_u64_relaxed(&dir_idx[mid].parent_path_hash);
            if (mh < dir_hash) {
                lo = mid + 1U;
            } else if (mh > dir_hash) {
                hi = mid;
            } else {
                found = mid;
                break;
            }
        }

        if (found < desc.dir_index_count) {
            uint32_t count = rd_u32_relaxed(&dir_idx[found].child_count);
            uint32_t base  = rd_u32_relaxed(&dir_idx[found].first_child_idx);
            while (new_cur < count && (uint32_t)copied < max_out) {
                uint64_t pos64 = (uint64_t)base + (uint64_t)new_cur;
                if (pos64 >= (uint64_t)desc.child_list_count) break;
                uint32_t cur_raw_idx = new_cur;
                uint32_t bidx = rd_u32_relaxed(&child_list[(uint32_t)pos64]);
                new_cur++;
                if (bidx >= desc.hash_bucket_count) continue;
                const pvfs_entry_t *e = &table[bidx];
                uint8_t etype = rd_u8_relaxed(&e->type);
                if (etype == PVFS_ENTRY_EMPTY || etype == PVFS_ENTRY_WHITEOUT) continue;

                pvfs_entry_snapshot_t *dst = &out_items[copied++];
                dst->file_size     = rd_u64_relaxed(&e->file_size);
                dst->mtime_sec     = rd_i64_relaxed(&e->mtime_sec);
                dst->entry_id      = rd_u32_relaxed(&e->entry_id);
                dst->raw_child_idx = cur_raw_idx;
                dst->mode          = rd_u32_relaxed(&e->mode);
                dst->type          = etype;
                dst->layer_prio    = rd_u8_relaxed(&e->layer_prio);
                dst->flags         = rd_u16_relaxed(&e->flags);
                uint32_t name_off = rd_u32_relaxed(&e->name_offset);
                if (name_off < desc.string_pool_size) {
                    copy_str_bounded_atomic(dst->name, sizeof(dst->name),
                                            str_pool + name_off,
                                            desc.string_pool_size - name_off);
                } else {
                    dst->name[0] = '\0';
                }
                uint32_t stg_off = rd_u32_relaxed(&e->staging_offset);
                if (stg_off < desc.string_pool_size) {
                    copy_str_bounded_atomic(dst->staging_path, sizeof(dst->staging_path),
                                            str_pool + stg_off,
                                            desc.string_pool_size - stg_off);
                } else {
                    dst->staging_path[0] = '\0';
                }
            }
        }

        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if (s1 == s2) {
            *cursor = new_cur;
            return copied;
        }
    }
    return 0;
}

/* ============================================================================
 * Writer API (Daemon side only, PROT_READ | PROT_WRITE)
 * ============================================================================ */

pvfs_status_t pvfs_arena_init(void *arena_mem, size_t arena_size, uint32_t flags) {
    if (!arena_mem || arena_size < 4096U) {
        return PVFS_ERR_INVAL;
    }
    memset(arena_mem, 0, sizeof(pvfs_arena_header_t));
    pvfs_arena_header_t *hdr = (pvfs_arena_header_t *)arena_mem;
    hdr->magic = PVFS_MANIFEST_MAGIC;
    hdr->version = PVFS_MANIFEST_VERSION;
    atomic_init(&hdr->flags, flags);
    hdr->arena_total_size = (uint64_t)arena_size;
    atomic_init(&hdr->active_gen, 0ULL);
    atomic_init(&hdr->slot_seq[0].seq, 0ULL);
    atomic_init(&hdr->slot_seq[1].seq, 0ULL);

    size_t hdr_size = align_up(sizeof(pvfs_arena_header_t), 64U);
    size_t half = ((arena_size - hdr_size) / 2U) & ~63ULL;
    hdr->slots[0].slot_byte_offset = (uint32_t)hdr_size;
    hdr->slots[0].slot_byte_size   = (uint32_t)half;
    hdr->slots[0].slot_flags       = flags;
    hdr->slots[1].slot_byte_offset = (uint32_t)(hdr_size + half);
    hdr->slots[1].slot_byte_size   = (uint32_t)half;
    hdr->slots[1].slot_flags       = flags;
    return PVFS_OK;
}

typedef struct {
    uint64_t parent_hash;
    uint32_t bucket_idx;
} tmp_parent_link_t;

static int cmp_parent_link(const void *a, const void *b) {
    const tmp_parent_link_t *pa = (const tmp_parent_link_t *)a;
    const tmp_parent_link_t *pb = (const tmp_parent_link_t *)b;
    if (pa->parent_hash < pb->parent_hash) return -1;
    if (pa->parent_hash > pb->parent_hash) return 1;
    return (pa->bucket_idx < pb->bucket_idx) ? -1 : (pa->bucket_idx > pb->bucket_idx ? 1 : 0);
}

pvfs_status_t pvfs_arena_publish(
    pvfs_arena_header_t *arena,
    const pvfs_build_item_t *items,
    uint32_t item_count,
    uint32_t flags
) {
    if (!arena || arena->magic != PVFS_MANIFEST_MAGIC) {
        return PVFS_ERR_INVAL;
    }
    if (item_count > 0U && !items) {
        return PVFS_ERR_INVAL;
    }
    if (item_count > PVFS_MAX_BUILD_ITEMS) {
        return PVFS_ERR_INVAL;
    }

    uint64_t cur_gen = atomic_load_explicit(&arena->active_gen, memory_order_relaxed);
    uint32_t target_slot = (uint32_t)((cur_gen + 1ULL) & 1ULL);
    pvfs_slot_desc_t *desc = &arena->slots[target_slot];

    uint32_t slot_byte_off  = rd_u32_relaxed(&desc->slot_byte_offset);
    uint32_t slot_byte_size = rd_u32_relaxed(&desc->slot_byte_size);

    uint32_t bucket_count = (item_count == 0U) ? 16U : next_pow2_min(item_count * 2U);
    size_t table_bytes = (size_t)bucket_count * sizeof(pvfs_entry_t);

    size_t str_bytes = 1U;
    for (uint32_t i = 0; i < item_count; ++i) {
        if (!items[i].norm_path) return PVFS_ERR_INVAL;
        const char *bn = pvfs_path_basename(items[i].norm_path);
        str_bytes += strlen(items[i].norm_path) + 1U;
        str_bytes += strlen(bn) + 1U;
        if (items[i].staging_path && items[i].staging_path[0] != '\0') {
            str_bytes += strlen(items[i].staging_path) + 1U;
        }
    }

    size_t dir_idx_off    = align_up(table_bytes, 64U);
    size_t max_dir_bytes  = (size_t)(item_count + 1U) * sizeof(pvfs_dir_index_t);
    size_t child_list_off = align_up(dir_idx_off + max_dir_bytes, 64U);
    size_t child_bytes    = (size_t)(item_count + 1U) * sizeof(uint32_t);
    size_t str_pool_off   = align_up(child_list_off + child_bytes, 64U);
    size_t total_needed   = str_pool_off + align_up(str_bytes, 64U);

    if (total_needed > (size_t)slot_byte_size) {
        return PVFS_ERR_NOSPC;
    }

    /* Build entire slot in private heap buffer first, then commit atomically to shared arena. */
    uint8_t *stage = (uint8_t *)calloc(1U, total_needed);
    if (!stage) return PVFS_ERR_NOMEM;

    tmp_parent_link_t *links = NULL;
    if (item_count > 0U) {
        links = (tmp_parent_link_t *)calloc(item_count, sizeof(tmp_parent_link_t));
        if (!links) {
            free(stage);
            return PVFS_ERR_NOMEM;
        }
    }

    pvfs_entry_t *table = (pvfs_entry_t *)stage;
    char *str_pool = (char *)(stage + str_pool_off);
    str_pool[0] = '\0';
    uint32_t str_cur = 1U;

    bool ci = (flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U;
    uint32_t mask = bucket_count - 1U;
    uint32_t unique_entries = 0U;

    for (uint32_t i = 0; i < item_count; ++i) {
        const pvfs_build_item_t *it = &items[i];
        size_t plen = strlen(it->norm_path);
        uint64_t h = ci ? pvfs_xxh64_ci(it->norm_path, plen, PVFS_HASH_SEED)
                        : pvfs_xxh64(it->norm_path, plen, PVFS_HASH_SEED);

        uint32_t idx = (uint32_t)(h & (uint64_t)mask);
        bool is_duplicate = false;
        while (table[idx].type != PVFS_ENTRY_EMPTY) {
            if (table[idx].path_hash == h &&
                str_eq_bounded_plain(str_pool + table[idx].path_offset,
                                     str_cur - table[idx].path_offset, it->norm_path, ci)) {
                is_duplicate = true;
                break;
            }
            idx = (idx + 1U) & mask;
        }

        if (is_duplicate) {
            /* Layer conflict resolution: higher layer_prio wins (>= allows later override on tie) */
            if (it->layer_prio < table[idx].layer_prio) {
                continue;
            }
        } else {
            unique_entries++;
        }

        uint32_t path_off = is_duplicate ? table[idx].path_offset : str_cur;
        if (!is_duplicate) {
            memcpy(str_pool + str_cur, it->norm_path, plen + 1U);
            str_cur += (uint32_t)(plen + 1U);
        }

        uint32_t name_off = is_duplicate ? table[idx].name_offset : str_cur;
        if (!is_duplicate) {
            const char *bn = pvfs_path_basename(it->norm_path);
            size_t blen = strlen(bn);
            memcpy(str_pool + str_cur, bn, blen + 1U);
            str_cur += (uint32_t)(blen + 1U);
        }

        uint32_t stg_off = 0U;
        if (it->staging_path && it->staging_path[0] != '\0') {
            size_t slen = strlen(it->staging_path);
            stg_off = str_cur;
            memcpy(str_pool + str_cur, it->staging_path, slen + 1U);
            str_cur += (uint32_t)(slen + 1U);
        }

        pvfs_entry_t *e = &table[idx];
        e->path_hash       = h;
        e->file_size       = it->file_size;
        e->mtime_sec       = it->mtime_sec;
        e->entry_id        = it->entry_id;
        e->name_offset     = name_off;
        e->path_offset     = path_off;
        e->parent_hash_idx = UINT32_MAX;
        e->staging_offset  = stg_off;
        e->mode            = it->mode;
        e->flags           = it->flags;
        e->type            = it->type;
        e->layer_prio      = it->layer_prio;
    }

    /* Build parent->child links strictly from deduplicated winning table buckets */
    uint32_t link_count = 0U;
    if (links && unique_entries > 0U) {
        for (uint32_t b = 0; b < bucket_count; ++b) {
            if (table[b].type == PVFS_ENTRY_EMPTY) continue;
            const char *stored_path = str_pool + table[b].path_offset;
            char parent_buf[PVFS_MAX_PATH];
            size_t parent_len = 0;
            if (pvfs_path_parent(stored_path, parent_buf, sizeof(parent_buf), &parent_len) == PVFS_OK) {
                uint64_t ph = ci ? pvfs_xxh64_ci(parent_buf, parent_len, PVFS_HASH_SEED)
                                 : pvfs_xxh64(parent_buf, parent_len, PVFS_HASH_SEED);
                if (link_count < item_count) {
                    links[link_count].parent_hash = ph;
                    links[link_count].bucket_idx  = b;
                    link_count++;
                }
            }
        }
    }

    uint32_t dir_idx_count = 0U;
    uint32_t child_count_total = 0U;
    pvfs_dir_index_t *dir_idx = (pvfs_dir_index_t *)(stage + dir_idx_off);
    uint32_t *child_list = (uint32_t *)(stage + child_list_off);

    if (links && link_count > 0U) {
        qsort(links, link_count, sizeof(tmp_parent_link_t), cmp_parent_link);
        uint32_t i = 0;
        while (i < link_count) {
            uint64_t ph = links[i].parent_hash;
            uint32_t first = child_count_total;
            while (i < link_count && links[i].parent_hash == ph) {
                child_list[child_count_total++] = links[i].bucket_idx;
                i++;
            }
            dir_idx[dir_idx_count].parent_path_hash = ph;
            dir_idx[dir_idx_count].first_child_idx  = first;
            dir_idx[dir_idx_count].child_count      = child_count_total - first;
            dir_idx_count++;
        }
    }

    free(links);

    /* Begin Seqlock write section (odd seq) */
    uint64_t seq = atomic_load_explicit(&arena->slot_seq[target_slot].seq, memory_order_relaxed);
    atomic_store_explicit(&arena->slot_seq[target_slot].seq, seq + 1ULL, memory_order_release);

    uint8_t *slot_base = ((uint8_t *)arena) + slot_byte_off;

    /* Commit table buckets using relaxed atomic stores matching reader field widths (zero TSan races) */
    pvfs_entry_t *dst_table = (pvfs_entry_t *)slot_base;
    for (uint32_t b = 0; b < bucket_count; ++b) {
        const pvfs_entry_t *src_e = &table[b];
        pvfs_entry_t *dst_e = &dst_table[b];
        wr_u8_relaxed(&dst_e->type, src_e->type);
        if (src_e->type != PVFS_ENTRY_EMPTY) {
            wr_u64_relaxed(&dst_e->path_hash,       src_e->path_hash);
            wr_u64_relaxed(&dst_e->file_size,       src_e->file_size);
            wr_i64_relaxed(&dst_e->mtime_sec,       src_e->mtime_sec);
            wr_u32_relaxed(&dst_e->entry_id,        src_e->entry_id);
            wr_u32_relaxed(&dst_e->name_offset,     src_e->name_offset);
            wr_u32_relaxed(&dst_e->path_offset,     src_e->path_offset);
            wr_u32_relaxed(&dst_e->parent_hash_idx, src_e->parent_hash_idx);
            wr_u32_relaxed(&dst_e->staging_offset,  src_e->staging_offset);
            wr_u32_relaxed(&dst_e->mode,            src_e->mode);
            wr_u16_relaxed(&dst_e->flags,           src_e->flags);
            wr_u8_relaxed(&dst_e->layer_prio,       src_e->layer_prio);
        }
    }

    /* Commit dir_index */
    pvfs_dir_index_t *dst_dir = (pvfs_dir_index_t *)(slot_base + dir_idx_off);
    for (uint32_t i = 0; i < dir_idx_count; ++i) {
        wr_u64_relaxed(&dst_dir[i].parent_path_hash, dir_idx[i].parent_path_hash);
        wr_u32_relaxed(&dst_dir[i].first_child_idx,  dir_idx[i].first_child_idx);
        wr_u32_relaxed(&dst_dir[i].child_count,      dir_idx[i].child_count);
    }

    /* Commit child_list */
    uint32_t *dst_child = (uint32_t *)(slot_base + child_list_off);
    for (uint32_t i = 0; i < child_count_total; ++i) {
        wr_u32_relaxed(&dst_child[i], child_list[i]);
    }

    /* Commit string pool */
    uint8_t *dst_str = slot_base + str_pool_off;
    for (uint32_t i = 0; i < str_cur; ++i) {
        wr_u8_relaxed(&dst_str[i], (uint8_t)str_pool[i]);
    }

    free(stage);

    /* Commit slot descriptor fields atomically */
    wr_u32_relaxed(&desc->slot_flags,         flags);
    wr_u32_relaxed(&desc->hash_bucket_count,  bucket_count);
    wr_u32_relaxed(&desc->entry_count,        unique_entries);
    wr_u32_relaxed(&desc->dir_index_offset,   (uint32_t)dir_idx_off);
    wr_u32_relaxed(&desc->dir_index_count,    dir_idx_count);
    wr_u32_relaxed(&desc->child_list_offset,  (uint32_t)child_list_off);
    wr_u32_relaxed(&desc->child_list_count,   child_count_total);
    wr_u32_relaxed(&desc->string_pool_offset, (uint32_t)str_pool_off);
    wr_u32_relaxed(&desc->string_pool_size,   str_cur);

    atomic_store_explicit(&arena->flags, flags, memory_order_release);
    atomic_store_explicit(&arena->slot_seq[target_slot].seq, seq + 2ULL, memory_order_release);
    atomic_store_explicit(&arena->active_gen, cur_gen + 1ULL, memory_order_release);

    return PVFS_OK;
}
