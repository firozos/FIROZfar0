#include "pvfs_manifest.h"
#include "pvfs_hash.h"
#include "pvfs_path.h"
#include <string.h>
#include <stdlib.h>

static bool str_eq_bounded(const char *stored, size_t max_stored, const char *target, bool ci) {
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
    while (p < n) {
        p <<= 1U;
    }
    return p;
}

static size_t align_up(size_t v, size_t a) {
    return (v + (a - 1U)) & ~(a - 1U);
}

static void copy_str_bounded(char *dst, size_t dst_cap, const char *src, size_t pool_rem) {
    if (!dst || dst_cap == 0U) return;
    if (!src || pool_rem == 0U) {
        dst[0] = '\0';
        return;
    }
    size_t max_n = (pool_rem < (dst_cap - 1U)) ? pool_rem : (dst_cap - 1U);
    size_t i = 0;
    while (i < max_n && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* ============================================================================
 * Reader API: 100% PROT_READ, Seqlock wait-free, zero malloc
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
        uint8_t type = e->type;
        if (type == PVFS_ENTRY_EMPTY) {
            return PVFS_ERR_PASSTHROUGH;
        }
        if (e->path_hash == hash && e->path_offset < desc->string_pool_size) {
            size_t rem = (size_t)(desc->string_pool_size - e->path_offset);
            const char *stored_path = str_pool + e->path_offset;
            if (str_eq_bounded(stored_path, rem, norm_path, ci)) {
                if (out_snap) {
                    out_snap->file_size     = e->file_size;
                    out_snap->mtime_sec     = e->mtime_sec;
                    out_snap->entry_id      = e->entry_id;
                    out_snap->raw_child_idx = 0U;
                    out_snap->mode          = e->mode;
                    out_snap->type          = type;
                    out_snap->layer_prio    = e->layer_prio;
                    out_snap->flags         = e->flags;
                    if (e->name_offset < desc->string_pool_size) {
                        copy_str_bounded(out_snap->name, sizeof(out_snap->name),
                                         str_pool + e->name_offset,
                                         desc->string_pool_size - e->name_offset);
                    } else {
                        out_snap->name[0] = '\0';
                    }
                    if (e->staging_offset < desc->string_pool_size) {
                        copy_str_bounded(out_snap->staging_path, sizeof(out_snap->staging_path),
                                         str_pool + e->staging_offset,
                                         desc->string_pool_size - e->staging_offset);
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

pvfs_status_t pvfs_manifest_lookup(
    const pvfs_arena_header_t *arena,
    const char *norm_path,
    pvfs_entry_snapshot_t *out_snap
) {
    if (!arena || !norm_path || arena->magic != PVFS_MANIFEST_MAGIC) {
        return PVFS_ERR_PASSTHROUGH;
    }

    size_t path_len = strlen(norm_path);

    for (uint32_t attempt = 0; attempt < 16U; ++attempt) {
        uint64_t gen = atomic_load_explicit(&arena->active_gen, memory_order_acquire);
        uint32_t slot = (uint32_t)(gen & 1ULL);

        uint64_t s1 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }

        const pvfs_slot_desc_t desc = arena->slots[slot];
        if (desc.slot_byte_offset == 0U ||
            (uint64_t)desc.slot_byte_offset + (uint64_t)desc.slot_byte_size > arena->arena_total_size) {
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

    for (uint32_t attempt = 0; attempt < 16U; ++attempt) {
        uint64_t gen = atomic_load_explicit(&arena->active_gen, memory_order_acquire);
        uint32_t slot = (uint32_t)(gen & 1ULL);

        uint64_t s1 = atomic_load_explicit(&arena->slot_seq[slot].seq, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) continue;

        const pvfs_slot_desc_t desc = arena->slots[slot];
        if (desc.dir_index_count == 0U ||
            (uint64_t)desc.slot_byte_offset + (uint64_t)desc.slot_byte_size > arena->arena_total_size) {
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

        for (uint32_t i = 0; i < desc.dir_index_count; ++i) {
            if (dir_idx[i].parent_path_hash == dir_hash) {
                uint32_t count = dir_idx[i].child_count;
                uint32_t base  = dir_idx[i].first_child_idx;
                while (new_cur < count && (uint32_t)copied < max_out) {
                    if (base + new_cur >= desc.child_list_count) break;
                    uint32_t cur_raw_idx = new_cur;
                    uint32_t bidx = child_list[base + new_cur];
                    new_cur++;
                    if (bidx >= desc.hash_bucket_count) continue;
                    const pvfs_entry_t *e = &table[bidx];
                    if (e->type == PVFS_ENTRY_EMPTY || e->type == PVFS_ENTRY_WHITEOUT) continue;

                    pvfs_entry_snapshot_t *dst = &out_items[copied++];
                    dst->file_size     = e->file_size;
                    dst->mtime_sec     = e->mtime_sec;
                    dst->entry_id      = e->entry_id;
                    dst->raw_child_idx = cur_raw_idx;
                    dst->mode          = e->mode;
                    dst->type          = e->type;
                    dst->layer_prio    = e->layer_prio;
                    dst->flags         = e->flags;
                    if (e->name_offset < desc.string_pool_size) {
                        copy_str_bounded(dst->name, sizeof(dst->name),
                                         str_pool + e->name_offset,
                                         desc.string_pool_size - e->name_offset);
                    } else {
                        dst->name[0] = '\0';
                    }
                    if (e->staging_offset < desc.string_pool_size) {
                        copy_str_bounded(dst->staging_path, sizeof(dst->staging_path),
                                         str_pool + e->staging_offset,
                                         desc.string_pool_size - e->staging_offset);
                    } else {
                        dst->staging_path[0] = '\0';
                    }
                }
                break;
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

    uint64_t cur_gen = atomic_load_explicit(&arena->active_gen, memory_order_relaxed);
    uint32_t target_slot = (uint32_t)((cur_gen + 1ULL) & 1ULL);
    pvfs_slot_desc_t *desc = &arena->slots[target_slot];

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

    if (total_needed > desc->slot_byte_size) {
        return PVFS_ERR_NOSPC;
    }

    tmp_parent_link_t *links = NULL;
    if (item_count > 0U) {
        links = (tmp_parent_link_t *)calloc(item_count, sizeof(tmp_parent_link_t));
        if (!links) return PVFS_ERR_NOMEM;
    }

    uint64_t seq = atomic_load_explicit(&arena->slot_seq[target_slot].seq, memory_order_relaxed);
    atomic_store_explicit(&arena->slot_seq[target_slot].seq, seq + 1ULL, memory_order_release);

    uint8_t *slot_base = ((uint8_t *)arena) + desc->slot_byte_offset;
    memset(slot_base, 0, total_needed);

    pvfs_entry_t *table = (pvfs_entry_t *)slot_base;
    char *str_pool = (char *)(slot_base + str_pool_off);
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
                str_eq_bounded(str_pool + table[idx].path_offset,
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
    for (uint32_t b = 0; b < bucket_count; ++b) {
        if (table[b].type == PVFS_ENTRY_EMPTY) continue;
        const char *stored_path = str_pool + table[b].path_offset;
        char parent_buf[PVFS_MAX_PATH];
        size_t parent_len = 0;
        if (pvfs_path_parent(stored_path, parent_buf, sizeof(parent_buf), &parent_len) == PVFS_OK) {
            uint64_t ph = ci ? pvfs_xxh64_ci(parent_buf, parent_len, PVFS_HASH_SEED)
                             : pvfs_xxh64(parent_buf, parent_len, PVFS_HASH_SEED);
            links[link_count].parent_hash = ph;
            links[link_count].bucket_idx  = b;
            link_count++;
        }
    }

    uint32_t dir_idx_count = 0U;
    uint32_t child_count_total = 0U;
    pvfs_dir_index_t *dir_idx = (pvfs_dir_index_t *)(slot_base + dir_idx_off);
    uint32_t *child_list = (uint32_t *)(slot_base + child_list_off);

    if (link_count > 0U) {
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

    desc->slot_flags         = flags;
    desc->hash_bucket_count  = bucket_count;
    desc->entry_count        = unique_entries;
    desc->dir_index_offset   = (uint32_t)dir_idx_off;
    desc->dir_index_count    = dir_idx_count;
    desc->child_list_offset  = (uint32_t)child_list_off;
    desc->child_list_count   = child_count_total;
    desc->string_pool_offset = (uint32_t)str_pool_off;
    desc->string_pool_size   = str_cur;

    atomic_store_explicit(&arena->flags, flags, memory_order_release);
    atomic_store_explicit(&arena->slot_seq[target_slot].seq, seq + 2ULL, memory_order_release);
    atomic_store_explicit(&arena->active_gen, cur_gen + 1ULL, memory_order_release);

    return PVFS_OK;
}
