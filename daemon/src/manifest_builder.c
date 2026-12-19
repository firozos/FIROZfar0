/*
 * PhantomVFS Phase 2: Manifest Builder & Layer Conflict Detector
 * - Recursively scans enabled mod layers (app0/ and patch0/ trees)
 * - Detects "*.pvfs_hide" markers and emits PVFS_ENTRY_WHITEOUT records
 * - O(N) open-addressed xxHash64 deduplication table (BUG-035)
 * - 2-slot A/B catalog + monotonic entry_id populated BEFORE arena publish (BUG-006)
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_daemon.h"
#include "pvfs_hash.h"
#include "pvfs_path.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#define PVFS_HIDE_SUFFIX     ".pvfs_hide"
#define PVFS_HIDE_SUFFIX_LEN 10U

typedef struct {
    char     norm_path[PVFS_MAX_PATH];
    char     real_path[PVFS_MAX_PATH];
    char     layer_id[128];
    uint64_t path_hash;
    uint64_t file_size;
    int64_t  mtime_sec;
    uint32_t mode;
    uint8_t  type;
    uint8_t  layer_prio;
} scanned_item_t;

typedef struct {
    scanned_item_t *items;
    uint32_t        count;
    uint32_t        cap;
    /* Open-addressed hash index: stores (item_index + 1), 0 = empty (BUG-035) */
    uint32_t       *ht;
    uint32_t        ht_cap;
} scan_list_t;

void pvfs_catalog_init(pvfs_manifest_catalog_t *cat) {
    if (!cat) return;
    memset(cat, 0, sizeof(*cat));
    pthread_rwlock_init(&cat->lock, NULL);
    cat->lock_init = true;
    cat->next_entry_id = 1U;
}

void pvfs_catalog_free(pvfs_manifest_catalog_t *cat) {
    if (!cat) return;
    if (cat->lock_init) {
        pthread_rwlock_wrlock(&cat->lock);
        free(cat->gens[0].entries);
        free(cat->gens[1].entries);
        memset(cat->gens, 0, sizeof(cat->gens));
        cat->entries = NULL;
        cat->entry_count = 0U;
        cat->entry_cap = 0U;
        cat->conflict_count = 0U;
        pthread_rwlock_unlock(&cat->lock);
        pthread_rwlock_destroy(&cat->lock);
        cat->lock_init = false;
    } else {
        free(cat->gens[0].entries);
        free(cat->gens[1].entries);
        memset(cat, 0, sizeof(*cat));
    }
}

static bool search_gen_for_entry(const pvfs_catalog_gen_t *gen, uint32_t entry_id, char *out_path, size_t out_cap) {
    if (!gen || !gen->entries || gen->entry_count == 0U) return false;
    /* Entries within a generation have monotonically increasing entry_ids -> binary search! */
    uint32_t lo = 0U;
    uint32_t hi = gen->entry_count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1U);
        uint32_t mid_id = gen->entries[mid].entry_id;
        if (mid_id < entry_id) {
            lo = mid + 1U;
        } else if (mid_id > entry_id) {
            hi = mid;
        } else {
            snprintf(out_path, out_cap, "%s", gen->entries[mid].real_path);
            return true;
        }
    }
    return false;
}

bool pvfs_catalog_copy_path(pvfs_manifest_catalog_t *cat, uint32_t entry_id, char *out_path, size_t out_cap) {
    if (!cat || !out_path || out_cap == 0U || entry_id == 0U) return false;
    bool found = false;
    if (cat->lock_init) pthread_rwlock_rdlock(&cat->lock);
    uint32_t cur = cat->active_gen_idx & 1U;
    found = search_gen_for_entry(&cat->gens[cur], entry_id, out_path, out_cap);
    if (!found) {
        /* Fallback to previous epoch's catalog slot during in-flight hot-reload (BUG-006) */
        found = search_gen_for_entry(&cat->gens[cur ^ 1U], entry_id, out_path, out_cap);
    }
    if (cat->lock_init) pthread_rwlock_unlock(&cat->lock);
    return found;
}

static bool scan_list_rehash(scan_list_t *list, uint32_t new_ht_cap) {
    uint32_t *nht = (uint32_t *)calloc(new_ht_cap, sizeof(uint32_t));
    if (!nht) return false;
    uint32_t mask = new_ht_cap - 1U;
    for (uint32_t i = 0; i < list->count; ++i) {
        uint32_t slot = (uint32_t)(list->items[i].path_hash & (uint64_t)mask);
        while (nht[slot] != 0U) {
            slot = (slot + 1U) & mask;
        }
        nht[slot] = i + 1U;
    }
    free(list->ht);
    list->ht = nht;
    list->ht_cap = new_ht_cap;
    return true;
}

static bool scan_list_push(scan_list_t *list, const scanned_item_t *item) {
    if (list->count >= list->cap) {
        uint32_t ncap = (list->cap == 0U) ? 64U : (list->cap * 2U);
        scanned_item_t *ni = (scanned_item_t *)realloc(list->items, (size_t)ncap * sizeof(*ni));
        if (!ni) return false;
        list->items = ni;
        list->cap = ncap;
    }
    if (list->ht_cap == 0U || (list->count + 1U) * 2U >= list->ht_cap) {
        uint32_t nht_cap = (list->ht_cap == 0U) ? 128U : (list->ht_cap * 2U);
        if (!scan_list_rehash(list, nht_cap)) return false;
    }
    uint32_t idx = list->count++;
    list->items[idx] = *item;

    uint32_t mask = list->ht_cap - 1U;
    uint32_t slot = (uint32_t)(item->path_hash & (uint64_t)mask);
    while (list->ht[slot] != 0U) {
        slot = (slot + 1U) & mask;
    }
    list->ht[slot] = idx + 1U;
    return true;
}

static void record_conflict(
    pvfs_manifest_catalog_t *cat,
    const char *norm_path,
    const char *winner,
    const char *loser
) {
    if (!cat || cat->conflict_count >= PVFS_MAX_CONFLICTS) return;
    pvfs_conflict_t *c = &cat->conflicts[cat->conflict_count++];
    snprintf(c->norm_path, sizeof(c->norm_path), "%s", norm_path);
    snprintf(c->winner_layer, sizeof(c->winner_layer), "%s", winner);
    snprintf(c->loser_layer, sizeof(c->loser_layer), "%s", loser);
}

static void upsert_scanned_item(
    scan_list_t *list,
    pvfs_manifest_catalog_t *cat,
    scanned_item_t *cand,
    bool fold_lower
) {
    size_t plen = strlen(cand->norm_path);
    cand->path_hash = fold_lower ? pvfs_xxh64_ci(cand->norm_path, plen, PVFS_HASH_SEED)
                                 : pvfs_xxh64(cand->norm_path, plen, PVFS_HASH_SEED);

    if (list->ht_cap > 0U) {
        uint32_t mask = list->ht_cap - 1U;
        uint32_t slot = (uint32_t)(cand->path_hash & (uint64_t)mask);
        while (list->ht[slot] != 0U) {
            uint32_t i = list->ht[slot] - 1U;
            if (list->items[i].path_hash == cand->path_hash) {
                bool eq = fold_lower ? (strcasecmp(list->items[i].norm_path, cand->norm_path) == 0)
                                     : (strcmp(list->items[i].norm_path, cand->norm_path) == 0);
                if (eq) {
                    /* Directories from multiple layers merge silently without conflict */
                    if (list->items[i].type == PVFS_ENTRY_DIR && cand->type == PVFS_ENTRY_DIR) {
                        return;
                    }
                    if (cand->layer_prio >= list->items[i].layer_prio) {
                        record_conflict(cat, cand->norm_path, cand->layer_id, list->items[i].layer_id);
                        list->items[i] = *cand;
                    } else {
                        record_conflict(cat, cand->norm_path, list->items[i].layer_id, cand->layer_id);
                    }
                    return;
                }
            }
            slot = (slot + 1U) & mask;
        }
    }
    (void)scan_list_push(list, cand);
}

static void scan_dir_recursive(
    scan_list_t *list,
    pvfs_manifest_catalog_t *cat,
    const char *host_dir,
    const char *virt_prefix,
    const pvfs_layer_cfg_t *layer,
    bool fold_lower
) {
    DIR *dp = opendir(host_dir);
    if (!dp) return;

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }

        char host_child[PVFS_MAX_PATH];
        int n = snprintf(host_child, sizeof(host_child), "%s/%s", host_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(host_child)) continue;

        struct stat st;
        if (lstat(host_child, &st) != 0) continue;

        char raw_virt[PVFS_MAX_PATH];
        int vn = snprintf(raw_virt, sizeof(raw_virt), "%s/%s", virt_prefix, de->d_name);
        if (vn <= 0 || (size_t)vn >= sizeof(raw_virt)) continue;

        char norm_virt[PVFS_MAX_PATH];
        size_t nlen = 0;
        if (pvfs_path_normalize("/", raw_virt, norm_virt, sizeof(norm_virt), &nlen, fold_lower) != PVFS_OK) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            scanned_item_t dir_it;
            memset(&dir_it, 0, sizeof(dir_it));
            snprintf(dir_it.norm_path, sizeof(dir_it.norm_path), "%s", norm_virt);
            snprintf(dir_it.real_path, sizeof(dir_it.real_path), "%s", host_child);
            snprintf(dir_it.layer_id, sizeof(dir_it.layer_id), "%s", layer->id);
            dir_it.mode       = (uint32_t)(0040555);
            dir_it.mtime_sec  = (int64_t)st.st_mtime;
            dir_it.type       = PVFS_ENTRY_DIR;
            dir_it.layer_prio = layer->priority;
            upsert_scanned_item(list, cat, &dir_it, fold_lower);

            scan_dir_recursive(list, cat, host_child, norm_virt, layer, fold_lower);
        } else if (S_ISREG(st.st_mode)) {
            scanned_item_t file_it;
            memset(&file_it, 0, sizeof(file_it));
            snprintf(file_it.layer_id, sizeof(file_it.layer_id), "%s", layer->id);
            file_it.layer_prio = layer->priority;

            /* Detect .pvfs_hide Whiteout marker */
            if (nlen > PVFS_HIDE_SUFFIX_LEN &&
                strcasecmp(norm_virt + (nlen - PVFS_HIDE_SUFFIX_LEN), PVFS_HIDE_SUFFIX) == 0) {
                norm_virt[nlen - PVFS_HIDE_SUFFIX_LEN] = '\0';
                snprintf(file_it.norm_path, sizeof(file_it.norm_path), "%s", norm_virt);
                file_it.type = PVFS_ENTRY_WHITEOUT;
            } else {
                snprintf(file_it.norm_path, sizeof(file_it.norm_path), "%s", norm_virt);
                snprintf(file_it.real_path, sizeof(file_it.real_path), "%s", host_child);
                file_it.file_size = (uint64_t)st.st_size;
                file_it.mtime_sec = (int64_t)st.st_mtime;
                file_it.mode      = (uint32_t)(0100444);
                file_it.type      = PVFS_ENTRY_FILE;
            }
            upsert_scanned_item(list, cat, &file_it, fold_lower);
        }
    }
    closedir(dp);
}

pvfs_status_t pvfs_manifest_build_and_publish(
    pvfs_arena_header_t *arena,
    pvfs_manifest_catalog_t *cat,
    const pvfs_layer_cfg_t *layers,
    uint32_t layer_count,
    uint32_t arena_flags
) {
    if (!arena || !cat) return PVFS_ERR_INVAL;
    if (layer_count > 0U && !layers) return PVFS_ERR_INVAL;

    bool fold_lower = (arena_flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U;
    pvfs_manifest_catalog_t tmp_cat;
    memset(&tmp_cat, 0, sizeof(tmp_cat));

    scan_list_t list = {0};
    for (uint32_t i = 0; i < layer_count; ++i) {
        if (!layers[i].enabled) continue;

        char sub_app0[PVFS_MAX_PATH];
        snprintf(sub_app0, sizeof(sub_app0), "%s/app0", layers[i].root_dir);
        scan_dir_recursive(&list, &tmp_cat, sub_app0, "/app0", &layers[i], fold_lower);

        char sub_patch0[PVFS_MAX_PATH];
        snprintf(sub_patch0, sizeof(sub_patch0), "%s/patch0", layers[i].root_dir);
        scan_dir_recursive(&list, &tmp_cat, sub_patch0, "/patch0", &layers[i], fold_lower);
    }

    pvfs_build_item_t *b_items = NULL;
    pvfs_entry_map_t *new_entries = NULL;
    if (list.count > 0U) {
        b_items = (pvfs_build_item_t *)calloc(list.count, sizeof(*b_items));
        new_entries = (pvfs_entry_map_t *)calloc(list.count, sizeof(*new_entries));
        if (!b_items || !new_entries) {
            free(b_items);
            free(new_entries);
            free(list.items);
            free(list.ht);
            return PVFS_ERR_NOMEM;
        }
    }

    /* Reserve strictly monotonic entry_id range so IDs are NEVER reused across adjacent epochs (BUG-006) */
    if (cat->lock_init) pthread_rwlock_wrlock(&cat->lock);
    uint32_t base_eid = cat->next_entry_id;
    if (base_eid == 0U || (UINT32_MAX - base_eid) <= list.count) {
        base_eid = 1U;
    }
    cat->next_entry_id = base_eid + list.count + 1U;
    uint32_t inactive = (cat->active_gen_idx & 1U) ^ 1U;
    if (cat->lock_init) pthread_rwlock_unlock(&cat->lock);

    for (uint32_t i = 0; i < list.count; ++i) {
        uint32_t eid = base_eid + i;
        b_items[i].norm_path    = list.items[i].norm_path;
        b_items[i].staging_path = list.items[i].real_path;
        b_items[i].file_size    = list.items[i].file_size;
        b_items[i].mtime_sec    = list.items[i].mtime_sec;
        b_items[i].entry_id     = eid;
        b_items[i].mode         = list.items[i].mode;
        b_items[i].type         = list.items[i].type;
        b_items[i].layer_prio   = list.items[i].layer_prio;
        b_items[i].flags        = 0U;

        new_entries[i].entry_id = eid;
        new_entries[i].type     = list.items[i].type;
        snprintf(new_entries[i].real_path, sizeof(new_entries[i].real_path), "%s",
                 list.items[i].real_path);
    }

    /* Populate INACTIVE catalog slot BEFORE publishing arena (active slot remains intact!) */
    if (cat->lock_init) pthread_rwlock_wrlock(&cat->lock);
    free(cat->gens[inactive].entries);
    cat->gens[inactive].entries     = new_entries;
    cat->gens[inactive].entry_count = list.count;
    cat->gens[inactive].entry_cap   = list.count;
    if (cat->lock_init) pthread_rwlock_unlock(&cat->lock);

    pvfs_status_t st = pvfs_arena_publish(arena, b_items, list.count, arena_flags);

    if (cat->lock_init) pthread_rwlock_wrlock(&cat->lock);
    if (st == PVFS_OK) {
        cat->active_gen_idx = inactive;
        cat->entries        = cat->gens[inactive].entries;
        cat->entry_count    = cat->gens[inactive].entry_count;
        cat->entry_cap      = cat->gens[inactive].entry_cap;
        cat->conflict_count = tmp_cat.conflict_count;
        if (tmp_cat.conflict_count > 0U) {
            memcpy(cat->conflicts, tmp_cat.conflicts, tmp_cat.conflict_count * sizeof(pvfs_conflict_t));
        }
    } else {
        /* Publish failed: roll back inactive slot and preserve previous active catalog */
        free(cat->gens[inactive].entries);
        cat->gens[inactive].entries     = NULL;
        cat->gens[inactive].entry_count = 0U;
        cat->gens[inactive].entry_cap   = 0U;
    }
    if (cat->lock_init) pthread_rwlock_unlock(&cat->lock);

    free(b_items);
    free(list.items);
    free(list.ht);
    return st;
}
