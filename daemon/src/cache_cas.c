/*
 * PhantomVFS Phase 3: Atomic Content-Addressable NVMe Cache (xxHash64 + LRU Eviction)
 * - Deduplicates identical blobs by 64-bit xxHash64 hex key (<root>/<xx>/<16hex>.blob)
 * - Atomic write protocol: write(.tmp) -> fsync() -> rename() (power-loss & panic safe)
 * - LRU quota enforcement: evicts oldest blobs when total cache exceeds max_bytes
 */
#define _POSIX_C_SOURCE 200809L
#include "pvfs_daemon.h"
#include "pvfs_hash.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static _Atomic uint32_t g_tmp_seq = 0U;

static int mkdir_p(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    return (mkdir(path, 0755) == 0 || errno == EEXIST) ? 0 : -errno;
}

int pvfs_cache_init(pvfs_cache_t *cache, const char *root_dir, uint64_t max_bytes) {
    if (!cache || !root_dir || root_dir[0] == '\0') return -EINVAL;
    memset(cache, 0, sizeof(*cache));
    snprintf(cache->root_dir, sizeof(cache->root_dir), "%s", root_dir);
    cache->max_bytes = (max_bytes == 0ULL) ? (8ULL * 1024ULL * 1024ULL * 1024ULL) : max_bytes;
    return mkdir_p(cache->root_dir);
}

static void format_blob_paths(
    const pvfs_cache_t *cache,
    uint64_t hash,
    char *shard_dir,
    size_t shard_cap,
    char *blob_path,
    size_t blob_cap
) {
    unsigned int shard = (unsigned int)((hash >> 56U) & 0xFFU);
    if (shard_dir && shard_cap > 0U) {
        snprintf(shard_dir, shard_cap, "%.900s/%02x", cache->root_dir, shard);
    }
    if (blob_path && blob_cap > 0U) {
        snprintf(blob_path, blob_cap, "%.900s/%02x/%016llx.blob",
                 cache->root_dir, shard, (unsigned long long)hash);
    }
}

bool pvfs_cache_has_blob(const pvfs_cache_t *cache, uint64_t hash, char *out_path, size_t out_cap) {
    if (!cache) return false;
    char path[PVFS_MAX_PATH];
    format_blob_paths(cache, hash, NULL, 0U, path, sizeof(path));
    struct stat st;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", path);
        }
        return true;
    }
    return false;
}

int pvfs_cache_put_atomic(
    pvfs_cache_t *cache,
    const void *data,
    size_t len,
    uint64_t *out_hash,
    char *out_path,
    size_t out_cap
) {
    if (!cache || (!data && len > 0U)) return -EINVAL;

    uint64_t h = pvfs_xxh64(data ? data : "", len, PVFS_HASH_SEED);
    if (out_hash) *out_hash = h;

    char shard_dir[PVFS_MAX_PATH];
    char final_path[PVFS_MAX_PATH];
    format_blob_paths(cache, h, shard_dir, sizeof(shard_dir), final_path, sizeof(final_path));

    /* Deduplication: if identical blob already exists on NVMe, touch mtime & skip write! */
    struct stat st;
    if (stat(final_path, &st) == 0 && S_ISREG(st.st_mode) && (size_t)st.st_size == len) {
        (void)utimensat(AT_FDCWD, final_path, NULL, 0);
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", final_path);
        }
        return 0;
    }

    int rc = mkdir_p(shard_dir);
    if (rc != 0) return rc;

    uint32_t seq = atomic_fetch_add_explicit(&g_tmp_seq, 1U, memory_order_relaxed);
    char tmp_path[PVFS_MAX_PATH];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%d_%u",
                      cache->root_dir, (int)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;

    const uint8_t *ptr = (const uint8_t *)data;
    size_t rem = len;
    while (rem > 0U) {
        ssize_t w = write(fd, ptr, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp_path);
            return -e;
        }
        ptr += (size_t)w;
        rem -= (size_t)w;
    }

    /* Atomic durability barrier before rename */
    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp_path);
        return -e;
    }
    close(fd);

    if (rename(tmp_path, final_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }

    if (out_path && out_cap > 0U) {
        snprintf(out_path, out_cap, "%s", final_path);
    }

    (void)pvfs_cache_enforce_lru(cache, h);
    return 0;
}

typedef struct {
    char     path[PVFS_MAX_PATH];
    uint64_t size;
    int64_t  mtime_ns;
} lru_entry_t;

static int cmp_lru_oldest(const void *a, const void *b) {
    const lru_entry_t *la = (const lru_entry_t *)a;
    const lru_entry_t *lb = (const lru_entry_t *)b;
    if (la->mtime_ns < lb->mtime_ns) return -1;
    if (la->mtime_ns > lb->mtime_ns) return 1;
    return strcmp(la->path, lb->path);
}

static void collect_blobs(const pvfs_cache_t *cache, lru_entry_t **out_list, uint32_t *out_count, uint64_t *out_total) {
    DIR *root = opendir(cache->root_dir);
    if (!root) return;

    uint32_t cap = 64U;
    uint32_t cnt = 0U;
    uint64_t total = 0ULL;
    lru_entry_t *list = (lru_entry_t *)calloc(cap, sizeof(*list));
    if (!list) {
        closedir(root);
        return;
    }

    struct dirent *de;
    while ((de = readdir(root)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char shard_path[PVFS_MAX_PATH];
        int sn = snprintf(shard_path, sizeof(shard_path), "%s/%s", cache->root_dir, de->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(shard_path)) continue;

        DIR *sd = opendir(shard_path);
        if (!sd) continue;

        struct dirent *fe;
        while ((fe = readdir(sd)) != NULL) {
            if (fe->d_name[0] == '.') continue;
            char fpath[PVFS_MAX_PATH];
            int fn = snprintf(fpath, sizeof(fpath), "%s/%s", shard_path, fe->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(fpath)) continue;

            struct stat st;
            if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode)) continue;

            if (cnt >= cap) {
                cap *= 2U;
                lru_entry_t *nl = (lru_entry_t *)realloc(list, (size_t)cap * sizeof(*nl));
                if (!nl) break;
                list = nl;
            }
            snprintf(list[cnt].path, sizeof(list[cnt].path), "%s", fpath);
            list[cnt].size = (uint64_t)st.st_size;
            list[cnt].mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
            total += list[cnt].size;
            cnt++;
        }
        closedir(sd);
    }
    closedir(root);

    *out_list = list;
    *out_count = cnt;
    *out_total = total;
}

uint64_t pvfs_cache_total_bytes(const pvfs_cache_t *cache) {
    if (!cache) return 0ULL;
    lru_entry_t *list = NULL;
    uint32_t cnt = 0U;
    uint64_t total = 0ULL;
    collect_blobs(cache, &list, &cnt, &total);
    free(list);
    return total;
}

int pvfs_cache_enforce_lru(pvfs_cache_t *cache, uint64_t pinned_hash) {
    if (!cache) return -EINVAL;
    lru_entry_t *list = NULL;
    uint32_t cnt = 0U;
    uint64_t total = 0ULL;
    collect_blobs(cache, &list, &cnt, &total);

    char pinned_path[PVFS_MAX_PATH] = {0};
    if (pinned_hash != 0ULL) {
        format_blob_paths(cache, pinned_hash, NULL, 0U, pinned_path, sizeof(pinned_path));
    }

    if (total > cache->max_bytes && cnt > 1U) {
        qsort(list, cnt, sizeof(lru_entry_t), cmp_lru_oldest);
        for (uint32_t i = 0; i < cnt && total > cache->max_bytes; ++i) {
            if (pinned_path[0] != '\0' && strcmp(list[i].path, pinned_path) == 0) {
                continue; /* never evict the blob that was just written */
            }
            if (unlink(list[i].path) == 0) {
                total = (total > list[i].size) ? (total - list[i].size) : 0ULL;
            }
        }
    }
    free(list);
    return 0;
}
