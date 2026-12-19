/*
 * PhantomVFS Phase 3: Atomic Content-Addressable NVMe Cache (xxHash64 + LRU Eviction)
 * - Deduplicates identical blobs by 64-bit xxHash64 hex key (<root>/<xx>/<16hex>.blob)
 * - Atomic write protocol: write(.tmp) -> fsync() -> rename() (power-loss & panic safe)
 * - Thread-safe mutex + maintained cached_total_bytes (O(1) status queries, BUG-013)
 * - Safe realloc() handling without OOB writes on OOM (BUG-013)
 * - Portable mtime nanosecond extraction (BUG-036)
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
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

static int64_t stat_mtime_ns(const struct stat *st) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__PROSPERO__) || defined(__PS5__)
    return (int64_t)st->st_mtimespec.tv_sec * 1000000000LL + (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_sec * 1000000000LL + (int64_t)st->st_mtim.tv_nsec;
#endif
}

static int mkdir_p(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    return (mkdir(path, 0755) == 0 || errno == EEXIST) ? 0 : -errno;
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
    *out_list = NULL;
    *out_count = 0U;
    *out_total = 0ULL;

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

    bool oom = false;
    struct dirent *de;
    while (!oom && (de = readdir(root)) != NULL) {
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
                if (cap > (UINT32_MAX / 2U)) {
                    oom = true;
                    break;
                }
                uint32_t new_cap = cap * 2U;
                lru_entry_t *nl = (lru_entry_t *)realloc(list, (size_t)new_cap * sizeof(*nl));
                if (!nl) {
                    oom = true;
                    break; /* BUG-013: never mutate cap before realloc succeeds, break BOTH loops */
                }
                list = nl;
                cap = new_cap;
            }
            snprintf(list[cnt].path, sizeof(list[cnt].path), "%s", fpath);
            list[cnt].size = (uint64_t)st.st_size;
            list[cnt].mtime_ns = stat_mtime_ns(&st);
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

int pvfs_cache_init(pvfs_cache_t *cache, const char *root_dir, uint64_t max_bytes) {
    if (!cache || !root_dir || root_dir[0] == '\0') return -EINVAL;
    memset(cache, 0, sizeof(*cache));
    snprintf(cache->root_dir, sizeof(cache->root_dir), "%s", root_dir);
    cache->max_bytes = (max_bytes == 0ULL) ? (8ULL * 1024ULL * 1024ULL * 1024ULL) : max_bytes;
    pthread_mutex_init(&cache->lock, NULL);
    cache->lock_init = true;

    int rc = mkdir_p(cache->root_dir);
    if (rc == 0) {
        lru_entry_t *list = NULL;
        uint32_t cnt = 0U;
        uint64_t total = 0ULL;
        collect_blobs(cache, &list, &cnt, &total);
        free(list);
        cache->cached_total_bytes = total;
        cache->total_valid = true;
    }
    return rc;
}

void pvfs_cache_destroy(pvfs_cache_t *cache) {
    if (!cache) return;
    if (cache->lock_init) {
        pthread_mutex_destroy(&cache->lock);
        cache->lock_init = false;
    }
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

static int enforce_lru_locked(pvfs_cache_t *cache, uint64_t pinned_hash) {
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
    cache->cached_total_bytes = total;
    cache->total_valid = true;
    return 0;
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

    if (cache->lock_init) pthread_mutex_lock(&cache->lock);

    /* Deduplication: if identical blob already exists on NVMe, touch mtime & skip write! */
    struct stat st;
    if (stat(final_path, &st) == 0 && S_ISREG(st.st_mode) && (size_t)st.st_size == len) {
        (void)utimensat(AT_FDCWD, final_path, NULL, 0);
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", final_path);
        }
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return 0;
    }

    int rc = mkdir_p(shard_dir);
    if (rc != 0) {
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return rc;
    }

    uint32_t seq = atomic_fetch_add_explicit(&g_tmp_seq, 1U, memory_order_relaxed);
    char tmp_path[PVFS_MAX_PATH];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%d_%u",
                      cache->root_dir, (int)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return -ENAMETOOLONG;
    }

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        int e = errno;
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return -e;
    }

    const uint8_t *ptr = (const uint8_t *)data;
    size_t rem = len;
    while (rem > 0U) {
        ssize_t w = write(fd, ptr, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp_path);
            if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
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
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return -e;
    }
    close(fd);

    if (rename(tmp_path, final_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
        return -e;
    }

    if (cache->total_valid) {
        cache->cached_total_bytes += (uint64_t)len;
    }

    if (out_path && out_cap > 0U) {
        snprintf(out_path, out_cap, "%s", final_path);
    }

    if (!cache->total_valid || cache->cached_total_bytes > cache->max_bytes) {
        (void)enforce_lru_locked(cache, h);
    }

    if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
    return 0;
}

uint64_t pvfs_cache_total_bytes(pvfs_cache_t *cache) {
    if (!cache) return 0ULL;
    if (cache->lock_init) pthread_mutex_lock(&cache->lock);
    if (!cache->total_valid) {
        lru_entry_t *list = NULL;
        uint32_t cnt = 0U;
        uint64_t total = 0ULL;
        collect_blobs(cache, &list, &cnt, &total);
        free(list);
        cache->cached_total_bytes = total;
        cache->total_valid = true;
    }
    uint64_t out = cache->cached_total_bytes;
    if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
    return out;
}

int pvfs_cache_enforce_lru(pvfs_cache_t *cache, uint64_t pinned_hash) {
    if (!cache) return -EINVAL;
    if (cache->lock_init) pthread_mutex_lock(&cache->lock);
    int rc = enforce_lru_locked(cache, pinned_hash);
    if (cache->lock_init) pthread_mutex_unlock(&cache->lock);
    return rc;
}
