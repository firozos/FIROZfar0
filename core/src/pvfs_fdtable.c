#include "pvfs_fdtable.h"
#include "pvfs_hash.h"
#include <string.h>

void pvfs_fdtable_init(pvfs_fdtable_t *tbl) {
    if (!tbl) return;
    for (uint32_t i = 0; i < PVFS_MAX_FD_MAP; ++i) {
        tbl->fd_to_slot[i] = -1;
    }
    memset(tbl->pool, 0, sizeof(tbl->pool));
    tbl->cwd[0] = '/';
    tbl->cwd[1] = '\0';
}

static int find_free_slot(const pvfs_fdtable_t *tbl) {
    for (int i = 0; i < (int)PVFS_DIR_POOL_SIZE; ++i) {
        if (tbl->pool[i].refcount == 0U) {
            return i;
        }
    }
    return -1;
}

pvfs_status_t pvfs_fdtable_open_dir(
    pvfs_fdtable_t *tbl,
    int dirfd,
    const char *norm_path,
    bool virtual_only
) {
    if (!tbl || !norm_path || pvfs_is_fdcwd(dirfd) || dirfd >= (int)PVFS_MAX_FD_MAP) {
        return PVFS_ERR_INVAL;
    }

    /* Close any stale mapping on the same fd */
    if (tbl->fd_to_slot[dirfd] >= 0) {
        pvfs_fdtable_close(tbl, dirfd);
    }

    int slot = find_free_slot(tbl);
    if (slot < 0) {
        return PVFS_ERR_NOMEM;
    }

    size_t len = strlen(norm_path);
    if (len >= sizeof(tbl->pool[slot].norm_path)) {
        return PVFS_ERR_NAMETOOLONG;
    }

    pvfs_dir_stream_t *st = &tbl->pool[slot];
    memset(st, 0, sizeof(*st));
    st->refcount = 1U;
    st->state = virtual_only ? PVFS_DIR_STATE_VIRTUAL_ONLY : PVFS_DIR_STATE_READING_REAL;
    st->virt_cursor = 0U;
    memcpy(st->norm_path, norm_path, len + 1U);

    tbl->fd_to_slot[dirfd] = (int16_t)slot;
    return PVFS_OK;
}

pvfs_status_t pvfs_fdtable_dup(pvfs_fdtable_t *tbl, int oldfd, int newfd) {
    if (!tbl || pvfs_is_fdcwd(oldfd) || pvfs_is_fdcwd(newfd)) {
        return PVFS_ERR_INVAL;
    }
    if (oldfd >= (int)PVFS_MAX_FD_MAP || newfd >= (int)PVFS_MAX_FD_MAP) {
        return PVFS_ERR_INVAL;
    }
    if (oldfd == newfd) {
        return PVFS_OK;
    }

    int16_t old_slot = tbl->fd_to_slot[oldfd];
    if (tbl->fd_to_slot[newfd] >= 0) {
        pvfs_fdtable_close(tbl, newfd);
    }
    if (old_slot < 0) {
        return PVFS_OK; /* oldfd wasn't a tracked directory */
    }

    tbl->fd_to_slot[newfd] = old_slot;
    tbl->pool[old_slot].refcount++;
    return PVFS_OK;
}

void pvfs_fdtable_close(pvfs_fdtable_t *tbl, int fd) {
    if (!tbl || pvfs_is_fdcwd(fd) || fd >= (int)PVFS_MAX_FD_MAP) {
        return;
    }
    int16_t slot = tbl->fd_to_slot[fd];
    if (slot < 0) return;

    tbl->fd_to_slot[fd] = -1;
    if (tbl->pool[slot].refcount > 0U) {
        tbl->pool[slot].refcount--;
        if (tbl->pool[slot].refcount == 0U) {
            tbl->pool[slot].state = PVFS_DIR_STATE_UNUSED;
        }
    }
}

void pvfs_fdtable_lseek(pvfs_fdtable_t *tbl, int dirfd, int64_t offset, int whence) {
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(tbl, dirfd);
    if (!st) return;

    /* SEEK_SET == 0 on both Linux and FreeBSD/PS5 */
    if (whence == 0 && offset == 0) {
        st->virt_cursor = 0U;
        memset(st->seen_bits, 0, sizeof(st->seen_bits));
        if (st->state != PVFS_DIR_STATE_VIRTUAL_ONLY) {
            st->state = PVFS_DIR_STATE_READING_REAL;
        }
    } else if (st->state != PVFS_DIR_STATE_VIRTUAL_ONLY) {
        /* Arbitrary opaque seekdir cookie -> safe passthrough */
        st->state = PVFS_DIR_STATE_PASSTHROUGH;
    }
}

const char *pvfs_fdtable_resolve_base(const pvfs_fdtable_t *tbl, int dirfd) {
    if (!tbl) return NULL;
    /* Crucial FreeBSD/PS5 guard: AT_FDCWD (-100) resolves to tracked cwd */
    if (dirfd == PVFS_AT_FDCWD) {
        return tbl->cwd;
    }
    /* Other negative or out-of-range/untracked dirfds are unmanaged -> return NULL (passthrough) */
    if (dirfd < 0 || dirfd >= (int)PVFS_MAX_FD_MAP) {
        return NULL;
    }
    int16_t slot = tbl->fd_to_slot[dirfd];
    if (slot < 0) {
        return NULL;
    }
    return tbl->pool[slot].norm_path;
}

pvfs_status_t pvfs_fdtable_set_cwd(pvfs_fdtable_t *tbl, const char *norm_cwd) {
    if (!tbl || !norm_cwd) return PVFS_ERR_INVAL;
    size_t len = strlen(norm_cwd);
    if (len >= sizeof(tbl->cwd)) return PVFS_ERR_NAMETOOLONG;
    memcpy(tbl->cwd, norm_cwd, len + 1U);
    return PVFS_OK;
}

pvfs_dir_stream_t *pvfs_fdtable_get_stream(pvfs_fdtable_t *tbl, int dirfd) {
    if (!tbl || pvfs_is_fdcwd(dirfd) || dirfd >= (int)PVFS_MAX_FD_MAP) {
        return NULL;
    }
    int16_t slot = tbl->fd_to_slot[dirfd];
    if (slot < 0) return NULL;
    return &tbl->pool[slot];
}

void pvfs_dir_mark_seen(pvfs_dir_stream_t *st, const char *name, size_t len, bool ci) {
    if (!st || !name) return;
    uint64_t h1 = ci ? pvfs_xxh64_ci(name, len, 0x123456789ABCDEF0ULL)
                     : pvfs_xxh64(name, len, 0x123456789ABCDEF0ULL);
    uint64_t h2 = ci ? pvfs_xxh64_ci(name, len, 0xFEDCBA9876543210ULL)
                     : pvfs_xxh64(name, len, 0xFEDCBA9876543210ULL);
    uint32_t b1 = (uint32_t)(h1 & (PVFS_SEEN_HASH_BITS - 1U));
    uint32_t b2 = (uint32_t)(h2 & (PVFS_SEEN_HASH_BITS - 1U));
    st->seen_bits[b1 >> 6U] |= (1ULL << (b1 & 63U));
    st->seen_bits[b2 >> 6U] |= (1ULL << (b2 & 63U));
}

bool pvfs_dir_is_seen(const pvfs_dir_stream_t *st, const char *name, size_t len, bool ci) {
    if (!st || !name) return false;
    uint64_t h1 = ci ? pvfs_xxh64_ci(name, len, 0x123456789ABCDEF0ULL)
                     : pvfs_xxh64(name, len, 0x123456789ABCDEF0ULL);
    uint64_t h2 = ci ? pvfs_xxh64_ci(name, len, 0xFEDCBA9876543210ULL)
                     : pvfs_xxh64(name, len, 0xFEDCBA9876543210ULL);
    uint32_t b1 = (uint32_t)(h1 & (PVFS_SEEN_HASH_BITS - 1U));
    uint32_t b2 = (uint32_t)(h2 & (PVFS_SEEN_HASH_BITS - 1U));
    bool m1 = (st->seen_bits[b1 >> 6U] & (1ULL << (b1 & 63U))) != 0ULL;
    bool m2 = (st->seen_bits[b2 >> 6U] & (1ULL << (b2 & 63U))) != 0ULL;
    return m1 && m2;
}
