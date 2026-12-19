#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/*
 * PhantomVFS Stage 2: Sony sceKernel* LayeredFS + libSceApr Hooks
 * - Strictly preserves Sony error ABI (0x8002xxxx), never clobbers POSIX errno.
 * - PS4 Compat ABI (PVFS_ABI_PS4_COMPAT) writes exact 120B pvfs_stat_ps4_t (BUG-009).
 * - Lossless Sony 0x8002xxxx error preservation in sceKernelGetdents/Getdirentries (BUG-015).
 * - Full coverage: sceKernelOpen/Close/Lseek/Stat/Lstat/Fstat/Getdents/Getdirentries/LoadStartModule (BUG-016).
 * - Per-stream locking eliminates global fdtable_lock stalls (BUG-017).
 * - libSceApr Plan B path rewriting + bypass counter telemetry (BUG-039).
 */
#include "pvfs_hook.h"
#include "pvfs_path.h"
#include "pvfs_ps4_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static inline int errno_to_sce(int err) {
    return (int)(0x80020000U | ((uint32_t)err & 0xFFFFU));
}

static inline int sce_to_neg_errno(int sce_rc) {
    uint32_t u = (uint32_t)sce_rc;
    if ((u & 0xFFFF0000U) == 0x80020000U) {
        int e = (int)(u & 0xFFFFU);
        return (e > 0) ? -e : -EIO;
    }
    return -EIO;
}

static inline uint16_t clamp_ns(uint64_t dt) {
    return (dt > 65535ULL) ? 65535U : (uint16_t)dt;
}

static void fill_sce_stat_from_snap(void *sb, const pvfs_entry_snapshot_t *snap, pvfs_abi_t abi) {
    if (!sb || !snap) return;

    if (abi == PVFS_ABI_PS4_COMPAT) {
        /* Strictly 120-byte FreeBSD 11 freebsd11_stat (BUG-009: zero stack overflow!) */
        pvfs_stat_ps4_t *st4 = (pvfs_stat_ps4_t *)sb;
        memset(st4, 0, sizeof(*st4));
        st4->st_ino             = (uint32_t)(0x70000000U + snap->entry_id);
        st4->st_mode            = (uint16_t)snap->mode;
        st4->st_nlink           = (snap->type == PVFS_ENTRY_DIR) ? 2U : 1U;
        st4->st_size            = (int64_t)snap->file_size;
        st4->st_blksize         = 4096U;
        st4->st_blocks          = (int64_t)((snap->file_size + 511ULL) / 512ULL);
        st4->st_mtim.tv_sec     = (int64_t)snap->mtime_sec;
        st4->st_atim.tv_sec     = (int64_t)snap->mtime_sec;
        st4->st_ctim.tv_sec     = (int64_t)snap->mtime_sec;
        st4->st_birthtim.tv_sec = (int64_t)snap->mtime_sec;
        return;
    }

    struct stat *st = (struct stat *)sb;
    memset(st, 0, sizeof(*st));
    st->st_ino     = (ino_t)(0x70000000ULL + (uint64_t)snap->entry_id);
    st->st_mode    = (mode_t)snap->mode;
    st->st_nlink   = (snap->type == PVFS_ENTRY_DIR) ? 2 : 1;
    st->st_size    = (off_t)snap->file_size;
    st->st_blksize = 4096;
    st->st_blocks  = (blkcnt_t)((snap->file_size + 511ULL) / 512ULL);
    st->st_mtime   = (time_t)snap->mtime_sec;
    st->st_atime   = st->st_mtime;
    st->st_ctime   = st->st_mtime;
}

int pvfs_hook_sceKernelOpen(const char *path, int flags, uint16_t mode) {
    if (!g_pvfs.orig.real_sceKernelOpen) {
        return errno_to_sce(ENOSYS);
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
    }

    uint64_t t0 = pvfs_now_ns();

    char cwd_copy[PVFS_MAX_PATH];
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    memcpy(cwd_copy, g_pvfs.fdtable.cwd, sizeof(cwd_copy));
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = (pvfs_path_normalize(cwd_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    if (managed && arena) {
        pvfs_entry_snapshot_t snap;
        if (pvfs_manifest_lookup(arena, norm, &snap) == PVFS_OK) {
            if (snap.type == PVFS_ENTRY_WHITEOUT) {
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
                pvfs_hook_leave();
                return errno_to_sce(ENOENT);
            }
            if (snap.type == PVFS_ENTRY_FILE) {
                int ipc_err = 0;
                int fd = pvfs_ipc_open_entry(snap.entry_id, flags, snap.staging_path, &ipc_err);
                if (fd < 0) {
                    pvfs_hook_leave();
                    return errno_to_sce((ipc_err != 0) ? ipc_err : EIO);
                }
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
                pvfs_hook_leave();
                return fd;
            }
            if (snap.type == PVFS_ENTRY_DIR) {
                int fd = g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
                if (fd >= 0) {
                    pthread_mutex_lock(&g_pvfs.fdtable_lock);
                    (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
                    pthread_mutex_unlock(&g_pvfs.fdtable_lock);
                    pvfs_hook_leave();
                    return fd;
                }
                if (fd == errno_to_sce(ENOENT)) {
                    int v_err = 0;
                    int vfd = pvfs_ipc_open_vdir(&v_err);
                    if (vfd >= 0) {
                        pthread_mutex_lock(&g_pvfs.fdtable_lock);
                        (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, vfd, norm, true);
                        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
                        pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_INJECTED, norm, clamp_ns(pvfs_now_ns() - t0));
                        pvfs_hook_leave();
                        return vfd;
                    }
                    pvfs_hook_leave();
                    return errno_to_sce((v_err != 0) ? v_err : ENOENT);
                }
                pvfs_hook_leave();
                return fd;
            }
        }
    }

    int fd = g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
    if (managed) {
        if (fd >= 0 && ((flags & O_DIRECTORY) != 0 ||
                        strcmp(norm, "/app0") == 0 || strcmp(norm, "/patch0") == 0)) {
            pthread_mutex_lock(&g_pvfs.fdtable_lock);
            (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
            pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        }
        pvfs_event_result_t res = (fd >= 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_OPEN, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }

    pvfs_hook_leave();
    return fd;
}

int pvfs_hook_sceKernelClose(int fd) {
    if (!g_pvfs.orig.real_sceKernelClose) {
        return errno_to_sce(ENOSYS);
    }
    if (pvfs_hook_enter()) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        pvfs_fdtable_close(&g_pvfs.fdtable, fd);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        pvfs_hook_leave();
    }
    return g_pvfs.orig.real_sceKernelClose(fd);
}

int64_t pvfs_hook_sceKernelLseek(int fd, int64_t offset, int whence) {
    if (!g_pvfs.orig.real_sceKernelLseek) {
        return (int64_t)errno_to_sce(ENOSYS);
    }
    int64_t rc = g_pvfs.orig.real_sceKernelLseek(fd, offset, whence);
    if (rc >= 0 && pvfs_hook_enter()) {
        pvfs_dir_stream_t *st = NULL;
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        int slot = pvfs_fdtable_pin_stream(&g_pvfs.fdtable, fd, &st);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);

        if (slot >= 0 && st) {
            pthread_mutex_lock(&g_pvfs.stream_locks[slot]);
            pvfs_fdtable_lseek_stream(st, offset, whence);
            pthread_mutex_unlock(&g_pvfs.stream_locks[slot]);

            pthread_mutex_lock(&g_pvfs.fdtable_lock);
            pvfs_fdtable_unpin_stream(&g_pvfs.fdtable, slot);
            pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        }
        pvfs_hook_leave();
    }
    return rc;
}

static int handle_sce_stat_common(const char *path, void *sb, int (*real_fn)(const char *, void *)) {
    if (!real_fn) {
        return errno_to_sce(ENOSYS);
    }
    if (!path || !pvfs_hook_enter()) {
        return real_fn(path, sb);
    }

    uint64_t t0 = pvfs_now_ns();

    char cwd_copy[PVFS_MAX_PATH];
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    memcpy(cwd_copy, g_pvfs.fdtable.cwd, sizeof(cwd_copy));
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = (pvfs_path_normalize(cwd_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    if (managed && arena) {
        pvfs_entry_snapshot_t snap;
        if (pvfs_manifest_lookup(arena, norm, &snap) == PVFS_OK) {
            if (snap.type == PVFS_ENTRY_WHITEOUT) {
                pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
                pvfs_hook_leave();
                return errno_to_sce(ENOENT);
            }
            fill_sce_stat_from_snap(sb, &snap, g_pvfs.abi);
            pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
            pvfs_hook_leave();
            return 0;
        }
    }

    int rc = real_fn(path, sb);
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }

    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_sceKernelStat(const char *path, void *sb) {
    return handle_sce_stat_common(path, sb, g_pvfs.orig.real_sceKernelStat);
}

int pvfs_hook_sceKernelLstat(const char *path, void *sb) {
    return handle_sce_stat_common(path, sb, g_pvfs.orig.real_sceKernelLstat);
}

int pvfs_hook_sceKernelFstat(int fd, void *sb) {
    if (!g_pvfs.orig.real_sceKernelFstat) {
        return errno_to_sce(ENOSYS);
    }
    if (!pvfs_hook_enter()) {
        return g_pvfs.orig.real_sceKernelFstat(fd, sb);
    }

    uint64_t t0 = pvfs_now_ns();

    char tracked_path[PVFS_MAX_PATH];
    bool is_virtual_only = false;
    bool has_tracked = false;

    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(&g_pvfs.fdtable, fd);
    if (st) {
        memcpy(tracked_path, st->norm_path, sizeof(tracked_path));
        is_virtual_only = (st->state == PVFS_DIR_STATE_VIRTUAL_ONLY);
        has_tracked = true;
    }
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    if (has_tracked && is_virtual_only && arena) {
        pvfs_entry_snapshot_t snap;
        if (pvfs_manifest_lookup(arena, tracked_path, &snap) == PVFS_OK) {
            fill_sce_stat_from_snap(sb, &snap, g_pvfs.abi);
            pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_REDIRECTED, tracked_path, clamp_ns(pvfs_now_ns() - t0));
            pvfs_hook_leave();
            return 0;
        }
    }

    int rc = g_pvfs.orig.real_sceKernelFstat(fd, sb);
    pvfs_hook_leave();
    return rc;
}

typedef struct {
    int   raw_sce_err;
    long *basep;
    bool  use_getdirentries;
} sce_getdents_bridge_ctx_t;

static int64_t real_sce_getdents_bridge(int dirfd, void *buf, size_t nbytes, void *user_ctx) {
    sce_getdents_bridge_ctx_t *ctx = (sce_getdents_bridge_ctx_t *)user_ctx;
    int r = 0;
    if (ctx && ctx->use_getdirentries) {
        if (!g_pvfs.orig.real_sceKernelGetdirentries) return 0;
        r = g_pvfs.orig.real_sceKernelGetdirentries(dirfd, (char *)buf, (int)nbytes, ctx->basep);
    } else {
        if (!g_pvfs.orig.real_sceKernelGetdents) return 0;
        r = g_pvfs.orig.real_sceKernelGetdents(dirfd, (char *)buf, (int)nbytes);
    }
    if (r < 0) {
        /* Preserve exact Sony 0x8002xxxx error code losslessly (BUG-015) */
        if (ctx) ctx->raw_sce_err = r;
        return (int64_t)sce_to_neg_errno(r);
    }
    return (int64_t)r;
}

static int handle_sce_getdents_common(int fd, char *buf, int nbytes, long *basep, bool use_getdirentries) {
    if (use_getdirentries) {
        if (!g_pvfs.orig.real_sceKernelGetdirentries) return errno_to_sce(ENOSYS);
    } else {
        if (!g_pvfs.orig.real_sceKernelGetdents) return errno_to_sce(ENOSYS);
    }

    if (nbytes <= 0 || !pvfs_hook_enter()) {
        return use_getdirentries
                   ? g_pvfs.orig.real_sceKernelGetdirentries(fd, buf, nbytes, basep)
                   : g_pvfs.orig.real_sceKernelGetdents(fd, buf, nbytes);
    }

    uint64_t t0 = pvfs_now_ns();

    /* Per-stream locking (BUG-017): pin under fdtable_lock, release immediately! */
    pvfs_dir_stream_t *st = NULL;
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    int slot = pvfs_fdtable_pin_stream(&g_pvfs.fdtable, fd, &st);
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    int rc;

    if (slot >= 0 && st && arena) {
        char path_copy[PVFS_MAX_PATH];
        sce_getdents_bridge_ctx_t bctx = {
            .raw_sce_err = 0,
            .basep = basep,
            .use_getdirentries = use_getdirentries
        };

        pthread_mutex_lock(&g_pvfs.stream_locks[slot]);
        bool was_virt = (st->state == PVFS_DIR_STATE_READING_VIRT ||
                         st->state == PVFS_DIR_STATE_VIRTUAL_ONLY);
        int64_t r = pvfs_dirmerge_read(arena, st, fd, buf, (size_t)nbytes,
                                       g_pvfs.abi, real_sce_getdents_bridge, &bctx);
        if (r < 0) {
            if (bctx.raw_sce_err != 0) {
                rc = bctx.raw_sce_err; /* Exact Sony 0x8002xxxx preserved! */
            } else {
                rc = errno_to_sce((int)(-r));
            }
        } else {
            rc = (int)r;
            if (use_getdirentries && was_virt && basep && rc > 0) {
                *basep += (long)rc;
            }
        }
        memcpy(path_copy, st->norm_path, sizeof(path_copy));
        pthread_mutex_unlock(&g_pvfs.stream_locks[slot]);

        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        pvfs_fdtable_unpin_stream(&g_pvfs.fdtable, slot);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);

        if (rc > 0) {
            pvfs_hook_emit_event(PVFS_EV_GETDENTS, PVFS_RES_INJECTED,
                                 path_copy, clamp_ns(pvfs_now_ns() - t0));
        }
    } else {
        if (slot >= 0) {
            pthread_mutex_lock(&g_pvfs.fdtable_lock);
            pvfs_fdtable_unpin_stream(&g_pvfs.fdtable, slot);
            pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        }
        rc = use_getdirentries
                 ? g_pvfs.orig.real_sceKernelGetdirentries(fd, buf, nbytes, basep)
                 : g_pvfs.orig.real_sceKernelGetdents(fd, buf, nbytes);
    }

    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_sceKernelGetdents(int fd, char *buf, int nbytes) {
    return handle_sce_getdents_common(fd, buf, nbytes, NULL, false);
}

int pvfs_hook_sceKernelGetdirentries(int fd, char *buf, int nbytes, long *basep) {
    return handle_sce_getdents_common(fd, buf, nbytes, basep, true);
}

int pvfs_hook_sceKernelLoadStartModule(
    const char *path, size_t args, const void *argp,
    uint32_t flags, void *opt, int *res
) {
    if (!g_pvfs.orig.real_sceKernelLoadStartModule) {
        return errno_to_sce(ENOSYS);
    }
    int mod_id = g_pvfs.orig.real_sceKernelLoadStartModule(path, args, argp, flags, opt, res);
    if (mod_id >= 0 && pvfs_hook_enter()) {
        (void)pvfs_got_repatch_new_modules();
        pvfs_hook_leave();
    }
    return mod_id;
}

int pvfs_hook_sceAprResolveFilepathsToIds(
    const char *const *paths, uint32_t count, uint32_t *out_ids, uint32_t *out_err_idx
) {
    if (!g_pvfs.orig.real_sceAprResolveFilepathsToIds) {
        return errno_to_sce(ENOSYS);
    }
    if (!paths || count == 0U || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_sceAprResolveFilepathsToIds(paths, count, out_ids, out_err_idx);
    }

    uint64_t t0 = pvfs_now_ns();
    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    bool plan_b = ((g_pvfs.mode_flags & PVFS_MODE_PLAN_B_DATA) != 0U);

    /*
     * BUG-039: When Plan B staging is active, rewrite modded APR paths to their
     * staging_path so libSceApr loads the modded file. Under Plan A, emit
     * PVFS_RES_APR_BYPASS telemetry and increment apr_bypass_count for diagnostics.
     */
    const char **rewritten = NULL;
    char (*staging_bufs)[PVFS_MAX_PATH] = NULL;
    uint32_t redirected_count = 0U;

    if (arena && plan_b && count <= 1024U) {
        rewritten = (const char **)calloc(count, sizeof(const char *));
        staging_bufs = (char (*)[PVFS_MAX_PATH])calloc(count, PVFS_MAX_PATH);
        if (rewritten && staging_bufs) {
            for (uint32_t i = 0; i < count; ++i) {
                rewritten[i] = paths[i];
                if (!paths[i]) continue;
                char norm[PVFS_MAX_PATH];
                size_t nlen = 0U;
                pvfs_entry_snapshot_t snap;
                if (pvfs_path_normalize("/", paths[i], norm, sizeof(norm), &nlen, false) == PVFS_OK &&
                    pvfs_path_is_managed(norm) &&
                    pvfs_manifest_lookup(arena, norm, &snap) == PVFS_OK &&
                    snap.type == PVFS_ENTRY_FILE &&
                    snap.staging_path[0] != '\0') {
                    memcpy(staging_bufs[i], snap.staging_path, PVFS_MAX_PATH);
                    rewritten[i] = staging_bufs[i];
                    redirected_count++;
                }
            }
        }
    }

    const char *const *call_paths = (rewritten && redirected_count > 0U)
                                        ? (const char *const *)rewritten
                                        : paths;
    int rc = g_pvfs.orig.real_sceAprResolveFilepathsToIds(call_paths, count, out_ids, out_err_idx);
    uint16_t dt = clamp_ns(pvfs_now_ns() - t0);

    for (uint32_t i = 0; i < count; ++i) {
        if (!paths[i]) continue;
        if (rewritten && rewritten[i] != paths[i]) {
            pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_REDIRECTED, paths[i], dt);
        } else {
            atomic_fetch_add_explicit(&g_pvfs.apr_bypass_count, 1U, memory_order_relaxed);
            pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, paths[i], dt);
        }
    }

    free(staging_bufs);
    free(rewritten);
    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_sceAprResolveFilepathsWithPrefixToIds(
    const char *prefix, const char *const *paths, uint32_t count,
    uint32_t *out_ids, uint32_t *out_err_idx
) {
    if (!g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds) {
        return errno_to_sce(ENOSYS);
    }
    if (!paths || count == 0U || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds(
            prefix, paths, count, out_ids, out_err_idx);
    }

    uint64_t t0 = pvfs_now_ns();
    int rc = g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds(
        prefix, paths, count, out_ids, out_err_idx);
    uint16_t dt = clamp_ns(pvfs_now_ns() - t0);

    char full[PVFS_MAX_PATH];
    size_t flen = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (!paths[i]) continue;
        atomic_fetch_add_explicit(&g_pvfs.apr_bypass_count, 1U, memory_order_relaxed);
        if (prefix && pvfs_path_normalize(prefix, paths[i], full, sizeof(full), &flen, false) == PVFS_OK) {
            pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, full, dt);
        } else {
            pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, paths[i], dt);
        }
    }

    pvfs_hook_leave();
    return rc;
}
