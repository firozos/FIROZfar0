#define _POSIX_C_SOURCE 200809L
/*
 * PhantomVFS Phase 2: Sony sceKernel* LayeredFS + libSceApr Telemetry Hooks
 * - Strictly preserves Sony error ABI: returns (int)(0x80020000U | (uint32_t)err),
 *   never clobbers POSIX errno.
 */
#include "pvfs_hook.h"
#include "pvfs_path.h"
#include <fcntl.h>
#include <errno.h>
#include <string.h>

static inline int errno_to_sce(int err) {
    return (int)(0x80020000U | ((uint32_t)err & 0xFFFFU));
}

static inline uint16_t clamp_ns(uint64_t dt) {
    return (dt > 65535ULL) ? 65535U : (uint16_t)dt;
}

static bool is_hook_ready(void) {
    return atomic_load_explicit(&g_pvfs.active, memory_order_acquire) != 0U &&
           g_pvfs_tls_in_hook == 0U;
}

int pvfs_hook_sceKernelOpen(const char *path, int flags, uint16_t mode) {
    if (!g_pvfs.orig.real_sceKernelOpen) {
        return errno_to_sce(ENOSYS);
    }
    if (!is_hook_ready() || !path) {
        return g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
    }

    g_pvfs_tls_in_hook++;
    uint64_t t0 = pvfs_now_ns();

    char cwd_copy[PVFS_MAX_PATH];
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    memcpy(cwd_copy, g_pvfs.fdtable.cwd, sizeof(cwd_copy));
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = (pvfs_path_normalize(cwd_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    if (managed && g_pvfs.arena) {
        pvfs_entry_snapshot_t snap;
        if (pvfs_manifest_lookup(g_pvfs.arena, norm, &snap) == PVFS_OK) {
            if (snap.type == PVFS_ENTRY_WHITEOUT) {
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
                g_pvfs_tls_in_hook--;
                return errno_to_sce(ENOENT);
            }
            if (snap.type == PVFS_ENTRY_FILE) {
                int ipc_err = 0;
                int fd = pvfs_ipc_open_entry(snap.entry_id, flags, snap.staging_path, &ipc_err);
                if (fd < 0) {
                    g_pvfs_tls_in_hook--;
                    return errno_to_sce((ipc_err != 0) ? ipc_err : EIO);
                }
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
                g_pvfs_tls_in_hook--;
                return fd;
            }
            if (snap.type == PVFS_ENTRY_DIR) {
                int fd = g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
                if (fd >= 0) {
                    pthread_mutex_lock(&g_pvfs.fdtable_lock);
                    (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
                    pthread_mutex_unlock(&g_pvfs.fdtable_lock);
                    g_pvfs_tls_in_hook--;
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
                        g_pvfs_tls_in_hook--;
                        return vfd;
                    }
                    g_pvfs_tls_in_hook--;
                    return errno_to_sce((v_err != 0) ? v_err : ENOENT);
                }
                g_pvfs_tls_in_hook--;
                return fd;
            }
        }
    }

    int fd = g_pvfs.orig.real_sceKernelOpen(path, flags, mode);
    if (managed) {
        if (fd >= 0 && (flags & O_DIRECTORY) != 0) {
            pthread_mutex_lock(&g_pvfs.fdtable_lock);
            (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
            pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        }
        pvfs_event_result_t res = (fd >= 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_OPEN, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }

    g_pvfs_tls_in_hook--;
    return fd;
}

int pvfs_hook_sceKernelStat(const char *path, void *sb) {
    if (!g_pvfs.orig.real_sceKernelStat) {
        return errno_to_sce(ENOSYS);
    }
    if (!is_hook_ready() || !path) {
        return g_pvfs.orig.real_sceKernelStat(path, sb);
    }

    g_pvfs_tls_in_hook++;
    uint64_t t0 = pvfs_now_ns();

    char cwd_copy[PVFS_MAX_PATH];
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    memcpy(cwd_copy, g_pvfs.fdtable.cwd, sizeof(cwd_copy));
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = (pvfs_path_normalize(cwd_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    if (managed && g_pvfs.arena) {
        pvfs_entry_snapshot_t snap;
        if (pvfs_manifest_lookup(g_pvfs.arena, norm, &snap) == PVFS_OK) {
            if (snap.type == PVFS_ENTRY_WHITEOUT) {
                pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
                g_pvfs_tls_in_hook--;
                return errno_to_sce(ENOENT);
            }
            if (sb) {
                struct stat *st = (struct stat *)sb;
                memset(st, 0, sizeof(*st));
                st->st_ino   = (ino_t)(0x70000000ULL + (uint64_t)snap.entry_id);
                st->st_mode  = (mode_t)snap.mode;
                st->st_nlink = (snap.type == PVFS_ENTRY_DIR) ? 2 : 1;
                st->st_size  = (off_t)snap.file_size;
                st->st_mtime = (time_t)snap.mtime_sec;
            }
            pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
            g_pvfs_tls_in_hook--;
            return 0;
        }
    }

    int rc = g_pvfs.orig.real_sceKernelStat(path, sb);
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }

    g_pvfs_tls_in_hook--;
    return rc;
}

static int64_t real_sce_getdents_bridge(int dirfd, void *buf, size_t nbytes, void *user_ctx) {
    (void)user_ctx;
    if (!g_pvfs.orig.real_sceKernelGetdents) return 0;
    return (int64_t)g_pvfs.orig.real_sceKernelGetdents(dirfd, (char *)buf, (int)nbytes);
}

int pvfs_hook_sceKernelGetdents(int fd, char *buf, int nbytes) {
    if (!g_pvfs.orig.real_sceKernelGetdents) {
        return errno_to_sce(ENOSYS);
    }
    if (!is_hook_ready() || nbytes <= 0) {
        return g_pvfs.orig.real_sceKernelGetdents(fd, buf, nbytes);
    }

    g_pvfs_tls_in_hook++;
    uint64_t t0 = pvfs_now_ns();

    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    pvfs_dir_stream_t *st = pvfs_fdtable_get_stream(&g_pvfs.fdtable, fd);
    int rc;
    if (st && g_pvfs.arena) {
        int64_t r = pvfs_dirmerge_read(g_pvfs.arena, st, fd, buf, (size_t)nbytes,
                                       g_pvfs.abi, real_sce_getdents_bridge, NULL);
        rc = (r < 0) ? errno_to_sce((int)(-r)) : (int)r;
        if (rc > 0) {
            pvfs_hook_emit_event(PVFS_EV_GETDENTS, PVFS_RES_INJECTED,
                                 st->norm_path, clamp_ns(pvfs_now_ns() - t0));
        }
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
    } else {
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        rc = g_pvfs.orig.real_sceKernelGetdents(fd, buf, nbytes);
    }

    g_pvfs_tls_in_hook--;
    return rc;
}

int pvfs_hook_sceAprResolveFilepathsToIds(
    const char *const *paths, uint32_t count, uint32_t *out_ids, uint32_t *out_err_idx
) {
    if (!g_pvfs.orig.real_sceAprResolveFilepathsToIds) {
        return errno_to_sce(ENOSYS);
    }
    if (is_hook_ready() && paths && count > 0U) {
        g_pvfs_tls_in_hook++;
        uint64_t t0 = pvfs_now_ns();
        int rc = g_pvfs.orig.real_sceAprResolveFilepathsToIds(paths, count, out_ids, out_err_idx);
        uint16_t dt = clamp_ns(pvfs_now_ns() - t0);
        for (uint32_t i = 0; i < count; ++i) {
            if (paths[i]) {
                pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, paths[i], dt);
            }
        }
        g_pvfs_tls_in_hook--;
        return rc;
    }
    return g_pvfs.orig.real_sceAprResolveFilepathsToIds(paths, count, out_ids, out_err_idx);
}

int pvfs_hook_sceAprResolveFilepathsWithPrefixToIds(
    const char *prefix, const char *const *paths, uint32_t count,
    uint32_t *out_ids, uint32_t *out_err_idx
) {
    if (!g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds) {
        return errno_to_sce(ENOSYS);
    }
    if (is_hook_ready() && paths && count > 0U) {
        g_pvfs_tls_in_hook++;
        uint64_t t0 = pvfs_now_ns();
        int rc = g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds(
            prefix, paths, count, out_ids, out_err_idx);
        uint16_t dt = clamp_ns(pvfs_now_ns() - t0);

        char full[PVFS_MAX_PATH];
        size_t flen = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (!paths[i]) continue;
            if (prefix && pvfs_path_normalize(prefix, paths[i], full, sizeof(full), &flen, false) == PVFS_OK) {
                pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, full, dt);
            } else {
                pvfs_hook_emit_event(PVFS_EV_APR, PVFS_RES_APR_BYPASS, paths[i], dt);
            }
        }
        g_pvfs_tls_in_hook--;
        return rc;
    }
    return g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds(
        prefix, paths, count, out_ids, out_err_idx);
}
