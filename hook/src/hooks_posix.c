#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/*
 * PhantomVFS Stage 2: Full LayeredFS + Telemetry POSIX Hooks
 * - Race-free hook entry/exit gate (pvfs_hook_enter / pvfs_hook_leave) for safe shutdown (BUG-010)
 * - Per-stream locking on getdents / getdirentries / lseek (zero global fdtable_lock stall, BUG-017)
 * - Added getdirentries (FreeBSD/PS5 libc readdir) & dlopen (dynamic module patching, BUG-008/016)
 * - Strict errno save/restore and AT_FDCWD normalization
 */
#include "pvfs_hook.h"
#include "pvfs_path.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

_Thread_local uint32_t g_pvfs_tls_in_hook = 0U;

static inline uint16_t clamp_ns(uint64_t dt) {
    return (dt > 65535ULL) ? 65535U : (uint16_t)dt;
}

static int normalize_dirfd(int dirfd) {
    return (dirfd == AT_FDCWD) ? PVFS_AT_FDCWD : dirfd;
}

static void fill_stat_from_snap(struct stat *sb, const pvfs_entry_snapshot_t *snap) {
    if (!sb || !snap) return;
    memset(sb, 0, sizeof(*sb));
    sb->st_ino     = (ino_t)(0x70000000ULL + (uint64_t)snap->entry_id);
    sb->st_mode    = (mode_t)snap->mode;
    sb->st_nlink   = (snap->type == PVFS_ENTRY_DIR) ? 2 : 1;
    sb->st_size    = (off_t)snap->file_size;
    sb->st_blksize = 4096;
    sb->st_blocks  = (blkcnt_t)((snap->file_size + 511ULL) / 512ULL);
    sb->st_mtime   = (time_t)snap->mtime_sec;
    sb->st_atime   = sb->st_mtime;
    sb->st_ctime   = sb->st_mtime;
}

static int handle_managed_open(const char *norm, const char *orig_path, int dirfd,
                               bool use_openat, int flags, mode_t mode, uint64_t t0) {
    /* 1. Fast O(1) lookup in PROT_READ A/B Seqlock Arena */
    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    pvfs_entry_snapshot_t snap;
    if (arena && pvfs_manifest_lookup(arena, norm, &snap) == PVFS_OK) {
        if (snap.type == PVFS_ENTRY_WHITEOUT) {
            pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
            errno = ENOENT;
            return -1;
        }
        if (snap.type == PVFS_ENTRY_FILE) {
            int ipc_err = 0;
            int fd = pvfs_ipc_open_entry(snap.entry_id, flags, snap.staging_path, &ipc_err);
            if (fd < 0) {
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_NOT_FOUND, norm, clamp_ns(pvfs_now_ns() - t0));
                errno = (ipc_err != 0) ? ipc_err : EIO;
                return -1;
            }
            pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
            return fd;
        }
        if (snap.type == PVFS_ENTRY_DIR) {
            /* Try real OS open first; if ENOENT -> purely virtual dir (~mods)! */
            int fd = use_openat ? g_pvfs.orig.real_openat(dirfd, orig_path, flags, mode)
                                : g_pvfs.orig.real_open(orig_path, flags, mode);
            int saved_errno = errno;
            if (fd >= 0) {
                pthread_mutex_lock(&g_pvfs.fdtable_lock);
                (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
                pthread_mutex_unlock(&g_pvfs.fdtable_lock);
                pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_PASSTHROUGH, norm, clamp_ns(pvfs_now_ns() - t0));
                return fd;
            }
            if (saved_errno == ENOENT) {
                int v_err = 0;
                int vfd = pvfs_ipc_open_vdir(&v_err);
                if (vfd >= 0) {
                    pthread_mutex_lock(&g_pvfs.fdtable_lock);
                    (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, vfd, norm, true);
                    pthread_mutex_unlock(&g_pvfs.fdtable_lock);
                    pvfs_hook_emit_event(PVFS_EV_OPEN, PVFS_RES_INJECTED, norm, clamp_ns(pvfs_now_ns() - t0));
                    return vfd;
                }
                errno = (v_err != 0) ? v_err : ENOENT;
                return -1;
            }
            errno = saved_errno;
            return -1;
        }
    }

    /* 2. Unmodded file (99% Fast Path): call real OS open & preserve errno strictly */
    int fd = use_openat ? g_pvfs.orig.real_openat(dirfd, orig_path, flags, mode)
                        : g_pvfs.orig.real_open(orig_path, flags, mode);
    int saved_errno = errno;

    if (fd >= 0 && ((flags & O_DIRECTORY) != 0 || strcmp(norm, "/app0") == 0 || strcmp(norm, "/patch0") == 0)) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        (void)pvfs_fdtable_open_dir(&g_pvfs.fdtable, fd, norm, false);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
    }
    pvfs_event_result_t res = (fd >= 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
    pvfs_hook_emit_event(PVFS_EV_OPEN, res, norm, clamp_ns(pvfs_now_ns() - t0));
    errno = saved_errno;
    return fd;
}

int pvfs_hook_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!g_pvfs.orig.real_open) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_open(path, flags, mode);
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

    int fd;
    if (managed) {
        fd = handle_managed_open(norm, path, PVFS_AT_FDCWD, false, flags, mode, t0);
    } else {
        fd = g_pvfs.orig.real_open(path, flags, mode);
    }

    pvfs_hook_leave();
    return fd;
}

int pvfs_hook_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!g_pvfs.orig.real_openat) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_openat(dirfd, path, flags, mode);
    }

    uint64_t t0 = pvfs_now_ns();

    char base_copy[PVFS_MAX_PATH];
    bool has_base = false;
    if (path[0] == '/') {
        base_copy[0] = '/';
        base_copy[1] = '\0';
        has_base = true;
    } else {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        const char *b = pvfs_fdtable_resolve_base(&g_pvfs.fdtable, normalize_dirfd(dirfd));
        if (b) {
            size_t blen = strlen(b);
            if (blen < sizeof(base_copy)) {
                memcpy(base_copy, b, blen + 1U);
                has_base = true;
            }
        }
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
    }

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = has_base &&
                   (pvfs_path_normalize(base_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    int fd;
    if (managed) {
        fd = handle_managed_open(norm, path, dirfd, true, flags, mode, t0);
    } else {
        fd = g_pvfs.orig.real_openat(dirfd, path, flags, mode);
    }

    pvfs_hook_leave();
    return fd;
}

static int handle_managed_stat(const char *norm, struct stat *sb, uint64_t t0, bool *handled) {
    *handled = false;
    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    pvfs_entry_snapshot_t snap;
    if (arena && pvfs_manifest_lookup(arena, norm, &snap) == PVFS_OK) {
        *handled = true;
        if (snap.type == PVFS_ENTRY_WHITEOUT) {
            pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_WHITEOUT, norm, clamp_ns(pvfs_now_ns() - t0));
            errno = ENOENT;
            return -1;
        }
        fill_stat_from_snap(sb, &snap);
        pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
        return 0;
    }
    return 0;
}

int pvfs_hook_stat(const char *path, struct stat *sb) {
    if (!g_pvfs.orig.real_stat) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_stat(path, sb);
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

    if (managed) {
        bool handled = false;
        int mrc = handle_managed_stat(norm, sb, t0, &handled);
        if (handled) {
            pvfs_hook_leave();
            return mrc;
        }
    }

    int rc = g_pvfs.orig.real_stat(path, sb);
    int saved_errno = errno;
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }
    errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_lstat(const char *path, struct stat *sb) {
    if (!g_pvfs.orig.real_lstat) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_lstat(path, sb);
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

    if (managed) {
        bool handled = false;
        int mrc = handle_managed_stat(norm, sb, t0, &handled);
        if (handled) {
            pvfs_hook_leave();
            return mrc;
        }
    }

    int rc = g_pvfs.orig.real_lstat(path, sb);
    int saved_errno = errno;
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }
    errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_fstatat(int dirfd, const char *path, struct stat *sb, int flags) {
    if (!g_pvfs.orig.real_fstatat) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_fstatat(dirfd, path, sb, flags);
    }

    uint64_t t0 = pvfs_now_ns();

    char base_copy[PVFS_MAX_PATH];
    bool has_base = false;
    if (path[0] == '/') {
        base_copy[0] = '/';
        base_copy[1] = '\0';
        has_base = true;
    } else {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        const char *b = pvfs_fdtable_resolve_base(&g_pvfs.fdtable, normalize_dirfd(dirfd));
        if (b) {
            size_t blen = strlen(b);
            if (blen < sizeof(base_copy)) {
                memcpy(base_copy, b, blen + 1U);
                has_base = true;
            }
        }
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
    }

    char norm[PVFS_MAX_PATH];
    size_t nlen = 0;
    bool managed = has_base &&
                   (pvfs_path_normalize(base_copy, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) &&
                   pvfs_path_is_managed(norm);

    if (managed) {
        bool handled = false;
        int mrc = handle_managed_stat(norm, sb, t0, &handled);
        if (handled) {
            pvfs_hook_leave();
            return mrc;
        }
    }

    int rc = g_pvfs.orig.real_fstatat(dirfd, path, sb, flags);
    int saved_errno = errno;
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }
    errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_access(const char *path, int mode) {
    if (!g_pvfs.orig.real_access) {
        errno = ENOSYS;
        return -1;
    }
    if (!path || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_access(path, mode);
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
                errno = ENOENT;
                pvfs_hook_leave();
                return -1;
            }
            if ((mode & W_OK) != 0) {
                errno = EROFS;
                pvfs_hook_leave();
                return -1;
            }
            pvfs_hook_emit_event(PVFS_EV_STAT, PVFS_RES_REDIRECTED, norm, clamp_ns(pvfs_now_ns() - t0));
            pvfs_hook_leave();
            return 0;
        }
    }

    int rc = g_pvfs.orig.real_access(path, mode);
    int saved_errno = errno;
    if (managed) {
        pvfs_event_result_t res = (rc == 0) ? PVFS_RES_PASSTHROUGH : PVFS_RES_NOT_FOUND;
        pvfs_hook_emit_event(PVFS_EV_STAT, res, norm, clamp_ns(pvfs_now_ns() - t0));
    }
    errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

int pvfs_hook_close(int fd) {
    if (!g_pvfs.orig.real_close) {
        errno = ENOSYS;
        return -1;
    }
    if (pvfs_hook_enter()) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        pvfs_fdtable_close(&g_pvfs.fdtable, fd);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        pvfs_hook_leave();
    }
    return g_pvfs.orig.real_close(fd);
}

int pvfs_hook_dup(int oldfd) {
    if (!g_pvfs.orig.real_dup) {
        errno = ENOSYS;
        return -1;
    }
    int newfd = g_pvfs.orig.real_dup(oldfd);
    int saved_errno = errno;
    if (newfd >= 0 && pvfs_hook_enter()) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        (void)pvfs_fdtable_dup(&g_pvfs.fdtable, oldfd, newfd);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        pvfs_hook_leave();
    }
    errno = saved_errno;
    return newfd;
}

int pvfs_hook_dup2(int oldfd, int newfd) {
    if (!g_pvfs.orig.real_dup2) {
        errno = ENOSYS;
        return -1;
    }
    int rc = g_pvfs.orig.real_dup2(oldfd, newfd);
    int saved_errno = errno;
    if (rc >= 0 && pvfs_hook_enter()) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        (void)pvfs_fdtable_dup(&g_pvfs.fdtable, oldfd, rc);
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        pvfs_hook_leave();
    }
    errno = saved_errno;
    return rc;
}

int pvfs_hook_fcntl(int fd, int cmd, ...) {
    if (!g_pvfs.orig.real_fcntl) {
        errno = ENOSYS;
        return -1;
    }
    int rc;
    if (cmd == F_GETFD || cmd == F_GETFL || cmd == F_GETOWN) {
        rc = g_pvfs.orig.real_fcntl(fd, cmd);
    } else {
        va_list ap;
        va_start(ap, cmd);
        intptr_t arg = va_arg(ap, intptr_t);
        va_end(ap);
        rc = g_pvfs.orig.real_fcntl(fd, cmd, arg);
    }
    int saved_errno = errno;
    if (rc >= 0 && pvfs_hook_enter()) {
        bool is_dup = (cmd == F_DUPFD);
#ifdef F_DUPFD_CLOEXEC
        if (cmd == F_DUPFD_CLOEXEC) is_dup = true;
#endif
        if (is_dup) {
            pthread_mutex_lock(&g_pvfs.fdtable_lock);
            (void)pvfs_fdtable_dup(&g_pvfs.fdtable, fd, rc);
            pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        }
        pvfs_hook_leave();
    }
    errno = saved_errno;
    return rc;
}

int64_t pvfs_hook_lseek(int fd, int64_t offset, int whence) {
    if (!g_pvfs.orig.real_lseek) {
        errno = ENOSYS;
        return -1;
    }
    int64_t rc = g_pvfs.orig.real_lseek(fd, offset, whence);
    int saved_errno = errno;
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
    errno = saved_errno;
    return rc;
}

int pvfs_hook_chdir(const char *path) {
    if (!g_pvfs.orig.real_chdir) {
        errno = ENOSYS;
        return -1;
    }
    int rc = g_pvfs.orig.real_chdir(path);
    int saved_errno = errno;
    if (rc == 0 && path && pvfs_hook_enter()) {
        pthread_mutex_lock(&g_pvfs.fdtable_lock);
        char norm[PVFS_MAX_PATH];
        size_t nlen = 0;
        if (pvfs_path_normalize(g_pvfs.fdtable.cwd, path, norm, sizeof(norm), &nlen, false) == PVFS_OK) {
            (void)pvfs_fdtable_set_cwd(&g_pvfs.fdtable, norm);
        }
        pthread_mutex_unlock(&g_pvfs.fdtable_lock);
        pvfs_hook_leave();
    }
    errno = saved_errno;
    return rc;
}

static int64_t real_getdents_bridge(int dirfd, void *buf, size_t nbytes, void *user_ctx) {
    (void)user_ctx;
    if (!g_pvfs.orig.real_getdents) return 0;
    int64_t r = g_pvfs.orig.real_getdents(dirfd, (char *)buf, nbytes);
    return (r < 0) ? -errno : r;
}

int64_t pvfs_hook_getdents(int fd, char *buf, size_t nbytes) {
    if (!g_pvfs.orig.real_getdents) {
        errno = ENOSYS;
        return -1;
    }
    if (!pvfs_hook_enter()) {
        return g_pvfs.orig.real_getdents(fd, buf, nbytes);
    }

    uint64_t t0 = pvfs_now_ns();

    /* Per-stream locking (BUG-017): pin under fdtable_lock, release immediately! */
    pvfs_dir_stream_t *st = NULL;
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    int slot = pvfs_fdtable_pin_stream(&g_pvfs.fdtable, fd, &st);
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    int64_t rc;
    int saved_errno = 0;

    if (slot >= 0 && st && arena) {
        char path_copy[PVFS_MAX_PATH];
        pthread_mutex_lock(&g_pvfs.stream_locks[slot]);
        rc = pvfs_dirmerge_read(arena, st, fd, buf, nbytes,
                                g_pvfs.abi, real_getdents_bridge, NULL);
        if (rc < 0) {
            saved_errno = (int)(-rc);
            rc = -1;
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
        rc = g_pvfs.orig.real_getdents(fd, buf, nbytes);
        saved_errno = errno;
    }

    if (rc < 0) errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

typedef struct {
    long *basep;
} getdirentries_bridge_ctx_t;

static int64_t real_getdirentries_bridge(int dirfd, void *buf, size_t nbytes, void *user_ctx) {
    getdirentries_bridge_ctx_t *ctx = (getdirentries_bridge_ctx_t *)user_ctx;
    if (!g_pvfs.orig.real_getdirentries) return 0;
    int r = g_pvfs.orig.real_getdirentries(dirfd, (char *)buf, (int)nbytes, ctx ? ctx->basep : NULL);
    return (r < 0) ? -errno : (int64_t)r;
}

int pvfs_hook_getdirentries(int fd, char *buf, int nbytes, long *basep) {
    if (!g_pvfs.orig.real_getdirentries) {
        errno = ENOSYS;
        return -1;
    }
    if (nbytes <= 0 || !pvfs_hook_enter()) {
        return g_pvfs.orig.real_getdirentries(fd, buf, nbytes, basep);
    }

    uint64_t t0 = pvfs_now_ns();

    pvfs_dir_stream_t *st = NULL;
    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    int slot = pvfs_fdtable_pin_stream(&g_pvfs.fdtable, fd, &st);
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    const pvfs_arena_header_t *arena = atomic_load_explicit(&g_pvfs.arena, memory_order_acquire);
    int rc;
    int saved_errno = 0;

    if (slot >= 0 && st && arena) {
        char path_copy[PVFS_MAX_PATH];
        getdirentries_bridge_ctx_t bctx = { .basep = basep };
        pthread_mutex_lock(&g_pvfs.stream_locks[slot]);
        bool was_virt = (st->state == PVFS_DIR_STATE_READING_VIRT ||
                         st->state == PVFS_DIR_STATE_VIRTUAL_ONLY);
        int64_t r = pvfs_dirmerge_read(arena, st, fd, buf, (size_t)nbytes,
                                       g_pvfs.abi, real_getdirentries_bridge, &bctx);
        if (r < 0) {
            saved_errno = (int)(-r);
            rc = -1;
        } else {
            rc = (int)r;
            if (was_virt && basep && rc > 0) {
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
        rc = g_pvfs.orig.real_getdirentries(fd, buf, nbytes, basep);
        saved_errno = errno;
    }

    if (rc < 0) errno = saved_errno;
    pvfs_hook_leave();
    return rc;
}

void *pvfs_hook_dlopen(const char *path, int mode) {
    if (!g_pvfs.orig.real_dlopen) {
        return NULL;
    }
    void *h = g_pvfs.orig.real_dlopen(path, mode);
    if (h != NULL && pvfs_hook_enter()) {
        (void)pvfs_got_repatch_new_modules();
        pvfs_hook_leave();
    }
    return h;
}
