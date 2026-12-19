/*
 * PhantomVFS Phase 3: Boot-Loop Watchdog + L1+R1 Emergency Bypass
 * - If user holds L1 + R1 at game launch -> PVFS_BOOT_BYPASS_EMERGENCY (single session)
 * - If previous launch never sent PVFS_IPC_HEARTBEAT AND occurred within crash_window_s (15s)
 *   twice in a row -> automatically activates Safe Mode (PVFS_BOOT_BYPASS_WATCHDOG) (BUG-003)
 * - Atomic state persistence (.tmp -> fsync -> rename) per Title ID.
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void state_path_for(const pvfs_watchdog_t *wd, const char *title_id, char *out, size_t cap) {
    snprintf(out, cap, "%.900s/wd_%.32s.bin", wd->state_dir, title_id);
}

static int save_state_atomic(const pvfs_watchdog_t *wd, const char *title_id, const pvfs_watchdog_state_t *st) {
    char final_path[PVFS_MAX_PATH];
    char tmp_path[PVFS_MAX_PATH];
    state_path_for(wd, title_id, final_path, sizeof(final_path));
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%.900s/wd_%.32s.tmp", wd->state_dir, title_id);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    if (write(fd, st, sizeof(*st)) != (ssize_t)sizeof(*st) || fsync(fd) != 0) {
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
    return 0;
}

int pvfs_watchdog_init(pvfs_watchdog_t *wd, const char *state_dir) {
    if (!wd || !state_dir) return -EINVAL;
    memset(wd, 0, sizeof(*wd));
    snprintf(wd->state_dir, sizeof(wd->state_dir), "%s", state_dir);
    wd->max_crashes    = 2U;
    wd->crash_window_s = 15U;
    return (mkdir(state_dir, 0755) == 0 || errno == EEXIST) ? 0 : -errno;
}

int pvfs_watchdog_get_state(pvfs_watchdog_t *wd, const char *title_id, pvfs_watchdog_state_t *out_st) {
    if (!wd || !title_id || !out_st) return -EINVAL;
    memset(out_st, 0, sizeof(*out_st));

    char path[PVFS_MAX_PATH];
    state_path_for(wd, title_id, path, sizeof(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? 0 : -errno;
    }
    ssize_t n = read(fd, out_st, sizeof(*out_st));
    close(fd);
    if (n != (ssize_t)sizeof(*out_st)) {
        memset(out_st, 0, sizeof(*out_st));
    }
    return 0;
}

pvfs_boot_decision_t pvfs_watchdog_on_boot(
    pvfs_watchdog_t *wd,
    const char *title_id,
    bool l1_r1_held,
    int64_t now_sec
) {
    if (!wd || !title_id) return PVFS_BOOT_NORMAL;

    if (l1_r1_held) {
        return PVFS_BOOT_BYPASS_EMERGENCY;
    }

    pvfs_watchdog_state_t st;
    (void)pvfs_watchdog_get_state(wd, title_id, &st);

    if (st.safe_mode_active) {
        return PVFS_BOOT_BYPASS_WATCHDOG;
    }

    /* BUG-003: Enforce crash_window_s so separated sessions never false-trigger Safe Mode */
    if (st.boot_in_progress) {
        bool within_window = (now_sec >= st.last_boot_sec) &&
                             ((uint64_t)(now_sec - st.last_boot_sec) <= (uint64_t)wd->crash_window_s);
        if (within_window) {
            st.consecutive_crashes++;
            if (st.consecutive_crashes >= wd->max_crashes) {
                st.safe_mode_active = 1U;
                st.boot_in_progress = 0U;
                (void)save_state_atomic(wd, title_id, &st);
                return PVFS_BOOT_BYPASS_WATCHDOG;
            }
        } else {
            st.consecutive_crashes = 0U;
        }
    }

    st.boot_in_progress = 1U;
    st.last_boot_sec    = now_sec;
    (void)save_state_atomic(wd, title_id, &st);
    return PVFS_BOOT_NORMAL;
}

int pvfs_watchdog_on_heartbeat(pvfs_watchdog_t *wd, const char *title_id) {
    if (!wd || !title_id) return -EINVAL;
    pvfs_watchdog_state_t st;
    (void)pvfs_watchdog_get_state(wd, title_id, &st);
    st.boot_in_progress    = 0U;
    st.consecutive_crashes = 0U;
    st.safe_mode_active    = 0U;
    return save_state_atomic(wd, title_id, &st);
}

int pvfs_watchdog_reset(pvfs_watchdog_t *wd, const char *title_id) {
    if (!wd || !title_id) return -EINVAL;
    pvfs_watchdog_state_t st;
    memset(&st, 0, sizeof(st));
    return save_state_atomic(wd, title_id, &st);
}
