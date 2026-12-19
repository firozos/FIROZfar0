#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"

#define PVFS_DIR_POOL_SIZE    256U
#define PVFS_SEEN_SET_CAP     512U /* Fixed-size open-addressed 64-bit hash set (zero malloc, 0% FP) */
#define PVFS_MAX_FD_MAP       4096U

typedef enum {
    PVFS_DIR_STATE_UNUSED       = 0,
    PVFS_DIR_STATE_READING_REAL = 1, /* Reading real OS dirents, filtering whiteouts */
    PVFS_DIR_STATE_READING_VIRT = 2, /* Real EOF reached; emitting injected virtual children */
    PVFS_DIR_STATE_VIRTUAL_ONLY = 3, /* Purely virtual dir (e.g. ~mods); skip real getdents */
    PVFS_DIR_STATE_PASSTHROUGH  = 4  /* Non-zero seekdir cookie; pass straight to OS */
} pvfs_dir_state_t;

typedef struct {
    uint32_t         refcount;
    pvfs_dir_state_t state;
    uint32_t         virt_cursor;
    uint32_t         seen_count;
    uint8_t          virt_dot_stage; /* 0 = emit ".", 1 = emit "..", 2 = children */
    uint8_t          pad[3];
    uint64_t         seen_hashes[PVFS_SEEN_SET_CAP];
    char             norm_path[PVFS_MAX_PATH];
} pvfs_dir_stream_t;

/* Fixed-size directory FD table with reference counting for dup/dup2/fcntl. */
typedef struct {
    int16_t           fd_to_slot[PVFS_MAX_FD_MAP]; /* -1 = unmapped, 0..255 = pool index */
    pvfs_dir_stream_t pool[PVFS_DIR_POOL_SIZE];
    char              cwd[PVFS_MAX_PATH];
} pvfs_fdtable_t;

void pvfs_fdtable_init(pvfs_fdtable_t *tbl);

/* Tracks a newly opened directory fd (normal or purely virtual). */
pvfs_status_t pvfs_fdtable_open_dir(
    pvfs_fdtable_t *tbl,
    int dirfd,
    const char *norm_path,
    bool virtual_only
);

/* Handles dup / dup2 / fcntl(F_DUPFD): increments refcount cleanly. */
pvfs_status_t pvfs_fdtable_dup(pvfs_fdtable_t *tbl, int oldfd, int newfd);

/* Handles close(fd): decrements refcount and frees pool slot when 0. */
void pvfs_fdtable_close(pvfs_fdtable_t *tbl, int fd);

/* Handles lseek(dirfd, offset, whence): resets cursor on 0/SEEK_SET, else passthrough. */
void pvfs_fdtable_lseek(pvfs_fdtable_t *tbl, int dirfd, int64_t offset, int whence);

/* Resets a pinned stream directly (caller holds per-stream lock). */
void pvfs_fdtable_lseek_stream(pvfs_dir_stream_t *st, int64_t offset, int whence);

/* Resolves base directory for openat/fstatat with strict AT_FDCWD / fd < 0 guard. */
const char *pvfs_fdtable_resolve_base(const pvfs_fdtable_t *tbl, int dirfd);

/* Updates tracked cwd on chdir(). */
pvfs_status_t pvfs_fdtable_set_cwd(pvfs_fdtable_t *tbl, const char *norm_cwd);

/* Returns mutable stream pointer if dirfd is tracked, else NULL (safe for AT_FDCWD). */
pvfs_dir_stream_t *pvfs_fdtable_get_stream(pvfs_fdtable_t *tbl, int dirfd);

/*
 * Pin / unpin helpers for non-blocking per-stream locking (BUG-017):
 * Caller holds global fdtable_lock during pin/unpin, releases global lock
 * and holds per-slot mutex during blocking getdents/getdirentries I/O.
 */
int  pvfs_fdtable_pin_stream(pvfs_fdtable_t *tbl, int dirfd, pvfs_dir_stream_t **out_stream);
void pvfs_fdtable_unpin_stream(pvfs_fdtable_t *tbl, int slot);

/* Exact seen-name open-addressed 64-bit hash set helpers (zero malloc, 0% FP). */
void pvfs_dir_mark_seen(pvfs_dir_stream_t *st, const char *name, size_t len, bool ci);
bool pvfs_dir_is_seen(const pvfs_dir_stream_t *st, const char *name, size_t len, bool ci);
