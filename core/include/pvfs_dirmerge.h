#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"
#include "pvfs_manifest.h"
#include "pvfs_fdtable.h"

/* FreeBSD / PS5 Native (64-bit ino_t, 8-byte aligned d_reclen) */
typedef struct {
    uint64_t d_fileno;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    uint8_t  d_pad0;
    uint16_t d_namlen;
    uint16_t d_pad1;
    char     d_name[1]; /* flexible */
} pvfs_dirent_ps5_t;

/* FreeBSD 11 / PS4 Compat (32-bit d_fileno, 4-byte aligned d_reclen) */
typedef struct {
    uint32_t d_fileno;
    uint16_t d_reclen;
    uint8_t  d_type;
    uint8_t  d_namlen;
    char     d_name[1]; /* flexible */
} pvfs_dirent_ps4_t;

#define PVFS_DT_UNKNOWN 0U
#define PVFS_DT_DIR     4U
#define PVFS_DT_REG     8U

/* Callback used by pvfs_dirmerge_read() to fetch real OS dirents.
 * Must return bytes read (>0), 0 on real EOF, or negative errno on error.
 */
typedef int64_t (*pvfs_real_getdents_fn)(int dirfd, void *buf, size_t nbytes, void *user_ctx);

/*
 * Complete getdents / getdirentries state machine:
 * - In PVFS_DIR_STATE_READING_REAL: loops internally so filtering WHITEOUT entries
 *   NEVER returns a premature 0 (false EOF). Marks seen real entries in bitset.
 * - Transitions to PVFS_DIR_STATE_READING_VIRT on real EOF.
 * - In PVFS_DIR_STATE_VIRTUAL_ONLY (e.g. ~mods): skips real OS read entirely and emits
 *   virtual children directly.
 * - Emits exact ABI-aligned dirent records (PS5 64-bit or PS4 freebsd11).
 */
int64_t pvfs_dirmerge_read(
    const pvfs_arena_header_t *arena,
    pvfs_dir_stream_t *stream,
    int dirfd,
    void *out_buf,
    size_t nbytes,
    pvfs_abi_t abi,
    pvfs_real_getdents_fn real_fn,
    void *user_ctx
);
