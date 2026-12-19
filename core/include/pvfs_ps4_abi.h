#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"
#include "pvfs_dirmerge.h"

/* Compile-time ABI layout verification for PS5 Native vs PS4 Compat (FreeBSD 11) */
_Static_assert(offsetof(pvfs_dirent_ps5_t, d_name) == 24, "PS5 dirent d_name must be at offset 24");
_Static_assert(offsetof(pvfs_dirent_ps4_t, d_name) == 8,  "PS4 freebsd11_dirent d_name must be at offset 8");

/*
 * Exact FreeBSD 11 amd64 struct freebsd11_stat (120 bytes) used by PS4 Compat
 * titles (PVFS_ABI_PS4_COMPAT) when calling sceKernelStat / Lstat / Fstat.
 */
typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} pvfs_timespec_ps4_t;

typedef struct {
    uint32_t            st_dev;      /* offset 0   */
    uint32_t            st_ino;      /* offset 4   */
    uint16_t            st_mode;     /* offset 8   */
    uint16_t            st_nlink;    /* offset 10  */
    uint32_t            st_uid;      /* offset 12  */
    uint32_t            st_gid;      /* offset 16  */
    uint32_t            st_rdev;     /* offset 20  */
    pvfs_timespec_ps4_t st_atim;     /* offset 24  */
    pvfs_timespec_ps4_t st_mtim;     /* offset 40  */
    pvfs_timespec_ps4_t st_ctim;     /* offset 56  */
    int64_t             st_size;     /* offset 72  */
    int64_t             st_blocks;   /* offset 80  */
    uint32_t            st_blksize;  /* offset 88  */
    uint32_t            st_flags;    /* offset 92  */
    uint32_t            st_gen;      /* offset 96  */
    int32_t             st_lspare;   /* offset 100 */
    pvfs_timespec_ps4_t st_birthtim; /* offset 104 */
} pvfs_stat_ps4_t;

_Static_assert(sizeof(pvfs_stat_ps4_t) == 120, "PS4 freebsd11_stat must be exactly 120 bytes");
_Static_assert(offsetof(pvfs_stat_ps4_t, st_ino) == 4, "PS4 stat st_ino offset");
_Static_assert(offsetof(pvfs_stat_ps4_t, st_mode) == 8, "PS4 stat st_mode offset");
_Static_assert(offsetof(pvfs_stat_ps4_t, st_size) == 72, "PS4 stat st_size offset");
_Static_assert(offsetof(pvfs_stat_ps4_t, st_blksize) == 88, "PS4 stat st_blksize offset");
_Static_assert(offsetof(pvfs_stat_ps4_t, st_birthtim) == 104, "PS4 stat st_birthtim offset");

/*
 * Lightweight, zero-malloc Title ID extractor for:
 * - PS4 Compat: binary param.sfo ("PSF\0" header, extracts TITLE_ID e.g. "CUSA00419")
 * - PS5 Native: param.json (extracts "titleId": "PPSA01234")
 */
bool pvfs_parse_title_id_from_sfo(const uint8_t *sfo_buf, size_t len, char *out_id, size_t out_cap);
bool pvfs_parse_title_id_from_json(const char *json_buf, size_t len, char *out_id, size_t out_cap);
