#pragma once
#include <stdint.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"

#define PVFS_MANIFEST_MAGIC   0x53465650U /* "PVFS" */
#define PVFS_MANIFEST_VERSION 3U
#define PVFS_ARENA_SLOTS      2U
#define PVFS_HASH_SEED        0x9E3779B97F4A7C15ULL
#define PVFS_MAX_BUILD_ITEMS  (1U << 24)

/* Slot / Arena flags */
#define PVFS_FLAG_TRACE            (1U << 0)
#define PVFS_FLAG_CASE_INSENSITIVE (1U << 1)
#define PVFS_FLAG_PLAN_B_STAGING   (1U << 2)

typedef enum {
    PVFS_ENTRY_EMPTY    = 0,
    PVFS_ENTRY_FILE     = 1, /* Replacement or newly injected file */
    PVFS_ENTRY_DIR      = 2, /* Virtual or overlaid directory */
    PVFS_ENTRY_WHITEOUT = 3  /* Virtual deletion (hides original file) */
} pvfs_entry_type_t;

/* Exactly 64 bytes (1 Zen 2 cache line), naturally aligned, zero __attribute__((packed)). */
typedef struct {
    _Alignas(64) uint64_t path_hash; /* 0..7   xxHash64 of normalized path */
    uint64_t file_size;              /* 8..15  exact size for stat/lstat */
    int64_t  mtime_sec;              /* 16..23 last modification timestamp */
    uint32_t entry_id;               /* 24..27 unique ID for IPC FD request */
    uint32_t name_offset;            /* 28..31 offset of basename in string pool */
    uint32_t path_offset;            /* 32..35 offset of full normalized path in string pool */
    uint32_t parent_hash_idx;        /* 36..39 dir_index range start or UINT32_MAX */
    uint32_t staging_offset;         /* 40..43 offset of staging path in string pool (Plan B) */
    uint32_t mode;                   /* 44..47 POSIX mode (S_IFREG / S_IFDIR | perms) */
    uint16_t flags;                  /* 48..49 auxiliary flags */
    uint8_t  type;                   /* 50     pvfs_entry_type_t */
    uint8_t  layer_prio;             /* 51     winning mod layer priority */
    uint8_t  reserved[12];           /* 52..63 explicit zero-init padding */
} pvfs_entry_t;

_Static_assert(sizeof(pvfs_entry_t) == 64, "pvfs_entry_t must be 64 bytes");
_Static_assert(_Alignof(pvfs_entry_t) == 64, "pvfs_entry_t must be 64-byte aligned");
_Static_assert(offsetof(pvfs_entry_t, reserved) + 12 == 64, "no hidden tail padding");

typedef struct {
    uint64_t parent_path_hash;
    uint32_t first_child_idx;
    uint32_t child_count;
} pvfs_dir_index_t;

/* Separate 64-byte cache line per slot to completely eliminate false sharing. */
typedef struct {
    _Alignas(64) _Atomic uint64_t seq; /* Even = stable/readable | Odd = writer updating */
} pvfs_seqlock_t;

_Static_assert(sizeof(pvfs_seqlock_t) == 64, "pvfs_seqlock_t must occupy 1 cache line");

typedef struct {
    uint32_t slot_byte_offset;     /* relative to start of Arena */
    uint32_t slot_byte_size;
    uint32_t slot_flags;           /* per-slot flags (atomic with slot Seqlock!) */
    uint32_t hash_bucket_count;    /* always power of 2; load factor <= 0.5 */
    uint32_t entry_count;
    uint32_t dir_index_offset;     /* relative to slot start */
    uint32_t dir_index_count;
    uint32_t child_list_offset;    /* uint32_t array of bucket indices, relative to slot start */
    uint32_t child_list_count;
    uint32_t string_pool_offset;   /* relative to slot start */
    uint32_t string_pool_size;
} pvfs_slot_desc_t;

/* Mapped 100% PROT_READ inside game process; never munmap'd during game lifetime. */
typedef struct {
    _Alignas(64) uint32_t magic;
    uint32_t version;
    _Atomic uint32_t flags;
    uint32_t reserved0;
    _Atomic uint64_t active_gen;   /* Bit 0: active slot (0 or 1) | Bits 1..63: epoch */
    uint64_t arena_total_size;
    pvfs_slot_desc_t slots[PVFS_ARENA_SLOTS];
    pvfs_seqlock_t   slot_seq[PVFS_ARENA_SLOTS];
} pvfs_arena_header_t;

/* Stack-local snapshot returned to reader (zero pointers into volatile shm). */
typedef struct {
    uint64_t file_size;
    int64_t  mtime_sec;
    uint32_t entry_id;
    uint32_t raw_child_idx; /* exact index in dir child_list for lossless getdents rewind */
    uint32_t mode;
    uint8_t  type;
    uint8_t  layer_prio;
    uint16_t flags;
    char     name[PVFS_MAX_NAME];
    char     staging_path[PVFS_MAX_PATH];
} pvfs_entry_snapshot_t;

typedef struct {
    const char *norm_path;
    const char *staging_path;
    uint64_t    file_size;
    int64_t     mtime_sec;
    uint32_t    entry_id;
    uint32_t    mode;
    uint8_t     type;
    uint8_t     layer_prio;
    uint16_t    flags;
} pvfs_build_item_t;

/* --- Reader API (100% PROT_READ, lock-free, wait-free Seqlock, zero malloc) --- */
pvfs_status_t pvfs_manifest_lookup(
    const pvfs_arena_header_t *arena,
    const char *norm_path,
    pvfs_entry_snapshot_t *out_snap
);

int pvfs_manifest_list_children(
    const pvfs_arena_header_t *arena,
    const char *norm_dir_path,
    uint32_t *cursor,
    pvfs_entry_snapshot_t *out_items,
    uint32_t max_out
);

/* Seqlock-consistent read of active slot's slot_flags (100% PROT_READ). */
uint32_t pvfs_manifest_get_flags(const pvfs_arena_header_t *arena);

/* --- Writer API (Daemon side, PROT_READ | PROT_WRITE) --- */
pvfs_status_t pvfs_arena_init(void *arena_mem, size_t arena_size, uint32_t flags);

pvfs_status_t pvfs_arena_publish(
    pvfs_arena_header_t *arena,
    const pvfs_build_item_t *items,
    uint32_t item_count,
    uint32_t flags
);
