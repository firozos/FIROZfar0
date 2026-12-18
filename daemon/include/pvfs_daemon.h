#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <pthread.h>

#include "pvfs_types.h"
#include "pvfs_manifest.h"
#include "pvfs_ipc.h"

#define PVFS_MAX_LAYERS     32U
#define PVFS_MAX_CONFLICTS  128U

typedef struct {
    char    id[128];
    char    root_dir[PVFS_MAX_PATH]; /* e.g. /data/phantom/mods/PPSA01234/01_persian_sub */
    uint8_t priority;
    bool    enabled;
} pvfs_layer_cfg_t;

typedef struct {
    char    norm_path[PVFS_MAX_PATH];
    char    winner_layer[128];
    char    loser_layer[128];
} pvfs_conflict_t;

typedef struct {
    uint32_t entry_id;
    uint8_t  type;
    char     real_path[PVFS_MAX_PATH];
} pvfs_entry_map_t;

/* Thread-safe catalog guarded by rwlock so Live LAN Sync hot-reloads never UAF fd_broker! */
typedef struct {
    pthread_rwlock_t  lock;
    bool              lock_init;
    pvfs_entry_map_t *entries;
    uint32_t          entry_count;
    uint32_t          entry_cap;
    pvfs_conflict_t   conflicts[PVFS_MAX_CONFLICTS];
    uint32_t          conflict_count;
} pvfs_manifest_catalog_t;

void pvfs_catalog_init(pvfs_manifest_catalog_t *cat);
void pvfs_catalog_free(pvfs_manifest_catalog_t *cat);

/* Thread-safe copy of real NVMe/staging path into caller stack buffer. */
bool pvfs_catalog_copy_path(
    pvfs_manifest_catalog_t *cat,
    uint32_t entry_id,
    char *out_path,
    size_t out_cap
);

pvfs_status_t pvfs_manifest_build_and_publish(
    pvfs_arena_header_t *arena,
    pvfs_manifest_catalog_t *cat,
    const pvfs_layer_cfg_t *layers,
    uint32_t layer_count,
    uint32_t arena_flags
);

/* --- Phase 2: FD Broker (Bind-Connect-Unlink + SOCK_SEQPACKET Pool + SCM_RIGHTS) --- */
typedef struct pvfs_watchdog_s pvfs_watchdog_t;

typedef struct {
    int                      listen_sock;
    int                      shm_fd;
    uint32_t                 pool_count;
    pvfs_manifest_catalog_t *catalog;
    pvfs_watchdog_t         *watchdog;
    char                     title_id[32];
    _Atomic uint32_t         running;
    char                     sock_path[PVFS_MAX_PATH];
    char                     empty_dir_path[PVFS_MAX_PATH];
} pvfs_broker_t;

int  pvfs_platform_kmem_unprot_page(int pid, uint64_t page_addr);
bool pvfs_platform_is_l1_r1_held(void);

int  pvfs_broker_init(
    pvfs_broker_t *broker,
    const char *sock_path,
    int shm_fd,
    const char *empty_dir_path,
    pvfs_manifest_catalog_t *catalog,
    uint32_t pool_count
);
int  pvfs_broker_serve_one_session(pvfs_broker_t *broker);
void pvfs_broker_close(pvfs_broker_t *broker);

/* --- Phase 3: Atomic Content-Addressable NVMe Cache (xxHash64 + LRU) --- */
typedef struct {
    char     root_dir[PVFS_MAX_PATH];
    uint64_t max_bytes;
} pvfs_cache_t;

int  pvfs_cache_init(pvfs_cache_t *cache, const char *root_dir, uint64_t max_bytes);
bool pvfs_cache_has_blob(const pvfs_cache_t *cache, uint64_t hash, char *out_path, size_t out_cap);
int  pvfs_cache_put_atomic(
    pvfs_cache_t *cache,
    const void *data,
    size_t len,
    uint64_t *out_hash,
    char *out_path,
    size_t out_cap
);
uint64_t pvfs_cache_total_bytes(const pvfs_cache_t *cache);
int      pvfs_cache_enforce_lru(pvfs_cache_t *cache, uint64_t pinned_hash);

/* --- Phase 3: Boot-Loop Watchdog + L1+R1 Emergency Bypass --- */
typedef enum {
    PVFS_BOOT_NORMAL           = 0,
    PVFS_BOOT_BYPASS_EMERGENCY = 1, /* User held L1 + R1 */
    PVFS_BOOT_BYPASS_WATCHDOG  = 2  /* 2+ consecutive crashes < 15s -> Auto Safe Mode */
} pvfs_boot_decision_t;

struct pvfs_watchdog_s {
    char     state_dir[PVFS_MAX_PATH];
    uint32_t max_crashes;    /* default: 2 */
    uint32_t crash_window_s; /* default: 15s */
};

typedef struct {
    uint32_t consecutive_crashes;
    uint32_t boot_in_progress;
    uint32_t safe_mode_active;
    int64_t  last_boot_sec;
} pvfs_watchdog_state_t;

int  pvfs_watchdog_init(pvfs_watchdog_t *wd, const char *state_dir);
pvfs_boot_decision_t pvfs_watchdog_on_boot(
    pvfs_watchdog_t *wd,
    const char *title_id,
    bool l1_r1_held,
    int64_t now_sec
);
int  pvfs_watchdog_on_heartbeat(pvfs_watchdog_t *wd, const char *title_id);
int  pvfs_watchdog_reset(pvfs_watchdog_t *wd, const char *title_id);
int  pvfs_watchdog_get_state(pvfs_watchdog_t *wd, const char *title_id, pvfs_watchdog_state_t *out_st);

/* --- Phase 3: Lightweight HTTP Web API & Mobile Dashboard --- */
typedef struct {
    int                      listen_fd;
    uint16_t                 bound_port;
    _Atomic uint32_t         running;
    pthread_t                thread;
    char                     title_id[32];
    char                     mods_root[PVFS_MAX_PATH];
    pvfs_arena_header_t     *arena;
    pvfs_manifest_catalog_t *catalog;
    pvfs_cache_t            *cache;
    pvfs_watchdog_t         *watchdog;
    pvfs_layer_cfg_t        *layers;
    uint32_t                 layer_count;
    uint32_t                 arena_flags;
} pvfs_web_server_t;

int  pvfs_web_start(pvfs_web_server_t *srv, uint16_t port);
void pvfs_web_stop(pvfs_web_server_t *srv);
