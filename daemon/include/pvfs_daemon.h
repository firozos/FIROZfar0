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
    char    root_dir[PVFS_MAX_PATH]; /* e.g. /data/firoz/PPSA01234/layers/01_persian_sub */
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

typedef struct {
    pvfs_entry_map_t *entries;
    uint32_t          entry_count;
    uint32_t          entry_cap;
} pvfs_catalog_gen_t;

/*
 * Thread-safe 2-slot A/B catalog guarded by rwlock with monotonic entry_ids (BUG-006).
 * Keeps previous epoch alive alongside current epoch so in-flight opens during
 * Live LAN Sync hot-reloads NEVER open the wrong file!
 */
typedef struct {
    pthread_rwlock_t   lock;
    bool               lock_init;
    pvfs_catalog_gen_t gens[2];
    uint32_t           active_gen_idx;
    uint32_t           next_entry_id;
    /* Active-slot convenience aliases */
    pvfs_entry_map_t  *entries;
    uint32_t           entry_count;
    uint32_t           entry_cap;
    pvfs_conflict_t    conflicts[PVFS_MAX_CONFLICTS];
    uint32_t           conflict_count;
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

/* --- Stage 2: Standalone kstuff-Only PRX Injector --- */
typedef struct {
    int  (*find_game_pid)(const char *title_id, const char *sandbox_dir, void *user_ctx);
    int  (*remote_load_prx)(int target_pid, const char *sandbox_rel_path, void *user_ctx);
    void *user_ctx;
} pvfs_injector_ops_t;

typedef struct {
    pvfs_injector_ops_t ops;
    int                 injected_pids[64];
    uint32_t            injected_count;
    int                 last_injected_pid;
    int                 last_inject_rc;
    bool                etahen_mode;
} pvfs_injector_t;

void pvfs_injector_init(pvfs_injector_t *inj, bool etahen_mode, const pvfs_injector_ops_t *custom_ops);
bool pvfs_injector_was_pid_injected(const pvfs_injector_t *inj, int pid);
int  pvfs_injector_inject_sandbox(
        pvfs_injector_t *inj,
        const char *title_id,
        const char *sandbox_dir,
        const uint8_t *prx_bytes,
        size_t prx_len,
        int *out_pid
);

/* --- Stage 2: Real-Hardware Boot Diagnostics (exposed in GET /api/status) --- */
typedef struct {
    char     injector_mode[32];     /* "standalone_kstuff" or "etahen_plugin" */
    int      last_injected_pid;
    int      last_inject_rc;
    bool     ipc_connected;
    char     ipc_mode[32];          /* "PLAN_A_SCM" or "PLAN_B_DATA" */
    char     abi[32];               /* "PS5_NATIVE" or "PS4_COMPAT" */
    uint32_t got_slots_patched;
    uint32_t kmem_unprot_calls;
    char     watchdog_decision[32]; /* "NORMAL", "BYPASS_EMERGENCY", "BYPASS_WATCHDOG" */
} pvfs_diag_state_t;

/* --- Phase 2: FD Broker (Bind-Connect-Unlink + SOCK_SEQPACKET Pool + SCM_RIGHTS) --- */
typedef struct pvfs_watchdog_s pvfs_watchdog_t;

typedef struct {
    int                      listen_sock;
    int                      shm_fd;
    int                      client_pid;        /* Real peer game PID (BUG-001) */
    uint32_t                 pool_count;
    uint32_t                 accept_timeout_ms; /* Bounded accept timeout (BUG-005, default 10000ms) */
    pvfs_manifest_catalog_t *catalog;
    pvfs_watchdog_t         *watchdog;
    char                     title_id[32];
    _Atomic uint32_t         running;
    _Atomic uint32_t         ipc_connected;
    _Atomic uint32_t         kmem_unprot_calls;
    char                     sock_path[PVFS_MAX_PATH];
    char                     empty_dir_path[PVFS_MAX_PATH];
    char                     sandbox_dir[PVFS_MAX_PATH]; /* Optional liveness check path */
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
    char            root_dir[PVFS_MAX_PATH];
    uint64_t        max_bytes;
    pthread_mutex_t lock;
    bool            lock_init;
    uint64_t        cached_total_bytes;
    bool            total_valid;
} pvfs_cache_t;

int  pvfs_cache_init(pvfs_cache_t *cache, const char *root_dir, uint64_t max_bytes);
void pvfs_cache_destroy(pvfs_cache_t *cache);
bool pvfs_cache_has_blob(const pvfs_cache_t *cache, uint64_t hash, char *out_path, size_t out_cap);
int  pvfs_cache_put_atomic(
    pvfs_cache_t *cache,
    const void *data,
    size_t len,
    uint64_t *out_hash,
    char *out_path,
    size_t out_cap
);
uint64_t pvfs_cache_total_bytes(pvfs_cache_t *cache);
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
    pthread_mutex_t          state_lock;
    bool                     state_lock_init;
    char                     title_id[32];
    char                     mods_root[PVFS_MAX_PATH];
    char                     auth_token[128];
    pvfs_arena_header_t     *arena;
    pvfs_manifest_catalog_t *catalog;
    pvfs_cache_t            *cache;
    pvfs_watchdog_t         *watchdog;
    pvfs_layer_cfg_t        *layers;
    uint32_t                 layer_count;
    uint32_t                 arena_flags;
    pvfs_diag_state_t        diag;
} pvfs_web_server_t;

int  pvfs_web_start(pvfs_web_server_t *srv, uint16_t port);
void pvfs_web_stop(pvfs_web_server_t *srv);
void pvfs_web_set_session(
    pvfs_web_server_t *srv,
    const char *title_id,
    const char *mods_root,
    pvfs_layer_cfg_t *layers,
    uint32_t layer_count
);
void pvfs_web_update_diag(pvfs_web_server_t *srv, const pvfs_diag_state_t *diag);
