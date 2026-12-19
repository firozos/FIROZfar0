#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <pthread.h>
#include <sys/stat.h>

#include "pvfs_types.h"
#include "pvfs_manifest.h"
#include "pvfs_fdtable.h"
#include "pvfs_dirmerge.h"
#include "pvfs_ring.h"
#include "pvfs_proto.h"
#include "pvfs_ipc.h"

#define PVFS_MAX_POOL_SOCKS 8U

typedef struct {
    int     (*real_open)(const char *path, int flags, ...);
    int     (*real_openat)(int dirfd, const char *path, int flags, ...);
    int     (*real_stat)(const char *path, struct stat *sb);
    int     (*real_lstat)(const char *path, struct stat *sb);
    int     (*real_fstatat)(int dirfd, const char *path, struct stat *sb, int flags);
    int     (*real_access)(const char *path, int mode);
    int     (*real_close)(int fd);
    int     (*real_dup)(int oldfd);
    int     (*real_dup2)(int oldfd, int newfd);
    int     (*real_fcntl)(int fd, int cmd, ...);
    int64_t (*real_lseek)(int fd, int64_t offset, int whence);
    int     (*real_chdir)(const char *path);
    int64_t (*real_getdents)(int fd, char *buf, size_t nbytes);
    int     (*real_getdirentries)(int fd, char *buf, int nbytes, long *basep);
    void   *(*real_dlopen)(const char *path, int mode);

    /* Sony sceKernel* equivalents */
    int     (*real_sceKernelOpen)(const char *path, int flags, uint16_t mode);
    int     (*real_sceKernelClose)(int fd);
    int64_t (*real_sceKernelLseek)(int fd, int64_t offset, int whence);
    int     (*real_sceKernelStat)(const char *path, void *sb);
    int     (*real_sceKernelLstat)(const char *path, void *sb);
    int     (*real_sceKernelFstat)(int fd, void *sb);
    int     (*real_sceKernelGetdents)(int fd, char *buf, int nbytes);
    int     (*real_sceKernelGetdirentries)(int fd, char *buf, int nbytes, long *basep);
    int     (*real_sceKernelLoadStartModule)(
                const char *path, size_t args, const void *argp,
                uint32_t flags, void *opt, int *res);

    /* libSceApr (Kraken Hardware I/O) */
    int     (*real_sceAprResolveFilepathsToIds)(
                const char *const *paths, uint32_t count, uint32_t *out_ids, uint32_t *out_err_idx);
    int     (*real_sceAprResolveFilepathsWithPrefixToIds)(
                const char *prefix, const char *const *paths, uint32_t count,
                uint32_t *out_ids, uint32_t *out_err_idx);
} pvfs_orig_ops_t;

typedef struct {
    _Atomic uint32_t initialized;
    _Atomic uint32_t active;
    _Atomic uint32_t in_flight_hooks;
    _Atomic uint32_t trace_enabled;
    _Atomic uint32_t telemetry_seq;
    _Atomic uint32_t ipc_seq;
    _Atomic uint32_t got_slots_patched;
    _Atomic uint32_t kmem_unprot_calls;
    _Atomic uint32_t apr_bypass_count;
    pvfs_abi_t       abi;
    uint32_t         mode_flags;
    int              ctrl_sock;
    int              shm_fd;
    size_t           arena_size;
    uint32_t         pool_count;
    int              worker_socks[PVFS_MAX_POOL_SOCKS];
    pthread_mutex_t  worker_locks[PVFS_MAX_POOL_SOCKS];
    pthread_mutex_t  ctrl_lock;
    pthread_mutex_t  fdtable_lock;
    pthread_mutex_t  stream_locks[PVFS_DIR_POOL_SIZE];
    bool             stream_locks_init;
    _Atomic(const pvfs_arena_header_t *) arena;
    pvfs_fdtable_t   fdtable;
    pvfs_ring_t      ring;
    pvfs_orig_ops_t  orig;
    char             host_ip[64];
    uint16_t         host_udp_port;
    char             plan_b_empty_dir[PVFS_MAX_PATH];
} pvfs_hook_ctx_t;

extern pvfs_hook_ctx_t g_pvfs;
extern _Thread_local uint32_t g_pvfs_tls_in_hook;

/*
 * Race-free hook entry/exit gate (BUG-010):
 * Guarantees pvfs_hook_shutdown() never unmaps g_pvfs.arena or destroys
 * worker locks while any thread is executing inside a hook body.
 */
static inline bool pvfs_hook_enter(void) {
    if (g_pvfs_tls_in_hook != 0U) {
        return false;
    }
    if (atomic_load_explicit(&g_pvfs.active, memory_order_acquire) == 0U) {
        return false;
    }
    atomic_fetch_add_explicit(&g_pvfs.in_flight_hooks, 1U, memory_order_seq_cst);
    if (atomic_load_explicit(&g_pvfs.active, memory_order_seq_cst) == 0U) {
        atomic_fetch_sub_explicit(&g_pvfs.in_flight_hooks, 1U, memory_order_seq_cst);
        return false;
    }
    g_pvfs_tls_in_hook++;
    return true;
}

static inline void pvfs_hook_leave(void) {
    g_pvfs_tls_in_hook--;
    atomic_fetch_sub_explicit(&g_pvfs.in_flight_hooks, 1U, memory_order_seq_cst);
}

void     pvfs_hook_emit_event(pvfs_event_op_t op, pvfs_event_result_t result, const char *path, uint16_t latency_ns);
uint64_t pvfs_now_ns(void);

int  pvfs_telemetry_start(const char *host_ip, uint16_t port);
void pvfs_telemetry_stop(void);

/* Phase 2 IPC Client (SOCK_SEQPACKET Pool + PROT_READ Arena Handshake + Plan B fallback) */
uint32_t pvfs_ipc_pick_worker_slot(uint32_t pool_count);
int  pvfs_ipc_handshake(int ctrl_sock, size_t arena_size);
int  pvfs_ipc_open_entry(uint32_t entry_id, int open_flags, const char *plan_b_path, int *out_errno);
int  pvfs_ipc_open_vdir(int *out_errno);
void pvfs_ipc_close_all(void);

/* Hybrid Universal GOT Walker (ELF64 PT_DYNAMIC + Lazy PLT + Unhook Restore) */
typedef struct {
    const char *symbol_name;
    void       *orig_addr;
    void       *hook_addr;
} pvfs_got_binding_t;

int  pvfs_got_install_bindings(const pvfs_got_binding_t *bindings, size_t count);
int  pvfs_got_repatch_new_modules(void);
int  pvfs_got_patch_elf_module(
        uintptr_t load_bias,
        const void *elf_header,
        const pvfs_got_binding_t *bindings,
        size_t count);
int  pvfs_got_patch_range(
        uintptr_t got_start,
        uintptr_t got_end,
        const pvfs_got_binding_t *bindings,
        size_t count);
int  pvfs_got_restore_all(void);

/* Hook lifecycle */
int  pvfs_hook_init_tracer(const char *host_ip, uint16_t udp_port, bool try_daemon_ipc);
int  pvfs_hook_init_with_sock(const char *sock_path, size_t arena_size, const char *host_ip, uint16_t udp_port);
void pvfs_hook_shutdown(void);

/* Hooked POSIX & Sony entry points */
int     pvfs_hook_open(const char *path, int flags, ...);
int     pvfs_hook_openat(int dirfd, const char *path, int flags, ...);
int     pvfs_hook_stat(const char *path, struct stat *sb);
int     pvfs_hook_lstat(const char *path, struct stat *sb);
int     pvfs_hook_fstatat(int dirfd, const char *path, struct stat *sb, int flags);
int     pvfs_hook_access(const char *path, int mode);
int     pvfs_hook_close(int fd);
int     pvfs_hook_dup(int oldfd);
int     pvfs_hook_dup2(int oldfd, int newfd);
int     pvfs_hook_fcntl(int fd, int cmd, ...);
int64_t pvfs_hook_lseek(int fd, int64_t offset, int whence);
int     pvfs_hook_chdir(const char *path);
int64_t pvfs_hook_getdents(int fd, char *buf, size_t nbytes);
int     pvfs_hook_getdirentries(int fd, char *buf, int nbytes, long *basep);
void   *pvfs_hook_dlopen(const char *path, int mode);

int     pvfs_hook_sceKernelOpen(const char *path, int flags, uint16_t mode);
int     pvfs_hook_sceKernelClose(int fd);
int64_t pvfs_hook_sceKernelLseek(int fd, int64_t offset, int whence);
int     pvfs_hook_sceKernelStat(const char *path, void *sb);
int     pvfs_hook_sceKernelLstat(const char *path, void *sb);
int     pvfs_hook_sceKernelFstat(int fd, void *sb);
int     pvfs_hook_sceKernelGetdents(int fd, char *buf, int nbytes);
int     pvfs_hook_sceKernelGetdirentries(int fd, char *buf, int nbytes, long *basep);
int     pvfs_hook_sceKernelLoadStartModule(
            const char *path, size_t args, const void *argp,
            uint32_t flags, void *opt, int *res);
int     pvfs_hook_sceAprResolveFilepathsToIds(
            const char *const *paths, uint32_t count, uint32_t *out_ids, uint32_t *out_err_idx);
int     pvfs_hook_sceAprResolveFilepathsWithPrefixToIds(
            const char *prefix, const char *const *paths, uint32_t count,
            uint32_t *out_ids, uint32_t *out_err_idx);
