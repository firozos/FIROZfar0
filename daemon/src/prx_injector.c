/*
 * PhantomVFS Stage 2: Standalone kstuff-Only PRX Injector (Zero etaHEN Dependency)
 *
 * Architecture:
 * - Stages the embedded FSELF PRX atomically into /mnt/sandbox/<TID>/tmp/.pvfs_hook.prx
 *   with explicit chmod(0755).
 * - Tracks injected PIDs so a running game is injected strictly ONCE (zero double-inject).
 * - Immediately unlink()s the staged PRX after remote load (whether success or failure).
 * - On PS5 (__PROSPERO__/__PS5__): discovers game PID via sysctl KERN_PROC_PROC (never
 *   targeting system daemons or phantom-daemon itself) and loads the PRX via ps5-payload-sdk
 *   ptrace + dynamic libkernel sceKernelLoadStartModule resolution (zero hardcoded FW offsets).
 * - On Linux host: full state machine is 100% unit-testable via pvfs_injector_ops_t callbacks.
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "pvfs_daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__PROSPERO__) || defined(__PS5__)
#include <dlfcn.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <machine/reg.h>

static bool is_system_process_name(const char *comm) {
    if (!comm || comm[0] == '\0') return true;
    static const char *const k_skip[] = {
        "kernel", "init", "SceSysCore", "SceShellCore", "SceShellUI",
        "SceRedisServer", "SceVdecProxy", "SceVencProxy", "SceSpZeroConf",
        "SceRemotePlay", "phantom-daemon", "elfldr", "kstuff", "etaHEN"
    };
    for (size_t i = 0; i < sizeof(k_skip) / sizeof(k_skip[0]); ++i) {
        if (strcmp(comm, k_skip[i]) == 0) return true;
    }
    return false;
}

static int ps5_default_find_game_pid(const char *title_id, const char *sandbox_dir, void *user_ctx) {
    (void)sandbox_dir;
    (void)user_ctx;

    int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC };
    size_t len = 0U;
    if (sysctl(mib, 3, NULL, &len, NULL, 0) != 0 || len == 0U) {
        return -ESRCH;
    }
    len += len / 4U + 4096U;
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(len);
    if (!procs) return -ENOMEM;

    if (sysctl(mib, 3, procs, &len, NULL, 0) != 0) {
        free(procs);
        return -ESRCH;
    }

    int self_pid = (int)getpid();
    int found_pid = -ESRCH;
    size_t count = len / sizeof(struct kinfo_proc);

    for (size_t i = 0; i < count; ++i) {
        int pid = (int)procs[i].ki_pid;
        if (pid <= 1 || pid == self_pid) continue;
        if (is_system_process_name(procs[i].ki_comm)) continue;

        /* Prefer exact Title ID match in comm/args or eboot.bin */
        if ((title_id && title_id[0] != '\0' && strstr(procs[i].ki_comm, title_id) != NULL) ||
            strcmp(procs[i].ki_comm, "eboot.bin") == 0) {
            found_pid = pid;
            break;
        }
    }

    free(procs);
    return found_pid;
}

static int ptrace_write_mem(int pid, uintptr_t addr, const void *buf, size_t len) {
    struct ptrace_io_desc iod;
    memset(&iod, 0, sizeof(iod));
    iod.piod_op   = PIOD_WRITE_D;
    iod.piod_offs = (void *)addr;
    iod.piod_addr = (void *)(uintptr_t)buf;
    iod.piod_len  = len;
    return (ptrace(PT_IO, pid, (caddr_t)&iod, 0) == 0) ? 0 : -errno;
}

static int ps5_default_remote_load_prx(int target_pid, const char *sandbox_rel_path, void *user_ctx) {
    (void)user_ctx;
    if (target_pid <= 1 || !sandbox_rel_path || sandbox_rel_path[0] == '\0') {
        return -EINVAL;
    }

    /*
     * Resolve sceKernelLoadStartModule dynamically via dlsym (zero hardcoded FW offsets!).
     * On PS5, libkernel is mapped at a shared ASLR slide across userland processes within
     * the same boot session, so the symbol pointer resolves cleanly.
     */
    void *load_fn = dlsym(RTLD_DEFAULT, "sceKernelLoadStartModule");
    if (!load_fn) {
        return -ENOSYS;
    }

    if (ptrace(PT_ATTACH, target_pid, NULL, 0) != 0) {
        return -errno;
    }

    int status = 0;
    if (waitpid(target_pid, &status, 0) < 0) {
        int e = errno;
        (void)ptrace(PT_DETACH, target_pid, (caddr_t)1, 0);
        return -e;
    }

    struct reg saved_regs;
    if (ptrace(PT_GETREGS, target_pid, (caddr_t)&saved_regs, 0) != 0) {
        int e = errno;
        (void)ptrace(PT_DETACH, target_pid, (caddr_t)1, 0);
        return -e;
    }

    /*
     * Allocate scratch space below target RSP (past 128B System V red zone):
     * [rsp - 512]: NUL-terminated "/tmp/.pvfs_hook.prx"
     * [rsp - 528]: 2-byte INT3 trap stub (0xCC, 0xCC) used as synthetic return address
     */
    uintptr_t scratch_str  = ((uintptr_t)saved_regs.r_rsp - 512U) & ~15ULL;
    uintptr_t scratch_ret  = scratch_str - 16U;
    uint8_t   int3_stub[8] = { 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC };
    size_t    path_len     = strlen(sandbox_rel_path) + 1U;

    int rc = ptrace_write_mem(target_pid, scratch_str, sandbox_rel_path, path_len);
    if (rc == 0) {
        rc = ptrace_write_mem(target_pid, scratch_ret, int3_stub, sizeof(int3_stub));
    }

    if (rc == 0) {
        /* Push synthetic return address (scratch_ret) onto 16-byte aligned call stack */
        uintptr_t call_rsp = scratch_ret - 8U;
        uint64_t ret_addr = (uint64_t)scratch_ret;
        rc = ptrace_write_mem(target_pid, call_rsp, &ret_addr, sizeof(ret_addr));

        if (rc == 0) {
            struct reg call_regs = saved_regs;
            call_regs.r_rip = (int64_t)(uintptr_t)load_fn;
            call_regs.r_rsp = (int64_t)call_rsp;
            call_regs.r_rdi = (int64_t)scratch_str; /* path */
            call_regs.r_rsi = 0;                    /* args */
            call_regs.r_rdx = 0;                    /* argp */
            call_regs.r_rcx = 0;                    /* flags */
            call_regs.r_r8  = 0;                    /* opt */
            call_regs.r_r9  = 0;                    /* res */

            if (ptrace(PT_SETREGS, target_pid, (caddr_t)&call_regs, 0) != 0) {
                rc = -errno;
            } else if (ptrace(PT_CONTINUE, target_pid, (caddr_t)1, 0) != 0) {
                rc = -errno;
            } else if (waitpid(target_pid, &status, 0) < 0) {
                rc = -errno;
            } else {
                struct reg res_regs;
                if (ptrace(PT_GETREGS, target_pid, (caddr_t)&res_regs, 0) == 0) {
                    int mod_handle = (int)res_regs.r_rax;
                    rc = (mod_handle >= 0) ? 0 : mod_handle;
                } else {
                    rc = -errno;
                }
            }
        }
    }

    /* Always restore original registers & detach cleanly */
    (void)ptrace(PT_SETREGS, target_pid, (caddr_t)&saved_regs, 0);
    (void)ptrace(PT_DETACH, target_pid, (caddr_t)1, 0);
    return rc;
}
#else
static int host_default_find_game_pid(const char *title_id, const char *sandbox_dir, void *user_ctx) {
    (void)title_id;
    (void)sandbox_dir;
    (void)user_ctx;
    return -ESRCH;
}

static int host_default_remote_load_prx(int target_pid, const char *sandbox_rel_path, void *user_ctx) {
    (void)target_pid;
    (void)sandbox_rel_path;
    (void)user_ctx;
    return -ENOSYS;
}
#endif

void pvfs_injector_init(pvfs_injector_t *inj, bool etahen_mode, const pvfs_injector_ops_t *custom_ops) {
    if (!inj) return;
    memset(inj, 0, sizeof(*inj));
    inj->etahen_mode = etahen_mode;
    inj->last_injected_pid = -1;
    inj->last_inject_rc = 0;

    if (custom_ops) {
        inj->ops = *custom_ops;
    } else {
#if defined(__PROSPERO__) || defined(__PS5__)
        inj->ops.find_game_pid   = ps5_default_find_game_pid;
        inj->ops.remote_load_prx = ps5_default_remote_load_prx;
#else
        inj->ops.find_game_pid   = host_default_find_game_pid;
        inj->ops.remote_load_prx = host_default_remote_load_prx;
#endif
        inj->ops.user_ctx = NULL;
    }
}

bool pvfs_injector_was_pid_injected(const pvfs_injector_t *inj, int pid) {
    if (!inj || pid <= 0) return false;
    uint32_t n = (inj->injected_count < 64U) ? inj->injected_count : 64U;
    for (uint32_t i = 0; i < n; ++i) {
        if (inj->injected_pids[i] == pid) {
            return true;
        }
    }
    return false;
}

static void record_injected_pid(pvfs_injector_t *inj, int pid) {
    if (!inj || pid <= 0) return;
    if (pvfs_injector_was_pid_injected(inj, pid)) return;
    uint32_t slot = inj->injected_count % 64U;
    inj->injected_pids[slot] = pid;
    inj->injected_count++;
}

static int stage_prx_atomic(const char *staged_path, const uint8_t *prx_bytes, size_t prx_len) {
    char tmp_path[PVFS_MAX_PATH];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%.990s.tmp", staged_path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) return -errno;

    size_t rem = prx_len;
    const uint8_t *p = prx_bytes;
    while (rem > 0U) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp_path);
            return -e;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }

    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp_path);
        return -e;
    }
    close(fd);

    if (chmod(tmp_path, 0755) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    if (rename(tmp_path, staged_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    return 0;
}

int pvfs_injector_inject_sandbox(
    pvfs_injector_t *inj,
    const char *title_id,
    const char *sandbox_dir,
    const uint8_t *prx_bytes,
    size_t prx_len,
    int *out_pid
) {
    if (out_pid) *out_pid = -1;
    if (!inj || !title_id || !sandbox_dir || !prx_bytes || prx_len == 0U) {
        return -EINVAL;
    }
    if (!inj->ops.find_game_pid || !inj->ops.remote_load_prx) {
        inj->last_inject_rc = -ENOSYS;
        return -ENOSYS;
    }

    int pid = inj->ops.find_game_pid(title_id, sandbox_dir, inj->ops.user_ctx);
    if (pid <= 1 || pid == (int)getpid()) {
        inj->last_inject_rc = (pid < 0) ? pid : -ESRCH;
        return inj->last_inject_rc;
    }
    if (out_pid) *out_pid = pid;

    /* Strictly inject each running game PID once (zero double-injection!) */
    if (pvfs_injector_was_pid_injected(inj, pid)) {
        inj->last_injected_pid = pid;
        inj->last_inject_rc = 0;
        return 0;
    }

    char staged_path[PVFS_MAX_PATH];
    int sn = snprintf(staged_path, sizeof(staged_path), "%.950s/tmp/.pvfs_hook.prx", sandbox_dir);
    if (sn <= 0 || (size_t)sn >= sizeof(staged_path)) {
        inj->last_inject_rc = -ENAMETOOLONG;
        return -ENAMETOOLONG;
    }

    int rc = stage_prx_atomic(staged_path, prx_bytes, prx_len);
    if (rc != 0) {
        inj->last_injected_pid = pid;
        inj->last_inject_rc = rc;
        return rc;
    }

    rc = inj->ops.remote_load_prx(pid, "/tmp/.pvfs_hook.prx", inj->ops.user_ctx);

    /* Always unlink staged PRX immediately after load attempt */
    (void)unlink(staged_path);

    inj->last_injected_pid = pid;
    inj->last_inject_rc = rc;
    if (rc == 0) {
        record_injected_pid(inj, pid);
    }
    return rc;
}
