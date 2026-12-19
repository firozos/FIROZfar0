/*
 * PhantomVFS Stage 2: Hook-side SOCK_SEQPACKET IPC Client
 * - Performs PVFS_IPC_HELLO: receives shm_fd (mapped 100% PROT_READ!) + worker socket pool
 * - Routes PVFS_IPC_OPEN_ENTRY / OPEN_VDIR across worker pool via SplitMix64 hash of pthread_self()
 * - Preserves O_CLOEXEC on received SCM_RIGHTS FDs (MSG_CMSG_CLOEXEC + fcntl fallback)
 * - Supports automatic Plan B direct staging fallback for BOTH open_entry and open_vdir
 * - Closes all unused/error rx_fds to guarantee zero FD leaks
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_hook.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * SplitMix64 avalanche hash on pthread_self() (BUG-023):
 * Prevents 16B/4KB pointer alignment from collapsing all threads onto worker_socks[0].
 */
uint32_t pvfs_ipc_pick_worker_slot(uint32_t pool_count) {
    if (pool_count <= 1U) {
        return 0U;
    }
    uint64_t x = (uint64_t)(uintptr_t)pthread_self();
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return (uint32_t)(x % (uint64_t)pool_count);
}

static void ensure_cloexec(int fd) {
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFD);
    if (fl >= 0 && (fl & FD_CLOEXEC) == 0) {
        (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
}

static int recv_seq_with_fds(int sock, void *payload, size_t len, int *out_fds, size_t max_fds, size_t *out_n_fds) {
    struct iovec iov = { .iov_base = payload, .iov_len = len };
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * 16U)];
    memset(cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    int recv_flags = 0;
#ifdef MSG_CMSG_CLOEXEC
    recv_flags |= MSG_CMSG_CLOEXEC;
#endif

    ssize_t n;
    do {
        n = recvmsg(sock, &msg, recv_flags);
    } while (n < 0 && errno == EINTR);

    if (n != (ssize_t)len) {
        /* Close any FDs that may have arrived in a truncated/errored message */
        if (n >= 0) {
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    size_t cnt = (size_t)(cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                    int tmp[16];
                    if (cnt > 16U) cnt = 16U;
                    memcpy(tmp, CMSG_DATA(cm), cnt * sizeof(int));
                    for (size_t i = 0; i < cnt; ++i) close(tmp[i]);
                }
            }
        }
        return (n < 0) ? -errno : -ECONNRESET;
    }

    size_t nf = 0U;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
            size_t data_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
            size_t total_fds = data_bytes / sizeof(int);
            for (size_t i = 0; i < total_fds; ++i) {
                int fd = -1;
                memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
                if (fd < 0) continue;
                ensure_cloexec(fd);
                if (nf < max_fds) {
                    out_fds[nf++] = fd;
                } else {
                    close(fd); /* Never leak excess FDs */
                }
            }
        }
    }
    if (out_n_fds) *out_n_fds = nf;
    return 0;
}

int pvfs_ipc_handshake(int ctrl_sock, size_t arena_size) {
    if (ctrl_sock < 0 || arena_size < 4096U) return -EINVAL;

    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op = PVFS_IPC_HELLO;
    req.req_seq = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;

    if (send(ctrl_sock, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
        return -errno;
    }

    pvfs_ipc_resp_t resp;
    int rx_fds[16];
    size_t n_fds = 0U;
    int rc = recv_seq_with_fds(ctrl_sock, &resp, sizeof(resp), rx_fds, 16U, &n_fds);
    if (rc != 0) return rc;
    if (resp.status_errno != 0 || n_fds < 1U) {
        /* Close all received FDs on handshake error (BUG-024) */
        for (size_t i = 0; i < n_fds; ++i) {
            if (rx_fds[i] >= 0) close(rx_fds[i]);
        }
        return (resp.status_errno != 0) ? -resp.status_errno : -EPROTO;
    }

    int shm_fd = rx_fds[0];
    /* Strictly PROT_READ inside game process (zero writes, zero SIGSEGV, zero deadlock!) */
    void *mapped = mmap(NULL, arena_size, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (mapped == MAP_FAILED) {
        int e = errno;
        for (size_t i = 0; i < n_fds; ++i) {
            if (rx_fds[i] >= 0) close(rx_fds[i]);
        }
        return -e;
    }

    g_pvfs.shm_fd     = shm_fd;
    g_pvfs.arena_size = arena_size;
    atomic_store_explicit(&g_pvfs.arena, (const pvfs_arena_header_t *)mapped, memory_order_release);
    g_pvfs.mode_flags = resp.mode_flags;

    uint32_t pcount = 0U;
    for (size_t i = 1U; i < n_fds; ++i) {
        if (pcount < PVFS_MAX_POOL_SOCKS) {
            g_pvfs.worker_socks[pcount] = rx_fds[i];
            pthread_mutex_init(&g_pvfs.worker_locks[pcount], NULL);
            pcount++;
        } else if (rx_fds[i] >= 0) {
            close(rx_fds[i]); /* Close excess worker sockets cleanly */
        }
    }
    g_pvfs.pool_count = pcount;
    return 0;
}

int pvfs_ipc_open_entry(uint32_t entry_id, int open_flags, const char *plan_b_path, int *out_errno) {
    /* Strict read-only guard before even touching IPC */
    if ((open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) {
        if (out_errno) *out_errno = EROFS;
        return -1;
    }

    /* Plan B fallback: direct read-only open from staging path (preserving O_CLOEXEC) */
    if ((g_pvfs.mode_flags & PVFS_MODE_PLAN_B_DATA) != 0U && plan_b_path && plan_b_path[0] != '\0') {
        int safe_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NONBLOCK
        if ((open_flags & O_NONBLOCK) != 0) safe_flags |= O_NONBLOCK;
#endif
#ifdef O_DIRECTORY
        if ((open_flags & O_DIRECTORY) != 0) safe_flags |= O_DIRECTORY;
#endif
        int fd = g_pvfs.orig.real_open ? g_pvfs.orig.real_open(plan_b_path, safe_flags)
                                       : open(plan_b_path, safe_flags);
        if (fd < 0 && out_errno) *out_errno = errno;
        if (fd >= 0) ensure_cloexec(fd);
        return fd;
    }

    if (g_pvfs.pool_count == 0U) {
        if (out_errno) *out_errno = ENOTCONN;
        return -1;
    }

    uint32_t slot = pvfs_ipc_pick_worker_slot(g_pvfs.pool_count);
    pthread_mutex_lock(&g_pvfs.worker_locks[slot]);

    int sock = g_pvfs.worker_socks[slot];
    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op         = PVFS_IPC_OPEN_ENTRY;
    req.req_seq    = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;
    req.entry_id   = entry_id;
    req.open_flags = open_flags;

    int rx_fd = -1;
    int err = 0;
    if (send(sock, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
        err = errno;
    } else {
        pvfs_ipc_resp_t resp;
        size_t nf = 0U;
        int rc = recv_seq_with_fds(sock, &resp, sizeof(resp), &rx_fd, 1U, &nf);
        if (rc != 0) {
            err = -rc;
        } else if (resp.status_errno != 0) {
            err = resp.status_errno;
            if (rx_fd >= 0) {
                close(rx_fd);
                rx_fd = -1;
            }
        } else if (nf == 0U || rx_fd < 0) {
            err = EPROTO;
        }
    }

    pthread_mutex_unlock(&g_pvfs.worker_locks[slot]);
    if (err != 0) {
        if (out_errno) *out_errno = err;
        return -1;
    }
    return rx_fd;
}

int pvfs_ipc_open_vdir(int *out_errno) {
    /* Plan B fallback: open an empty read-only directory without requiring sockets (BUG-024) */
    if ((g_pvfs.mode_flags & PVFS_MODE_PLAN_B_DATA) != 0U) {
        const char *vdir_path = (g_pvfs.plan_b_empty_dir[0] != '\0')
                                    ? g_pvfs.plan_b_empty_dir
                                    : "/tmp";
        int fd = g_pvfs.orig.real_open
                     ? g_pvfs.orig.real_open(vdir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                     : open(vdir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0 && out_errno) *out_errno = errno;
        if (fd >= 0) ensure_cloexec(fd);
        return fd;
    }

    if (g_pvfs.pool_count == 0U) {
        if (out_errno) *out_errno = ENOTCONN;
        return -1;
    }

    uint32_t slot = pvfs_ipc_pick_worker_slot(g_pvfs.pool_count);
    pthread_mutex_lock(&g_pvfs.worker_locks[slot]);

    int sock = g_pvfs.worker_socks[slot];
    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op      = PVFS_IPC_OPEN_VDIR;
    req.req_seq = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;

    int rx_fd = -1;
    int err = 0;
    if (send(sock, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
        err = errno;
    } else {
        pvfs_ipc_resp_t resp;
        size_t nf = 0U;
        int rc = recv_seq_with_fds(sock, &resp, sizeof(resp), &rx_fd, 1U, &nf);
        if (rc != 0) {
            err = -rc;
        } else if (resp.status_errno != 0) {
            err = resp.status_errno;
            if (rx_fd >= 0) {
                close(rx_fd);
                rx_fd = -1;
            }
        } else if (nf == 0U || rx_fd < 0) {
            err = EPROTO;
        }
    }

    pthread_mutex_unlock(&g_pvfs.worker_locks[slot]);
    if (err != 0) {
        if (out_errno) *out_errno = err;
        return -1;
    }
    return rx_fd;
}

void pvfs_ipc_close_all(void) {
    const pvfs_arena_header_t *arena = atomic_exchange_explicit(&g_pvfs.arena, NULL, memory_order_acq_rel);
    if (arena && g_pvfs.arena_size > 0U) {
        union { const void *c; void *m; } u = { .c = arena };
        munmap(u.m, g_pvfs.arena_size);
        g_pvfs.arena_size = 0U;
    }
    if (g_pvfs.shm_fd >= 0) {
        close(g_pvfs.shm_fd);
        g_pvfs.shm_fd = -1;
    }
    for (uint32_t i = 0; i < g_pvfs.pool_count; ++i) {
        if (g_pvfs.worker_socks[i] >= 0) {
            close(g_pvfs.worker_socks[i]);
            g_pvfs.worker_socks[i] = -1;
        }
        pthread_mutex_destroy(&g_pvfs.worker_locks[i]);
    }
    g_pvfs.pool_count = 0U;
}
