/*
 * PhantomVFS Phase 2: Hook-side SOCK_SEQPACKET IPC Client
 * - Performs PVFS_IPC_HELLO: receives shm_fd (mapped 100% PROT_READ!) + worker socket pool
 * - Routes PVFS_IPC_OPEN_ENTRY across worker pool via (tid % pool_count) with per-slot lock
 * - Supports automatic Plan B direct staging fallback if PVFS_MODE_PLAN_B_DATA is active
 */
#define _POSIX_C_SOURCE 200809L
#include "pvfs_hook.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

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

    ssize_t n = recvmsg(sock, &msg, 0);
    if (n != (ssize_t)len) {
        return (n < 0) ? -errno : -ECONNRESET;
    }

    size_t nf = 0U;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        size_t data_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
        nf = data_bytes / sizeof(int);
        if (nf > max_fds) nf = max_fds;
        memcpy(out_fds, CMSG_DATA(cmsg), nf * sizeof(int));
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

    if (send(ctrl_sock, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
        return -errno;
    }

    pvfs_ipc_resp_t resp;
    int rx_fds[16];
    size_t n_fds = 0U;
    int rc = recv_seq_with_fds(ctrl_sock, &resp, sizeof(resp), rx_fds, 16U, &n_fds);
    if (rc != 0) return rc;
    if (resp.status_errno != 0 || n_fds < 1U) {
        return (resp.status_errno != 0) ? -resp.status_errno : -EPROTO;
    }

    int shm_fd = rx_fds[0];
    /* Strictly PROT_READ inside game process (zero writes, zero SIGSEGV, zero deadlock!) */
    void *mapped = mmap(NULL, arena_size, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (mapped == MAP_FAILED) {
        int e = errno;
        for (size_t i = 0; i < n_fds; ++i) close(rx_fds[i]);
        return -e;
    }

    g_pvfs.shm_fd     = shm_fd;
    g_pvfs.arena_size = arena_size;
    g_pvfs.arena      = (const pvfs_arena_header_t *)mapped;
    g_pvfs.mode_flags = resp.mode_flags;

    uint32_t pcount = 0U;
    for (size_t i = 1U; i < n_fds && pcount < PVFS_MAX_POOL_SOCKS; ++i) {
        g_pvfs.worker_socks[pcount] = rx_fds[i];
        pthread_mutex_init(&g_pvfs.worker_locks[pcount], NULL);
        pcount++;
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

    /* Plan B fallback: direct read-only open from staging path */
    if ((g_pvfs.mode_flags & PVFS_MODE_PLAN_B_DATA) != 0U && plan_b_path && plan_b_path[0] != '\0') {
        int fd = g_pvfs.orig.real_open ? g_pvfs.orig.real_open(plan_b_path, O_RDONLY) : open(plan_b_path, O_RDONLY);
        if (fd < 0 && out_errno) *out_errno = errno;
        return fd;
    }

    if (g_pvfs.pool_count == 0U) {
        if (out_errno) *out_errno = ENOTCONN;
        return -1;
    }

    uint32_t slot = (uint32_t)((uintptr_t)pthread_self() % (uintptr_t)g_pvfs.pool_count);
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
    if (send(sock, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
        err = errno;
    } else {
        pvfs_ipc_resp_t resp;
        size_t nf = 0U;
        int rc = recv_seq_with_fds(sock, &resp, sizeof(resp), &rx_fd, 1U, &nf);
        if (rc != 0) {
            err = -rc;
        } else if (resp.status_errno != 0) {
            err = resp.status_errno;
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
    if (g_pvfs.pool_count == 0U) {
        if (out_errno) *out_errno = ENOTCONN;
        return -1;
    }

    uint32_t slot = (uint32_t)((uintptr_t)pthread_self() % (uintptr_t)g_pvfs.pool_count);
    pthread_mutex_lock(&g_pvfs.worker_locks[slot]);

    int sock = g_pvfs.worker_socks[slot];
    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op      = PVFS_IPC_OPEN_VDIR;
    req.req_seq = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;

    int rx_fd = -1;
    int err = 0;
    if (send(sock, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
        err = errno;
    } else {
        pvfs_ipc_resp_t resp;
        size_t nf = 0U;
        int rc = recv_seq_with_fds(sock, &resp, sizeof(resp), &rx_fd, 1U, &nf);
        if (rc != 0) {
            err = -rc;
        } else if (resp.status_errno != 0) {
            err = resp.status_errno;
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
    if (g_pvfs.arena && g_pvfs.arena_size > 0U) {
        munmap((void *)g_pvfs.arena, g_pvfs.arena_size);
        g_pvfs.arena = NULL;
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
