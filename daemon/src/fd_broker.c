/*
 * PhantomVFS Phase 2: FD Broker (Bind-Connect-Unlink + SOCK_SEQPACKET Pool + SCM_RIGHTS)
 * - Immediately unlinks socket file upon accept() -> zero sandbox files left behind!
 * - Creates a pool of SOCK_SEQPACKET worker sockets and passes shm_fd + pool FDs in HELLO
 * - Enforces strict read-only open policy on /app0 (rejects write flags with EROFS)
 * - Serves PVFS_IPC_OPEN_VDIR with a real empty directory FD for purely virtual folders (~mods)
 */
#define _POSIX_C_SOURCE 200809L
#include "pvfs_daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int send_seq_with_fds(int sock, const void *payload, size_t len, const int *fds, size_t fd_count) {
    struct iovec iov = { .iov_base = (void *)payload, .iov_len = len };
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * 16U)];
    memset(cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (fds && fd_count > 0U && fd_count <= 16U) {
        size_t fds_bytes = sizeof(int) * fd_count;
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(fds_bytes);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(fds_bytes);
        memcpy(CMSG_DATA(cmsg), fds, fds_bytes);
    }

    return (sendmsg(sock, &msg, 0) == (ssize_t)len) ? 0 : -errno;
}

int pvfs_broker_init(
    pvfs_broker_t *broker,
    const char *sock_path,
    int shm_fd,
    const char *empty_dir_path,
    pvfs_manifest_catalog_t *catalog,
    uint32_t pool_count
) {
    if (!broker || !sock_path || shm_fd < 0 || !empty_dir_path || !catalog) {
        return -EINVAL;
    }
    memset(broker, 0, sizeof(*broker));
    broker->listen_sock = -1;
    broker->shm_fd = shm_fd;
    broker->catalog = catalog;
    broker->pool_count = (pool_count == 0U || pool_count > 8U) ? PVFS_IPC_POOL_DEFAULT : pool_count;
    snprintf(broker->sock_path, sizeof(broker->sock_path), "%s", sock_path);

    snprintf(broker->empty_dir_path, sizeof(broker->empty_dir_path), "%s", empty_dir_path);
    struct stat dst;
    if (stat(empty_dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        return -ENOTDIR;
    }

    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (s < 0) {
        return -errno;
    }

    unlink(sock_path);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(s, 4) < 0) {
        int e = errno;
        close(s);
        return -e;
    }

    broker->listen_sock = s;
    atomic_store_explicit(&broker->running, 1U, memory_order_release);
    return 0;
}

static void handle_worker_request(pvfs_broker_t *broker, int sock, const pvfs_ipc_req_t *req) {
    pvfs_ipc_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.req_seq = req->req_seq;

    if (req->op == PVFS_IPC_OPEN_ENTRY) {
        /* Strict read-only enforcement on /app0 */
        if ((req->open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) {
            resp.status_errno = EROFS;
            (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
            return;
        }
        char real_path[PVFS_MAX_PATH];
        if (!pvfs_catalog_copy_path(broker->catalog, req->entry_id, real_path, sizeof(real_path)) || real_path[0] == '\0') {
            resp.status_errno = ENOENT;
            (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
            return;
        }
        int fd = open(real_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            resp.status_errno = errno;
            (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
            return;
        }
        resp.status_errno = 0;
        resp.has_fd = 1U;
        (void)send_seq_with_fds(sock, &resp, sizeof(resp), &fd, 1U);
        close(fd);
    } else if (req->op == PVFS_IPC_OPEN_VDIR) {
        /* Return an independent open file description for each purely virtual dir (~mods) */
        int dup_dir = open(broker->empty_dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dup_dir < 0) {
            resp.status_errno = errno;
            (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
            return;
        }
        resp.status_errno = 0;
        resp.has_fd = 1U;
        (void)send_seq_with_fds(sock, &resp, sizeof(resp), &dup_dir, 1U);
        close(dup_dir);
    } else if (req->op == PVFS_IPC_KMEM_UNPROT) {
        int rc = pvfs_platform_kmem_unprot_page((int)getpid(), req->arg_addr);
        resp.status_errno = (rc == 0) ? 0 : EACCES;
        (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
    } else if (req->op == PVFS_IPC_HEARTBEAT) {
        if (broker->watchdog && broker->title_id[0] != '\0') {
            (void)pvfs_watchdog_on_heartbeat(broker->watchdog, broker->title_id);
        }
        resp.status_errno = 0;
        (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
    } else {
        resp.status_errno = ENOTSUP;
        (void)send_seq_with_fds(sock, &resp, sizeof(resp), NULL, 0U);
    }
}

int pvfs_broker_serve_one_session(pvfs_broker_t *broker) {
    if (!broker || broker->listen_sock < 0) return -EINVAL;

    int ctrl = accept(broker->listen_sock, NULL, NULL);
    if (ctrl < 0) return -errno;

    /* Bind-Connect-Unlink: remove socket path immediately so zero files remain in sandbox! */
    unlink(broker->sock_path);

    /* Wait for PVFS_IPC_HELLO */
    pvfs_ipc_req_t hello;
    if (recv(ctrl, &hello, sizeof(hello), 0) != (ssize_t)sizeof(hello) ||
        hello.op != PVFS_IPC_HELLO) {
        close(ctrl);
        return -EPROTO;
    }

    /* Create SOCK_SEQPACKET worker pool */
    int srv_socks[8];
    int cli_fds[9]; /* cli_fds[0] = shm_fd, cli_fds[1..pool_count] = worker sockets */
    uint32_t n_pool = broker->pool_count;
    cli_fds[0] = broker->shm_fd;

    for (uint32_t i = 0; i < n_pool; ++i) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) {
            for (uint32_t j = 0; j < i; ++j) {
                close(srv_socks[j]);
                close(cli_fds[j + 1U]);
            }
            close(ctrl);
            return -errno;
        }
        srv_socks[i] = sv[0];
        cli_fds[i + 1U] = sv[1];
    }

    pvfs_ipc_resp_t hresp;
    memset(&hresp, 0, sizeof(hresp));
    hresp.status_errno = 0;
    hresp.req_seq      = hello.req_seq;
    hresp.mode_flags   = PVFS_MODE_PLAN_A_SCM;
    hresp.pool_count   = n_pool;
    hresp.has_fd       = 1U;

    int rc = send_seq_with_fds(ctrl, &hresp, sizeof(hresp), cli_fds, (size_t)(n_pool + 1U));
    for (uint32_t i = 0; i < n_pool; ++i) {
        close(cli_fds[i + 1U]);
    }
    if (rc != 0) {
        for (uint32_t i = 0; i < n_pool; ++i) close(srv_socks[i]);
        close(ctrl);
        return rc;
    }

    /* Event loop over ctrl + all worker sockets until client disconnects */
    struct pollfd pfds[9];
    pfds[0].fd = ctrl;
    pfds[0].events = POLLIN;
    for (uint32_t i = 0; i < n_pool; ++i) {
        pfds[i + 1U].fd = srv_socks[i];
        pfds[i + 1U].events = POLLIN;
    }

    while (atomic_load_explicit(&broker->running, memory_order_acquire) != 0U) {
        int pr = poll(pfds, (nfds_t)(n_pool + 1U), 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        bool disconnected = false;
        for (uint32_t i = 0; i < n_pool + 1U; ++i) {
            if ((pfds[i].revents & (POLLHUP | POLLERR)) != 0) {
                if (i == 0U) disconnected = true;
                continue;
            }
            if ((pfds[i].revents & POLLIN) != 0) {
                pvfs_ipc_req_t req;
                ssize_t n = recv(pfds[i].fd, &req, sizeof(req), 0);
                if (n <= 0) {
                    if (i == 0U) disconnected = true;
                    continue;
                }
                if (n == (ssize_t)sizeof(req)) {
                    handle_worker_request(broker, pfds[i].fd, &req);
                }
            }
        }
        if (disconnected) break;
    }

    for (uint32_t i = 0; i < n_pool; ++i) close(srv_socks[i]);
    close(ctrl);
    return 0;
}

void pvfs_broker_close(pvfs_broker_t *broker) {
    if (!broker) return;
    atomic_store_explicit(&broker->running, 0U, memory_order_release);
    if (broker->listen_sock >= 0) {
        close(broker->listen_sock);
        broker->listen_sock = -1;
    }

    if (broker->sock_path[0] != '\0') {
        unlink(broker->sock_path);
    }
}
