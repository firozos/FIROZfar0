/*
 * PhantomVFS Spike PoC 1 (Phase -1, Stage 2 Hardened — BUG-043):
 * Verifies Plan A (AF_UNIX + SOCK_SEQPACKET + SCM_RIGHTS FD & PROT_READ shm_fd passing)
 * across the PS5 FreeBSD Jail boundary, with automatic detection for Plan B fallback.
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define PVFS_SPIKE_MMAP_SIZE 0x4000U /* PS5 16KB page size */

int pvfs_spike_send_fd(int sock, int fd_to_send) {
    char dummy = 'P';
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = u.buf;
    msg.msg_controllen = sizeof(u.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) return -EINVAL;
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    ssize_t n;
    do {
        n = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return (n == 1) ? 0 : -errno;
}

int pvfs_spike_recv_fd(int sock, int *out_fd) {
    if (!out_fd) return -EINVAL;
    *out_fd = -1;

    char dummy = 0;
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = u.buf;
    msg.msg_controllen = sizeof(u.buf);

    int flags = 0;
#ifdef MSG_CMSG_CLOEXEC
    flags |= MSG_CMSG_CLOEXEC;
#endif
    ssize_t n;
    do {
        n = recvmsg(sock, &msg, flags);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
        return (n == 0) ? -ECONNRESET : -errno;
    }

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
        return -EPROTO;
    }

    int rx_fd = -1;
    memcpy(&rx_fd, CMSG_DATA(cmsg), sizeof(int));
    if (rx_fd >= 0) {
        int fl = fcntl(rx_fd, F_GETFD);
        if (fl >= 0) (void)fcntl(rx_fd, F_SETFD, fl | FD_CLOEXEC);
    }
    *out_fd = rx_fd;
    return 0;
}

int pvfs_spike_client_probe(const char *sock_path) {
    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (s < 0) {
        int saved = errno;
        printf("[PVFS-SPIKE] socket(AF_UNIX, SOCK_SEQPACKET) failed: errno=%d\n", saved);
        return -saved;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path ? sock_path : "/tmp/.pvfs_ipc", sizeof(addr.sun_path) - 1U);

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        printf("[PVFS-SPIKE] connect(%s) failed: errno=%d\n", addr.sun_path, saved);
        close(s);
        return -saved;
    }

    int rx_fd = -1;
    int rc = pvfs_spike_recv_fd(s, &rx_fd);
    if (rc == 0 && rx_fd >= 0) {
        void *p = mmap(NULL, PVFS_SPIKE_MMAP_SIZE, PROT_READ, MAP_SHARED, rx_fd, 0);
        int saved = (p == MAP_FAILED) ? errno : 0;
        printf("[PVFS-SPIKE] PLAN A OK! rx_fd=%d mmap=%p (16KB, errno=%d)\n",
               rx_fd, p, saved);
        if (p != MAP_FAILED) {
            munmap(p, PVFS_SPIKE_MMAP_SIZE);
        }
        close(rx_fd);
    } else {
        printf("[PVFS-SPIKE] SCM_RIGHTS failed rc=%d -> switch to PLAN B (/data staging)\n", rc);
    }

    close(s);
    return rc;
}
