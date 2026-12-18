/*
 * PhantomVFS Spike PoC 1 (Phase -1):
 * Verifies Plan A (AF_UNIX + SOCK_SEQPACKET + SCM_RIGHTS FD & PROT_READ shm_fd passing)
 * across the PS5 FreeBSD Jail boundary, with automatic detection for Plan B fallback.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>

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
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    return (sendmsg(sock, &msg, 0) == 1) ? 0 : -errno;
}

int pvfs_spike_recv_fd(int sock, int *out_fd) {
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

    ssize_t n = recvmsg(sock, &msg, 0);
    if (n <= 0) {
        return (n == 0) ? -ECONNRESET : -errno;
    }

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
        return -EPROTO;
    }
    memcpy(out_fd, CMSG_DATA(cmsg), sizeof(int));
    return 0;
}

int pvfs_spike_client_probe(const char *sock_path) {
    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (s < 0) {
        printf("[PVFS-SPIKE] socket(AF_UNIX, SOCK_SEQPACKET) failed: errno=%d\n", errno);
        return -errno;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path ? sock_path : "/tmp/.pvfs_ipc", sizeof(addr.sun_path) - 1);

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        printf("[PVFS-SPIKE] connect(%s) failed: errno=%d\n", addr.sun_path, errno);
        close(s);
        return -errno;
    }

    int rx_fd = -1;
    int rc = pvfs_spike_recv_fd(s, &rx_fd);
    if (rc == 0 && rx_fd >= 0) {
        void *p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, rx_fd, 0);
        printf("[PVFS-SPIKE] PLAN A OK! rx_fd=%d mmap=%p (errno=%d)\n",
               rx_fd, p, (p == MAP_FAILED) ? errno : 0);
        if (p != MAP_FAILED) {
            munmap(p, 4096);
        }
        close(rx_fd);
    } else {
        printf("[PVFS-SPIKE] SCM_RIGHTS failed rc=%d -> switch to PLAN B (/data staging)\n", rc);
    }

    close(s);
    return rc;
}
