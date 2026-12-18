/*
 * PhantomVFS Phase 0 Linux End-to-End Simulator:
 * Spawns a parent "phantom-daemon" process and a child "game" process communicating
 * over real AF_UNIX + SOCK_SEQPACKET + SCM_RIGHTS + PROT_READ shared memory A/B Arena.
 * Proves zero-SIGSEGV PROT_READ Seqlock reads and real FD passing without a PS5!
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "pvfs_ipc.h"
#include "pvfs_manifest.h"

static int send_msg_with_fd(int sock, const void *payload, size_t len, int fd) {
    struct iovec iov = { .iov_base = (void *)payload, .iov_len = len };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fd >= 0) {
        msg.msg_control = u.buf;
        msg.msg_controllen = sizeof(u.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    }
    return (sendmsg(sock, &msg, 0) == (ssize_t)len) ? 0 : -errno;
}

static int recv_msg_with_fd(int sock, void *payload, size_t len, int *out_fd) {
    struct iovec iov = { .iov_base = payload, .iov_len = len };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);

    ssize_t n = recvmsg(sock, &msg, 0);
    if (n != (ssize_t)len) return -EIO;

    *out_fd = -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        memcpy(out_fd, CMSG_DATA(cmsg), sizeof(int));
    }
    return 0;
}

int main(void) {
    /* Create real SOCK_SEQPACKET pair simulating Bind-Connect-Unlink IPC channel */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);

    /* Create real staged mod file on disk */
    const char *mod_content = "PHANTOM_VFS_PERSIAN_SUBTITLE_OK!";
    int mod_fd = memfd_create("pvfs_staged_mod", 0);
    assert(mod_fd >= 0);
    assert(write(mod_fd, mod_content, strlen(mod_content)) == (ssize_t)strlen(mod_content));
    assert(lseek(mod_fd, 0, SEEK_SET) == 0);

    /* Create real shared memory A/B Arena */
    size_t arena_size = 512U * 1024U;
    int shm_fd = memfd_create("pvfs_arena", 0);
    assert(shm_fd >= 0);
    assert(ftruncate(shm_fd, (off_t)arena_size) == 0);

    void *daemon_map = mmap(NULL, arena_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(daemon_map != MAP_FAILED);
    assert(pvfs_arena_init(daemon_map, arena_size, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_build_item_t item = {
        .norm_path = "/app0/Content/Loc/fa.locres",
        .staging_path = "/data/phantom/staging/ff/sub.blob",
        .file_size = strlen(mod_content),
        .mtime_sec = 1766000000,
        .entry_id = 101U,
        .mode = 0100444,
        .type = PVFS_ENTRY_FILE,
        .layer_prio = 30
    };
    assert(pvfs_arena_publish((pvfs_arena_header_t *)daemon_map, &item, 1U, PVFS_FLAG_TRACE) == PVFS_OK);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* === Child Process: Simulated Game (Inside Jail) === */
        close(sv[0]);
        close(mod_fd);
        munmap(daemon_map, arena_size);
        close(shm_fd);

        /* 1. Send HELLO and receive shm_fd via SCM_RIGHTS */
        pvfs_ipc_req_t req = { .op = PVFS_IPC_HELLO, .req_seq = 1 };
        assert(send_msg_with_fd(sv[1], &req, sizeof(req), -1) == 0);

        pvfs_ipc_resp_t resp;
        int rx_shm_fd = -1;
        assert(recv_msg_with_fd(sv[1], &resp, sizeof(resp), &rx_shm_fd) == 0);
        assert(resp.status_errno == 0 && resp.has_fd == 1 && rx_shm_fd >= 0);

        /* 2. Map Arena strictly PROT_READ (proves zero writes from game / zero SIGSEGV!) */
        const pvfs_arena_header_t *game_arena = (const pvfs_arena_header_t *)
            mmap(NULL, arena_size, PROT_READ, MAP_SHARED, rx_shm_fd, 0);
        assert(game_arena != MAP_FAILED);

        /* 3. Fast-path lookup in PROT_READ Seqlock manifest */
        pvfs_entry_snapshot_t snap;
        assert(pvfs_manifest_lookup(game_arena, "/app0/Content/Loc/fa.locres", &snap) == PVFS_OK);
        assert(snap.entry_id == 101U && snap.file_size == strlen(mod_content));

        /* 4. Request real FD for entry_id=101 via SCM_RIGHTS */
        pvfs_ipc_req_t open_req = {
            .op = PVFS_IPC_OPEN_ENTRY,
            .req_seq = 2,
            .entry_id = snap.entry_id,
            .open_flags = O_RDONLY
        };
        assert(send_msg_with_fd(sv[1], &open_req, sizeof(open_req), -1) == 0);

        int rx_file_fd = -1;
        assert(recv_msg_with_fd(sv[1], &resp, sizeof(resp), &rx_file_fd) == 0);
        assert(resp.status_errno == 0 && resp.has_fd == 1 && rx_file_fd >= 0);

        /* 5. Read real content from passed FD */
        char read_buf[64] = {0};
        ssize_t n = read(rx_file_fd, read_buf, sizeof(read_buf) - 1);
        assert(n == (ssize_t)strlen(mod_content));
        assert(strcmp(read_buf, mod_content) == 0);

        close(rx_file_fd);
        munmap((void *)game_arena, arena_size);
        close(rx_shm_fd);
        close(sv[1]);
        _exit(0);
    } else {
        /* === Parent Process: Simulated phantom-daemon (Outside Jail) === */
        close(sv[1]);

        pvfs_ipc_req_t req;
        int dummy_fd = -1;
        assert(recv_msg_with_fd(sv[0], &req, sizeof(req), &dummy_fd) == 0);
        assert(req.op == PVFS_IPC_HELLO);

        pvfs_ipc_resp_t hello_resp = {
            .status_errno = 0,
            .req_seq = req.req_seq,
            .mode_flags = PVFS_MODE_PLAN_A_SCM,
            .pool_count = 1,
            .has_fd = 1
        };
        assert(send_msg_with_fd(sv[0], &hello_resp, sizeof(hello_resp), shm_fd) == 0);

        assert(recv_msg_with_fd(sv[0], &req, sizeof(req), &dummy_fd) == 0);
        assert(req.op == PVFS_IPC_OPEN_ENTRY && req.entry_id == 101U);

        /* Enforce strict read-only check */
        int status_err = ((req.open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0) ? EROFS : 0;
        pvfs_ipc_resp_t open_resp = {
            .status_errno = status_err,
            .req_seq = req.req_seq,
            .has_fd = (status_err == 0) ? 1 : 0
        };
        assert(send_msg_with_fd(sv[0], &open_resp, sizeof(open_resp), mod_fd) == 0);

        int wstatus = 0;
        assert(waitpid(pid, &wstatus, 0) == pid);
        assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

        munmap(daemon_map, arena_size);
        close(shm_fd);
        close(mod_fd);
        close(sv[0]);
        printf("[PASS] sim_e2e (Daemon <-> Game SOCK_SEQPACKET + SCM_RIGHTS + PROT_READ Seqlock)\n");
    }

    return 0;
}
