#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_hook.h"
#include "pvfs_path.h"
#include "pvfs_ps4_abi.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

pvfs_hook_ctx_t g_pvfs = {
    .ctrl_sock = -1,
    .shm_fd = -1,
    .abi = PVFS_ABI_PS5_NATIVE,
    .ctrl_lock = PTHREAD_MUTEX_INITIALIZER,
    .fdtable_lock = PTHREAD_MUTEX_INITIALIZER,
    .stream_locks_init = false,
    .host_ip = "127.0.0.1",
    .host_udp_port = PVFS_UDP_PORT
};

static pvfs_abi_t detect_abi_profile(void) {
    if (access("/app0/sce_sys/param.json", F_OK) == 0) {
        return PVFS_ABI_PS5_NATIVE;
    }
    if (access("/app0/sce_sys/param.sfo", F_OK) == 0) {
        return PVFS_ABI_PS4_COMPAT;
    }
    return PVFS_ABI_PS5_NATIVE;
}

static void read_current_title_id(char *out_id, size_t out_cap) {
    if (!out_id || out_cap < 10U) return;
    out_id[0] = '\0';

    int fd = open("/app0/sce_sys/param.json", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[4096];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (pvfs_parse_title_id_from_json(buf, (size_t)n, out_id, out_cap)) {
                return;
            }
        }
    }

    fd = open("/app0/sce_sys/param.sfo", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        uint8_t buf[4096];
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n > 0) {
            (void)pvfs_parse_title_id_from_sfo(buf, (size_t)n, out_id, out_cap);
        }
    }
}

static void send_daemon_wakeup(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(PVFS_WAKEUP_PORT);
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);

    pvfs_wakeup_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = PVFS_WAKEUP_MAGIC;
    pkt.pid   = (uint32_t)getpid();
    read_current_title_id(pkt.title_id, sizeof(pkt.title_id));

    (void)sendto(s, &pkt, sizeof(pkt), MSG_DONTWAIT,
                 (const struct sockaddr *)&dst, sizeof(dst));
    close(s);
}

static void send_ipc_heartbeat(void) {
    pthread_mutex_lock(&g_pvfs.ctrl_lock);
    if (g_pvfs.ctrl_sock < 0) {
        pthread_mutex_unlock(&g_pvfs.ctrl_lock);
        return;
    }
    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op      = PVFS_IPC_HEARTBEAT;
    req.req_seq = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;
    if (send(g_pvfs.ctrl_sock, &req, sizeof(req), MSG_NOSIGNAL) == (ssize_t)sizeof(req)) {
        pvfs_ipc_resp_t resp;
        (void)recv(g_pvfs.ctrl_sock, &resp, sizeof(resp), 0);
    }
    pthread_mutex_unlock(&g_pvfs.ctrl_lock);
}

static int connect_ipc_with_backoff(const char *sock_path) {
    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (s < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);

    /* Bounded Exponential Backoff up to ~1600ms total with wakeup retry */
    uint32_t delay_ms = 2U;
    for (int attempt = 0; attempt < 10; ++attempt) {
        if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return s;
        }
        if (attempt == 3 || attempt == 6) {
            send_daemon_wakeup();
        }
        struct timespec ts = {
            .tv_sec  = (time_t)(delay_ms / 1000U),
            .tv_nsec = (long)(delay_ms % 1000U) * 1000000L
        };
        nanosleep(&ts, NULL);
        if (delay_ms < 256U) {
            delay_ms <<= 1U;
        }
    }

    close(s);
    return -1;
}

int pvfs_hook_init_with_sock(const char *sock_path, size_t arena_size, const char *host_ip, uint16_t udp_port) {
    if (atomic_exchange_explicit(&g_pvfs.initialized, 1U, memory_order_acq_rel) != 0U) {
        return 0; /* Strictly idempotent (double-injection safe) */
    }

    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    pvfs_fdtable_init(&g_pvfs.fdtable);
    if (!g_pvfs.stream_locks_init) {
        for (uint32_t i = 0; i < PVFS_DIR_POOL_SIZE; ++i) {
            pthread_mutex_init(&g_pvfs.stream_locks[i], NULL);
        }
        g_pvfs.stream_locks_init = true;
    }

    /* Seed initial fdtable.cwd from process getcwd() (BUG-038) */
    char raw_cwd[PVFS_MAX_PATH];
    if (getcwd(raw_cwd, sizeof(raw_cwd)) != NULL) {
        char norm_cwd[PVFS_MAX_PATH];
        size_t clen = 0U;
        if (pvfs_path_normalize("/", raw_cwd, norm_cwd, sizeof(norm_cwd), &clen, false) == PVFS_OK) {
            (void)pvfs_fdtable_set_cwd(&g_pvfs.fdtable, norm_cwd);
        }
    }
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    pvfs_ring_init(&g_pvfs.ring);
    g_pvfs.abi = detect_abi_profile();
    atomic_store_explicit(&g_pvfs.in_flight_hooks, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.telemetry_seq, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.ipc_seq, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.got_slots_patched, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.kmem_unprot_calls, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.apr_bypass_count, 0U, memory_order_relaxed);

    if (host_ip && host_ip[0] != '\0') {
        strncpy(g_pvfs.host_ip, host_ip, sizeof(g_pvfs.host_ip) - 1U);
        g_pvfs.host_ip[sizeof(g_pvfs.host_ip) - 1U] = '\0';
    }
    if (udp_port != 0U) {
        g_pvfs.host_udp_port = udp_port;
    }

    if (sock_path && sock_path[0] != '\0') {
        send_daemon_wakeup();
        int csock = connect_ipc_with_backoff(sock_path);
        pthread_mutex_lock(&g_pvfs.ctrl_lock);
        g_pvfs.ctrl_sock = csock;
        pthread_mutex_unlock(&g_pvfs.ctrl_lock);

        if (csock >= 0 && arena_size >= 4096U) {
            if (pvfs_ipc_handshake(csock, arena_size) == 0) {
                send_ipc_heartbeat();
            }
        }
    }

    /* Strictly enable telemetry only when a UDP target is configured */
    if (udp_port != 0U && pvfs_telemetry_start(g_pvfs.host_ip, g_pvfs.host_udp_port) == 0) {
        atomic_store_explicit(&g_pvfs.trace_enabled, 1U, memory_order_release);
    } else {
        atomic_store_explicit(&g_pvfs.trace_enabled, 0U, memory_order_release);
    }

    atomic_store_explicit(&g_pvfs.active, 1U, memory_order_seq_cst);
    return 0;
}

int pvfs_hook_init_tracer(const char *host_ip, uint16_t udp_port, bool try_daemon_ipc) {
    return pvfs_hook_init_with_sock(
        try_daemon_ipc ? "/tmp/.pvfs_ipc" : NULL,
        16U * 1024U * 1024U,
        host_ip,
        udp_port
    );
}

void pvfs_hook_shutdown(void) {
    /* 1. Stop new hook entries immediately */
    atomic_store_explicit(&g_pvfs.active, 0U, memory_order_seq_cst);
    atomic_store_explicit(&g_pvfs.trace_enabled, 0U, memory_order_release);

    /* 2. Restore all patched GOT slots back to original pointers (BUG-010) */
    (void)pvfs_got_restore_all();

    /* 3. Drain all in-flight hook threads before unmapping arena or closing sockets (up to 250ms) */
    for (int wait_iter = 0; wait_iter < 2500; ++wait_iter) {
        if (atomic_load_explicit(&g_pvfs.in_flight_hooks, memory_order_seq_cst) == 0U) {
            break;
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000L }; /* 100us */
        nanosleep(&ts, NULL);
    }

    /* 4. Stop telemetry worker & close IPC/arena safely */
    pvfs_telemetry_stop();
    if (atomic_load_explicit(&g_pvfs.in_flight_hooks, memory_order_seq_cst) == 0U) {
        pvfs_ipc_close_all();
    }

    pthread_mutex_lock(&g_pvfs.ctrl_lock);
    if (g_pvfs.ctrl_sock >= 0) {
        close(g_pvfs.ctrl_sock);
        g_pvfs.ctrl_sock = -1;
    }
    pthread_mutex_unlock(&g_pvfs.ctrl_lock);

    atomic_store_explicit(&g_pvfs.initialized, 0U, memory_order_release);
}
