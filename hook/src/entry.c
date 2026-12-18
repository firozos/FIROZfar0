#define _POSIX_C_SOURCE 200809L
#include "pvfs_hook.h"

#include <arpa/inet.h>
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
    .fdtable_lock = PTHREAD_MUTEX_INITIALIZER,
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

    (void)sendto(s, &pkt, sizeof(pkt), MSG_DONTWAIT,
                 (const struct sockaddr *)&dst, sizeof(dst));
    close(s);
}

static int connect_ipc_with_backoff(const char *sock_path) {
    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (s < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);

    /* Bounded Exponential Backoff: 1..64ms (~127ms total < 150ms cap) */
    uint32_t delay_ms = 1U;
    for (int attempt = 0; attempt < 7; ++attempt) {
        if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return s;
        }
        struct timespec ts = {
            .tv_sec  = 0,
            .tv_nsec = (long)delay_ms * 1000000L
        };
        nanosleep(&ts, NULL);
        delay_ms <<= 1U;
    }

    close(s);
    return -1;
}

int pvfs_hook_init_with_sock(const char *sock_path, size_t arena_size, const char *host_ip, uint16_t udp_port) {
    if (atomic_exchange_explicit(&g_pvfs.initialized, 1U, memory_order_acq_rel) != 0U) {
        return 0;
    }

    pthread_mutex_lock(&g_pvfs.fdtable_lock);
    pvfs_fdtable_init(&g_pvfs.fdtable);
    pthread_mutex_unlock(&g_pvfs.fdtable_lock);

    pvfs_ring_init(&g_pvfs.ring);
    g_pvfs.abi = detect_abi_profile();
    atomic_store_explicit(&g_pvfs.telemetry_seq, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pvfs.ipc_seq, 0U, memory_order_relaxed);

    if (host_ip && host_ip[0] != '\0') {
        strncpy(g_pvfs.host_ip, host_ip, sizeof(g_pvfs.host_ip) - 1U);
        g_pvfs.host_ip[sizeof(g_pvfs.host_ip) - 1U] = '\0';
    }
    if (udp_port != 0U) {
        g_pvfs.host_udp_port = udp_port;
    }

    if (sock_path && sock_path[0] != '\0') {
        send_daemon_wakeup();
        g_pvfs.ctrl_sock = connect_ipc_with_backoff(sock_path);
        if (g_pvfs.ctrl_sock >= 0 && arena_size >= 4096U) {
            (void)pvfs_ipc_handshake(g_pvfs.ctrl_sock, arena_size);
        }
    }

    atomic_store_explicit(&g_pvfs.trace_enabled, 1U, memory_order_release);
    if (udp_port != 0U) {
        (void)pvfs_telemetry_start(g_pvfs.host_ip, g_pvfs.host_udp_port);
    }
    atomic_store_explicit(&g_pvfs.active, 1U, memory_order_release);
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
    atomic_store_explicit(&g_pvfs.active, 0U, memory_order_release);
    atomic_store_explicit(&g_pvfs.trace_enabled, 0U, memory_order_release);
    pvfs_telemetry_stop();
    pvfs_ipc_close_all();
    if (g_pvfs.ctrl_sock >= 0) {
        close(g_pvfs.ctrl_sock);
        g_pvfs.ctrl_sock = -1;
    }
    atomic_store_explicit(&g_pvfs.initialized, 0U, memory_order_release);
}
