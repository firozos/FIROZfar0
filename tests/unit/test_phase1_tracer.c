/*
 * PhantomVFS Phase 1 Automated End-to-End Test:
 * 1. Tests pvfs_got_patch_range() on a synthetic GOT table (verifies bounded Value-Matching).
 * 2. Initializes Phase 1 tracer pointing at a local UDP socket.
 * 3. Fires simulated POSIX open/openat/stat + sceKernelOpen + libSceApr calls.
 * 4. Receives real UDP wire packets from the background telemetry thread and validates
 *    magic, op, result (including PVFS_RES_APR_BYPASS), and normalized paths!
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "pvfs_hook.h"

extern int  pvfs_hook_init_tracer(const char *host_ip, uint16_t udp_port, bool try_daemon_ipc);
extern void pvfs_hook_shutdown(void);

/* Mock real OS functions */
static int mock_open(const char *path, int flags, ...) {
    (void)path;
    (void)flags;
    return 42;
}

static int mock_openat(int dirfd, const char *path, int flags, ...) {
    (void)dirfd;
    (void)path;
    (void)flags;
    return 43;
}

static int mock_stat(const char *path, struct stat *sb) {
    (void)path;
    if (sb) memset(sb, 0, sizeof(*sb));
    return 0;
}

static int mock_sceKernelOpen(const char *path, int flags, uint16_t mode) {
    (void)path;
    (void)flags;
    (void)mode;
    return 44;
}

static int mock_sceAprResolve(const char *const *paths, uint32_t count,
                              uint32_t *out_ids, uint32_t *out_err_idx) {
    (void)paths;
    if (out_err_idx) *out_err_idx = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (out_ids) out_ids[i] = 1000U + i;
    }
    return 0;
}

static void test_got_walker_bounded(void) {
    void *synthetic_got[4] = {
        (void *)(uintptr_t)0xDEADBEEF,
        (void *)(uintptr_t)mock_open,
        (void *)(uintptr_t)mock_stat,
        (void *)(uintptr_t)0xCAFEBABE
    };

    pvfs_got_binding_t bindings[] = {
        { "open", (void *)(uintptr_t)mock_open, (void *)(uintptr_t)pvfs_hook_open },
        { "stat", (void *)(uintptr_t)mock_stat, (void *)(uintptr_t)pvfs_hook_stat }
    };

    int patched = pvfs_got_patch_range(
        (uintptr_t)&synthetic_got[0],
        (uintptr_t)&synthetic_got[4],
        bindings, 2U
    );
    assert(patched == 2);
    assert(synthetic_got[0] == (void *)(uintptr_t)0xDEADBEEF);
    assert(synthetic_got[1] == (void *)(uintptr_t)pvfs_hook_open);
    assert(synthetic_got[2] == (void *)(uintptr_t)pvfs_hook_stat);
    assert(synthetic_got[3] == (void *)(uintptr_t)0xCAFEBABE);
    assert(pvfs_got_restore_all() == 2);
    assert(synthetic_got[1] == (void *)(uintptr_t)mock_open);
    assert(synthetic_got[2] == (void *)(uintptr_t)mock_stat);
    printf("[PASS] test_got_walker_bounded\n");
}

int main(void) {
    test_got_walker_bounded();

    /* Bind local UDP listener on ephemeral port */
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    assert(rx >= 0);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    assert(bind(rx, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    socklen_t alen = sizeof(addr);
    assert(getsockname(rx, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    assert(setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);

    /* Wire up original pointers & start Phase 1 tracer */
    g_pvfs.orig.real_open  = mock_open;
    g_pvfs.orig.real_openat = mock_openat;
    g_pvfs.orig.real_stat  = mock_stat;
    g_pvfs.orig.real_sceKernelOpen = mock_sceKernelOpen;
    g_pvfs.orig.real_sceAprResolveFilepathsToIds = mock_sceAprResolve;

    assert(pvfs_hook_init_tracer("127.0.0.1", port, false) == 0);

    /* Fire managed & unmanaged I/O calls */
    assert(pvfs_hook_open("/app0/Content//Loc/fa.locres", O_RDONLY) == 42);
    assert(pvfs_hook_open("/tmp/unrelated.log", O_RDONLY) == 42); /* unmanaged -> no packet! */
    assert(pvfs_hook_openat(PVFS_AT_FDCWD, "/patch0/ui/font.ttf", O_RDONLY) == 43);
    assert(pvfs_hook_sceKernelOpen("/app0/Content/Paks/Base.pak", O_RDONLY, 0) == 44);

    const char *apr_paths[1] = { "/app0/Streaming/HeroTexture.kraken" };
    uint32_t apr_ids[1] = {0};
    uint32_t err_idx = 0;
    assert(pvfs_hook_sceAprResolveFilepathsToIds(apr_paths, 1U, apr_ids, &err_idx) == 0);
    assert(apr_ids[0] == 1000U);

    /* Drain 4 expected UDP telemetry packets (unmanaged /tmp must NOT appear) */
    int got_locres = 0, got_font = 0, got_pak = 0, got_apr = 0;
    for (int i = 0; i < 4; ++i) {
        uint8_t wire[512];
        ssize_t n = recvfrom(rx, wire, sizeof(wire), 0, NULL, NULL);
        assert(n >= (ssize_t)offsetof(pvfs_telemetry_pkt_t, path));

        pvfs_telemetry_pkt_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        memcpy(&pkt, wire, (size_t)n);
        assert(pkt.magic == PVFS_UDP_MAGIC);
        assert((size_t)n == offsetof(pvfs_telemetry_pkt_t, path) + (size_t)pkt.path_len);

        if (strcmp(pkt.path, "/app0/Content/Loc/fa.locres") == 0 && pkt.op == PVFS_EV_OPEN) {
            got_locres = 1;
        } else if (strcmp(pkt.path, "/patch0/ui/font.ttf") == 0 && pkt.op == PVFS_EV_OPEN) {
            got_font = 1;
        } else if (strcmp(pkt.path, "/app0/Content/Paks/Base.pak") == 0 && pkt.op == PVFS_EV_OPEN) {
            got_pak = 1;
        } else if (strcmp(pkt.path, "/app0/Streaming/HeroTexture.kraken") == 0 &&
                   pkt.op == PVFS_EV_APR && pkt.result == PVFS_RES_APR_BYPASS) {
            got_apr = 1;
        }
    }

    assert(got_locres && got_font && got_pak && got_apr);

    pvfs_hook_shutdown();
    close(rx);
    printf("[PASS] test_phase1_tracer (POSIX + sceKernel + libSceApr UDP Telemetry E2E)\n");
    return 0;
}
