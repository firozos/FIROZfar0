/*
 * PhantomVFS Stage 2 Checkpoint 2B Test:
 * 1. Standalone kstuff-only PRX injector state machine (single-inject per PID,
 *    0755 staging + automatic unlink, self-PID guard, failure recovery).
 * 2. Hardware boot diagnostics exposed in GET /api/status JSON.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pvfs_daemon.h"

typedef struct {
    int   fake_pid;
    int   load_calls;
    int   fail_next_load;
    char  sandbox_dir[PVFS_MAX_PATH];
} mock_inj_ctx_t;

static int mock_find_pid(const char *tid, const char *sbox, void *user_ctx) {
    (void)tid;
    (void)sbox;
    mock_inj_ctx_t *ctx = (mock_inj_ctx_t *)user_ctx;
    return ctx->fake_pid;
}

static int mock_remote_load(int pid, const char *rel_path, void *user_ctx) {
    mock_inj_ctx_t *ctx = (mock_inj_ctx_t *)user_ctx;
    assert(pid == ctx->fake_pid);
    assert(strcmp(rel_path, "/tmp/.pvfs_hook.prx") == 0);
    ctx->load_calls++;

    /* Verify staged file exists with mode 0755 while remote_load_prx runs */
    char full[PVFS_MAX_PATH];
    snprintf(full, sizeof(full), "%.900s/tmp/.pvfs_hook.prx", ctx->sandbox_dir);
    struct stat st;
    assert(stat(full, &st) == 0);
    assert((st.st_mode & 0777) == 0755);

    if (ctx->fail_next_load) {
        ctx->fail_next_load = 0;
        return -EPERM;
    }
    return 0;
}

static void test_standalone_injector_state_machine(void) {
    char sbox[] = "/tmp/pvfs_inj_sbox_XXXXXX";
    assert(mkdtemp(sbox) != NULL);
    char tmp_sub[PVFS_MAX_PATH];
    snprintf(tmp_sub, sizeof(tmp_sub), "%s/tmp", sbox);
    assert(mkdir(tmp_sub, 0755) == 0);

    mock_inj_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fake_pid = (int)getpid(); /* First test self-PID guard */
    snprintf(ctx.sandbox_dir, sizeof(ctx.sandbox_dir), "%s", sbox);

    pvfs_injector_ops_t ops = {
        .find_game_pid   = mock_find_pid,
        .remote_load_prx = mock_remote_load,
        .user_ctx        = &ctx
    };
    pvfs_injector_t inj;
    pvfs_injector_init(&inj, false, &ops);

    const uint8_t fake_fself[16] = { 0x4F, 0x15, 0x3D, 0x1D, 'F', 'S', 'E', 'L', 'F', 0, 1, 2, 3, 4, 5, 6 };

    /* 1. Self-PID must be rejected */
    int out_pid = -1;
    assert(pvfs_injector_inject_sandbox(&inj, "PPSA01234", sbox, fake_fself, sizeof(fake_fself), &out_pid) == -ESRCH);
    assert(ctx.load_calls == 0);

    /* 2. Failed remote load must still unlink staged PRX and allow retry */
    ctx.fake_pid = 424242;
    ctx.fail_next_load = 1;
    assert(pvfs_injector_inject_sandbox(&inj, "PPSA01234", sbox, fake_fself, sizeof(fake_fself), &out_pid) == -EPERM);
    assert(ctx.load_calls == 1);
    assert(inj.last_inject_rc == -EPERM);
    assert(!pvfs_injector_was_pid_injected(&inj, 424242));

    char staged[PVFS_MAX_PATH];
    snprintf(staged, sizeof(staged), "%s/tmp/.pvfs_hook.prx", sbox);
    struct stat st;
    assert(stat(staged, &st) != 0 && errno == ENOENT); /* Cleaned up! */

    /* 3. Successful load stages 0755, loads, unlinks, and records PID */
    assert(pvfs_injector_inject_sandbox(&inj, "PPSA01234", sbox, fake_fself, sizeof(fake_fself), &out_pid) == 0);
    assert(out_pid == 424242);
    assert(ctx.load_calls == 2);
    assert(inj.last_injected_pid == 424242);
    assert(inj.last_inject_rc == 0);
    assert(pvfs_injector_was_pid_injected(&inj, 424242));
    assert(stat(staged, &st) != 0 && errno == ENOENT); /* Unlinked immediately! */

    /* 4. Second call for same PID is a strict no-op (zero double-injection!) */
    assert(pvfs_injector_inject_sandbox(&inj, "PPSA01234", sbox, fake_fself, sizeof(fake_fself), &out_pid) == 0);
    assert(ctx.load_calls == 2); /* Did NOT call remote_load_prx again! */

    rmdir(tmp_sub);
    rmdir(sbox);
    printf("[PASS] test_standalone_injector_state_machine (single-inject, 0755, unlink, self-PID)\n");
}

static void test_web_api_diagnostics_json(void) {
    pvfs_web_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = -1;
    assert(pvfs_web_start(&srv, 0U) == 0);

    pvfs_diag_state_t diag;
    memset(&diag, 0, sizeof(diag));
    snprintf(diag.injector_mode, sizeof(diag.injector_mode), "standalone_kstuff");
    diag.last_injected_pid = 12345;
    diag.last_inject_rc    = 0;
    diag.ipc_connected     = true;
    snprintf(diag.ipc_mode, sizeof(diag.ipc_mode), "PLAN_A_SCM");
    snprintf(diag.abi, sizeof(diag.abi), "PS5_NATIVE");
    diag.got_slots_patched = 24U;
    diag.kmem_unprot_calls = 3U;
    snprintf(diag.watchdog_decision, sizeof(diag.watchdog_decision), "NORMAL");
    pvfs_web_update_diag(&srv, &diag);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    assert(s >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(srv.bound_port);
    assert(connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    const char *req = "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert(send(s, req, strlen(req), 0) == (ssize_t)strlen(req));

    char resp[4096];
    size_t total = 0; ssize_t n;
    while (total < sizeof(resp) - 1U && (n = recv(s, resp + total, sizeof(resp) - 1U - total, 0)) > 0) total += (size_t)n;
    assert(total > 0);
    resp[total] = '\0';
    close(s);

    assert(strstr(resp, "200 OK") != NULL);
    assert(strstr(resp, "\"diagnostics\":") != NULL);
    assert(strstr(resp, "\"injector_mode\":\"standalone_kstuff\"") != NULL);
    assert(strstr(resp, "\"last_injected_pid\":12345") != NULL);
    assert(strstr(resp, "\"ipc_connected\":true") != NULL);
    assert(strstr(resp, "\"got_slots_patched\":24") != NULL);
    assert(strstr(resp, "\"kmem_unprot_calls\":3") != NULL);
    assert(strstr(resp, "\"watchdog_decision\":\"NORMAL\"") != NULL);

    pvfs_web_stop(&srv);
    printf("[PASS] test_web_api_diagnostics_json (/api/status diagnostics verified)\n");
}

int main(void) {
    test_standalone_injector_state_machine();
    test_web_api_diagnostics_json();
    printf("ALL STAGE 2 INJECTOR & DIAGNOSTICS TESTS PASSED!\n");
    return 0;
}
