/*
 * PhantomVFS Phase 2 End-to-End LayeredFS Test:
 * Runs real daemon (manifest_builder + fd_broker with Bind-Connect-Unlink + 4-socket SOCK_SEQPACKET pool)
 * alongside real Phase 2 hook (ipc_client + hooks_posix + hooks_sce + PROT_READ A/B Seqlock Arena)
 * and verifies every single LayeredFS feature under ASan + UBSan!
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pvfs_daemon.h"
#include "pvfs_hook.h"

/* Mock real OS layer simulating base game /app0 (only Base.pak & intro.mp4 exist; ~mods does NOT exist!) */
static int g_mock_paks_call = 0;

static uint16_t write_ps5_dirent(uint8_t *dst, uint64_t ino, uint8_t type, const char *name) {
    size_t nlen = strlen(name);
    uint16_t reclen = (uint16_t)((offsetof(pvfs_dirent_ps5_t, d_name) + nlen + 1U + 7U) & ~7U);
    memset(dst, 0, reclen);
    pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)dst;
    d->d_fileno = ino;
    d->d_off    = (int64_t)ino;
    d->d_reclen = reclen;
    d->d_type   = type;
    d->d_namlen = (uint16_t)nlen;
    memcpy(d->d_name, name, nlen + 1U);
    return reclen;
}

static int mock_real_open(const char *path, int flags, ...) {
    (void)flags;
    if (strcmp(path, "/app0/Content/Paks") == 0) {
        g_mock_paks_call = 0;
        return 500; /* fake real dirfd for /app0/Content/Paks */
    }
    if (strcmp(path, "/app0/Content/Paks/~mods") == 0) {
        errno = ENOENT; /* ~mods does NOT exist in base game! */
        return -1;
    }
    if (strcmp(path, "/app0/Unmodded/missing.bin") == 0) {
        errno = EACCES; /* verify exact errno preservation */
        return -1;
    }
    errno = ENOENT;
    return -1;
}

static int mock_real_stat(const char *path, struct stat *sb) {
    (void)path;
    (void)sb;
    errno = ENOENT;
    return -1;
}

static int mock_real_close(int fd) {
    if (fd == 500) return 0;
    return close(fd);
}

static int64_t mock_real_getdents(int fd, char *buf, size_t nbytes) {
    (void)nbytes;
    if (fd != 500) return 0;
    if (g_mock_paks_call == 0) {
        g_mock_paks_call++;
        uint8_t *p = (uint8_t *)buf;
        uint16_t r1 = write_ps5_dirent(p, 10, PVFS_DT_REG, "intro.mp4"); /* will be hidden! */
        uint16_t r2 = write_ps5_dirent(p + r1, 11, PVFS_DT_REG, "Base.pak");
        return (int64_t)(r1 + r2);
    }
    return 0; /* Real EOF */
}

static int mock_real_sceKernelOpen(const char *path, int flags, uint16_t mode) {
    (void)path;
    (void)flags;
    (void)mode;
    return (int)0x80020002U; /* SCE ENOENT */
}

static int mock_real_sceKernelStat(const char *path, void *sb) {
    (void)path;
    (void)sb;
    return (int)0x80020002U;
}

static void write_file_str(const char *path, const char *content) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);
    if (content && content[0] != '\0') {
        assert(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    }
    close(fd);
}

static void *broker_thread_fn(void *arg) {
    pvfs_broker_t *broker = (pvfs_broker_t *)arg;
    int rc = pvfs_broker_serve_one_session(broker);
    assert(rc == 0);
    return NULL;
}

int main(void) {
    /* 1. Create real temporary mod layers on disk */
    char tmp_root[] = "/tmp/pvfs_p2_XXXXXX";
    assert(mkdtemp(tmp_root) != NULL);

    char empty_dir[PVFS_MAX_PATH];
    snprintf(empty_dir, sizeof(empty_dir), "%s/empty_vdir", tmp_root);
    assert(mkdir(empty_dir, 0755) == 0);

    /* Layer 1 (prio 10): skip_intro + low-prio locres */
    char l1[256], p[PVFS_MAX_PATH];
    snprintf(l1, sizeof(l1), "%s/01_skip_intro", tmp_root);
    assert(mkdir(l1, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0", l1); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content", l1); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Paks", l1); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Paks/intro.mp4.pvfs_hide", l1);
    write_file_str(p, "");
    snprintf(p, sizeof(p), "%s/app0/Content/Loc", l1); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Loc/fa.locres", l1);
    write_file_str(p, "OLD_LOW_PRIO");

    /* Layer 2 (prio 30): persian_sub + _P.pak + purely virtual ~mods/Extra_P.pak */
    char l2[256];
    snprintf(l2, sizeof(l2), "%s/02_persian_sub", tmp_root);
    assert(mkdir(l2, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0", l2); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content", l2); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Loc", l2); assert(mkdir(p, 0755) == 0);
    const char *persian_sub = "PHANTOM_VFS_FA_SUBTITLE_V2_WINNING_LAYER!";
    snprintf(p, sizeof(p), "%s/app0/Content/Loc/fa.locres", l2);
    write_file_str(p, persian_sub);

    snprintf(p, sizeof(p), "%s/app0/Content/Paks", l2); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Paks/PersianSub_P.pak", l2);
    write_file_str(p, "PAK_DATA_12345");
    snprintf(p, sizeof(p), "%s/app0/Content/Paks/~mods", l2); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/app0/Content/Paks/~mods/Extra_P.pak", l2);
    write_file_str(p, "EXTRA_VIRTUAL_DIR_PAK");

    /* 2. Build & publish manifest into real shared memory A/B Arena */
    size_t arena_size = 512U * 1024U;
    int shm_fd = memfd_create("pvfs_p2_arena", 0);
    assert(shm_fd >= 0);
    assert(ftruncate(shm_fd, (off_t)arena_size) == 0);

    void *daemon_arena = mmap(NULL, arena_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(daemon_arena != MAP_FAILED);
    assert(pvfs_arena_init(daemon_arena, arena_size, PVFS_FLAG_TRACE) == PVFS_OK);

    pvfs_layer_cfg_t layers[2];
    memset(layers, 0, sizeof(layers));
    snprintf(layers[0].id, sizeof(layers[0].id), "01_skip_intro");
    snprintf(layers[0].root_dir, sizeof(layers[0].root_dir), "%s", l1);
    layers[0].priority = 10;
    layers[0].enabled  = true;

    snprintf(layers[1].id, sizeof(layers[1].id), "02_persian_sub");
    snprintf(layers[1].root_dir, sizeof(layers[1].root_dir), "%s", l2);
    layers[1].priority = 30;
    layers[1].enabled  = true;

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);
    assert(pvfs_manifest_build_and_publish((pvfs_arena_header_t *)daemon_arena,
                                           &cat, layers, 2U, PVFS_FLAG_TRACE) == PVFS_OK);
    /* Must have detected the exact conflict on /app0/Content/Loc/fa.locres! */
    assert(cat.conflict_count == 1U);
    assert(strcmp(cat.conflicts[0].winner_layer, "02_persian_sub") == 0);
    assert(strcmp(cat.conflicts[0].loser_layer, "01_skip_intro") == 0);

    /* 3. Start real FD Broker in daemon thread */
    char sock_path[PVFS_MAX_PATH];
    snprintf(sock_path, sizeof(sock_path), "%s/.pvfs_ipc", tmp_root);

    pvfs_broker_t broker;
    assert(pvfs_broker_init(&broker, sock_path, shm_fd, empty_dir, &cat, 4U) == 0);

    pthread_t btid;
    assert(pthread_create(&btid, NULL, broker_thread_fn, &broker) == 0);

    /* 4. Wire up Phase 2 hook & connect to daemon */
    g_pvfs.orig.real_open     = mock_real_open;
    g_pvfs.orig.real_stat     = mock_real_stat;
    g_pvfs.orig.real_close    = mock_real_close;
    g_pvfs.orig.real_getdents = mock_real_getdents;
    g_pvfs.orig.real_sceKernelOpen = mock_real_sceKernelOpen;
    g_pvfs.orig.real_sceKernelStat = mock_real_sceKernelStat;

    assert(pvfs_hook_init_with_sock(sock_path, arena_size, "127.0.0.1", 0U) == 0);
    assert(g_pvfs.arena != NULL && g_pvfs.pool_count == 4U);

    /* Verify Bind-Connect-Unlink: socket file must ALREADY be unlinked from filesystem! */
    struct stat st_sock;
    assert(lstat(sock_path, &st_sock) == -1 && errno == ENOENT);

    /* === TEST A: Zero-IPC stat returns modded file size === */
    struct stat st_sub;
    assert(pvfs_hook_stat("/app0/Content/Loc/fa.locres", &st_sub) == 0);
    assert((size_t)st_sub.st_size == strlen(persian_sub));

    /* === TEST B: open(O_RDONLY) returns real NVMe FD with winning layer content === */
    int sub_fd = pvfs_hook_open("/app0/Content/Loc/fa.locres", O_RDONLY);
    assert(sub_fd >= 0);
    char rbuf[128] = {0};
    ssize_t rn = read(sub_fd, rbuf, sizeof(rbuf) - 1);
    assert(rn == (ssize_t)strlen(persian_sub));
    assert(strcmp(rbuf, persian_sub) == 0);
    assert(pvfs_hook_close(sub_fd) == 0);

    /* === TEST C: Strict read-only guard blocks write open with EROFS === */
    errno = 0;
    assert(pvfs_hook_open("/app0/Content/Loc/fa.locres", O_RDWR) == -1);
    assert(errno == EROFS);

    /* === TEST D: Whiteout (.pvfs_hide) returns ENOENT on POSIX and 0x80020002 on sceKernel === */
    errno = 0;
    assert(pvfs_hook_stat("/app0/Content/Paks/intro.mp4", &st_sub) == -1 && errno == ENOENT);
    errno = 0;
    assert(pvfs_hook_open("/app0/Content/Paks/intro.mp4", O_RDONLY) == -1 && errno == ENOENT);
    assert(pvfs_hook_sceKernelOpen("/app0/Content/Paks/intro.mp4", O_RDONLY, 0) == (int)0x80020002U);
    assert(pvfs_hook_sceKernelStat("/app0/Content/Paks/intro.mp4", &st_sub) == (int)0x80020002U);

    /* === TEST E: getdents merges Base.pak, hides intro.mp4, injects PersianSub_P.pak & ~mods === */
    int paks_fd = pvfs_hook_open("/app0/Content/Paks", O_RDONLY | O_DIRECTORY);
    assert(paks_fd == 500);
    int seen_base = 0, seen_intro = 0, seen_persian = 0, seen_mods = 0;
    char dbuf[512];
    for (;;) {
        int64_t n = pvfs_hook_getdents(paks_fd, dbuf, sizeof(dbuf));
        if (n == 0) break;
        assert(n > 0);
        size_t off = 0;
        while (off < (size_t)n) {
            pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)(dbuf + off);
            if (strcmp(d->d_name, "Base.pak") == 0) seen_base = 1;
            if (strcmp(d->d_name, "intro.mp4") == 0) seen_intro = 1;
            if (strcmp(d->d_name, "PersianSub_P.pak") == 0) seen_persian = 1;
            if (strcmp(d->d_name, "~mods") == 0 && d->d_type == PVFS_DT_DIR) seen_mods = 1;
            off += d->d_reclen;
        }
    }
    assert(seen_base == 1 && seen_intro == 0 && seen_persian == 1 && seen_mods == 1);
    assert(pvfs_hook_close(paks_fd) == 0);

    /* === TEST F: Purely virtual directory (~mods) opens via PVFS_IPC_OPEN_VDIR & lists Extra_P.pak === */
    int vdir_fd = pvfs_hook_open("/app0/Content/Paks/~mods", O_RDONLY | O_DIRECTORY);
    assert(vdir_fd >= 0);
    int seen_extra = 0;
    for (;;) {
        int64_t n = pvfs_hook_getdents(vdir_fd, dbuf, sizeof(dbuf));
        if (n == 0) break;
        assert(n > 0);
        size_t off = 0;
        while (off < (size_t)n) {
            pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)(dbuf + off);
            if (strcmp(d->d_name, "Extra_P.pak") == 0) seen_extra = 1;
            off += d->d_reclen;
        }
    }
    assert(seen_extra == 1);
    assert(pvfs_hook_close(vdir_fd) == 0);

    /* === TEST G: Phase 1 audit regression — exact errno preservation on unmodded failure === */
    errno = 0;
    assert(pvfs_hook_open("/app0/Unmodded/missing.bin", O_RDONLY) == -1);
    assert(errno == EACCES);

    /* Clean shutdown */
    pvfs_hook_shutdown();
    pthread_join(btid, NULL);
    pvfs_broker_close(&broker);
    pvfs_catalog_free(&cat);
    munmap(daemon_arena, arena_size);
    close(shm_fd);

    printf("[PASS] test_phase2_layeredfs (Full Daemon + Bind-Connect-Unlink + 4-Socket SCM_RIGHTS + Whiteout + ~mods + EROFS)!\n");
    return 0;
}
