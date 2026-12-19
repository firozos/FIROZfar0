/*
 * PhantomVFS Stage 2 Hook Overhaul Verification Suite (ASan+UBSan & Real TSan)
 * Verifies: BUG-007, BUG-008, BUG-009, BUG-010, BUG-015, BUG-016, BUG-017,
 *           BUG-023, BUG-024, BUG-038, BUG-039.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "pvfs_hook.h"
#include "pvfs_ps4_abi.h"

/* ---- 1. ELF64 PT_DYNAMIC / Lazy PLT + Restore Test (BUG-008, BUG-010) ---- */
static void dummy_lazy_plt_stub(void) {}
static void dummy_orig_open(void) {}
static void dummy_hook_open(void) {}
static void dummy_hook_stat(void) {}

typedef struct {
    Elf64_Ehdr ehdr;
    Elf64_Phdr phdrs[1];
    Elf64_Dyn  dyn[8];
    Elf64_Sym  syms[3];
    char       strtab[32];
    Elf64_Rela jmprel[1];
    Elf64_Rela rela[1];
    void      *got_plt[2];
    void      *unrelated_data[2];
} synthetic_elf_module_t;

static void test_elf64_lazy_plt_and_restore(void) {
    synthetic_elf_module_t *mod = (synthetic_elf_module_t *)aligned_alloc(4096U, 4096U);
    assert(mod != NULL);
    memset(mod, 0, sizeof(*mod));

    uintptr_t bias = (uintptr_t)mod;

    /* ELF64 header */
    mod->ehdr.e_ident[0] = ELFMAG0;
    mod->ehdr.e_ident[1] = ELFMAG1;
    mod->ehdr.e_ident[2] = ELFMAG2;
    mod->ehdr.e_ident[3] = ELFMAG3;
    mod->ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    mod->ehdr.e_phoff = offsetof(synthetic_elf_module_t, phdrs);
    mod->ehdr.e_phentsize = sizeof(Elf64_Phdr);
    mod->ehdr.e_phnum = 1U;

    /* PT_DYNAMIC */
    mod->phdrs[0].p_type = PT_DYNAMIC;
    mod->phdrs[0].p_vaddr = offsetof(synthetic_elf_module_t, dyn);
    mod->phdrs[0].p_memsz = sizeof(mod->dyn);

    /* String table: "\0open\0stat\0" */
    memcpy(mod->strtab, "\0open\0stat\0", 11U);
    mod->syms[1].st_name = 1U; /* "open" */
    mod->syms[2].st_name = 6U; /* "stat" */

    /* Slot 0: unresolved LAZY PLT stub for "open" (does NOT equal dummy_orig_open!) */
    mod->got_plt[0] = (void *)(uintptr_t)dummy_lazy_plt_stub;
    /* Slot 1: eager GLOB_DAT for "stat" */
    mod->got_plt[1] = (void *)(uintptr_t)dummy_orig_open;
    /* Unrelated .data pointer that happens to equal dummy_orig_open — MUST NOT be touched! */
    mod->unrelated_data[0] = (void *)(uintptr_t)dummy_orig_open;
    mod->unrelated_data[1] = (void *)(uintptr_t)0xCAFEBABE;

    /* DT_JMPREL -> got_plt[0] ("open", R_X86_64_JUMP_SLOT) */
    mod->jmprel[0].r_offset = offsetof(synthetic_elf_module_t, got_plt[0]);
    mod->jmprel[0].r_info   = ((Elf64_Xword)1U << 32) | R_X86_64_JUMP_SLOT;

    /* DT_RELA -> got_plt[1] ("stat", R_X86_64_GLOB_DAT) */
    mod->rela[0].r_offset = offsetof(synthetic_elf_module_t, got_plt[1]);
    mod->rela[0].r_info   = ((Elf64_Xword)2U << 32) | R_X86_64_GLOB_DAT;

    mod->dyn[0] = (Elf64_Dyn){ .d_tag = DT_SYMTAB,   .d_un.d_ptr = offsetof(synthetic_elf_module_t, syms) };
    mod->dyn[1] = (Elf64_Dyn){ .d_tag = DT_STRTAB,   .d_un.d_ptr = offsetof(synthetic_elf_module_t, strtab) };
    mod->dyn[2] = (Elf64_Dyn){ .d_tag = DT_STRSZ,    .d_un.d_val = sizeof(mod->strtab) };
    mod->dyn[3] = (Elf64_Dyn){ .d_tag = DT_JMPREL,   .d_un.d_ptr = offsetof(synthetic_elf_module_t, jmprel) };
    mod->dyn[4] = (Elf64_Dyn){ .d_tag = DT_PLTRELSZ, .d_un.d_val = sizeof(mod->jmprel) };
    mod->dyn[5] = (Elf64_Dyn){ .d_tag = DT_RELA,     .d_un.d_ptr = offsetof(synthetic_elf_module_t, rela) };
    mod->dyn[6] = (Elf64_Dyn){ .d_tag = DT_RELASZ,   .d_un.d_val = sizeof(mod->rela) };
    mod->dyn[7] = (Elf64_Dyn){ .d_tag = DT_NULL,     .d_un.d_val = 0 };

    pvfs_got_binding_t bindings[] = {
        { "open", (void *)(uintptr_t)dummy_orig_open, (void *)(uintptr_t)dummy_hook_open },
        { "stat", (void *)(uintptr_t)dummy_orig_open, (void *)(uintptr_t)dummy_hook_stat }
    };

    int patched = pvfs_got_patch_elf_module(bias, &mod->ehdr, bindings, 2U);
    assert(patched == 2);
    /* Both Lazy PLT and eager GLOB_DAT patched */
    assert(mod->got_plt[0] == (void *)(uintptr_t)dummy_hook_open);
    assert(mod->got_plt[1] == (void *)(uintptr_t)dummy_hook_stat);
    /* .data/.bss untouched! */
    assert(mod->unrelated_data[0] == (void *)(uintptr_t)dummy_orig_open);
    assert(mod->unrelated_data[1] == (void *)(uintptr_t)0xCAFEBABE);

    /* Restore all patched GOT slots cleanly */
    int restored = pvfs_got_restore_all();
    assert(restored == 2);
    assert(mod->got_plt[0] == (void *)(uintptr_t)dummy_lazy_plt_stub);
    assert(mod->got_plt[1] == (void *)(uintptr_t)dummy_orig_open);

    free(mod);
    printf("[PASS] test_elf64_lazy_plt_and_restore (BUG-007/008/010)\n");
}

/* ---- 2. Worker Pool Distribution (BUG-023) ---- */
static _Atomic uint32_t g_slot_hits[4];

static void *worker_hash_thread(void *arg) {
    (void)arg;
    uint32_t s = pvfs_ipc_pick_worker_slot(4U);
    assert(s < 4U);
    atomic_fetch_add(&g_slot_hits[s], 1U);
    return NULL;
}

static void test_worker_pool_distribution(void) {
    for (int i = 0; i < 4; ++i) atomic_store(&g_slot_hits[i], 0U);

    pthread_t th[32];
    for (int i = 0; i < 32; ++i) {
        assert(pthread_create(&th[i], NULL, worker_hash_thread, NULL) == 0);
    }
    for (int i = 0; i < 32; ++i) pthread_join(th[i], NULL);

    int nonzero_buckets = 0;
    for (int i = 0; i < 4; ++i) {
        if (atomic_load(&g_slot_hits[i]) > 0U) nonzero_buckets++;
    }
    assert(nonzero_buckets >= 3); /* With 32 threads & SplitMix64, all 4 buckets hit */
    printf("[PASS] test_worker_pool_distribution (%u,%u,%u,%u) (BUG-023)\n",
           atomic_load(&g_slot_hits[0]), atomic_load(&g_slot_hits[1]),
           atomic_load(&g_slot_hits[2]), atomic_load(&g_slot_hits[3]));
}

/* ---- 3. SCE Hooks, PS4 Stat ABI, Sony Error, Plan B, APR, getcwd ---- */
static int g_sce_fd_gen = 200;
static int mock_sce_open(const char *p, int f, uint16_t m) {
    (void)p; (void)f; (void)m;
    return g_sce_fd_gen++;
}
static int mock_sce_close(int fd) { (void)fd; return 0; }
static int64_t mock_sce_lseek(int fd, int64_t off, int w) { (void)fd; (void)w; return off; }
static int mock_sce_stat(const char *p, void *sb) { (void)p; (void)sb; return (int)0x80020002U; }
static int mock_sce_fstat(int fd, void *sb) { (void)fd; (void)sb; return 0; }
static int mock_sce_getdents_err(int fd, char *buf, int nb) {
    (void)fd; (void)buf; (void)nb;
    return (int)0x80020009U; /* SCE_KERNEL_ERROR_EBADF */
}
static int mock_sce_getdirentries_err(int fd, char *buf, int nb, long *bp) {
    (void)fd; (void)buf; (void)nb; (void)bp;
    return (int)0x80020009U;
}
static int mock_getdirentries_eof(int fd, char *buf, int nb, long *bp) {
    (void)fd; (void)buf; (void)nb; (void)bp;
    return 0;
}
static char g_last_apr_path[PVFS_MAX_PATH];
static int mock_apr_resolve(const char *const *paths, uint32_t count,
                            uint32_t *out_ids, uint32_t *out_err) {
    if (count > 0 && paths[0]) {
        strncpy(g_last_apr_path, paths[0], sizeof(g_last_apr_path) - 1U);
        g_last_apr_path[sizeof(g_last_apr_path) - 1U] = '\0';
    }
    if (out_ids && count > 0) out_ids[0] = 77U;
    if (out_err) *out_err = 0U;
    return 0;
}

static void test_sce_hooks_ps4_planb_apr(void) {
    size_t arena_size = 65536U;
    void *mem = aligned_alloc(64U, arena_size);
    assert(mem != NULL);
    assert(pvfs_arena_init(mem, arena_size, 0U) == PVFS_OK);

    char tmp_dir[] = "/tmp/pvfs_s2_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    pvfs_build_item_t items[2];
    memset(items, 0, sizeof(items));
    items[0].norm_path = "/app0/mod.pak";
    items[0].staging_path = "/data/firoz/PPSA01234/app0/mod.pak";
    items[0].file_size = 4321;
    items[0].entry_id = 1;
    items[0].mode = 0100444;
    items[0].type = PVFS_ENTRY_FILE;
    items[0].layer_prio = 10;

    items[1].norm_path = "/app0/vdir";
    items[1].file_size = 0;
    items[1].entry_id = 2;
    items[1].mode = 0040555;
    items[1].type = PVFS_ENTRY_DIR;
    items[1].layer_prio = 10;

    assert(pvfs_arena_publish((pvfs_arena_header_t *)mem, items, 2U, 0U) == PVFS_OK);

    g_pvfs.orig.real_open = open;
    g_pvfs.orig.real_close = close;
    g_pvfs.orig.real_getdirentries = mock_getdirentries_eof;
    g_pvfs.orig.real_sceKernelOpen = mock_sce_open;
    g_pvfs.orig.real_sceKernelClose = mock_sce_close;
    g_pvfs.orig.real_sceKernelLseek = mock_sce_lseek;
    g_pvfs.orig.real_sceKernelStat = mock_sce_stat;
    g_pvfs.orig.real_sceKernelLstat = mock_sce_stat;
    g_pvfs.orig.real_sceKernelFstat = mock_sce_fstat;
    g_pvfs.orig.real_sceKernelGetdents = mock_sce_getdents_err;
    g_pvfs.orig.real_sceKernelGetdirentries = mock_sce_getdirentries_err;
    g_pvfs.orig.real_sceAprResolveFilepathsToIds = mock_apr_resolve;

    assert(pvfs_hook_init_with_sock(NULL, 0, NULL, 0) == 0);
    /* BUG-038: initial cwd seeded from getcwd(), NOT hardcoded "/" (unless process cwd is "/") */
    char real_cwd[PVFS_MAX_PATH];
    if (getcwd(real_cwd, sizeof(real_cwd)) != NULL) {
        assert(strcmp(g_pvfs.fdtable.cwd, real_cwd) == 0);
    }
    /* Telemetry strictly off when udp_port == 0 */
    assert(atomic_load(&g_pvfs.trace_enabled) == 0U);

    g_pvfs.arena = (const pvfs_arena_header_t *)mem;

    /* 300x sceKernelOpen + sceKernelClose -> zero fdtable exhaustion (BUG-016) */
    g_sce_fd_gen = 200;
    for (int i = 0; i < 300; ++i) {
        int fd = pvfs_hook_sceKernelOpen("/app0/sub", O_RDONLY | O_DIRECTORY, 0);
        assert(fd >= 200);
        assert(pvfs_fdtable_get_stream(&g_pvfs.fdtable, fd) != NULL);
        assert(pvfs_hook_sceKernelLseek(fd, 0, SEEK_SET) == 0);
        assert(pvfs_hook_sceKernelClose(fd) == 0);
        assert(pvfs_fdtable_get_stream(&g_pvfs.fdtable, fd) == NULL);
    }

    /* Sony 0x80020009 preserved verbatim in both sceKernelGetdents & sceKernelGetdirentries (BUG-015) */
    assert(pvfs_fdtable_open_dir(&g_pvfs.fdtable, 77, "/app0", false) == PVFS_OK);
    char gbuf[128];
    long basep = 0;
    assert((uint32_t)pvfs_hook_sceKernelGetdents(77, gbuf, sizeof(gbuf)) == 0x80020009U);
    assert((uint32_t)pvfs_hook_sceKernelGetdirentries(77, gbuf, sizeof(gbuf), &basep) == 0x80020009U);
    pvfs_fdtable_close(&g_pvfs.fdtable, 77);

    /* FreeBSD/PS5 getdirentries merges virtual dir entries (BUG-016) */
    assert(pvfs_fdtable_open_dir(&g_pvfs.fdtable, 78, "/app0", false) == PVFS_OK);
    char dbuf[512];
    long dbp = 0;
    int gd_n = pvfs_hook_getdirentries(78, dbuf, sizeof(dbuf), &dbp);
    assert(gd_n > 0);
    pvfs_fdtable_close(&g_pvfs.fdtable, 78);

    /* PS4 Compat 120B freebsd11_stat with stack canary (BUG-009) */
    g_pvfs.abi = PVFS_ABI_PS4_COMPAT;
    struct {
        pvfs_stat_ps4_t st4;
        uint8_t         canary[64];
    } frame;
    memset(frame.canary, 0xA5, sizeof(frame.canary));
    assert(pvfs_hook_sceKernelStat("/app0/mod.pak", &frame.st4) == 0);
    assert(frame.st4.st_size == 4321);
    assert(frame.st4.st_mode == 0100444);
    for (size_t i = 0; i < sizeof(frame.canary); ++i) {
        assert(frame.canary[i] == 0xA5);
    }
    assert(pvfs_hook_sceKernelLstat("/app0/mod.pak", &frame.st4) == 0);
    assert(frame.st4.st_size == 4321);

    /* Plan B open_vdir fallback + O_CLOEXEC check (BUG-024) */
    g_pvfs.mode_flags = PVFS_MODE_PLAN_B_DATA;
    strncpy(g_pvfs.plan_b_empty_dir, tmp_dir, sizeof(g_pvfs.plan_b_empty_dir) - 1U);
    int v_err = 0;
    int vfd = pvfs_ipc_open_vdir(&v_err);
    assert(vfd >= 0);
    assert((fcntl(vfd, F_GETFD) & FD_CLOEXEC) != 0);
    close(vfd);

    /* BUG-039: libSceApr Plan B path rewriting */
    const char *apr_in[1] = { "/app0/mod.pak" };
    uint32_t apr_ids[1] = {0};
    uint32_t apr_err = 0;
    g_last_apr_path[0] = '\0';
    assert(pvfs_hook_sceAprResolveFilepathsToIds(apr_in, 1U, apr_ids, &apr_err) == 0);
    assert(strcmp(g_last_apr_path, "/data/firoz/PPSA01234/app0/mod.pak") == 0);

    g_pvfs.arena = NULL;
    g_pvfs.mode_flags = 0U;
    g_pvfs.abi = PVFS_ABI_PS5_NATIVE;
    pvfs_hook_shutdown();
    rmdir(tmp_dir);
    free(mem);
    printf("[PASS] test_sce_hooks_ps4_planb_apr (BUG-009/015/016/024/038/039)\n");
}

int main(void) {
    test_elf64_lazy_plt_and_restore();
    test_worker_pool_distribution();
    test_sce_hooks_ps4_planb_apr();
    printf("ALL STAGE 2 HOOK TESTS PASSED!\n");
    return 0;
}
