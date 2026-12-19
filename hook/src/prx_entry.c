#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_hook.h"
#include <dlfcn.h>
#include <stddef.h>

static void resolve_original_symbols(void) {
    *(void **)(&g_pvfs.orig.real_open)          = dlsym(RTLD_DEFAULT, "open");
    *(void **)(&g_pvfs.orig.real_openat)        = dlsym(RTLD_DEFAULT, "openat");
    *(void **)(&g_pvfs.orig.real_stat)          = dlsym(RTLD_DEFAULT, "stat");
    *(void **)(&g_pvfs.orig.real_lstat)         = dlsym(RTLD_DEFAULT, "lstat");
    *(void **)(&g_pvfs.orig.real_fstatat)       = dlsym(RTLD_DEFAULT, "fstatat");
    *(void **)(&g_pvfs.orig.real_access)        = dlsym(RTLD_DEFAULT, "access");
    *(void **)(&g_pvfs.orig.real_close)         = dlsym(RTLD_DEFAULT, "close");
    *(void **)(&g_pvfs.orig.real_dup)           = dlsym(RTLD_DEFAULT, "dup");
    *(void **)(&g_pvfs.orig.real_dup2)          = dlsym(RTLD_DEFAULT, "dup2");
    *(void **)(&g_pvfs.orig.real_fcntl)         = dlsym(RTLD_DEFAULT, "fcntl");
    *(void **)(&g_pvfs.orig.real_lseek)         = dlsym(RTLD_DEFAULT, "lseek");
    *(void **)(&g_pvfs.orig.real_chdir)         = dlsym(RTLD_DEFAULT, "chdir");
    *(void **)(&g_pvfs.orig.real_getdents)      = dlsym(RTLD_DEFAULT, "getdents");
    *(void **)(&g_pvfs.orig.real_getdirentries) = dlsym(RTLD_DEFAULT, "getdirentries");
    *(void **)(&g_pvfs.orig.real_dlopen)        = dlsym(RTLD_DEFAULT, "dlopen");

    *(void **)(&g_pvfs.orig.real_sceKernelOpen)            = dlsym(RTLD_DEFAULT, "sceKernelOpen");
    *(void **)(&g_pvfs.orig.real_sceKernelClose)           = dlsym(RTLD_DEFAULT, "sceKernelClose");
    *(void **)(&g_pvfs.orig.real_sceKernelLseek)           = dlsym(RTLD_DEFAULT, "sceKernelLseek");
    *(void **)(&g_pvfs.orig.real_sceKernelStat)            = dlsym(RTLD_DEFAULT, "sceKernelStat");
    *(void **)(&g_pvfs.orig.real_sceKernelLstat)           = dlsym(RTLD_DEFAULT, "sceKernelLstat");
    *(void **)(&g_pvfs.orig.real_sceKernelFstat)           = dlsym(RTLD_DEFAULT, "sceKernelFstat");
    *(void **)(&g_pvfs.orig.real_sceKernelGetdents)        = dlsym(RTLD_DEFAULT, "sceKernelGetdents");
    *(void **)(&g_pvfs.orig.real_sceKernelGetdirentries)   = dlsym(RTLD_DEFAULT, "sceKernelGetdirentries");
    *(void **)(&g_pvfs.orig.real_sceKernelLoadStartModule) = dlsym(RTLD_DEFAULT, "sceKernelLoadStartModule");

    *(void **)(&g_pvfs.orig.real_sceAprResolveFilepathsToIds) =
        dlsym(RTLD_DEFAULT, "sceAprResolveFilepathsToIds");
    *(void **)(&g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds) =
        dlsym(RTLD_DEFAULT, "sceAprResolveFilepathsWithPrefixToIds");
}

static void install_all_hooks(void) {
    pvfs_got_binding_t bindings[32];
    size_t n = 0;

#define ADD_BIND(sym, orig_ptr, hook_fn) \
    do { \
        if ((orig_ptr) != NULL && n < 32U) { \
            bindings[n].symbol_name = (sym); \
            bindings[n].orig_addr   = *(void **)&(orig_ptr); \
            bindings[n].hook_addr   = (void *)(uintptr_t)(hook_fn); \
            n++; \
        } \
    } while (0)

    ADD_BIND("open",          g_pvfs.orig.real_open,          pvfs_hook_open);
    ADD_BIND("openat",        g_pvfs.orig.real_openat,        pvfs_hook_openat);
    ADD_BIND("stat",          g_pvfs.orig.real_stat,          pvfs_hook_stat);
    ADD_BIND("lstat",         g_pvfs.orig.real_lstat,         pvfs_hook_lstat);
    ADD_BIND("fstatat",       g_pvfs.orig.real_fstatat,       pvfs_hook_fstatat);
    ADD_BIND("access",        g_pvfs.orig.real_access,        pvfs_hook_access);
    ADD_BIND("close",         g_pvfs.orig.real_close,         pvfs_hook_close);
    ADD_BIND("dup",           g_pvfs.orig.real_dup,           pvfs_hook_dup);
    ADD_BIND("dup2",          g_pvfs.orig.real_dup2,          pvfs_hook_dup2);
    ADD_BIND("fcntl",         g_pvfs.orig.real_fcntl,         pvfs_hook_fcntl);
    ADD_BIND("lseek",         g_pvfs.orig.real_lseek,         pvfs_hook_lseek);
    ADD_BIND("chdir",         g_pvfs.orig.real_chdir,         pvfs_hook_chdir);
    ADD_BIND("getdents",      g_pvfs.orig.real_getdents,      pvfs_hook_getdents);
    ADD_BIND("getdirentries", g_pvfs.orig.real_getdirentries, pvfs_hook_getdirentries);
    ADD_BIND("dlopen",        g_pvfs.orig.real_dlopen,        pvfs_hook_dlopen);

    ADD_BIND("sceKernelOpen",            g_pvfs.orig.real_sceKernelOpen,            pvfs_hook_sceKernelOpen);
    ADD_BIND("sceKernelClose",           g_pvfs.orig.real_sceKernelClose,           pvfs_hook_sceKernelClose);
    ADD_BIND("sceKernelLseek",           g_pvfs.orig.real_sceKernelLseek,           pvfs_hook_sceKernelLseek);
    ADD_BIND("sceKernelStat",            g_pvfs.orig.real_sceKernelStat,            pvfs_hook_sceKernelStat);
    ADD_BIND("sceKernelLstat",           g_pvfs.orig.real_sceKernelLstat,           pvfs_hook_sceKernelLstat);
    ADD_BIND("sceKernelFstat",           g_pvfs.orig.real_sceKernelFstat,           pvfs_hook_sceKernelFstat);
    ADD_BIND("sceKernelGetdents",        g_pvfs.orig.real_sceKernelGetdents,        pvfs_hook_sceKernelGetdents);
    ADD_BIND("sceKernelGetdirentries",   g_pvfs.orig.real_sceKernelGetdirentries,   pvfs_hook_sceKernelGetdirentries);
    ADD_BIND("sceKernelLoadStartModule", g_pvfs.orig.real_sceKernelLoadStartModule, pvfs_hook_sceKernelLoadStartModule);

    ADD_BIND("sceAprResolveFilepathsToIds",
             g_pvfs.orig.real_sceAprResolveFilepathsToIds, pvfs_hook_sceAprResolveFilepathsToIds);
    ADD_BIND("sceAprResolveFilepathsWithPrefixToIds",
             g_pvfs.orig.real_sceAprResolveFilepathsWithPrefixToIds, pvfs_hook_sceAprResolveFilepathsWithPrefixToIds);

#undef ADD_BIND

    if (n > 0U) {
        (void)pvfs_got_install_bindings(bindings, n);
    }
}

__attribute__((visibility("default")))
int module_start(size_t args, const void *argp) {
    (void)args;
    (void)argp;
    /* Strictly idempotent: safe even if both etaHEN and standalone injector touch a process */
    if (atomic_load_explicit(&g_pvfs.initialized, memory_order_acquire) != 0U) {
        return 0;
    }
    resolve_original_symbols();
    (void)pvfs_hook_init_with_sock("/tmp/.pvfs_ipc", 16U * 1024U * 1024U, NULL, 0U);
    install_all_hooks();
    return 0;
}

__attribute__((visibility("default")))
int module_stop(size_t args, const void *argp) {
    (void)args;
    (void)argp;
    pvfs_hook_shutdown();
    return 0;
}
