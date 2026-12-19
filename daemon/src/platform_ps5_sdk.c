#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/*
 * PhantomVFS Phase 4: Isolated Universal PS5 Platform Layer (Zero Hardcoded FW Offsets)
 * All privileged PS5 primitives delegate strictly to ps5-payload-sdk (v0.45+) APIs.
 * Compiles cleanly on both PS5 (__PROSPERO__ / __PS5__) and Linux test hosts.
 */
#include "pvfs_daemon.h"
#include <errno.h>
#include <string.h>

#if defined(__PROSPERO__) || defined(__PS5__)
#include <dlfcn.h>

/* External symbols provided by ps5-payload-sdk at link time */
extern int kernel_mprotect(int pid, intptr_t addr, size_t len, int prot);

/* Minimal binary-compatible libScePad types for L1+R1 emergency bypass (BUG-022) */
#define PVFS_SCE_PAD_BUTTON_L1 0x0400U
#define PVFS_SCE_PAD_BUTTON_R1 0x0800U

typedef struct {
    uint32_t buttons;
    uint8_t  raw[124];
} pvfs_sce_pad_data_t;

typedef int (*fn_scePadInit)(void);
typedef int (*fn_sceUserServiceGetInitialUser)(int32_t *user_id);
typedef int (*fn_scePadOpen)(int32_t user_id, int32_t type, int32_t index, const void *param);
typedef int (*fn_scePadReadState)(int32_t handle, pvfs_sce_pad_data_t *data);
typedef int (*fn_scePadClose)(int32_t handle);

int pvfs_platform_kmem_unprot_page(int pid, uint64_t page_addr) {
    if (pid <= 0 || page_addr == 0ULL || (page_addr & 0x3FFFULL) != 0ULL) {
        return -EINVAL;
    }
    /* 0x4000 = 16KB PS5 page; PROT_READ | PROT_WRITE = 3 */
    return kernel_mprotect(pid, (intptr_t)page_addr, 0x4000U, 3);
}

bool pvfs_platform_is_l1_r1_held(void) {
    fn_scePadInit p_init = (fn_scePadInit)dlsym(RTLD_DEFAULT, "scePadInit");
    fn_sceUserServiceGetInitialUser p_user =
        (fn_sceUserServiceGetInitialUser)dlsym(RTLD_DEFAULT, "sceUserServiceGetInitialUser");
    fn_scePadOpen p_open = (fn_scePadOpen)dlsym(RTLD_DEFAULT, "scePadOpen");
    fn_scePadReadState p_read = (fn_scePadReadState)dlsym(RTLD_DEFAULT, "scePadReadState");
    fn_scePadClose p_close = (fn_scePadClose)dlsym(RTLD_DEFAULT, "scePadClose");

    if (!p_init || !p_user || !p_open || !p_read) {
        return false;
    }

    (void)p_init();
    int32_t uid = 0;
    if (p_user(&uid) != 0) {
        return false;
    }
    int32_t handle = p_open(uid, 0, 0, NULL);
    if (handle < 0) {
        return false;
    }
    pvfs_sce_pad_data_t pad;
    memset(&pad, 0, sizeof(pad));
    bool held = false;
    if (p_read(handle, &pad) == 0) {
        uint32_t mask = PVFS_SCE_PAD_BUTTON_L1 | PVFS_SCE_PAD_BUTTON_R1;
        held = ((pad.buttons & mask) == mask);
    }
    if (p_close) {
        (void)p_close(handle);
    }
    return held;
}
#else
int pvfs_platform_kmem_unprot_page(int pid, uint64_t page_addr) {
    if (pid <= 0 || page_addr == 0ULL || (page_addr & 0x3FFFULL) != 0ULL) {
        return -EINVAL;
    }
    return 0;
}

bool pvfs_platform_is_l1_r1_held(void) {
    return false;
}
#endif
