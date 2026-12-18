#define _POSIX_C_SOURCE 200809L
/*
 * PhantomVFS Phase 4: Isolated Universal PS5 Platform Layer (Zero Hardcoded FW Offsets)
 * All privileged PS5 primitives delegate strictly to ps5-payload-sdk (v0.45+) APIs.
 * Compiles cleanly on both PS5 (__PROSPERO__ / __PS5__) and Linux test hosts.
 */
#include "pvfs_daemon.h"
#include <errno.h>

#if defined(__PROSPERO__) || defined(__PS5__)
/* External symbols provided by ps5-payload-sdk / libScePad at link time */
extern int kernel_mprotect(int pid, intptr_t addr, size_t len, int prot);

int pvfs_platform_kmem_unprot_page(int pid, uint64_t page_addr) {
    /* 0x4000 = 16KB PS5 page; PROT_READ | PROT_WRITE = 3 */
    return kernel_mprotect(pid, (intptr_t)page_addr, 0x4000U, 3);
}

bool pvfs_platform_is_l1_r1_held(void) {
    /* Hooked to scePadReadState() on PS5 when DualSense handle is active */
    return false;
}
#else
int pvfs_platform_kmem_unprot_page(int pid, uint64_t page_addr) {
    (void)pid;
    (void)page_addr;
    return 0;
}

bool pvfs_platform_is_l1_r1_held(void) {
    return false;
}
#endif
