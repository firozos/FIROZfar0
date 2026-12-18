/*
 * PhantomVFS Spike PoC 2 (Phase -1):
 * Verifies whether userland mprotect() can grant PROT_WRITE on a PS5 16KB GOT page,
 * or whether PVFS_IPC_KMEM_UNPROT (via ps5-payload-sdk) is required on the target firmware.
 */
#include <sys/mman.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <stdio.h>

#define PVFS_PS5_PAGE_SIZE 0x4000ULL /* PS5 uses 16KB pages */
#define PVFS_PAGE_DOWN(x)  ((uintptr_t)(x) & ~(PVFS_PS5_PAGE_SIZE - 1ULL))

int pvfs_spike_probe_got_write(void *got_slot_addr) {
    uintptr_t page = PVFS_PAGE_DOWN(got_slot_addr);
    int rc = mprotect((void *)page, PVFS_PS5_PAGE_SIZE, PROT_READ | PROT_WRITE);
    if (rc == 0) {
        printf("[PVFS-SPIKE] Userland mprotect(GOT=%p, 16KB) SUCCEEDED!\n", got_slot_addr);
        return 0;
    }
    printf("[PVFS-SPIKE] Userland mprotect(GOT=%p, 16KB) FAILED: errno=%d -> use KMEM_UNPROT\n",
           got_slot_addr, errno);
    return -errno;
}
