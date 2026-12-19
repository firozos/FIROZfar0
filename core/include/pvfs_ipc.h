#pragma once
#include <stdint.h>
#include <stddef.h>

#define PVFS_IPC_POOL_DEFAULT  4U
#define PVFS_WAKEUP_MAGIC      0x5056574BU /* "PVWK" */
#define PVFS_WAKEUP_PORT       9941U

/* Mode flags returned by PVFS_IPC_HELLO */
#define PVFS_MODE_PLAN_A_SCM   (1U << 0) /* SCM_RIGHTS FD passing active */
#define PVFS_MODE_PLAN_B_DATA  (1U << 1) /* Direct /data staging fallback active */

typedef enum {
    PVFS_IPC_HELLO        = 1, /* Receive fixed A/B shm_fd + worker SOCK_SEQPACKET pool */
    PVFS_IPC_OPEN_ENTRY   = 2, /* Request real NVMe FD via SCM_RIGHTS on worker socket */
    PVFS_IPC_OPEN_VDIR    = 3, /* Request dummy real dirfd for purely virtual dir (~mods) */
    PVFS_IPC_KMEM_UNPROT  = 4, /* Request ps5-payload-sdk VM_PROT_WRITE on GOT page */
    PVFS_IPC_HEARTBEAT    = 5  /* Signal healthy boot to Boot-Loop Watchdog */
} pvfs_ipc_op_t;

typedef struct {
    uint32_t op;
    uint32_t req_seq;
    uint32_t entry_id;
    int32_t  open_flags; /* Daemon enforces O_RDONLY | O_CLOEXEC only */
    uint64_t arg_addr;   /* GOT page address for PVFS_IPC_KMEM_UNPROT */
} pvfs_ipc_req_t;

_Static_assert(sizeof(pvfs_ipc_req_t) == 24, "pvfs_ipc_req_t must be 24 bytes");

typedef struct {
    int32_t  status_errno; /* 0 on success, else POSIX errno */
    uint32_t req_seq;
    uint32_t mode_flags;   /* PVFS_MODE_PLAN_A_SCM or PVFS_MODE_PLAN_B_DATA */
    uint32_t pool_count;   /* Number of SOCK_SEQPACKET worker FDs attached in HELLO */
    uint8_t  has_fd;       /* 1 if SCM_RIGHTS control message accompanies packet */
    uint8_t  pad[7];
} pvfs_ipc_resp_t;

_Static_assert(sizeof(pvfs_ipc_resp_t) == 24, "pvfs_ipc_resp_t must be 24 bytes");

/* 24-byte localhost UDP wakeup packet sent by entry.c as backup to kqueue /mnt/sandbox watch */
typedef struct {
    uint32_t magic;        /* PVFS_WAKEUP_MAGIC */
    uint32_t pid;
    char     title_id[16]; /* Full 9-char "PPSA01234"/"CUSA00419" + NUL */
} pvfs_wakeup_pkt_t;

_Static_assert(sizeof(pvfs_wakeup_pkt_t) == 24, "pvfs_wakeup_pkt_t must be 24 bytes");
