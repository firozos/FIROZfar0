#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define PVFS_MAX_PATH 1024U
#define PVFS_MAX_NAME 256U

/* Internal platform-independent status codes.
 * POSIX wrappers map these to -1 + errno.
 * sceKernel* wrappers map these to SCE_KERNEL_ERROR_* (0x80020000 | errno).
 */
typedef enum {
    PVFS_OK             = 0,
    PVFS_ERR_NOENT      = -2,   /* ENOENT */
    PVFS_ERR_NOMEM      = -12,  /* ENOMEM */
    PVFS_ERR_ACCES      = -13,  /* EACCES */
    PVFS_ERR_EXIST      = -17,  /* EEXIST */
    PVFS_ERR_NOTDIR     = -20,  /* ENOTDIR */
    PVFS_ERR_ISDIR      = -21,  /* EISDIR */
    PVFS_ERR_INVAL      = -22,  /* EINVAL */
    PVFS_ERR_NOSPC      = -28,  /* ENOSPC */
    PVFS_ERR_ROFS       = -30,  /* EROFS  */
    PVFS_ERR_NAMETOOLONG= -63,  /* ENAMETOOLONG */
    PVFS_ERR_NOTSUP     = -95,  /* ENOTSUP */
    PVFS_ERR_AGAIN      = -11,  /* EAGAIN */
    PVFS_ERR_PASSTHROUGH= 1     /* Not managed by PhantomVFS -> call real OS function */
} pvfs_status_t;

typedef enum {
    PVFS_ABI_UNKNOWN    = 0,
    PVFS_ABI_PS5_NATIVE = 1, /* 64-bit struct dirent, param.json, PPSA* */
    PVFS_ABI_PS4_COMPAT = 2  /* freebsd11_dirent, param.sfo, CUSA* */
} pvfs_abi_t;

/* FreeBSD / PS5 AT_FDCWD value is -100; Linux is -100 as well.
 * Always guard with pvfs_is_fdcwd(fd) before indexing any fd table!
 */
#ifndef PVFS_AT_FDCWD
#define PVFS_AT_FDCWD (-100)
#endif

static inline bool pvfs_is_fdcwd(int fd) {
    return (fd == PVFS_AT_FDCWD) || (fd < 0);
}
