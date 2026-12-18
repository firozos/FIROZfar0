#include "pvfs_dirmerge.h"
#include "pvfs_path.h"
#include <string.h>

static uint16_t dirent_reclen_ps5(uint16_t namlen) {
    size_t base = offsetof(pvfs_dirent_ps5_t, d_name) + (size_t)namlen + 1U;
    return (uint16_t)((base + 7U) & ~7U);
}

static uint16_t dirent_reclen_ps4(uint8_t namlen) {
    size_t base = offsetof(pvfs_dirent_ps4_t, d_name) + (size_t)namlen + 1U;
    return (uint16_t)((base + 3U) & ~3U);
}

static uint16_t emit_virtual_entry(
    uint8_t *dst,
    size_t avail,
    const pvfs_entry_snapshot_t *item,
    uint64_t synthetic_ino,
    pvfs_abi_t abi
) {
    size_t nlen = strlen(item->name);
    if (nlen == 0U || nlen >= PVFS_MAX_NAME) return 0U;

    uint8_t dtype = (item->type == PVFS_ENTRY_DIR) ? PVFS_DT_DIR : PVFS_DT_REG;

    if (abi == PVFS_ABI_PS4_COMPAT) {
        if (nlen > 255U) return 0U;
        uint16_t reclen = dirent_reclen_ps4((uint8_t)nlen);
        if ((size_t)reclen > avail) return 0U;
        memset(dst, 0, reclen);
        pvfs_dirent_ps4_t *d = (pvfs_dirent_ps4_t *)dst;
        d->d_fileno = (uint32_t)synthetic_ino;
        d->d_reclen = reclen;
        d->d_type   = dtype;
        d->d_namlen = (uint8_t)nlen;
        memcpy(d->d_name, item->name, nlen + 1U);
        return reclen;
    } else {
        uint16_t reclen = dirent_reclen_ps5((uint16_t)nlen);
        if ((size_t)reclen > avail) return 0U;
        memset(dst, 0, reclen);
        pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)dst;
        d->d_fileno = synthetic_ino;
        d->d_off    = (int64_t)synthetic_ino;
        d->d_reclen = reclen;
        d->d_type   = dtype;
        d->d_namlen = (uint16_t)nlen;
        memcpy(d->d_name, item->name, nlen + 1U);
        return reclen;
    }
}

/* Filters whiteout entries in-place from real getdents buffer and marks seen names. */
static size_t filter_real_buffer(
    const pvfs_arena_header_t *arena,
    pvfs_dir_stream_t *stream,
    uint8_t *buf,
    size_t raw_bytes,
    pvfs_abi_t abi
) {
    bool ci = (arena && (arena->flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U);
    size_t read_off = 0U;
    size_t write_off = 0U;
    char child_path[PVFS_MAX_PATH];

    while (read_off < raw_bytes) {
        const char *name = NULL;
        size_t namlen = 0U;
        uint16_t reclen = 0U;

        if (abi == PVFS_ABI_PS4_COMPAT) {
            if (read_off + offsetof(pvfs_dirent_ps4_t, d_name) > raw_bytes) break;
            pvfs_dirent_ps4_t *d = (pvfs_dirent_ps4_t *)(buf + read_off);
            reclen = d->d_reclen;
            namlen = d->d_namlen;
            name   = d->d_name;
        } else {
            if (read_off + offsetof(pvfs_dirent_ps5_t, d_name) > raw_bytes) break;
            pvfs_dirent_ps5_t *d = (pvfs_dirent_ps5_t *)(buf + read_off);
            reclen = d->d_reclen;
            namlen = d->d_namlen;
            name   = d->d_name;
        }

        if (reclen == 0U || read_off + reclen > raw_bytes) break;

        bool hide = false;
        if (name && namlen > 0U && !(namlen == 1U && name[0] == '.') &&
            !(namlen == 2U && name[0] == '.' && name[1] == '.')) {
            size_t out_len = 0;
            if (pvfs_path_normalize(stream->norm_path, name, child_path, sizeof(child_path),
                                    &out_len, ci) == PVFS_OK) {
                pvfs_entry_snapshot_t snap;
                if (pvfs_manifest_lookup(arena, child_path, &snap) == PVFS_OK) {
                    if (snap.type == PVFS_ENTRY_WHITEOUT) {
                        hide = true;
                    }
                }
            }
            pvfs_dir_mark_seen(stream, name, namlen, ci);
        }

        if (!hide) {
            if (write_off != read_off) {
                memmove(buf + write_off, buf + read_off, reclen);
            }
            write_off += reclen;
        }
        read_off += reclen;
    }
    return write_off;
}

static int64_t emit_virtual_batch(
    const pvfs_arena_header_t *arena,
    pvfs_dir_stream_t *stream,
    uint8_t *out_buf,
    size_t nbytes,
    pvfs_abi_t abi
) {
    bool ci = (arena && (arena->flags & PVFS_FLAG_CASE_INSENSITIVE) != 0U);
    size_t written = 0U;

    for (;;) {
        pvfs_entry_snapshot_t batch[8];
        int count = pvfs_manifest_list_children(arena, stream->norm_path,
                                                &stream->virt_cursor, batch, 8U);
        if (count <= 0) {
            break;
        }

        for (int i = 0; i < count; ++i) {
            size_t nlen = strlen(batch[i].name);
            if (pvfs_dir_is_seen(stream, batch[i].name, nlen, ci)) {
                continue;
            }
            uint64_t ino = 0x70000000ULL + (uint64_t)batch[i].entry_id;
            uint16_t rec = emit_virtual_entry(out_buf + written, nbytes - written,
                                              &batch[i], ino, abi);
            if (rec == 0U) {
                /* Buffer full: rewind cursor to exact raw_child_idx (even across WHITEOUT skips!) */
                stream->virt_cursor = batch[i].raw_child_idx;
                return (written > 0U) ? (int64_t)written : PVFS_ERR_INVAL;
            }
            pvfs_dir_mark_seen(stream, batch[i].name, nlen, ci);
            written += rec;
        }
    }
    return (int64_t)written;
}

int64_t pvfs_dirmerge_read(
    const pvfs_arena_header_t *arena,
    pvfs_dir_stream_t *stream,
    int dirfd,
    void *out_buf,
    size_t nbytes,
    pvfs_abi_t abi,
    pvfs_real_getdents_fn real_fn,
    void *user_ctx
) {
    if (!out_buf || nbytes == 0U) return PVFS_ERR_INVAL;

    if (!stream || stream->state == PVFS_DIR_STATE_PASSTHROUGH) {
        return real_fn ? real_fn(dirfd, out_buf, nbytes, user_ctx) : 0;
    }

    /* Phase 1: Read real OS dirents with internal while-loop so WHITEOUT never causes false EOF */
    while (stream->state == PVFS_DIR_STATE_READING_REAL) {
        if (!real_fn) {
            stream->state = PVFS_DIR_STATE_READING_VIRT;
            break;
        }
        int64_t raw = real_fn(dirfd, out_buf, nbytes, user_ctx);
        if (raw < 0) {
            return raw; /* propagate OS error */
        }
        if (raw == 0) {
            /* Real EOF reached -> switch to virtual injection phase */
            stream->state = PVFS_DIR_STATE_READING_VIRT;
            break;
        }
        size_t kept = filter_real_buffer(arena, stream, (uint8_t *)out_buf, (size_t)raw, abi);
        if (kept > 0U) {
            return (int64_t)kept;
        }
        /* All entries in this chunk were WHITEOUT -> keep looping! */
    }

    /* Phase 2: Emit injected virtual children (or purely virtual directory like ~mods) */
    if (stream->state == PVFS_DIR_STATE_READING_VIRT ||
        stream->state == PVFS_DIR_STATE_VIRTUAL_ONLY) {
        return emit_virtual_batch(arena, stream, (uint8_t *)out_buf, nbytes, abi);
    }

    return 0;
}
