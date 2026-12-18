#pragma once
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"

/*
 * Zero-malloc, single-pass path normalizer for PS5 /app0 and /patch0.
 *
 * Rules:
 * - Resolves relative paths against base_dir (from cwd or dirfd shadow table).
 * - Collapses duplicate slashes ("//"), removes "." segments, resolves ".." safely
 *   without escaping root "/".
 * - Strips trailing slash except for root "/".
 * - If fold_lower is true, folds ASCII 'A'-'Z' to 'a'-'z' in-place during normalization.
 * - Strictly stack-buffer based: zero heap allocations, safe in hook hot-path.
 */
pvfs_status_t pvfs_path_normalize(
    const char *base_dir,
    const char *input_path,
    char *out_buf,
    size_t out_cap,
    size_t *out_len,
    bool fold_lower
);

/* Returns true if normalized path targets /app0 or /patch0 (exact or sub-path). */
bool pvfs_path_is_managed(const char *norm_path);

/* Extracts parent directory into out_parent (e.g. "/app0/Content/a.pak" -> "/app0/Content"). */
pvfs_status_t pvfs_path_parent(
    const char *norm_path,
    char *out_parent,
    size_t out_cap,
    size_t *out_len
);

/* Returns pointer to basename inside norm_path (no allocation). */
const char *pvfs_path_basename(const char *norm_path);
