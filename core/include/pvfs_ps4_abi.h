#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pvfs_types.h"
#include "pvfs_dirmerge.h"

/* Compile-time ABI layout verification for PS5 Native vs PS4 Compat (FreeBSD 11) */
_Static_assert(offsetof(pvfs_dirent_ps5_t, d_name) == 24, "PS5 dirent d_name must be at offset 24");
_Static_assert(offsetof(pvfs_dirent_ps4_t, d_name) == 8,  "PS4 freebsd11_dirent d_name must be at offset 8");

/*
 * Lightweight, zero-malloc Title ID extractor for:
 * - PS4 Compat: binary param.sfo ("PSF\0" header, extracts TITLE_ID e.g. "CUSA00419")
 * - PS5 Native: param.json (extracts "titleId": "PPSA01234")
 */
bool pvfs_parse_title_id_from_sfo(const uint8_t *sfo_buf, size_t len, char *out_id, size_t out_cap);
bool pvfs_parse_title_id_from_json(const char *json_buf, size_t len, char *out_id, size_t out_cap);
