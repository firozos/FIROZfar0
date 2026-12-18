#pragma once
#include <stdint.h>
#include <stddef.h>

/* Standalone C11 xxHash64 implementation (zero external dependencies).
 * Used for both normalized path hashing in the A/B manifest and CAS NVMe cache keys.
 */
uint64_t pvfs_xxh64(const void *data, size_t len, uint64_t seed);

/* Case-insensitive ASCII xxHash64 (folds 'A'-'Z' to 'a'-'z' without modifying input). */
uint64_t pvfs_xxh64_ci(const char *str, size_t len, uint64_t seed);
