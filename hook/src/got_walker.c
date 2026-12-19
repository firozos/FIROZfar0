/*
 * PhantomVFS Stage 2: ELF64 Dynamic Relocation GOT/PLT Walker (Firmware-Agnostic)
 *
 * Guarantees:
 * 1. ZERO .text modification (100% XOM / W^X compliant across FW 2.xx - 13.60+).
 * 2. Primary path parses ELF64 PT_DYNAMIC (DT_JMPREL, DT_RELA, DT_SYMTAB, DT_STRTAB)
 *    to patch .got.plt and .got slots by symbol name — catching BOTH eager and
 *    unresolved Lazy PLT entries without scanning arbitrary .data/.bss!
 * 3. Exact ABI-verified SceKernelModuleInfo layout (_Static_assert on offset 264/328).
 * 4. Bounded restore table records every patched slot so pvfs_got_restore_all()
 *    cleanly unhooks before PRX unload (BUG-010).
 * 5. Thread-safe ctrl_sock locking + monotonic ipc_seq for PVFS_IPC_KMEM_UNPROT (BUG-038).
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "pvfs_hook.h"
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>

#if defined(__has_include)
#  if __has_include(<elf.h>)
#    include <elf.h>
#    define PVFS_HAVE_ELF_H 1
#  endif
#endif

#ifndef PVFS_HAVE_ELF_H
typedef uint64_t Elf64_Addr;
typedef uint64_t Elf64_Off;
typedef uint16_t Elf64_Half;
typedef uint32_t Elf64_Word;
typedef int32_t  Elf64_Sword;
typedef uint64_t Elf64_Xword;
typedef int64_t  Elf64_Sxword;

#define EI_NIDENT 16
#define ELFMAG0   0x7f
#define ELFMAG1   'E'
#define ELFMAG2   'L'
#define ELFMAG3   'F'
#define EI_CLASS  4
#define ELFCLASS64 2
#define PT_DYNAMIC 2
#define PT_GNU_RELRO 0x6474e552U
#define DT_NULL    0
#define DT_PLTRELSZ 2
#define DT_STRTAB  5
#define DT_SYMTAB  6
#define DT_RELA    7
#define DT_RELASZ  8
#define DT_RELAENT 9
#define DT_STRSZ   10
#define DT_PLTREL  20
#define DT_JMPREL  23
#define R_X86_64_GLOB_DAT  6
#define R_X86_64_JUMP_SLOT 7
#define ELF64_R_SYM(i)  ((i) >> 32)
#define ELF64_R_TYPE(i) ((i) & 0xffffffffULL)

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    Elf64_Half    e_type;
    Elf64_Half    e_machine;
    Elf64_Word    e_version;
    Elf64_Addr    e_entry;
    Elf64_Off     e_phoff;
    Elf64_Off     e_shoff;
    Elf64_Word    e_flags;
    Elf64_Half    e_ehsize;
    Elf64_Half    e_phentsize;
    Elf64_Half    e_phnum;
    Elf64_Half    e_shentsize;
    Elf64_Half    e_shnum;
    Elf64_Half    e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    Elf64_Word  p_type;
    Elf64_Word  p_flags;
    Elf64_Off   p_offset;
    Elf64_Addr  p_vaddr;
    Elf64_Addr  p_paddr;
    Elf64_Xword p_filesz;
    Elf64_Xword p_memsz;
    Elf64_Xword p_align;
} Elf64_Phdr;

typedef struct {
    Elf64_Sxword d_tag;
    union {
        Elf64_Xword d_val;
        Elf64_Addr  d_ptr;
    } d_un;
} Elf64_Dyn;

typedef struct {
    Elf64_Word    st_name;
    unsigned char st_info;
    unsigned char st_other;
    Elf64_Half    st_shndx;
    Elf64_Addr    st_value;
    Elf64_Xword   st_size;
} Elf64_Sym;

typedef struct {
    Elf64_Addr   r_offset;
    Elf64_Xword  r_info;
    Elf64_Sxword r_addend;
} Elf64_Rela;
#endif

#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT 6U
#endif
#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT 7U
#endif

#if defined(__PROSPERO__) || defined(__PS5__)
#define PVFS_PAGE_SIZE 0x4000ULL /* PS5 uses 16KB pages */
#else
#define PVFS_PAGE_SIZE 0x1000ULL /* Linux test host uses 4KB pages */
#endif

#define PVFS_PAGE_DOWN(x) ((uintptr_t)(x) & ~(PVFS_PAGE_SIZE - 1ULL))

/*
 * Verified PS5/FreeBSD SceKernelModuleInfo ABI layout (BUG-007):
 * - size:         offset 0   (8 bytes)
 * - name[256]:    offset 8   (256 bytes)
 * - segments[4]:  offset 264 (4 * 16 = 64 bytes; NO bogus padding!)
 * - num_segments: offset 328 (4 bytes)
 */
typedef struct {
    void    *address;
    uint32_t size;
    int32_t  prot;
} pvfs_sce_mod_seg_t;

typedef struct {
    size_t             size;
    char               name[256];
    pvfs_sce_mod_seg_t segments[4];
    uint32_t           num_segments;
    uint8_t            fingerprint[20];
    uint8_t            tail[128];
} pvfs_sce_mod_info_t;

_Static_assert(sizeof(pvfs_sce_mod_seg_t) == 16, "SceKernelModuleSegment must be 16 bytes");
_Static_assert(offsetof(pvfs_sce_mod_info_t, segments) == 264, "SceKernelModuleInfo.segments must be at offset 264");
_Static_assert(offsetof(pvfs_sce_mod_info_t, num_segments) == 328, "SceKernelModuleInfo.num_segments must be at offset 328");

/* Bounded table of patched GOT slots for clean unhook in module_stop() (BUG-010) */
#define PVFS_MAX_PATCHED_SLOTS 2048U
#define PVFS_MAX_SAVED_BINDINGS 64U

typedef struct {
    void **slot;
    void  *orig_val;
} pvfs_got_record_t;

static pthread_mutex_t    g_got_lock = PTHREAD_MUTEX_INITIALIZER;
static pvfs_got_record_t  g_patched_slots[PVFS_MAX_PATCHED_SLOTS];
static size_t             g_patched_count = 0U;
static pvfs_got_binding_t g_saved_bindings[PVFS_MAX_SAVED_BINDINGS];
static size_t             g_saved_binding_count = 0U;

static int request_kmem_unprot(uintptr_t page_addr) {
    pthread_mutex_lock(&g_pvfs.ctrl_lock);
    if (g_pvfs.ctrl_sock < 0) {
        pthread_mutex_unlock(&g_pvfs.ctrl_lock);
        return -EACCES;
    }

    pvfs_ipc_req_t req;
    memset(&req, 0, sizeof(req));
    req.op = PVFS_IPC_KMEM_UNPROT;
    req.req_seq = atomic_fetch_add_explicit(&g_pvfs.ipc_seq, 1U, memory_order_relaxed) + 1U;
    req.arg_addr = (uint64_t)page_addr;

    int rc = 0;
    if (send(g_pvfs.ctrl_sock, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
        rc = -errno;
    } else {
        pvfs_ipc_resp_t resp;
        if (recv(g_pvfs.ctrl_sock, &resp, sizeof(resp), 0) != (ssize_t)sizeof(resp)) {
            rc = -errno;
        } else {
            rc = (resp.status_errno == 0) ? 0 : -resp.status_errno;
            if (rc == 0) {
                atomic_fetch_add_explicit(&g_pvfs.kmem_unprot_calls, 1U, memory_order_relaxed);
            }
        }
    }
    pthread_mutex_unlock(&g_pvfs.ctrl_lock);
    return rc;
}

static int ensure_got_writable(void *slot_addr) {
    uintptr_t page = PVFS_PAGE_DOWN(slot_addr);
    if (mprotect((void *)page, (size_t)PVFS_PAGE_SIZE, PROT_READ | PROT_WRITE) == 0) {
        return 0;
    }
    if (errno == EACCES) {
        return request_kmem_unprot(page);
    }
    return -errno;
}

static void record_patched_slot_locked(void **slot, void *orig_val) {
    for (size_t i = 0; i < g_patched_count; ++i) {
        if (g_patched_slots[i].slot == slot) {
            return; /* Already recorded original value */
        }
    }
    if (g_patched_count < PVFS_MAX_PATCHED_SLOTS) {
        g_patched_slots[g_patched_count].slot = slot;
        g_patched_slots[g_patched_count].orig_val = orig_val;
        g_patched_count++;
    }
}

static bool patch_single_slot(void **slot, void *hook_addr) {
    if (!slot || !hook_addr) return false;
    void *orig_val = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (orig_val == hook_addr) {
        return false; /* Already hooked */
    }
    if (ensure_got_writable(slot) != 0) {
        return false;
    }
    pthread_mutex_lock(&g_got_lock);
    record_patched_slot_locked(slot, orig_val);
    __atomic_store_n(slot, hook_addr, __ATOMIC_RELEASE);
    atomic_fetch_add_explicit(&g_pvfs.got_slots_patched, 1U, memory_order_relaxed);
    pthread_mutex_unlock(&g_got_lock);
    return true;
}

static uintptr_t resolve_dyn_ptr(uintptr_t load_bias, Elf64_Addr val) {
    if (val == 0U) return 0U;
    /*
     * On FreeBSD/Linux dynamic linkers, d_ptr may already be relocated (absolute)
     * or remain an offset relative to load_bias. If val >= load_bias (and load_bias > 0),
     * treat as already relocated; otherwise add load_bias.
     */
    if (load_bias != 0U && (uintptr_t)val < load_bias) {
        return load_bias + (uintptr_t)val;
    }
    return (uintptr_t)val;
}

static int walk_rela_table(
    uintptr_t load_bias,
    const Elf64_Rela *rela_tbl,
    size_t rela_bytes,
    size_t rela_ent,
    const Elf64_Sym *symtab,
    const char *strtab,
    size_t strsz,
    const pvfs_got_binding_t *bindings,
    size_t binding_count
) {
    if (!rela_tbl || rela_bytes == 0U || !symtab || !strtab) return 0;
    if (rela_ent < sizeof(Elf64_Rela)) rela_ent = sizeof(Elf64_Rela);

    int patched = 0;
    size_t n_entries = rela_bytes / rela_ent;
    const uint8_t *base = (const uint8_t *)rela_tbl;

    for (size_t i = 0; i < n_entries; ++i) {
        const Elf64_Rela *r = (const Elf64_Rela *)(base + i * rela_ent);
        uint32_t rtype = (uint32_t)ELF64_R_TYPE(r->r_info);
        if (rtype != R_X86_64_JUMP_SLOT && rtype != R_X86_64_GLOB_DAT) {
            continue;
        }
        uint32_t sym_idx = (uint32_t)ELF64_R_SYM(r->r_info);
        if (sym_idx == 0U) continue;

        uint32_t name_off = symtab[sym_idx].st_name;
        if (strsz > 0U && (size_t)name_off >= strsz) {
            continue;
        }
        const char *sym_name = strtab + name_off;
        for (size_t b = 0; b < binding_count; ++b) {
            if (bindings[b].symbol_name && strcmp(sym_name, bindings[b].symbol_name) == 0) {
                void **slot = (void **)(load_bias + (uintptr_t)r->r_offset);
                if (patch_single_slot(slot, bindings[b].hook_addr)) {
                    patched++;
                }
                break;
            }
        }
    }
    return patched;
}

/*
 * Primary ELF64 PT_DYNAMIC relocation walker (BUG-008):
 * Walks DT_JMPREL (including unresolved Lazy PLT slots!) and DT_RELA
 * without ever scanning arbitrary .data/.bss segments.
 */
int pvfs_got_patch_elf_module(
    uintptr_t load_bias,
    const void *elf_header,
    const pvfs_got_binding_t *bindings,
    size_t count
) {
    if (!elf_header || !bindings || count == 0U) return 0;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf_header;
    if (eh->e_ident[0] != ELFMAG0 || eh->e_ident[1] != ELFMAG1 ||
        eh->e_ident[2] != ELFMAG2 || eh->e_ident[3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64) {
        return 0;
    }
    if (eh->e_phoff == 0U || eh->e_phnum == 0U || eh->e_phentsize < sizeof(Elf64_Phdr)) {
        return 0;
    }

    const uint8_t *ph_base = (const uint8_t *)elf_header + (size_t)eh->e_phoff;
    const Elf64_Dyn *dyn = NULL;
    uintptr_t relro_start = 0U, relro_end = 0U;

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(ph_base + (size_t)i * eh->e_phentsize);
        if (ph->p_type == PT_DYNAMIC && ph->p_memsz > 0U) {
            dyn = (const Elf64_Dyn *)(load_bias + (uintptr_t)ph->p_vaddr);
        } else if (ph->p_type == PT_GNU_RELRO && ph->p_memsz > 0U) {
            relro_start = load_bias + (uintptr_t)ph->p_vaddr;
            relro_end   = relro_start + (uintptr_t)ph->p_memsz;
        }
    }

    if (dyn) {
        const Elf64_Sym  *symtab  = NULL;
        const char       *strtab  = NULL;
        size_t            strsz   = 0U;
        const Elf64_Rela *jmprel  = NULL;
        size_t            pltrelsz = 0U;
        Elf64_Xword       pltrel_type = DT_RELA;
        const Elf64_Rela *rela    = NULL;
        size_t            relasz  = 0U;
        size_t            relaent = sizeof(Elf64_Rela);

        for (size_t i = 0; i < 4096U && dyn[i].d_tag != DT_NULL; ++i) {
            switch (dyn[i].d_tag) {
                case DT_SYMTAB:
                    symtab = (const Elf64_Sym *)resolve_dyn_ptr(load_bias, dyn[i].d_un.d_ptr);
                    break;
                case DT_STRTAB:
                    strtab = (const char *)resolve_dyn_ptr(load_bias, dyn[i].d_un.d_ptr);
                    break;
                case DT_STRSZ:
                    strsz = (size_t)dyn[i].d_un.d_val;
                    break;
                case DT_JMPREL:
                    jmprel = (const Elf64_Rela *)resolve_dyn_ptr(load_bias, dyn[i].d_un.d_ptr);
                    break;
                case DT_PLTRELSZ:
                    pltrelsz = (size_t)dyn[i].d_un.d_val;
                    break;
                case DT_PLTREL:
                    pltrel_type = dyn[i].d_un.d_val;
                    break;
                case DT_RELA:
                    rela = (const Elf64_Rela *)resolve_dyn_ptr(load_bias, dyn[i].d_un.d_ptr);
                    break;
                case DT_RELASZ:
                    relasz = (size_t)dyn[i].d_un.d_val;
                    break;
                case DT_RELAENT:
                    relaent = (size_t)dyn[i].d_un.d_val;
                    break;
                default:
                    break;
            }
        }

        if (symtab && strtab) {
            int patched = 0;
            if (jmprel && pltrelsz > 0U && pltrel_type == DT_RELA) {
                patched += walk_rela_table(load_bias, jmprel, pltrelsz, sizeof(Elf64_Rela),
                                           symtab, strtab, strsz, bindings, count);
            }
            if (rela && relasz > 0U) {
                patched += walk_rela_table(load_bias, rela, relasz, relaent,
                                           symtab, strtab, strsz, bindings, count);
            }
            return patched;
        }
    }

    /* Bounded PT_GNU_RELRO fallback only when dynamic metadata is unavailable */
    if (relro_start != 0U && relro_end > relro_start) {
        return pvfs_got_patch_range(relro_start, relro_end, bindings, count);
    }
    return 0;
}

/*
 * Bounded value-matching fallback for [got_start, got_end) (used by unit tests
 * and RELRO-only fallback). Records all patched slots for pvfs_got_restore_all().
 */
int pvfs_got_patch_range(
    uintptr_t got_start,
    uintptr_t got_end,
    const pvfs_got_binding_t *bindings,
    size_t count
) {
    if (!bindings || count == 0U || got_start == 0U || got_end <= got_start) {
        return 0;
    }

    int patched = 0;
    uintptr_t cur = (got_start + (sizeof(void *) - 1U)) & ~(sizeof(void *) - 1U);

    while (cur + sizeof(void *) <= got_end) {
        void **slot = (void **)cur;
        void *val = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
        for (size_t i = 0; i < count; ++i) {
            if (bindings[i].orig_addr && val == bindings[i].orig_addr) {
                if (patch_single_slot(slot, bindings[i].hook_addr)) {
                    patched++;
                }
                break;
            }
        }
        cur += sizeof(void *);
    }
    return patched;
}

int pvfs_got_restore_all(void) {
    pthread_mutex_lock(&g_got_lock);
    int restored = 0;
    for (size_t i = g_patched_count; i > 0U; --i) {
        pvfs_got_record_t rec = g_patched_slots[i - 1U];
        if (rec.slot && ensure_got_writable(rec.slot) == 0) {
            __atomic_store_n(rec.slot, rec.orig_val, __ATOMIC_RELEASE);
            restored++;
        }
    }
    g_patched_count = 0U;
    pthread_mutex_unlock(&g_got_lock);
    return restored;
}

static void save_active_bindings(const pvfs_got_binding_t *bindings, size_t count) {
    pthread_mutex_lock(&g_got_lock);
    size_t n = (count > PVFS_MAX_SAVED_BINDINGS) ? PVFS_MAX_SAVED_BINDINGS : count;
    if (bindings && n > 0U) {
        memcpy(g_saved_bindings, bindings, n * sizeof(pvfs_got_binding_t));
        g_saved_binding_count = n;
    }
    pthread_mutex_unlock(&g_got_lock);
}

#if defined(__PROSPERO__) || defined(__PS5__)
/* PS5 runtime module walker using stable Sony dynlib APIs (zero hardcoded FW offsets). */
#if defined(__has_include)
#  if __has_include(<ps5/kernel.h>)
#    include <ps5/kernel.h>
#  endif
#endif

extern int sceKernelGetModuleList(int *handles, size_t max_handles, size_t *out_count);
extern int sceKernelGetModuleInfo(int handle, void *info_buf);

static bool is_skip_module(const char *name) {
    if (!name) return true;
    /* Never patch libkernel or ourselves to prevent recursive loops */
    if (strncmp(name, "libkernel", 9) == 0) return true;
    if (strstr(name, "phantom-hook") != NULL || strstr(name, ".pvfs_hook") != NULL) return true;
    return false;
}

int pvfs_got_install_bindings(const pvfs_got_binding_t *bindings, size_t count) {
    if (!bindings || count == 0U) return 0;
    save_active_bindings(bindings, count);

    int handles[256];
    size_t mod_count = 0U;
    if (sceKernelGetModuleList(handles, 256U, &mod_count) != 0) {
        return -1;
    }

    int total_patched = 0;
    for (size_t m = 0; m < mod_count; ++m) {
        pvfs_sce_mod_info_t info;
        memset(&info, 0, sizeof(info));
        info.size = sizeof(info);
        if (sceKernelGetModuleInfo(handles[m], &info) != 0) {
            continue;
        }
        if (is_skip_module(info.name)) {
            continue;
        }
        if (info.num_segments == 0U || info.segments[0].address == NULL) {
            continue;
        }

        /* Primary path: ELF64 PT_DYNAMIC / DT_JMPREL / DT_RELA walker at module base */
        uintptr_t base = (uintptr_t)info.segments[0].address;
        int p = pvfs_got_patch_elf_module(base, (const void *)base, bindings, count);
        if (p > 0) {
            total_patched += p;
            continue;
        }

        /*
         * Bounded GOT-adjacent fallback ONLY if ELF headers are unmapped (never scan
         * huge .data/.bss megabytes — cap to first 2 pages of first non-exec segment).
         */
        for (uint32_t s = 0; s < info.num_segments && s < 4U; ++s) {
            bool is_exec = (info.segments[s].prot & PROT_EXEC) != 0;
            if (is_exec || info.segments[s].address == NULL || info.segments[s].size == 0U) {
                continue;
            }
            uintptr_t seg_start = (uintptr_t)info.segments[s].address;
            size_t cap = (info.segments[s].size > (2U * PVFS_PAGE_SIZE))
                             ? (size_t)(2U * PVFS_PAGE_SIZE)
                             : (size_t)info.segments[s].size;
            total_patched += pvfs_got_patch_range(seg_start, seg_start + cap, bindings, count);
            break;
        }
    }
    return total_patched;
}

int pvfs_got_repatch_new_modules(void) {
    pvfs_got_binding_t local[PVFS_MAX_SAVED_BINDINGS];
    size_t n = 0U;
    pthread_mutex_lock(&g_got_lock);
    n = g_saved_binding_count;
    if (n > 0U) {
        memcpy(local, g_saved_bindings, n * sizeof(pvfs_got_binding_t));
    }
    pthread_mutex_unlock(&g_got_lock);
    if (n == 0U) return 0;
    return pvfs_got_install_bindings(local, n);
}
#else
/* Host Linux: tests call pvfs_got_patch_elf_module() and pvfs_got_patch_range() directly. */
int pvfs_got_install_bindings(const pvfs_got_binding_t *bindings, size_t count) {
    save_active_bindings(bindings, count);
    return 0;
}

int pvfs_got_repatch_new_modules(void) {
    return 0;
}
#endif
