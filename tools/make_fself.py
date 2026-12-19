#!/usr/bin/env python3
"""
PhantomVFS Stage 2: Pure-Python kstuff-Compatible PS5 FSELF PRX Packager
Wraps a compiled ELF64 shared object (phantom-hook.prx) in a standard PS4/PS5
Fake SELF container (magic 0x1D3D154F) accepted by kstuff without etaHEN.
"""
import argparse
import hashlib
import os
import struct
import sys

SELF_MAGIC = 0x1D3D154F
PT_LOAD = 1
PT_SCE_DYNLIBDATA = 0x61000000
PT_SCE_RELRO = 0x61000010
PT_SCE_PROC_PARAM = 0x60000001
PT_SCE_MODULE_PARAM = 0x60000002

PAGE_SIZE = 0x4000  # PS5 16KB page alignment


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def make_fself(elf_path: str, out_path: str, paid: int = 0x3800000000000011, ptype: int = 1) -> None:
    with open(elf_path, "rb") as f:
        elf = f.read()

    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2:
        raise ValueError(f"Input is not a valid ELF64 binary: {elf_path}")

    # Parse ELF64 header: e_phoff (32), e_phentsize (54), e_phnum (56)
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    if e_phoff == 0 or e_phnum == 0 or e_phentsize < 56:
        raise ValueError("ELF64 has no program headers")

    # Collect segments to expose in SELF entry table
    load_segs = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(elf):
            raise ValueError("Truncated ELF64 program header table")
        p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", elf, off
        )
        if p_type in (PT_LOAD, PT_SCE_RELRO, PT_SCE_DYNLIBDATA) and p_filesz > 0:
            load_segs.append((idx, p_offset, p_filesz))

    if not load_segs:
        raise ValueError("No PT_LOAD segments found in ELF64 binary")

    # SELF Header (32 bytes)
    #   magic(4), version(1), mode(1), endian(1), attr(1),
    #   key_type(4), header_size(2), meta_size(2), file_size(8),
    #   num_entries(2), flags(2), pad(4)
    num_entries = len(load_segs) * 2  # metadata entry + data entry per segment
    entry_table_size = num_entries * 32
    ehdr_plus_phdrs_size = align_up(e_phoff + e_phnum * e_phentsize, 16)
    ex_info_size = 64  # Extended Info (paid, ptype, app_version, fw_version, digest[32])
    npdrm_size = 32    # NPDRM control block
    header_size = align_up(32 + entry_table_size + ehdr_plus_phdrs_size + ex_info_size + npdrm_size, 16)
    meta_size = 0x200  # Standard fake meta block
    data_start = align_up(header_size + meta_size, PAGE_SIZE)

    # Build segment payloads aligned to 16KB boundaries
    seg_blobs = bytearray()
    entries = bytearray()
    cur_file_off = data_start

    for idx, p_offset, p_filesz in load_segs:
        seg_data = elf[p_offset : p_offset + p_filesz]
        # 1. Block-info (empty fake) entry: id = (idx << 20) | 0x200 (digested=0, blocked=0)
        flags_meta = (idx << 20) | 0x800  # has_blocks=0, fake
        entries += struct.pack("<QQQQ", flags_meta, cur_file_off, 0, 0)

        # 2. Segment data entry: id = (idx << 20) | 0x800 (signed/plaintext fake)
        flags_data = (idx << 20) | 0x800
        entries += struct.pack("<QQQQ", flags_data, cur_file_off, p_filesz, p_filesz)

        seg_blobs += seg_data
        padded = align_up(len(seg_data), PAGE_SIZE)
        if padded > len(seg_data):
            seg_blobs += b"\x00" * (padded - len(seg_data))
        cur_file_off += padded

    total_file_size = data_start + len(seg_blobs)

    self_hdr = struct.pack(
        "<IBBBB IHHQ HHI",
        SELF_MAGIC,
        0x00,  # version
        0x01,  # mode
        0x01,  # little-endian
        0x12,  # attr
        0x101, # key_type (PS4/PS5)
        header_size,
        meta_size,
        total_file_size,
        num_entries,
        0x22,  # flags (fake signed)
        0,
    )

    elf_hdr_copy = elf[: e_phoff + e_phnum * e_phentsize]
    elf_hdr_copy += b"\x00" * (ehdr_plus_phdrs_size - len(elf_hdr_copy))

    elf_digest = hashlib.sha256(elf).digest()
    ex_info = struct.pack("<QQQQ32s", paid, ptype, 0, 0, elf_digest)
    npdrm_blk = struct.pack("<HH28s", 0x0003, 0x0020, b"\x00" * 28)

    out = bytearray()
    out += self_hdr
    out += entries
    out += elf_hdr_copy
    out += ex_info
    out += npdrm_blk
    if len(out) < header_size:
        out += b"\x00" * (header_size - len(out))
    # Fake meta block (zero-padded to data_start)
    if len(out) < data_start:
        out += b"\x00" * (data_start - len(out))
    out += seg_blobs

    tmp_out = out_path + ".tmp"
    with open(tmp_out, "wb") as f:
        f.write(out)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_out, out_path)
    print(f"[FSELF] Packaged {out_path} ({len(out)} bytes, {len(load_segs)} segments, magic=0x{SELF_MAGIC:08X})")


def main() -> int:
    parser = argparse.ArgumentParser(description="Package ELF64 PRX as kstuff-compatible PS5 FSELF")
    parser.add_argument("--input", required=True, help="Input ELF64 PRX path")
    parser.add_argument("--output", required=True, help="Output FSELF path")
    args = parser.parse_args()
    make_fself(args.input, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
