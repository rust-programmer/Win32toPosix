#!/usr/bin/env python3
"""Generate minimal PE32+ (x86-64) test images with import tables.

These are the fixtures used by tests/run_tests.sh to exercise the
Win32toPosix runtime loader's error handling (missing DLLs, missing entry
points, ordinal imports, invalid images).
"""
import argparse
import struct
import sys


def align_up(size, alignment):
    return (size + alignment - 1) & ~(alignment - 1)


def make_pe(name, imports, entry_rva=0x1000, characteristics=0x0022,
            subsystem=3, code_builder=None, iat_target=None):
    """Build a PE32+ image.

    imports: list of (dll_name, [(func_name, ordinal_only), ...])
    When ordinal_only is True, the second element is an ordinal number.

    code_builder: optional callable(iat_slot_rva) -> (code_bytes, imm_off).
    When imm_off is not None it is the offset of an absolute 64-bit pointer
    inside the code that must be base-relocated; the value stored there must
    be ImageBase + iat_slot_rva.
    iat_target: (dll_name, func_name) whose IAT slot address is passed to
    code_builder, so generated code can call an imported function.
    """
    text_va = 0x1000
    idata_va = 0x2000
    file_align = 0x200
    sect_align = 0x1000
    size_headers = 0x200

    # ---- .idata payload -------------------------------------------------------
    idata = bytearray()

    desc_table_off = len(idata)          # placeholder, filled below
    idata.extend(b"\x00" * (20 * (len(imports) + 1)))

    dll_name_offs = {}
    hintname_offs = {}
    intr_offs = {}
    iat_offs = {}

    for dll_name, funcs in imports:
        name_bytes = dll_name.encode("ascii") + b"\x00"
        dll_name_offs[dll_name] = len(idata)
        idata.extend(name_bytes)

    for dll_name, funcs in imports:
        for fname, ordinal in funcs:
            if ordinal is None:
                hintname_offs.setdefault((dll_name, fname), len(idata))
                idata.extend(struct.pack("<H", 0))       # hint
                idata.extend(fname.encode("ascii") + b"\x00")

    for dll_name, funcs in imports:
        intr_offs[dll_name] = len(idata)
        idata.extend(b"\x00" * (8 * (len(funcs) + 1)))
        iat_offs[dll_name] = len(idata)
        idata.extend(b"\x00" * (8 * (len(funcs) + 1)))

    def rva_of(off):
        return idata_va + off

    for dll_name, funcs in imports:
        for i, (fname, ordinal) in enumerate(funcs):
            if ordinal is None:
                thrva = rva_of(hintname_offs[(dll_name, fname)])
            else:
                thrva = (1 << 63) | ordinal
            struct.pack_into("<Q", idata, intr_offs[dll_name] + 8 * i, thrva)
            struct.pack_into("<Q", idata, iat_offs[dll_name] + 8 * i, thrva)

    for i, (dll_name, funcs) in enumerate(imports):
        desc = struct.pack(
            "<IIIII",
            rva_of(intr_offs[dll_name]),   # OriginalFirstThunk
            0,                              # TimeDateStamp
            0,                              # ForwarderChain
            rva_of(dll_name_offs[dll_name]),
            rva_of(iat_offs[dll_name]),
        )
        idata[desc_table_off + 20 * i:desc_table_off + 20 * (i + 1)] = desc

    import_dir_rva = idata_va
    import_dir_size = len(idata)

    # ---- .text payload --------------------------------------------------------
    text = bytearray(b"\xC3")  # ret
    reloc_fields = []          # (page_rva, offset12, type)
    if code_builder is not None:
        slot_rva = 0
        if iat_target:
            dll_name, func_name = iat_target
            funcs = dict(imports)[dll_name]
            fidx = next(i for i, (f, o) in enumerate(funcs) if f == func_name)
            slot_rva = idata_va + iat_offs[dll_name] + 8 * fidx
        built, imm_off = code_builder(slot_rva)
        text = bytearray(built)
        if imm_off is not None:
            field_rva = text_va + imm_off
            reloc_fields.append((field_rva & ~0xFFF, field_rva & 0xFFF, 10))
    text = text + b"\x00" * (0x200 - len(text))

    # ---- .reloc payload (base relocations) ------------------------------------
    reloc_data = b""
    reloc_va = 0
    if reloc_fields:
        page_rva = reloc_fields[0][0]
        entries = b""
        for _, off12, rtype in reloc_fields:
            entries += struct.pack("<H", (rtype << 12) | off12)
        if len(entries) % 4:
            entries += b"\x00\x00"
        reloc_data = struct.pack("<II", page_rva, 8 + len(entries)) + entries
        reloc_va = (idata_va + len(idata) + 0xFFF) & ~0xFFF

    # ---- section table ----------------------------------------------------------
    num_sections = 3 if reloc_data else 2
    opt_header_size = 240
    coff_off = 0x40 + 4
    opt_off = coff_off + 20
    sect_off = opt_off + opt_header_size

    # ---- sizes ------------------------------------------------------------------
    if reloc_data:
        image_size = align_up(reloc_va + len(reloc_data), sect_align)
    else:
        image_size = align_up(idata_va + len(idata), sect_align)
    raw_idata_size = align_up(len(idata), file_align)
    raw_reloc_size = align_up(len(reloc_data), file_align) if reloc_data else 0

    pe = bytearray()
    pe += b"MZ" + b"\x00" * 0x3A
    pe += struct.pack("<I", 0x40)                 # e_lfanew
    pe += b"PE\x00\x00"

    pe += struct.pack(
        "<HHIIIHH",
        0x8664,             # Machine: AMD64
        num_sections,
        0,                  # TimeDateStamp
        0,                  # PointerToSymbolTable
        0,                  # NumberOfSymbols
        opt_header_size,
        characteristics,
    )

    # Optional header (PE32+)
    pe += struct.pack("<H", 0x020B)               # Magic
    pe += struct.pack("<BB", 14, 0)               # linker version
    pe += struct.pack("<III", 0x200, 0x400, 0)    # code/data/uninit sizes
    pe += struct.pack("<I", entry_rva)            # AddressOfEntryPoint
    pe += struct.pack("<I", text_va)              # BaseOfCode
    pe += struct.pack("<Q", 0x140000000)          # ImageBase
    pe += struct.pack("<II", sect_align, file_align)
    pe += struct.pack("<HHHHHH", 6, 0, 6, 0, 6, 0)  # OS/img/subsystem versions
    pe += struct.pack("<II", 0, image_size)       # Win32Version, SizeOfImage
    pe += struct.pack("<II", size_headers, 0)     # SizeOfHeaders, CheckSum
    pe += struct.pack("<HH", subsystem, 0)        # Subsystem, DllCharacteristics
    pe += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)  # stack/heap
    pe += struct.pack("<II", 0, 16)               # LoaderFlags, NumberOfRvaAndSizes

    data_dirs = [struct.pack("<II", 0, 0) for _ in range(16)]
    data_dirs[1] = struct.pack("<II", import_dir_rva, import_dir_size)  # imports
    if reloc_data:
        data_dirs[5] = struct.pack("<II", reloc_va, len(reloc_data))    # reloc
    pe += b"".join(data_dirs)

    # Section headers
    pe += struct.pack("<8sIIIIIIHHI",
                      b".text", 0x100, text_va, 0x200, 0x200, 0, 0, 0, 0,
                      0x60000020)  # code | execute | read
    pe += struct.pack("<8sIIIIIIHHI",
                      b".idata", len(idata), idata_va, raw_idata_size, 0x400,
                      0, 0, 0, 0, 0x40000040)  # initialized data | read
    if reloc_data:
        pe += struct.pack("<8sIIIIIIHHI",
                          b".reloc", len(reloc_data), reloc_va,
                          raw_reloc_size, 0x400 + raw_idata_size, 0, 0, 0, 0,
                          0x42000040)  # initialized data | discardable | read

    pe += b"\x00" * (size_headers - len(pe))

    # ---- raw sections ------------------------------------------------------------
    assert len(pe) <= 0x200, "headers overflow 0x200"
    pe += text
    pe += idata
    pe += b"\x00" * (raw_idata_size - len(idata))
    if reloc_data:
        pe += reloc_data
        pe += b"\x00" * (raw_reloc_size - len(reloc_data))

    return bytes(pe)


def parse_imports(spec):
    """'DLL1!A,B;DLL2!C' -> [('DLL1',[('A',None),('B',None)]), ('DLL2',[('C',None)])]"""
    imports = []
    for group in spec.split(";"):
        group = group.strip()
        if not group:
            continue
        dll, _, funcs = group.partition("!")
        func_list = []
        if funcs:
            for f in funcs.split(","):
                f = f.strip()
                if f:
                    func_list.append((f, None))
        imports.append((dll.strip(), func_list))
    return imports


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("outdir")
    ap.add_argument("--pe", dest="pe_name", metavar="FILE",
                    help="generate one extra PE at OUTDIR/FILE")
    ap.add_argument("--imports", dest="imports_spec", metavar="SPEC",
                    help="DLL!Func1,Func2;DLL2!Func  (used with --pe)")
    args = ap.parse_args()

    import os
    os.makedirs(args.outdir, exist_ok=True)

    def write(fname, imports, **kw):
        data = make_pe(fname, imports, **kw)
        path = os.path.join(args.outdir, fname)
        with open(path, "wb") as f:
            f.write(data)
        print(f"  wrote {fname} ({len(data)} bytes)")

    if args.pe_name:
        if not args.imports_spec:
            ap.error("--pe requires --imports")
        write(args.pe_name, parse_imports(args.imports_spec))
        return

    write("ok.exe", [
        ("KERNEL32.dll", [("CreateFileA", None), ("CloseHandle", None), ("WriteFile", None)]),
        ("USER32.dll", [("MessageBoxW", None)]),
        ("SHELL32.dll", [("SHGetSpecialFolderPathW", None)]),
    ])

    write("missing_dll.exe", [
        ("NOSUCH.dll", [("Whatever", None)]),
    ])

    write("missing_entry.exe", [
        ("KERNEL32.dll", [("CreateFileA", None), ("TotallyMissingFunction", None)]),
    ])

    write("ordinal.exe", [
        ("KERNEL32.dll", [("", 7)]),
    ])

    # COMCTL32 v6 exports TaskDialogIndirect only by ordinal 345.
    write("ordinal345.exe", [
        ("COMCTL32.dll", [("", 345)]),
    ])

    # SHELL32 exports SHDefExtractIconW by ordinal 6.
    write("ordinal_shell6.exe", [
        ("SHELL32.dll", [("", 6)]),
    ])

    write("noentry.exe", [], entry_rva=0)

    write("noimports.exe", [])

    write("myhelper.dll", [], characteristics=0x2022)

    # Runnable fixtures: real x64 code that the loader must execute.
    def run_return_code(slot_rva):
        # mov eax, 42; ret   ->  loader exit code 42
        return b"\xB8\x2A\x00\x00\x00\xC3", None

    write("run_return.exe", [],
          code_builder=run_return_code)

    def run_exitprocess_code(slot_rva):
        # mov rcx, 42 (ExitProcess exit code)
        # movabs rax, <ImageBase + IAT slot for ExitProcess>   (relocated)
        # call qword ptr [rax]  -> indirect call through the IAT, which the
        #                         loader filled with a Win64-callable thunk
        code = bytearray(b"\x48\xC7\xC1\x2A\x00\x00\x00")   # mov rcx, 42
        imm_off = len(code) + 2                             # offset of the QWORD
        code += b"\x48\xB8" + struct.pack("<Q", 0x140000000 + slot_rva)
        code += b"\xFF\x10"                                 # call [rax]
        return bytes(code), imm_off

    write("run_exitprocess.exe",
          [("KERNEL32.dll", [("ExitProcess", None)])],
          iat_target=("KERNEL32.dll", "ExitProcess"),
          code_builder=run_exitprocess_code)

    with open(os.path.join(args.outdir, "notpe.exe"), "w") as f:
        f.write("this is definitely not a portable executable image\n")
    print("  wrote notpe.exe (7 bytes)")


if __name__ == "__main__":
    sys.exit(main() or 0)