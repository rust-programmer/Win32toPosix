#!/usr/bin/env python3
"""Convert a 32-bit PE image to a 64-bit PE image.

Stage 1: convert PE headers (COFF machine, optional header magic).
Stage 2: re-encode 32-bit code sections in 64-bit mode using capstone + nasm.
"""

import argparse
import curses
import os
import subprocess
import sys
import tempfile

try:
    import pefile
except ImportError:
    print("pefile is required: apt install python3-pefile", file=sys.stderr)
    sys.exit(1)

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except ImportError:
    print("capstone is required: apt install python3-capstone", file=sys.stderr)
    sys.exit(1)


STAGES = [
    "Load input file",
    "Validate 32-bit PE",
    "Translate code sections (stage 2)",
    "Convert COFF header",
    "Convert optional header to PE32+",
    "Write output file",
    "Verify output",
]


def sanitize_op(op):
    # Make capstone Intel syntax acceptable to nasm.
    op = op.replace("ptr", "")
    for seg in ("cs:", "ds:", "es:", "ss:", "fs:", "gs:"):
        op = op.replace(seg, "")
    # Promote 32-bit general-purpose registers to 64-bit.
    import re
    for r32, r64 in (("eax", "rax"), ("ecx", "rcx"), ("edx", "rdx"),
                     ("ebx", "rbx"), ("esi", "rsi"), ("edi", "rdi"),
                     ("esp", "rsp"), ("ebp", "rbp")):
        op = re.sub(r"\b" + r32 + r"\b", r64, op)
    # In 64-bit mode push/pop of memory must be qword-sized.
    op = op.replace("push dword", "push qword").replace("pop dword", "pop qword")
    op = op.replace("call dword", "call qword").replace("jmp dword", "jmp qword")
    # x87 stack registers: capstone prints st(0), nasm wants st0.
    import re
    op = re.sub(r"\bst\((\d)\)", r"st\1", op)
    # collapse double spaces
    while "  " in op:
        op = op.replace("  ", " ")
    return op.strip()


def _promote_regs(s):
    import re
    for r32, r64 in (("eax", "rax"), ("ecx", "rcx"), ("edx", "rdx"),
                     ("ebx", "rbx"), ("esi", "rsi"), ("edi", "rdi"),
                     ("esp", "rsp"), ("ebp", "rbp")):
        s = re.sub(r"\b" + r32 + r"\b", r64, s)
    return s


def _split_ops(op):
    out = []
    cur = []
    depth = 0
    for ch in op:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def sanitize_plain(mnemonic, op):
    """Sanitize an ordinary instruction while keeping non-stack data
    operand widths at 32 bits.  Stack slots are widened to qwords."""
    import re
    ops = _split_ops(op)
    has_mem = any("[" in o for o in ops)
    has_stack_mem = False
    for o in ops:
        for m in re.finditer(r"\[([^\]]*)\]", o):
            if re.search(r"\b(ebp|esp)\b", m.group(1)):
                has_stack_mem = True
    out = []
    for o in ops:
        s = o.strip().replace("ptr", "")
        for seg in ("cs:", "ds:", "es:", "ss:", "fs:", "gs:"):
            s = s.replace(seg, "")
        if "[" in s:
            if has_stack_mem or (mnemonic in ("push", "pop", "call", "jmp") and has_mem):
                s = s.replace("dword", "qword")
            def br(m):
                return "[" + _promote_regs(m.group(1)) + "]"
            s = re.sub(r"\[([^\]]*)\]", br, s)
            if has_stack_mem:
                # promote registers outside brackets (data operands)
                parts = re.split(r"(\[[^\]]*\])", s)
                s = "".join(p if p.startswith("[") else _promote_regs(p) for p in parts)
        else:
            if has_stack_mem:
                s = _promote_regs(s)
        s = re.sub(r"\s+", " ", s).strip()
        out.append(s)
    s = ", ".join(out)
    s = re.sub(r"\bst\((\d)\)", r"st\1", s)
    return s.strip()


def assemble_insn(text):
    """Try to assemble one instruction in 64-bit mode using nasm."""
    # sanitize the whole text
    parts = text.split(" ", 1)
    if len(parts) == 2:
        text = parts[0] + " " + sanitize_op(parts[1])
    return assemble_raw(text)


def assemble_raw(text):
    """Assemble text as-is (already sanitized) in 64-bit mode using nasm."""
    src = "BITS 64\n" + text + "\n"
    if text.strip() and "\n" in text:
        src = "BITS 64\n" + text + "\n"
    d = tempfile.mkdtemp()
    asm = os.path.join(d, "t.asm")
    binp = os.path.join(d, "t.bin")
    with open(asm, "w") as f:
        f.write(src)
    try:
        subprocess.run(["nasm", "-f", "bin", asm, "-o", binp],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        with open(binp, "rb") as f:
            data = f.read()
        if len(data) == 0:
            return None
        return data
    except Exception:
        return None
    finally:
        for p in (asm, binp):
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            os.rmdir(d)
        except OSError:
            pass


def assemble_section(text):
    d = tempfile.mkdtemp()
    asm = os.path.join(d, "s.asm")
    binp = os.path.join(d, "s.bin")
    with open(asm, "w") as f:
        f.write(text)
    try:
        subprocess.run(["nasm", "-f", "bin", asm, "-o", binp],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        with open(binp, "rb") as f:
            return f.read()
    except Exception:
        return None
    finally:
        for p in (asm, binp):
            try: os.remove(p)
            except OSError: pass
        try: os.rmdir(d)
        except OSError: pass



def _is_pure_abs(op):
    import re
    # Pure absolute memory operand: [0xADDR] with no base/index register.
    return bool(re.search(r"\[\s*0x[0-9a-fA-F]+\s*\]", op))


def _find_fptr_tables(pe):
    """Find indirect calls/jumps through 32-bit function-pointer tables in
    data sections, e.g. `call dword ptr [ebx*4 + 0x404550]`.  Returns a dict
    mapping table VA -> set of base registers used."""
    import re
    image_base = pe.OPTIONAL_HEADER.ImageBase
    data_ranges = []
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            continue
        data_ranges.append((image_base + sec.VirtualAddress,
                            image_base + sec.VirtualAddress +
                            max(sec.Misc_VirtualSize, sec.SizeOfRawData)))
    tables = {}
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        for ins in md.disasm(sec.get_data(), image_base + sec.VirtualAddress):
            if ins.mnemonic not in ("call", "jmp"):
                continue
            m = re.search(r"\[(e[a-z]{2})\*4 \+ 0x([0-9a-fA-F]+)\]", ins.op_str)
            if not m:
                continue
            va = int(m.group(2), 16)
            if not any(a <= va < b for a, b in data_ranges):
                continue
            tables.setdefault(va, set()).add(m.group(1))
    return tables


def _encode_fptrcall(reg, new_table_va):
    """Encode a call/jmp through a converted 64-bit function-pointer table.

    The table stores image-relative pointers (RVAs).  The sequence computes the
    runtime image base from a RIP-relative address of the table and adds it to
    the loaded entry before the call.  Returns (bytes, disp_pos, new_table_va)
    where disp_pos is the offset of the RIP displacement field to patch."""
    asm_text = (
        "BITS 64\n"
        "push r10\n"
        "push r11\n"
        "lea r10, [rel $+7]\n"
        "mov r11, [r10 + %s*8]\n"
        "sub r10, 0x%x\n"
        "add r11, r10\n"
        "call r11\n"
        "pop r11\n"
        "pop r10\n" % (reg, new_table_va)
    )
    d = tempfile.mkdtemp()
    asm = os.path.join(d, "f.asm")
    binp = os.path.join(d, "f.bin")
    with open(asm, "w") as f:
        f.write(asm_text)
    try:
        subprocess.run(["nasm", "-f", "bin", asm, "-o", binp],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        with open(binp, "rb") as f:
            data = f.read()
    except Exception:
        return None
    finally:
        for p in (asm, binp):
            try: os.remove(p)
            except OSError: pass
        try: os.rmdir(d)
        except OSError: pass
    idx = data.find(b"\x4c\x8d\x15")
    if idx < 0:
        return None
    return bytes(data), idx + 3, new_table_va


# 32-bit Windows TEB offsets -> 64-bit Windows TEB offsets used by the loader.
_TEB32_TO_64 = {
    0x04: 0x08,  # StackBase
    0x08: 0x10,  # StackLimit
    0x18: 0x30,  # Self
    0x20: 0x40,  # ClientId.UniqueProcess
    0x24: 0x48,  # ClientId.UniqueThread
    0x2c: 0x58,  # ThreadLocalStoragePointer
    0x30: 0x60,  # ProcessEnvironmentBlock
    0x34: 0x68,  # LastErrorValue
}

_REG32_TO_64 = {
    "eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx",
    "esp": "rsp", "ebp": "rbp", "esi": "rsi", "edi": "rdi",
}


def _encode_teb(mnemonic, raw_op, reg_const):
    """Translate a 32-bit Windows fs: TEB access to the loader's 64-bit
    gs-based TEB.  Address registers are widened to 64-bit, the TEB offset is
    remapped, and a register-held offset is adjusted with a displacement.
    Returns assembled bytes or None."""
    import re
    m = re.search(r"fs:\s*\[([^\]]*)\]", raw_op, re.I)
    if not m:
        return None
    inner = m.group(1)
    effective = None
    im = re.search(r"(?<![a-z0-9_])(?:0x[0-9a-fA-F]+|\d+)", inner)
    if im:
        val = int(im.group(0), 0)
        mapped = _TEB32_TO_64.get(val, val)
        effective = mapped
        inner2 = inner[:im.start()] + ("0x%x" % mapped) + inner[im.end():]
    else:
        rm = re.search(r"\b(e[a-z]{2})\b", inner, re.I)
        inner2 = inner
        if rm and rm.group(1).lower() in reg_const:
            val = reg_const[rm.group(1).lower()]
            mapped = _TEB32_TO_64.get(val)
            if mapped is not None:
                effective = mapped
                if mapped != val:
                    delta = mapped - val
                    inner2 = inner + (" + 0x%x" % delta if delta > 0 else " - 0x%x" % (-delta))
    reg_names = "|".join(_REG32_TO_64)
    inner2 = re.sub(r"\b(" + reg_names + r")\b",
                    lambda mo: _REG32_TO_64[mo.group(1).lower()], inner2)
    new_op = re.sub(r"fs:\s*\[[^\]]*\]", "gs:[" + inner2 + "]", raw_op, count=1, flags=re.I)
    new_op = new_op.replace("ptr", "")
    # The 64-bit TEB holds pointer fields as 64-bit values.  A 32-bit load of
    # one of those fields must become a 64-bit load into a 64-bit register.
    if mnemonic.lower().strip() == "mov" and effective in (0x08, 0x10, 0x30, 0x58, 0x60):
        parts = new_op.split(",", 1)
        if len(parts) == 2 and "[" not in parts[0]:
            dst = parts[0].strip().lower()
            if dst in _REG32_TO_64:
                new_op = _REG32_TO_64[dst] + "," + re.sub(r"\bdword\b", "qword", parts[1], count=1)
    while "  " in new_op:
        new_op = new_op.replace("  ", " ")
    text = "BITS 64\n" + mnemonic + " " + new_op.strip() + "\n"
    return assemble_section(text)


def _track_reg_const(insn, reg_const):
    """Track simple `mov r32, imm` values to resolve register-held TEB
    offsets.  Invalidates registers written by other instructions."""
    import re
    mnem = insn.mnemonic.lower().strip()
    op = insn.op_str
    if mnem == "call":
        for r in ("eax", "ecx", "edx"):
            reg_const.pop(r, None)
        return
    write_mns = ("mov", "movzx", "movsx", "lea", "xor", "and", "or", "add",
                 "sub", "adc", "sbb", "pop", "inc", "dec", "not", "neg",
                 "imul", "shl", "shr", "sar", "rol", "ror")
    if mnem not in write_mns:
        return
    parts = op.split(",", 1)
    if len(parts) != 2:
        return
    dst = parts[0].strip()
    src = parts[1].strip()
    if dst not in _REG32_TO_64:
        return
    if mnem == "mov" and re.match(r"^(0x[0-9a-fA-F]+|\d+)$", src):
        reg_const[dst] = int(src, 0)
    else:
        reg_const.pop(dst, None)


def _reg_index(name):
    m = {"eax":0,"ecx":1,"edx":2,"ebx":3,"esp":4,"ebp":5,"esi":6,"edi":7,
         "rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7}
    return m.get(name.lower(), 0)


def _encode_pure_abs(mnemonic, op, image_base, iat_map):
    """Return (bytes_with_zero_disp, disp_pos, target_rva) or None."""
    import re
    m = re.search(r"\[\s*0x([0-9a-fA-F]+)\s*\]", op)
    if not m:
        return None
    va = int(m.group(1), 16)
    rva = va - image_base if va >= image_base else va
    if iat_map and va in iat_map:
        rva = iat_map[va] - image_base

    op_l = op.lower()
    mn = mnemonic.lower().strip()
    # handle "lock cmpxchg" passed as mnemonic "lock" with op starting "cmpxchg ..."
    if mn == "lock" and op_l.startswith("cmpxchg"):
        mn = "cmpxchg"
        op_l = op_l[len("cmpxchg"):].strip()

    b = bytearray()
    disp_pos = None

    def add_disp():
        nonlocal disp_pos
        disp_pos = len(b)
        b.extend([0, 0, 0, 0])

    reg_names = "eax|ecx|edx|ebx|esp|ebp|esi|edi|rax|rcx|rdx|rbx|rsp|rbp|rsi|rdi"

    if mn == "mov":
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            reg = mr.group(1)
            ri = _reg_index(reg)
            b.append(0x8b)
            b.append((ri << 3) | 0x05)
            add_disp()
            return bytes(b), disp_pos, rva
        mr = re.search(r",\s*(" + reg_names + r")\s*$", op_l)
        if mr and ("[" in op_l.split(",")[0]):
            reg = mr.group(1)
            ri = _reg_index(reg)
            if "dword" not in op_l and "word" in op_l:
                b.append(0x66)
            if "byte" in op_l:
                b.append(0x88)
            else:
                b.append(0x89)
            b.append((ri << 3) | 0x05)
            add_disp()
            return bytes(b), disp_pos, rva
        imm_m = re.search(r",\s*(-?\d+|0x[0-9a-fA-F]+)\s*$", op_l)
        if imm_m and "[" in op_l.split(",")[0]:
            imm_str = imm_m.group(1)
            imm = int(imm_str, 0) if (imm_str.startswith("0x") or imm_str.startswith("-")) else int(imm_str)
            if "dword" not in op_l and "word" in op_l:
                b.append(0x66); b.append(0xc7); b.append(0x05); add_disp()
                b += (imm & 0xffff).to_bytes(2, "little")
                return bytes(b), disp_pos, rva
            if "byte" in op_l:
                b.append(0xc6); b.append(0x05); add_disp(); b.append(imm & 0xff)
                return bytes(b), disp_pos, rva
            b.append(0xc7); b.append(0x05); add_disp()
            b += (imm & 0xffffffff).to_bytes(4, "little")
            return bytes(b), disp_pos, rva

    if mn == "call":
        b += bytes([0xff, 0x15]); add_disp(); return bytes(b), disp_pos, rva
    if mn == "jmp":
        b += bytes([0xff, 0x25]); add_disp(); return bytes(b), disp_pos, rva

    if mn == "cmp":
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x3b, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva
        imm_m = re.search(r",\s*(-?\d+|0x[0-9a-fA-F]+)\s*$", op_l)
        if imm_m:
            imm_str = imm_m.group(1)
            imm = int(imm_str, 0) if (imm_str.startswith("0x") or imm_str.startswith("-")) else int(imm_str)
            if "dword" not in op_l and "word" in op_l:
                b.append(0x66)
                if -128 <= imm <= 127:
                    b += bytes([0x83, 0x3d]); add_disp(); b.append(imm & 0xff)
                else:
                    b += bytes([0x81, 0x3d]); add_disp(); b += (imm & 0xffff).to_bytes(2, "little")
                return bytes(b), disp_pos, rva
            if -128 <= imm <= 127:
                b += bytes([0x83, 0x3d]); add_disp(); b.append(imm & 0xff)
            else:
                b += bytes([0x81, 0x3d]); add_disp(); b += (imm & 0xffffffff).to_bytes(4, "little")
            return bytes(b), disp_pos, rva

    if mn == "add":
        mr = re.search(r",\s*(" + reg_names + r")\s*$", op_l)
        if mr and "[" in op_l.split(",")[0]:
            # add [addr], reg
            ri = _reg_index(mr.group(1))
            b += bytes([0x01, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x03, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva
        imm_m = re.search(r",\s*(-?\d+|0x[0-9a-fA-F]+)\s*$", op_l)
        if imm_m:
            imm_str = imm_m.group(1)
            imm = int(imm_str, 0) if (imm_str.startswith("0x") or imm_str.startswith("-")) else int(imm_str)
            if -128 <= imm <= 127:
                b += bytes([0x83, 0x05]); add_disp(); b.append(imm & 0xff)
            else:
                b += bytes([0x81, 0x05]); add_disp(); b += (imm & 0xffffffff).to_bytes(4, "little")
            return bytes(b), disp_pos, rva

    if mn == "sub":
        imm_m = re.search(r",\s*(-?\d+|0x[0-9a-fA-F]+)\s*$", op_l)
        if imm_m:
            imm_str = imm_m.group(1)
            imm = int(imm_str, 0) if (imm_str.startswith("0x") or imm_str.startswith("-")) else int(imm_str)
            if -128 <= imm <= 127:
                b += bytes([0x83, 0x2d]); add_disp(); b.append(imm & 0xff)
            else:
                b += bytes([0x81, 0x2d]); add_disp(); b += (imm & 0xffffffff).to_bytes(4, "little")
            return bytes(b), disp_pos, rva

    if mn == "xchg":
        mr = re.search(r",\s*(" + reg_names + r")\s*$", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x87, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x87, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva

    if mn == "cmpxchg":
        mr = re.search(r",\s*(" + reg_names + r")\s*$", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x0f, 0xb1, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva

    if mn == "movzx":
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            if "byte" in op_l:
                b += bytes([0x0f, 0xb6])
            else:
                b += bytes([0x0f, 0xb7])
            b.append((ri << 3) | 0x05); add_disp(); return bytes(b), disp_pos, rva

    if mn == "lea":
        # lea reg, [addr] (pure abs) -> lea reg, [rip+disp]
        mr = re.match(r"^(" + reg_names + r")\s*,", op_l)
        if mr:
            ri = _reg_index(mr.group(1))
            b += bytes([0x8d, (ri << 3) | 0x05]); add_disp(); return bytes(b), disp_pos, rva

    return None


def _encode_mixed(mnemonic, op, image_base, iat_map):
    """Handle mixed base+abs operands (base reg + image VA) by rewriting
    with a scratch register (r10) and a RIP-relative LEA for the absolute.
    Returns (bytes_with_zero_disp, disp_pos, target_rva) or None."""
    import re
    # find a memory operand containing base reg + 0xADDR (image VA)
    m = re.search(r"\[([^\]]+)\]", op)
    if not m:
        return None
    inner = m.group(1)
    am = re.search(r"0x([0-9a-fA-F]+)", inner)
    if not am:
        return None
    va = int(am.group(0), 16)
    if va < image_base:
        return None
    rva = va - image_base
    if iat_map and va in iat_map:
        rva = iat_map[va] - image_base
    # remove the absolute from inner to get base expr
    base_expr = re.sub(r"\+?\s*0x[0-9a-fA-F]+", "", inner).strip().strip("+").strip()
    if base_expr == "":
        return None  # pure abs, handled elsewhere
    mn = mnemonic.lower().strip()
    op_l = op.lower()
    # build replacement memory token
    # sequence: push r10; lea r10, [rip+0]; <add base>; <op with [r10]>; pop r10
    # For call: call qword [r10]
    seq = []
    seq.append("push r10")
    # lea r10, [rip+0] placeholder
    lea_line = "lea r10, [rel $+7]"
    seq.append(lea_line)
    # add base expr
    if "*" in base_expr:
        # e.g. rbx*4
        seq.append("lea r10, [r10 + " + base_expr + "]")
    else:
        # split on + for multiple regs
        for part in base_expr.split("+"):
            part = part.strip()
            if part:
                seq.append("add r10, " + part)
    # the main op with [r10]
    main_op = op
    # replace the whole [...] with [r10]
    main_op = re.sub(r"\[[^\]]*\]", "[r10]", main_op)
    # promote call dword -> call qword
    if mn == "call":
        main_op = main_op.replace("call dword", "call qword")
    if mn == "jmp":
        main_op = main_op.replace("jmp dword", "jmp qword")
    # fix: reconstruct main instruction properly
    # main_op already contains mnemonic? No, main_op is the full op string. Rebuild:
    seq2 = []
    seq2.append("push r10")
    seq2.append("lea r10, [rel $+7]")
    if "*" in base_expr:
        seq2.append("lea r10, [r10 + " + base_expr + "]")
    else:
        for part in base_expr.split("+"):
            part = part.strip()
            if part:
                seq2.append("add r10, " + part)
    # main instruction: original mnemonic + op with [r10]
    new_mem_op = re.sub(r"\[[^\]]*\]", "[r10]", op)
    if mn == "call":
        new_mem_op = new_mem_op.replace("call dword", "call qword").replace("dword", "qword")
    main_instr = mn + " " + new_mem_op
    # remove mnemonic duplication if op already had it
    # op is just operands, so main_instr = mnemonic + " " + operands-with-[r10]
    seq2.append(main_instr)
    seq2.append("pop r10")
    # Now assemble to get size, and find disp_pos of the lea's 0
    # Build assembly text
    asm_text = "BITS 64\n" + "\n".join(seq2) + "\n"
    d = tempfile.mkdtemp()
    asm = os.path.join(d, "m.asm")
    binp = os.path.join(d, "m.bin")
    with open(asm, "w") as f:
        f.write(asm_text)
    try:
        subprocess.run(["nasm", "-f", "bin", asm, "-o", binp],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        with open(binp, "rb") as f:
            data = f.read()
    except Exception:
        return None
    finally:
        for pth in (asm, binp):
            try: os.remove(pth)
            except OSError: pass
        try: os.rmdir(d)
        except OSError: pass
    if len(data) == 0:
        return None
    # find disp_pos: the lea r10, [rip+0] is "4c 8d 15 00 00 00 00" (7 bytes)
    # find the 4-byte zero in the lea
    needle = b"\x4c\x8d\x15"
    idx = data.find(needle)
    if idx < 0:
        return None
    disp_pos = idx + 3
    return bytes(data), disp_pos, rva

def _find_coff_symbol(pe, wanted):
    """Return the VA of a COFF symbol by name, or None."""
    import struct as _s
    try:
        raw = pe.__data__
        ptr = pe.FILE_HEADER.PointerToSymbolTable
        n = pe.FILE_HEADER.NumberOfSymbols
        if not ptr or not n:
            return None
        strtab = ptr + n * 18
        def gs(off):
            e = raw.find(b"\0", strtab + off)
            if e < 0:
                return ""
            return raw[strtab + off:e].decode("latin1")
        i = 0
        while i < n:
            off = ptr + i * 18
            name = raw[off:off + 8]
            val, sec = _s.unpack_from("<Ih", raw, off + 8)
            aux = raw[off + 17]
            if name[:4] == b"\0\0\0\0":
                nm = gs(_s.unpack_from("<I", name, 4)[0])
            else:
                nm = name.rstrip(b"\0").decode("latin1")
            if nm in wanted and 1 <= sec <= len(pe.sections):
                sct = pe.sections[sec - 1]
                return pe.OPTIONAL_HEADER.ImageBase + sct.VirtualAddress + val
            i += 1 + aux
    except Exception:
        return None
    return None


def _remap_frame_operand(op_str, n_pushed):
    """Every 32-bit stack slot is widened to 8 bytes, so all ebp/esp
    displacements are doubled.  n_pushed is kept for compatibility."""
    import re

    def repl(m):
        inner = m.group(1)
        if not re.search(r"\b(ebp|esp)\b", inner):
            return m.group(0)
        dm = re.search(r"([+-])\s*(0x[0-9a-fA-F]+|\d+)", inner)
        if not dm:
            return m.group(0)
        disp = int(dm.group(2), 0)
        if dm.group(1) == "-":
            disp = -disp
        new_disp = disp * 2
        if new_disp >= 0:
            rep = " + 0x%x" % new_disp if new_disp else ""
        else:
            rep = " - 0x%x" % (-new_disp)
        new_inner = inner[:dm.start()] + rep + inner[dm.end():]
        new_inner = re.sub(r"\s+", " ", new_inner).strip()
        return "[" + new_inner + "]"

    return re.sub(r"\[([^\]]*)\]", repl, op_str)


def _find_prologues(insns):
    """Return {instruction_index: callee_saved_push_count} for functions
    that start with `push ebp; mov ebp, esp`."""
    prologues = {}
    for j in range(len(insns) - 1):
        a = insns[j]
        b = insns[j + 1]
        if a.mnemonic != "push" or a.op_str.strip() != "ebp":
            continue
        if b.mnemonic != "mov" or b.op_str.replace(" ", "").lower() != "ebp,esp":
            continue
        n = 0
        k = j + 2
        while k < len(insns) and insns[k].mnemonic == "push":
            r = insns[k].op_str.strip().lower()
            if r not in ("ebp", "esp"):
                n += 1
            k += 1
        prologues[j] = n
    return prologues


def translate_code(pe, progress_cb):
    translated = 0
    failed = 0
    total = 0
    iat_map = getattr(pe, "_iat_map", {}) or {}
    image_base = pe.OPTIONAL_HEADER.ImageBase
    exec_secs = [sec for sec in pe.sections
                 if sec.Characteristics & 0x20000000]  # IMAGE_SCN_MEM_EXECUTE
    total_insns = 0
    for sec in exec_secs:
        md0 = Cs(CS_ARCH_X86, CS_MODE_32)
        total_insns += sum(1 for _ in md0.disasm(sec.get_data(), sec.VirtualAddress))
    stats = {"attempted": 0, "succeeded": 0, "failed": 0, "total": total_insns}

    def emit_progress(pending_ok=0, pending_fail=0):
        stats["attempted"] = total
        stats["succeeded"] = translated + pending_ok
        stats["failed"] = failed + pending_fail
        progress_cb(2, STAGES[2], dict(stats))

    def pending_counts(kinds):
        fails = sum(1 for k in kinds if k[0] == "fallback")
        return len(kinds) - fails, fails

    pe._va_map = {}
    for sec in exec_secs:
        data = sec.get_data()
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        insns = list(md.disasm(data, sec.VirtualAddress))
        sec_va = sec.VirtualAddress
        va_set = {i.address for i in insns}

        # Pass 1: classify each instruction and estimate size.
        kinds = []  # list of (kind, insn, op, size, aux)
        reg_const = {}
        prologues = _find_prologues(insns)
        frame_n = 0
        for idx, i in enumerate(insns):
            total += 1
            if total % 64 == 0:
                emit_progress(*pending_counts(kinds))
            if idx in prologues:
                frame_n = prologues[idx]
            raw_op = i.op_str
            if idx not in prologues and ((frame_n and "ebp" in raw_op) or "esp" in raw_op):
                raw_op = _remap_frame_operand(raw_op, frame_n)
            # Double stack allocation immediates to match 8-byte slots.
            if i.mnemonic in ("sub", "add"):
                _sm = _re.match(r"\s*esp\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*$", raw_op)
                if _sm:
                    _sv = int(_sm.group(1), 0) * 2
                    raw_op = "esp, 0x%x" % _sv
            import re as _re
            teb_bytes = None
            if "fs:" in raw_op.lower():
                teb_bytes = _encode_teb(i.mnemonic, raw_op, dict(reg_const))
            _track_reg_const(i, reg_const)
            if teb_bytes:
                kinds.append(("teb", i, None, len(teb_bytes), teb_bytes))
                continue
            # Import trampoline calls through the original IAT slot.
            _trmap = getattr(pe, "_iat_tramp", {}) or {}
            if _trmap and i.mnemonic in ("call", "jmp"):
                _pm = _re.search(r"\[0x([0-9a-fA-F]+)\]", raw_op)
                if _pm:
                    _oldva = int(_pm.group(1), 16)
                    if _oldva in _trmap:
                        kinds.append(("tramp", i, None, 5, (_trmap[_oldva], i.mnemonic)))
                        continue
            # Reference to a shadowed writable global -> widened qword RIP-relative.
            _smap = getattr(pe, "_shadow_map", {}) or {}
            _sm = _re.search(r"\[\s*0x([0-9a-fA-F]+)\s*\]", raw_op)
            if _smap and _sm and int(_sm.group(1), 16) in _smap:
                _sva = int(_sm.group(1), 16)
                _splain = sanitize_plain(i.mnemonic, raw_op)
                _splain = _promote_regs(_splain).replace("dword", "qword")
                _splain = _re.sub(r"\[\s*0x[0-9a-fA-F]+\s*\]", "[rel $+0x1000]", _splain)
                _stxt = i.mnemonic + (" " + _splain if _splain else "")
                _sb = assemble_raw(_stxt)
                if _sb is not None:
                    import struct as _sx
                    _ph = _sx.pack("<i", 0x1000 - len(_sb))
                    _dp = _sb.find(_ph)
                    if _dp >= 0:
                        kinds.append(("shadowmem", i, None, len(_sb), (_sb, _dp, _smap[_sva])))
                        continue
            # Absolute image pointer stored to a stack slot -> compute with RIP.
            if i.mnemonic == "mov":
                _stm = _re.match(r"^\s*(?:dword ptr )?\[([^\]]+)\]\s*,\s*(0x[0-9a-fA-F]+)\s*$", raw_op)
                if _stm and ("ebp" in _stm.group(1) or "esp" in _stm.group(1)):
                    _val = int(_stm.group(2), 16)
                    _imgsz = pe.OPTIONAL_HEADER.SizeOfImage
                    if image_base <= _val < image_base + _imgsz:
                        _plain = sanitize_plain("mov", raw_op)
                        _mop = _split_ops(_plain)[0]
                        _lea = assemble_raw("lea r10, [rel $+7]")
                        _mv = assemble_raw("mov %s, r10" % _mop)
                        if _lea is not None and _mv is not None:
                            _b = _lea + _mv
                            _trva = getattr(pe, "_shadow_map", {}).get(_val, _val - image_base)
                            kinds.append(("absimmstore", i, None, len(_b), (_b, 3, _trva)))
                            continue
            op = sanitize_op(raw_op)
            is_branch = i.mnemonic in ("jmp", "call") or i.mnemonic.startswith("j") or i.mnemonic.startswith("loop")
            if is_branch:
                s2 = op.strip()
                if s2.startswith("0x"):
                    try:
                        t = int(s2, 16)
                        if t in va_set:
                            op = "L%x" % t
                    except ValueError:
                        pass
            import re as _re
            if i.mnemonic in ("call", "jmp"):
                _fm = _re.search(r"\[(r[a-z0-9]+)\*4 \+ 0x([0-9a-fA-F]+)\]", op)
                if _fm:
                    _tva = int(_fm.group(2), 16)
                    _fmap = getattr(pe, "_fptr_map", {}) or {}
                    if _tva in _fmap:
                        _enc = _encode_fptrcall(_fm.group(1), _fmap[_tva])
                        if _enc is not None:
                            kinds.append(("fptrcall", i, (_fm.group(1), _tva), len(_enc[0]), _enc))
                            continue
            pure_abs = _is_pure_abs(op) and i.mnemonic != "lea" and not (i.mnemonic == "mov" and "dword ptr [ebp" in i.op_str.lower())
            # lea with pure abs is handled by _encode_pure_abs too (lea reg, [addr])
            if pure_abs or (_is_pure_abs(op) and i.mnemonic == "lea"):
                enc = _encode_pure_abs(i.mnemonic, op, image_base, iat_map)
                if enc is not None:
                    kinds.append(("abs", i, op, len(enc[0]), enc))
                    continue
            # mixed base+abs with image VA
            import re as _re
            _mixed = False
            for _mm in _re.finditer(r"\[([^\]]+)\]", op):
                _inner = _mm.group(1)
                for _am in _re.finditer(r"0x([0-9a-fA-F]+)", _inner):
                    if int(_am.group(0), 16) >= image_base:
                        # ensure there's a base reg (not pure abs)
                        _base = _re.sub(r"\+?\s*0x[0-9a-fA-F]+", "", _inner).strip().strip("+").strip()
                        if _base != "":
                            _mixed = True
            if _mixed:
                _mplain = sanitize_plain(i.mnemonic, raw_op)
                enc = _encode_mixed(i.mnemonic, _mplain, image_base, iat_map)
                if enc is not None:
                    kinds.append(("mixed", i, op, len(enc[0]), enc))
                    continue
            # Absolute memory operand inside a larger instruction -> RIP-relative.
            _am = _re.search(r"\[\s*0x([0-9a-fA-F]+)\s*\]", raw_op)
            if _am:
                _absval = int(_am.group(1), 16)
                _imgsz = pe.OPTIONAL_HEADER.SizeOfImage
                if image_base <= _absval < image_base + _imgsz:
                    _plain = sanitize_plain(i.mnemonic, raw_op)
                    _plain = _re.sub(r"\[\s*0x[0-9a-fA-F]+\s*\]", "[rel $+0x1000]", _plain)
                    _txt = i.mnemonic + (" " + _plain if _plain else "")
                    _b = assemble_raw(_txt)
                    if _b is not None:
                        import struct as _sx
                        _ph = _sx.pack("<i", 0x1000 - len(_b))
                        _dp = _b.find(_ph)
                        if _dp >= 0:
                            kinds.append(("absmem", i, None, len(_b), (_b, _dp, _absval - image_base)))
                            continue
            if is_branch and op.startswith("L"):
                sz = 5 if i.mnemonic in ("jmp", "call") else 6
                kinds.append(("branch", i, op, sz, None))
                continue
            full_text = i.mnemonic
            if op:
                full_text = full_text + " " + op
            b = None
            if i.mnemonic in ("cmp", "test") and "[" not in raw_op and _re.search(r",\s*-", raw_op):
                # Preserve 32-bit compare semantics for negative immediates.
                b = assemble_raw(i.mnemonic + " " + raw_op.replace("ptr", ""))
                if b is not None:
                    full_text = i.mnemonic + " " + raw_op.replace("ptr", "")
            if b is None and "[" in raw_op:
                _plain = sanitize_plain(i.mnemonic, raw_op)
                _ptext = i.mnemonic + (" " + _plain if _plain else "")
                _ops = _split_ops(_plain) if _plain else []
                if i.mnemonic == "lea" and _ops and "[" not in _ops[0]:
                    _ops[0] = _promote_regs(_ops[0].strip())
                    _ptext = "lea " + ", ".join(_ops)
                if (i.mnemonic in ("add", "sub", "cmp", "and", "or", "xor")
                        and len(_ops) == 2 and "[" not in _ops[0]
                        and "[" in _ops[1] and "dword" in _ops[1]):
                    _dest = _promote_regs(_ops[0].strip())
                    if _dest in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
                        _seq = "mov r11d, %s\n%s %s, r11" % (_ops[1], i.mnemonic, _dest)
                        _sb = assemble_raw(_seq)
                        if _sb is not None:
                            b = _sb
                            full_text = _seq
                if b is None:
                    b = assemble_raw(_ptext)
                    if b is not None:
                        full_text = _ptext
            if b is None:
                b = assemble_insn(full_text)
            if b is not None:
                kinds.append(("asm", i, full_text, len(b), b))
            else:
                kinds.append(("fallback", i, None, len(i.bytes), None))

        if os.environ.get("W2X_CONV_DEBUG"):
            for _k in kinds:
                if 0x2130 <= _k[1].address <= 0x2220:
                    print("DBG", hex(_k[1].address), _k[1].mnemonic, _k[1].op_str, "=>", _k[0], _k[2])
        # Pass 2: cumulative offsets.
        emit_progress(*pending_counts(kinds))
        cum_offsets = []
        c = 0
        for k in kinds:
            cum_offsets.append(c)
            c += k[3]

        for _j, _ins in enumerate(insns):
            pe._va_map[_ins.address] = sec_va + cum_offsets[_j]

        # Pass 3: build output.
        out = bytearray()
        for idx, (kind, i, op_or_text, sz, payload) in enumerate(kinds):
            if idx % 64 == 0:
                emit_progress()
            cum = cum_offsets[idx]
            insn_va = i.address
            insn_size = sz
            if kind == "abs":
                enc = _encode_pure_abs(i.mnemonic, sanitize_op(i.op_str), image_base, iat_map)
                bts, disp_pos, rva = enc
                bts = bytearray(bts)
                disp = (rva - (sec.VirtualAddress + cum + insn_size)) & 0xffffffff
                import struct as _s
                _s.pack_into("<I", bts, disp_pos, disp)
                out += bts
                translated += 1
            elif kind == "fptrcall":
                bts, disp_pos, new_table_va = payload
                bts = bytearray(bts)
                # RIP of the lea is the instruction end: lea starts at disp_pos-3.
                lea_rip = sec.VirtualAddress + cum + (disp_pos - 3) + 7
                disp = (new_table_va - lea_rip) & 0xffffffff
                import struct as _s
                _s.pack_into("<I", bts, disp_pos, disp)
                out += bts
                translated += 1
            elif kind == "mixed":
                enc = payload
                bts, disp_pos, rva = enc
                bts = bytearray(bts)
                # the lea is at some offset within bts; disp relative to that lea's RIP
                # find lea position: disp_pos already points to the 4-byte field
                lea_rva = sec.VirtualAddress + cum + (disp_pos)  # approx; fix below
                # Actually compute: the LEA instruction's RIP = sec_va + cum + lea_offset + 7
                # disp_pos is offset of the 4-byte field within bts. LEA starts at disp_pos-3.
                lea_instr_offset = disp_pos - 3
                lea_rip = sec.VirtualAddress + cum + lea_instr_offset + 7
                disp = (rva - lea_rip) & 0xffffffff
                import struct as _s
                _s.pack_into("<I", bts, disp_pos, disp)
                out += bts
                translated += 1
            elif kind == "absimmstore":
                bts, disp_pos, rva = payload
                bts = bytearray(bts)
                lea_rip = sec.VirtualAddress + cum + (disp_pos - 3) + 7
                disp = (rva - lea_rip) & 0xffffffff
                import struct as _s
                _s.pack_into("<I", bts, disp_pos, disp)
                out += bts
                translated += 1
            elif kind == "tramp":
                tramp_rva, mnem = payload
                rel = (tramp_rva - (sec.VirtualAddress + cum + 5)) & 0xffffffff
                out += bytes([0xe8 if mnem == "call" else 0xe9]) + rel.to_bytes(4, "little")
                translated += 1
            elif kind == "absmem" or kind == "shadowmem":
                bts, disp_pos, rva = payload
                bts = bytearray(bts)
                insn_end_rva = sec.VirtualAddress + cum + len(bts)
                disp = (rva - insn_end_rva) & 0xffffffff
                import struct as _s
                _s.pack_into("<I", bts, disp_pos, disp)
                out += bts
                translated += 1
            elif kind == "branch":
                op = op_or_text
                target_va = int(op[1:], 16)
                target_cum = None
                for j, ins in enumerate(insns):
                    if ins.address == target_va:
                        target_cum = cum_offsets[j]
                        break
                if target_cum is None:
                    out += i.bytes
                    failed += 1
                    continue
                rel = target_cum - (cum + insn_size)
                if i.mnemonic == "jmp":
                    out += b"\xe9" + (rel & 0xffffffff).to_bytes(4, "little")
                elif i.mnemonic == "call":
                    out += b"\xe8" + (rel & 0xffffffff).to_bytes(4, "little")
                else:
                    cc_map = {"je":0x84,"jz":0x84,"jne":0x85,"jnz":0x85,"jl":0x8c,"jnge":0x8c,
                              "jle":0x8e,"jng":0x8e,"jg":0x8f,"jnle":0x8f,"jge":0x8d,"jnl":0x8d,
                              "jb":0x82,"jnae":0x82,"jc":0x82,"jbe":0x86,"jna":0x86,"ja":0x87,
                              "jnbe":0x87,"jae":0x83,"jnb":0x83,"jnc":0x83,"js":0x88,"jns":0x89,
                              "jp":0x8a,"jpe":0x8a,"jnp":0x8b,"jpo":0x8b}
                    cc = cc_map.get(i.mnemonic.lower(), 0x85)
                    out += bytes([0x0f, cc]) + (rel & 0xffffffff).to_bytes(4, "little")
                translated += 1
            elif kind == "asm" or kind == "teb":
                out += payload
                translated += 1
            else:
                out += i.bytes
                failed += 1

        # store new section data + entry offset
        pe.setdefault("_new_sections", {}) if hasattr(pe, "setdefault") else None
        if not hasattr(pe, "_new_sections"):
            pe._new_sections = {}
        entry_off = None
        if pe.OPTIONAL_HEADER.AddressOfEntryPoint >= sec_va and pe.OPTIONAL_HEADER.AddressOfEntryPoint < sec_va + len(data):
            et = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            for j, ins in enumerate(insns):
                if ins.address == et:
                    entry_off = cum_offsets[j]
                    break
        key = sec.Name.decode("ascii", "replace") if isinstance(sec.Name, (bytes, bytearray)) else str(sec.Name)
        pe._new_sections[key] = (bytes(out), entry_off)
        emit_progress()

    progress_cb(2, STAGES[2] + " (%d translated, %d failed of %d)" % (translated, failed, total),
                dict(stats))


def convert(inp, outp, progress_cb, no_tui=False):
    progress_cb(0, STAGES[0])
    pe = pefile.PE(inp)

    # ---- Build import table + IAT map BEFORE translating code ----
    def _map_import_dll(name):
        # The runtime maps api-ms-win-crt-* to libucrtbase.so.  The old
        # msvcrt.dll imports live there too, so route them through that alias.
        if name.lower() == "msvcrt.dll":
            return "api-ms-win-crt-runtime-l1-1-0.dll"
        return name

    pe._iat_map = {}
    pe._iat_entries = {}
    pe._main_va = _find_coff_symbol(pe, ("_main", "main"))
    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, (bytes, bytearray)) else str(entry.dll)
            dll = _map_import_dll(dll)
            funcs = []
            for imp in entry.imports:
                if imp.name is not None:
                    name = imp.name.decode("ascii", "replace") if isinstance(imp.name, (bytes, bytearray)) else str(imp.name)
                    funcs.append(("name", name))
                else:
                    funcs.append(("ordinal", imp.ordinal))
            imports.append((dll, funcs))

    idata_blob = None
    new_import_rva = None
    new_import_size = None
    new_import_va = None
    if imports:
        import struct as _s
        section_align = pe.OPTIONAL_HEADER.SectionAlignment or 0x1000
        max_va = 0
        for sec in pe.sections:
            end = sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if end > max_va:
                max_va = end
        new_va = (max_va + section_align - 1) // section_align * section_align
        new_import_va = new_va
        blob = bytearray()
        n = len(imports)
        desc_off = len(blob)
        blob += b"\x00" * ((n + 1) * 20)
        mod_info = []
        for dll, funcs in imports:
            name_off = len(blob)
            blob += dll.encode("ascii", "replace") + b"\x00"
            while len(blob) % 2:
                blob += b"\x00"
            ilt_off = len(blob)
            for f in funcs:
                blob += _s.pack("<Q", 0)
            blob += _s.pack("<Q", 0)
            iat_off = len(blob)
            for f in funcs:
                blob += _s.pack("<Q", 0)
            blob += _s.pack("<Q", 0)
            hna_offs = []
            for f in funcs:
                if f[0] == "name":
                    off = len(blob)
                    blob += _s.pack("<H", 0)
                    blob += f[1].encode("ascii", "replace") + b"\x00"
                    while len(blob) % 2:
                        blob += b"\x00"
                    hna_offs.append(off)
                else:
                    hna_offs.append(None)
            for idx, f in enumerate(funcs):
                if f[0] == "name":
                    rva = new_va + hna_offs[idx]
                    _s.pack_into("<Q", blob, ilt_off + idx * 8, rva)
                    _s.pack_into("<Q", blob, iat_off + idx * 8, rva)
                else:
                    val = 0x8000000000000000 | f[1]
                    _s.pack_into("<Q", blob, ilt_off + idx * 8, val)
                    _s.pack_into("<Q", blob, iat_off + idx * 8, val)
            mod_info.append((dll, name_off, ilt_off, iat_off))
        for idx, (dll, name_off, ilt_off, iat_off) in enumerate(mod_info):
            off = desc_off + idx * 20
            _s.pack_into("<IIIII", blob, off,
                        new_va + ilt_off, 0, 0, new_va + name_off, new_va + iat_off)
        idata_blob = bytes(blob)
        new_import_rva = new_va
        new_import_size = (n + 1) * 20

        # Build old-IAT-VA -> new-IAT-VA map.
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, (bytes, bytearray)) else str(entry.dll)
            dll = _map_import_dll(dll)
            old_base = entry.struct.FirstThunk
            # find matching iat_off in mod_info
            for (d, name_off, ilt_off, iat_off) in mod_info:
                if d == dll:
                    funcs = None
                    for (dd, ff) in imports:
                        if dd == dll:
                            funcs = ff
                            break
                    if funcs is None:
                        break
                    for idx in range(len(funcs)):
                        old_va_full = old_base + idx * 4 + pe.OPTIONAL_HEADER.ImageBase
                        new_iat_rva = new_va + iat_off + idx * 8
                        new_va_full = new_iat_rva + pe.OPTIONAL_HEADER.ImageBase
                        pe._iat_map[old_va_full] = new_va_full
                        pe._iat_entries[old_va_full] = new_iat_rva
                    break

    # ---- Build 64-bit function-pointer tables for indirect CRT calls ----
    import struct as _s2
    _section_align = pe.OPTIONAL_HEADER.SectionAlignment or 0x1000
    _max_va = 0
    for _sec in pe.sections:
        _end = _sec.VirtualAddress + max(_sec.Misc_VirtualSize, _sec.SizeOfRawData)
        if _end > _max_va:
            _max_va = _end
    _base_tail = (_max_va + _section_align - 1) // _section_align * _section_align
    _fptr_tables = _find_fptr_tables(pe)
    _fptr_map = {}
    pe._fptr_entry_info = []
    _tail_blob = bytearray()
    if idata_blob is not None:
        _tail_blob += idata_blob
        new_import_rva = _base_tail
        new_import_va = _base_tail
    _img_base = pe.OPTIONAL_HEADER.ImageBase
    _img_size = pe.OPTIONAL_HEADER.SizeOfImage
    for _old_va in sorted(_fptr_tables):
        _rva = _old_va - _img_base
        _tsec = None
        for _sct in pe.sections:
            if _sct.VirtualAddress <= _rva < _sct.VirtualAddress + max(_sct.Misc_VirtualSize, _sct.SizeOfRawData):
                _tsec = _sct
                break
        if _tsec is None:
            continue
        _sdata = _tsec.get_data()
        _start = _rva - _tsec.VirtualAddress
        _entries = []
        for _i in range(64):
            _off = _start + _i * 4
            if _off + 4 > len(_sdata):
                break
            _val = _s2.unpack_from("<I", _sdata, _off)[0]
            if _img_base <= _val < _img_base + _img_size:
                _entries.append(_val - _img_base)  # store image-relative pointer
            else:
                _entries.append(_val)            # keep sentinel/zero values
        while len(_tail_blob) % 16:
            _tail_blob += b"\x00"
        _new_tbl_va = _base_tail + len(_tail_blob)
        _fptr_map[_old_va] = _new_tbl_va
        for _v in _entries:
            _off = len(_tail_blob)
            _tail_blob += _s2.pack("<Q", _v)
            pe._fptr_entry_info.append((_off, _v))
    pe._fptr_map = _fptr_map
    pe._fptr_entry_info = getattr(pe, "_fptr_entry_info", [])
    # ---- Shadow directly referenced writable data globals to 8-byte slots ----
    pe._shadow_map = {}
    _wsecs = [s for s in pe.sections if s.Name.startswith((b".data", b".bss"))]
    _waddrs = set()
    if _wsecs:
        _mdw = Cs(CS_ARCH_X86, CS_MODE_32)
        for _sct in pe.sections:
            if not (_sct.Characteristics & 0x20000000):
                continue
            _secbase = _img_base + _sct.VirtualAddress
            for _ins in _mdw.disasm(_sct.get_data(), _secbase):
                import re as _rw
                for _mm in _rw.finditer(r"\[\s*0x([0-9a-fA-F]+)\s*\]", _ins.op_str):
                    _va = int(_mm.group(1), 16)
                    for _ws in _wsecs:
                        _ws_lo = _img_base + _ws.VirtualAddress
                        _ws_hi = _ws_lo + max(_ws.Misc_VirtualSize, _ws.SizeOfRawData)
                        if _ws_lo <= _va < _ws_hi:
                            _waddrs.add(_va)
                            break
        _waddrs -= set((getattr(pe, "_iat_entries", {}) or {}).keys())
    for _va in sorted(_waddrs):
        while len(_tail_blob) % 8:
            _tail_blob += b"\x00"
        _srva = _base_tail + len(_tail_blob)
        _init = 0
        _rva0 = _va - _img_base
        for _sct in pe.sections:
            if _sct.VirtualAddress <= _rva0 < _sct.VirtualAddress + len(_sct.get_data()):
                _dd = _sct.get_data()
                _oo = _rva0 - _sct.VirtualAddress
                if _oo + 4 <= len(_dd):
                    _init = _s2.unpack_from("<I", _dd, _oo)[0]
                break
        _tail_blob += _s2.pack("<Q", _init)
        pe._shadow_map[_va] = _srva
    # ---- Build import trampolines (stack args -> Windows x64 ABI) ----
    pe._iat_tramp = {}
    _iat_entries = getattr(pe, "_iat_entries", {}) or {}
    if _iat_entries and idata_blob is not None:
        _shift = _base_tail - new_va
        if _shift:
            for _k in list(_iat_entries):
                _iat_entries[_k] += _shift
            for _k in list(pe._iat_map):
                pe._iat_map[_k] += _shift
        _tramp_head = "\n".join([
            "mov r11, [rsp]",
            "mov rcx, [rsp+8]",
            "mov rdx, [rsp+16]",
            "mov r8, [rsp+24]",
            "mov r9, [rsp+32]",
            "push r12",
            "push r13",
            "mov r12, r11",
            "lea r13, [rsp+16]",
            "sub rsp, 0x70",
            "and rsp, -16",
            "mov rax, [r13+40]",
            "mov [rsp+0x20], rax",
            "mov rax, [r13+48]",
            "mov [rsp+0x28], rax",
            "mov rax, [r13+56]",
            "mov [rsp+0x30], rax",
            "mov rax, [r13+64]",
            "mov [rsp+0x38], rax",
        ]) + "\n"
        _tramp_tail = "\n" + "\n".join([
            "mov r11, r12",
            "mov r10, [r13-16]",
            "mov r12, [r13-8]",
            "lea rsp, [r13+8]",
            "mov r13, r10",
            "jmp r11",
        ])
        _hb = assemble_raw(_tramp_head)
        _callb = assemble_raw("call qword [rel $+5]")
        _tb = assemble_raw(_tramp_tail)
        if _hb is None or _callb is None or _tb is None:
            raise RuntimeError("failed to assemble import trampoline")
        _tpl = _hb + _callb + _tb
        _disp_pos = len(_hb) + 2
        _call_end = len(_hb) + len(_callb)
        while len(_tail_blob) % 16:
            _tail_blob += b"\x00"
        for _oldva in sorted(_iat_entries):
            _trva = _base_tail + len(_tail_blob)
            pe._iat_tramp[_oldva] = _trva
            _b = bytearray(_tpl)
            _disp = (_iat_entries[_oldva] - (_trva + _call_end)) & 0xffffffff
            _s2.pack_into("<I", _b, _disp_pos, _disp)
            _tail_blob += _b
    pe._tail_va = _base_tail if _tail_blob else None
    pe._tail_blob = bytes(_tail_blob) if _tail_blob else None

    pe._idata_blob = idata_blob
    pe._new_import_rva = new_import_rva
    pe._new_import_size = new_import_size
    pe._new_import_va = new_import_va

    pe._new_sections = {}
    progress_cb(1, STAGES[1])
    if pe.FILE_HEADER.Machine != 0x014c:
        raise ValueError("input is not a 32-bit (i386) PE image")

    translate_code(pe, progress_cb)
    # Remap function-pointer table entries from old code RVAs to the
    # translated code RVAs now that translate_code has populated _va_map.
    _info = getattr(pe, "_fptr_entry_info", []) or []
    if _info and getattr(pe, "_tail_blob", None):
        _tb = bytearray(pe._tail_blob)
        for _off, _old in _info:
            if isinstance(_old, int) and _old in (pe._va_map or {}):
                import struct as _sr
                _sr.pack_into("<Q", _tb, _off, pe._va_map[_old])
        pe._tail_blob = bytes(_tb)
    pe._entry_override = None
    _main_key = (pe._main_va - pe.OPTIONAL_HEADER.ImageBase) if pe._main_va is not None else None
    if _main_key is not None and _main_key in pe._va_map:
        _main_rva = pe._va_map[_main_key]
        _pre = assemble_raw("sub rsp, 0x28\nmov qword [rsp], 1\nmov qword [rsp+8], 0\nmov qword [rsp+16], 0\ncall $+5\nadd rsp, 0x28\nret")
        if _pre is not None:
            _tb = bytearray(pe._tail_blob) if pe._tail_blob else bytearray()
            while len(_tb) % 16:
                _tb += b"\x00"
            _shim_rva = _base_tail + len(_tb)
            _call_pos = _pre.find(b"\xe8")
            # find the call rel32 field: scan for call opcode whose rel is 0
            _cp = -1
            for _k in range(len(_pre) - 4):
                if _pre[_k] == 0xe8 and _pre[_k+1:_k+5] == b"\x00\x00\x00\x00":
                    _cp = _k
                    break
            if _cp >= 0:
                _b = bytearray(_pre)
                _rel = (_main_rva - (_shim_rva + _cp + 5)) & 0xffffffff
                _b[_cp+1:_cp+5] = _rel.to_bytes(4, "little")
                _tb += _b
                pe._tail_blob = bytes(_tb)
                pe._entry_override = _shim_rva

    if os.environ.get("W2X_CONV_DEBUG"):
        print("DBG MAINMAP", hex(pe._va_map.get(0x1500, 0)), hex(pe._va_map.get(0x15e0, 0)), hex(pe._va_map.get(0x1570, 0)), "entry", hex(pe._entry_override or 0))
    progress_cb(3, STAGES[3])
    pe.FILE_HEADER.Machine = 0x8664

    progress_cb(4, STAGES[4])
    pe.OPTIONAL_HEADER.Magic = 0x20b
    pe.OPTIONAL_HEADER.ImageBase = pe.OPTIONAL_HEADER.ImageBase & 0xFFFFFFFFFFFFFFFF
    pe.FILE_HEADER.SizeOfOptionalHeader = 240

    progress_cb(5, STAGES[5])
    raw = bytearray(pe.__data__)
    dos_e_lfanew = pe.DOS_HEADER.e_lfanew
    pe_off = dos_e_lfanew
    file_hdr_off = pe_off + 4
    opt_off = pe_off + 24
    old_opt_size = 224
    num_sections = pe.FILE_HEADER.NumberOfSections
    sec_hdr_off = opt_off + old_opt_size
    new_opt_size = 240
    new_sec_hdr_off = opt_off + new_opt_size
    sec_hdr_size = num_sections * 40
    file_align = int.from_bytes(raw[opt_off + 36:opt_off + 40], "little")
    if not file_align:
        file_align = 0x200
    section_align = int.from_bytes(raw[opt_off + 32:opt_off + 36], "little") or 0x1000
    # Shift all section raw data by one full file-alignment block so every
    # section keeps its alignment after the 16-byte optional-header growth.
    # The 16 new bytes go before the section headers; the rest of the block
    # goes after them so the header table stays at new_sec_hdr_off.
    raw[sec_hdr_off:sec_hdr_off] = b"\x00" * 16
    pad_off = new_sec_hdr_off + sec_hdr_size
    raw[pad_off:pad_off] = b"\x00" * (file_align - 16)
    for i in range(num_sections):
        off = new_sec_hdr_off + i * 40 + 20
        val = int.from_bytes(raw[off:off + 4], "little")
        if val:
            raw[off:off + 4] = (val + file_align).to_bytes(4, "little")

    # Map section name -> index.
    sec_hdrs = []
    for i in range(num_sections):
        sh_off = new_sec_hdr_off + i * 40
        name = raw[sh_off:sh_off+8]
        va = int.from_bytes(raw[sh_off+12:sh_off+16], "little")
        vsz = int.from_bytes(raw[sh_off+8:sh_off+12], "little")
        rawptr = int.from_bytes(raw[sh_off+20:sh_off+24], "little")
        rawsz = int.from_bytes(raw[sh_off+16:sh_off+20], "little")
        chars = int.from_bytes(raw[sh_off+36:sh_off+40], "little")
        sec_hdrs.append((i, name, va, vsz, rawptr, rawsz, chars, sh_off))

    # Determine final raw bytes for each section.  Executable sections may
    # have grown (translated code); the tail (idata + fptr tables + shadow +
    # trampolines + entry shim) is appended to the last section by VA.
    _section_final = {}   # name -> bytes
    for (i, name, va, vsz, rawptr, rawsz, chars, sh_off) in sec_hdrs:
        sname = name.split(b"\x00")[0].decode("ascii", "replace")
        ns = pe._new_sections.get(sname)
        if ns is None:
            for k, v in pe._new_sections.items():
                if k.split("\x00")[0] == sname:
                    ns = v
                    break
        if ns is not None:
            _section_final[sname] = ns[0]
        else:
            _orig = None
            for _s in pe.sections:
                _on = _s.Name.split(b"\x00")[0].decode("ascii", "replace")
                if _on == sname:
                    _orig = _s
                    break
            _section_final[sname] = bytes(_orig.get_data()) if _orig is not None else b""

    # Append tail blob to the last section by VA.
    _tail_blob = getattr(pe, "_tail_blob", None)
    _tail_va = getattr(pe, "_tail_va", None)
    _last_name = None
    _last_va = 0
    for (i, name, va, vsz, rawptr, rawsz, chars, sh_off) in sec_hdrs:
        sname = name.split(b"\x00")[0].decode("ascii", "replace")
        if va > _last_va:
            _last_va = va
            _last_name = sname
    if _tail_blob is not None and _tail_va is not None and _last_name is not None:
        _idata_offset = _tail_va - _last_va
        _base = _section_final.get(_last_name, b"")
        if _idata_offset > len(_base):
            _base = _base + b"\x00" * (_idata_offset - len(_base))
        _section_final[_last_name] = _base + bytes(_tail_blob)
        # mark last section executable + writable
        for (i, name, va, vsz, rawptr, rawsz, chars, sh_off) in sec_hdrs:
            sname = name.split(b"\x00")[0].decode("ascii", "replace")
            if sname == _last_name:
                chars = chars | 0x20000000 | 0x80000000
                raw[sh_off+36:sh_off+40] = chars.to_bytes(4, "little")

    # Relayout all section raw data contiguously to avoid overlaps when a
    # section grows.
    _old_size_of_headers = int.from_bytes(raw[opt_off + 60:opt_off + 64], "little")
    _size_of_headers_new = _old_size_of_headers + file_align
    _header_region = bytearray(raw[:_size_of_headers_new])
    _new_raw = bytearray(_header_region)
    for (i, name, va, vsz, rawptr, rawsz, chars, sh_off) in sec_hdrs:
        sname = name.split(b"\x00")[0].decode("ascii", "replace")
        data = _section_final.get(sname, b"")
        # align start
        while len(_new_raw) % file_align:
            _new_raw += b"\x00"
        _new_rawptr = len(_new_raw)
        _new_raw += data
        while len(_new_raw) % file_align:
            _new_raw += b"\x00"
        _new_rawsz = (len(data) + file_align - 1) // file_align * file_align
        if _new_rawsz < file_align and len(data) > 0:
            _new_rawsz = file_align
        if len(data) == 0:
            _new_rawsz = 0
        # update header fields in header region
        _sh = new_sec_hdr_off + i * 40
        _header_region[_sh+20:_sh+24] = _new_rawptr.to_bytes(4, "little")
        _header_region[_sh+16:_sh+20] = _new_rawsz.to_bytes(4, "little")
        if len(data) > vsz:
            _header_region[_sh+8:_sh+12] = len(data).to_bytes(4, "little")
        if os.environ.get("W2X_CONV_DEBUG"):
            print("DBG LAYOUT", sname, "datalen", len(data), "rawptr", _new_rawptr)
    # sync header region back into _new_raw
    _new_raw[:_size_of_headers_new] = _header_region
    if os.environ.get("W2X_CONV_DEBUG"):
        print("DBG RDATA", repr(_section_final.get(".rdata", b"")[:16]))
    raw = _new_raw

    # Entry point update
    entry_point = int.from_bytes(raw[opt_off + 16:opt_off + 20], "little")
    if getattr(pe, "_entry_override", None) is not None:
        entry_point = pe._entry_override
    for sec in pe.sections:
        if sec.VirtualAddress <= pe.OPTIONAL_HEADER.AddressOfEntryPoint < sec.VirtualAddress + (sec.Misc_VirtualSize or len(sec.get_data())):
            name = sec.Name.decode("ascii", "replace") if isinstance(sec.Name, (bytes, bytearray)) else str(sec.Name)
            ns = pe._new_sections.get(name)
            if ns is None:
                for k, v in pe._new_sections.items():
                    if k.split("\x00")[0] == name.split("\x00")[0]:
                        ns = v
                        break
            if ns and ns[1] is not None and getattr(pe, "_entry_override", None) is None:
                entry_point = sec.VirtualAddress + ns[1]

    # read original PE32 optional header fields (re-read after section patches)
    o = opt_off
    major_linker = raw[o + 2]
    minor_linker = raw[o + 3]
    size_of_code = int.from_bytes(raw[o + 4:o + 8], "little")
    size_of_init = int.from_bytes(raw[o + 8:o + 12], "little")
    size_of_uninit = int.from_bytes(raw[o + 12:o + 16], "little")
    base_of_code = int.from_bytes(raw[o + 20:o + 24], "little")
    image_base = int.from_bytes(raw[o + 28:o + 32], "little")
    section_align = int.from_bytes(raw[o + 32:o + 36], "little") or 0x1000
    file_align = int.from_bytes(raw[o + 36:o + 40], "little") or 0x200
    major_os = int.from_bytes(raw[o + 40:o + 42], "little")
    minor_os = int.from_bytes(raw[o + 42:o + 44], "little")
    major_image = int.from_bytes(raw[o + 44:o + 46], "little")
    minor_image = int.from_bytes(raw[o + 46:o + 48], "little")
    major_sub = int.from_bytes(raw[o + 48:o + 50], "little")
    minor_sub = int.from_bytes(raw[o + 50:o + 52], "little")
    win32_ver = int.from_bytes(raw[o + 52:o + 56], "little")
    size_of_image = int.from_bytes(raw[o + 56:o + 60], "little")
    _tail_blob2 = getattr(pe, "_tail_blob", None)
    _tail_va2 = getattr(pe, "_tail_va", None)
    if _tail_blob2 is not None and _tail_va2 is not None:
        size_of_image = max(size_of_image, _tail_va2 + ((len(_tail_blob2) + section_align - 1) // section_align) * section_align)
    size_of_headers = int.from_bytes(raw[o + 60:o + 64], "little") + file_align
    checksum = int.from_bytes(raw[o + 64:o + 68], "little")
    subsystem = int.from_bytes(raw[o + 68:o + 70], "little")
    dll_chars = int.from_bytes(raw[o + 70:o + 72], "little")
    stack_reserve = int.from_bytes(raw[o + 72:o + 76], "little")
    stack_commit = int.from_bytes(raw[o + 76:o + 80], "little")
    heap_reserve = int.from_bytes(raw[o + 80:o + 84], "little")
    heap_commit = int.from_bytes(raw[o + 84:o + 88], "little")
    loader_flags = int.from_bytes(raw[o + 88:o + 92], "little")
    num_rva = int.from_bytes(raw[o + 92:o + 96], "little")
    data_dirs = bytearray(raw[o + 96:o + 96 + 128])
    data_dirs[40:48] = b"\x00" * 8
    if idata_blob is not None and new_import_rva is not None:
        import struct as _s
        _s.pack_into("<II", data_dirs, 8, new_import_rva, new_import_size)

    # Update size_of_image for grown sections
    for (i, name, va, vsz, rawptr, rawsz, chars, sh_off) in sec_hdrs:
        sname = name.split(b"\x00")[0].decode("ascii", "replace")
        ns = pe._new_sections.get(sname)
        if ns is None:
            for k, v in pe._new_sections.items():
                if k.split("\x00")[0] == sname:
                    ns = v
                    break
        if ns is not None:
            new_bytes, _ = ns
            new_vsz = max(vsz, len(new_bytes))
            end_va = va + new_vsz
            if end_va > size_of_image:
                size_of_image = (end_va + section_align - 1) // section_align * section_align

    # build PE32+ optional header
    opt = bytearray(new_opt_size)
    import struct
    struct.pack_into("<H", opt, 0, 0x20b)
    opt[2] = major_linker
    opt[3] = minor_linker
    struct.pack_into("<III", opt, 4, size_of_code, size_of_init, size_of_uninit)
    struct.pack_into("<I", opt, 16, entry_point)
    struct.pack_into("<I", opt, 20, base_of_code)
    struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<II", opt, 32, section_align, file_align)
    struct.pack_into("<HHHHHH", opt, 40, major_os, minor_os, major_image, minor_image, major_sub, minor_sub)
    struct.pack_into("<I", opt, 52, win32_ver)
    struct.pack_into("<III", opt, 56, size_of_image, size_of_headers, checksum)
    struct.pack_into("<HH", opt, 68, subsystem, dll_chars)
    struct.pack_into("<QQQQ", opt, 72, stack_reserve, stack_commit, heap_reserve, heap_commit)
    struct.pack_into("<I", opt, 104, loader_flags)
    struct.pack_into("<I", opt, 108, num_rva)
    opt[112:112 + 128] = data_dirs

    raw[opt_off:opt_off + new_opt_size] = opt

    struct.pack_into("<H", raw, file_hdr_off + 0, 0x8664)
    struct.pack_into("<H", raw, file_hdr_off + 16, new_opt_size)

    os.makedirs(os.path.dirname(os.path.abspath(outp)), exist_ok=True)
    if os.environ.get("W2X_CONV_DEBUG"):
        import struct as _dd
        for i in range(num_sections):
            _sh = new_sec_hdr_off + i*40
            _nm = raw[_sh:_sh+8].split(b"\x00")[0]
            _rp = _dd.unpack_from("<I", raw, _sh+20)[0]
            if _nm == b".rdata":
                print("DBG FINAL RDATA rawptr", hex(_rp))
    with open(outp, "wb") as f:
        f.write(raw)

    progress_cb(6, STAGES[6])
    pe2 = pefile.PE(outp)
    if pe2.FILE_HEADER.Machine != 0x8664 or pe2.OPTIONAL_HEADER.Magic != 0x20b:
        raise ValueError("output verification failed")
    # pefile may fail to parse imports due to alignment; the loader handles them
    return True


def tui(stdscr, inp, outp, no_tui):
    if no_tui:
        def cb(idx, name, stats=None):
            print("[%d/%d] %s" % (idx + 1, len(STAGES), name))
        convert(inp, outp, cb, no_tui)
        return
    curses.curs_set(0)
    stdscr.nodelay(False)
    h, w = stdscr.getmaxyx()
    bar_width = min(w - 4, 60)
    last_stats = {"attempted": 0, "succeeded": 0, "failed": 0, "total": 0}

    def draw_bar(frac):
        frac = max(0.0, min(1.0, frac))
        filled = int(frac * bar_width)
        return "[" + "#" * filled + "-" * (bar_width - filled) + "]"

    def progress_cb(idx, name, stats=None):
        if stats is not None:
            last_stats.update(stats)
        stdscr.erase()
        stdscr.addstr(1, 2, "PE32 -> PE64 converter (stage 2)")
        stdscr.addstr(3, 2, "Input:  " + inp)
        stdscr.addstr(4, 2, "Output: " + outp)
        stdscr.addstr(6, 2, "Stage %d/%d: %s" % (idx + 1, len(STAGES), name))
        frac = (idx + 1) / len(STAGES)
        stdscr.addstr(8, 2, draw_bar(frac))
        stdscr.addstr(9, 2, "%3d%%" % int(frac * 100))
        attempted = last_stats["attempted"]
        succeeded = last_stats["succeeded"]
        failed = last_stats["failed"]
        total = last_stats["total"] or 1
        stdscr.addstr(11, 2, "Instructions: %d attempted, %d succeeded, %d failed"
                      % (attempted, succeeded, failed))
        try:
            stdscr.addstr(12, 2, draw_bar(attempted / total))
            stdscr.addstr(13, 2, "%3d%% of %d instructions"
                          % (int(attempted / total * 100), last_stats["total"]))
        except curses.error:
            pass
        stdscr.refresh()

    try:
        convert(inp, outp, progress_cb, no_tui)
    except Exception as e:
        stdscr.erase()
        stdscr.addstr(1, 2, "FAILED: " + str(e))
        stdscr.addstr(3, 2, "Press any key to exit.")
        stdscr.refresh()
        stdscr.getch()
        return

    stdscr.erase()
    stdscr.addstr(1, 2, "DONE: " + outp)
    stdscr.addstr(3, 2, "Press any key to exit.")
    stdscr.refresh()
    stdscr.getch()


def main():
    ap = argparse.ArgumentParser(description="Convert 32-bit PE to 64-bit PE (stage 2).")
    ap.add_argument("input", help="input 32-bit PE file")
    ap.add_argument("output", help="output 64-bit PE file")
    ap.add_argument("--no-tui", action="store_true", help="disable TUI for automated tests")
    args = ap.parse_args()
    if not os.path.isfile(args.input):
        print("input file not found: " + args.input, file=sys.stderr)
        sys.exit(1)
    if args.no_tui:
        def cb(idx, name, stats=None):
            print("[%d/%d] %s" % (idx + 1, len(STAGES), name))
        try:
            convert(args.input, args.output, cb, True)
        except Exception as e:
            print("FAILED: " + str(e), file=sys.stderr)
            sys.exit(1)
    else:
        curses.wrapper(tui, args.input, args.output, False)


if __name__ == "__main__":
    main()
