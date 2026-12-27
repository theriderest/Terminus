#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Derive Terminus RemoteCall offsets for iPhone17,3 / 24A446 from a decompressed kernel.macho.
Scans for the code sites (ADRP+LDR/STR patterns) described in Cheese333334's patch.
"""
import sys
from capstone import *

KERNEL_TEXT_BASE = 0xfffffff007004000  # from your kernel.macho Mach-O __TEXT
# We scan the entire file; capstone addresses are file-relative, so we add base when printing.

def load_kernel(path):
    with open(path, "rb") as f:
        return f.read()

def find_all_adrp_ldr(md, data):
    """
    Walk the entire binary looking for ADRP + LDR pairs that load a global pointer.
    Returns list of (insn_addr, target_addr, insn_str).
    """
    results = []
    for insn in md.disasm(data, 0):
        mnem = insn.mnemonic.lower()
        if mnem == "adrp":
            # Parse ADRP target from operands
            op_str = insn.op_str
            # e.g. "x0, #0x..."
            try:
                reg, imm = op_str.split(", #")
                reg = reg.strip()
                page = int(imm, 0)
                # ADRP immediate is page-aligned; capstone gives page offset
                target_page = (insn.address & ~0xfff) + page
                # store for next instruction
                last_adrp = (reg, target_page)
            except Exception:
                last_adrp = None
        elif mnem == "ldr":
            if 'last_adrp' in locals() and last_adrp:
                reg, page = last_adrp
                # Parse LDR offset
                try:
                    # e.g. "x1, [x0, #0x...]"
                    inside = insn.op_str.split("[")[1].split("]")[0]
                    parts = [p.strip() for p in inside.split(",")]
                    if len(parts) >= 2 and parts[1].startswith("#"):
                        off = int(parts[1][1:], 0)
                        target = page + off
                        results.append((insn.address, target, insn.mnemonic + " " + insn.op_str))
                except Exception:
                    pass
                last_adrp = None
    return results

def find_function_by_pattern(md, data, pattern_bytes):
    """Find first occurrence of a byte pattern (e.g. ARM64 instructions)."""
    idx = data.find(pattern_bytes)
    return idx if idx != -1 else None

def main():
    if len(sys.argv) < 2:
        print("Usage: find_offsets.py <kernel.macho>")
        sys.exit(1)

    data = load_kernel(sys.argv[1])
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True

    print(f"Loaded {len(data)} bytes")

    # --- 1. Locate proc_iterate / proc_find / convert_port_to_task / shared_region_update_task ---
    #
    # Because the kernel is stripped, we need to find these functions by pattern.
    # A common approach: search for a small instruction sequence (prologue) or
    # xref to a known string/global. Without exact patterns for 24A446 we can
    # look for the 'proc' or 'pid' hash table references, or use the fact that
    # these functions are referenced by string or sysctl.
    #
    # For now we scan all ADRP+LDR pairs and print candidates whose target falls
    # in __DATA (0xfffffff00b6b0000+). You can then match against known globals.

    print("Scanning for ADRP+LDR global loads...")
    pairs = find_all_adrp_ldr(md, data)
    print(f"Found {len(pairs)} ADRP+LDR pairs")

    # Filter to targets in the kernel __DATA range (adjust if your layout differs)
    data_start = 0xfffffff00b6b0000
    data_end   = 0xfffffff00b9a0000
    data_pairs = [(addr, tgt, s) for addr, tgt, s in pairs if data_start <= tgt <= data_end]
    print(f"Pairs targeting __DATA: {len(data_pairs)}")

    # Print a sample for manual inspection
    for addr, tgt, s in data_pairs[:50]:
        print(f"  0x{addr:x} -> 0x{tgt:x}  ({s})")

    # TODO: identify the three specific globals by cross-referencing the
    # function code sites. If you know the addresses of proc_iterate etc.,
    # pass them as arguments or hardcode below:
    #
    # func_addrs = {"proc_iterate": 0x..., "proc_find": 0x...,
    #               "convert_port_to_task": 0x..., "shared_region_update_task": 0x...}
    #
    # Then disassemble each function and find the first ADRP+LDR to __DATA.

    print("\nIf you have the function addresses, add them to the script and re-run.")
    print("Alternatively, use Ghidra/IDA to find proc_iterate, proc_find,")
    print("convert_port_to_task, shared_region_update_task in kernel.macho, then")
    print("read the ADRP/LDR operands manually.")

if __name__ == "__main__":
    main()
