#!/usr/bin/env python3
import sys, struct
from capstone import *
from capstone.arm64 import *

def parse_macho_segments(data):
    magic = struct.unpack_from("<I", data, 0)[0]
    assert magic == 0xfeedfacf, f"not 64-bit macho: {hex(magic)}"
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    segs = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off+8:off+24].split(b'\0')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off+24)
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/storage/emulated/0/Download/kernel.macho"
    data = open(path, "rb").read()
    segs = parse_macho_segments(data)
    print("Segments:")
    for s in segs:
        print(f"  {s[0]:20s} vm=0x{s[1]:x} size=0x{s[2]:x} off=0x{s[3]:x}")

    # Find __TEXT_EXEC
    text = [s for s in segs if s[0] == "__TEXT_EXEC"][0]
    _, vmaddr, vmsize, fileoff, filesize = text
    code = data[fileoff:fileoff+filesize]
    print(f"\nScanning __TEXT_EXEC: fileoff=0x{fileoff:x} vm=0x{vmaddr:x} size=0x{filesize:x}")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    md.skipdata = True

    # Collect ADRP+LDR global loads whose target lands in __DATA (0xfffffff00b6b0000+)
    DATA_START = 0xfffffff00b6b0000
    DATA_END   = 0xfffffff00b9a0000

    hits = []
    prev_adrp = None
    prev_insn = None
    for insn in md.disasm(code, vmaddr):
        if insn.mnemonic == "adrp":
            # ARM64 adrp: operand 1 is immediate page
            try:
                imm = insn.operands[1].imm
                prev_adrp = (insn.reg_name(insn.operands[0].reg), imm)
            except Exception:
                prev_adrp = None
        elif insn.mnemonic == "ldr" and prev_adrp is not None:
            try:
                # LDR [Xn, #imm]
                if len(insn.operands) >= 2 and insn.operands[1].type == ARM64_OP_MEM:
                    mem = insn.operands[1].mem
                    target = prev_adrp[1] + mem.disp
                    if DATA_START <= target <= DATA_END:
                        hits.append((insn.address, target, prev_insn.address if prev_insn else 0))
            except Exception:
                pass
            prev_adrp = None
        else:
            prev_adrp = None
        prev_insn = insn

    print(f"\nFound {len(hits)} ADRP+LDR loads into __DATA")

    # For each hit, print the surrounding instructions (to identify function context)
    # Group by function start (nearest preceding 'stp x29, x30' or 'sub sp')
    for addr, tgt, adrp_addr in hits[:100]:
        print(f"  @0x{addr:x} (adrp 0x{adrp_addr:x}) -> 0x{tgt:x}")

if __name__ == "__main__":
    main()
