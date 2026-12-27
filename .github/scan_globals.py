#!/usr/bin/env python3
import struct
from capstone import *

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

data = open("/storage/emulated/0/Download/kernel.macho", "rb").read()
segs = parse_macho_segments(data)
text = [s for s in segs if s[0] == "__TEXT_EXEC"][0]
_, vmaddr, vmsize, fileoff, filesize = text
code = data[fileoff:fileoff+filesize]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True

DATA_START, DATA_END = 0xfffffff00b6b0000, 0xfffffff00b9a0000
hits = []
prev_adrp = None

for addr, size, mnem, op in md.disasm_lite(code, vmaddr):
    if mnem == "adrp":
        try:
            # op is like "x0, #0x123000" (page offset)
            imm = int(op.split("#")[1].split(",")[0], 0) << 12
            prev_adrp = (addr, imm)
        except Exception:
            prev_adrp = None
    elif mnem == "ldr" and prev_adrp:
        try:
            # op is like "x1, [x0, #0x10]"
            if "[" in op and "#" in op:
                off_v = int(op.split("#")[1].split("]")[0], 0)
                target = prev_adrp[1] + off_v
                if DATA_START <= target <= DATA_END:
                    hits.append((addr, target))
        except Exception:
            pass
        prev_adrp = None
    else:
        prev_adrp = None

print(f"Found {len(hits)} ADRP+LDR pairs targeting __DATA")
for a, t in hits[:500]:
    print(f"  0x{a:x} -> 0x{t:x}")
