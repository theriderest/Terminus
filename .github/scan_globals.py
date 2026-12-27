#!/usr/bin/env python3
import struct, mmap, gc
from capstone import *

PATH = "/storage/emulated/0/Download/kernel.macho"
DATA_START, DATA_END = 0xfffffff00b6b0000, 0xfffffff00b9a0000
CHUNK = 1024 * 1024  # 1 MB
OVERLAP = 0x1000     # 4 KB overlap so ADRP/LDR pairs across chunks aren't missed

def parse_segments(mm):
    magic = struct.unpack_from("<I", mm, 0)[0]
    assert magic == 0xfeedfacf, hex(magic)
    ncmds = struct.unpack_from("<I", mm, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", mm, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = mm[off+8:off+24].split(b'\0')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", mm, off+24)
            yield segname, vmaddr, vmsize, fileoff, filesize
        off += cmdsize

def main():
    with open(PATH, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

        text = None
        for name, vmaddr, vmsize, fileoff, filesize in parse_segments(mm):
            if name == "__TEXT_EXEC":
                text = (vmaddr, vmsize, fileoff, filesize)
                break
        assert text, "__TEXT_EXEC not found"
        vmaddr, vmsize, fileoff, filesize = text
        print(f"__TEXT_EXEC vm=0x{vmaddr:x} size=0x{filesize:x}")

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True

        hits = []
        chunk_off = 0
        while chunk_off < filesize:
            size = min(CHUNK, filesize - chunk_off)
            blob = mm[fileoff + chunk_off : fileoff + chunk_off + size]
            base = vmaddr + chunk_off

            prev_adrp = None
            for addr, insn_size, mnem, op in md.disasm_lite(blob, base):
                if mnem == "adrp":
                    try:
                        imm = int(op.split("#")[1].split(",")[0], 0) << 12
                        prev_adrp = (addr, imm)
                    except Exception:
                        prev_adrp = None
                elif mnem == "ldr" and prev_adrp:
                    try:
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

            del blob
            gc.collect()
            chunk_off += CHUNK - OVERLAP

        mm.close()

    print(f"Found {len(hits)} ADRP+LDR pairs targeting __DATA")
    for a, t in hits[:1000]:
        print(f"  0x{a:x} -> 0x{t:x}")

if __name__ == "__main__":
    main()
