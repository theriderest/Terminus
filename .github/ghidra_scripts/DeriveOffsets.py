# -*- coding: utf-8 -*-
# Ghidra Jython 2.7 script to derive Terminus RemoteCall offsets for iPhone17,3 / 24A446
#@category Terminus
#@keybinding 
#@menupath 
#@toolbar 

from ghidra.program.model.symbol import RefType
from ghidra.program.model.listing import Instruction

def log(msg):
    print("[DeriveOffsets] " + msg)

def get_function_by_name_or_start(program, name_patterns, start_addr=None):
    fm = program.getFunctionManager()
    if start_addr is not None:
        addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(start_addr)
        return fm.getFunctionAt(addr)
    for func in fm.getFunctions(True):
        name = func.getName()
        for pat in name_patterns:
            if pat.lower() in name.lower():
                return func
    return None

def find_adrp_ldr_global(program, func, ldr_offset_hint=None):
    """Scan instructions in func for ADRP + LDR pairs that load a global pointer."""
    listing = program.getListing()
    body = func.getBody()
    insns = listing.getInstructions(body, True)
    prev_adrp = None
    for insn in insns:
        mnem = insn.getMnemonicString().lower()
        if mnem == "adrp":
            # Get the target page address from the operand
            ops = insn.getOpObjects(0)
            if ops and hasattr(ops[0], 'getValue'):
                prev_adrp = ops[0].getValue()
        elif mnem == "ldr" and prev_adrp is not None:
            # Look for the offset in the second operand
            s = insn.toString()
            if "[" in s and "#" in s:
                # Extract the immediate offset
                try:
                    imm_str = s.split("#")[1].split("]")[0]
                    imm = int(imm_str, 0)
                    if ldr_offset_hint is None or imm == ldr_offset_hint:
                        return prev_adrp + imm
                except Exception:
                    pass
            prev_adrp = None
    return None

def main():
    program = currentProgram
    log("Analyzing: " + program.getName())

    # 1. Find proc_iterate -> allproc
    # On iPhone17,3 24A446, proc_iterate loads allproc. We look for a function
    # named like proc_iterate or scan for the global near it.
    proc_iterate = get_function_by_name_or_start(program, ["proc_iterate"])
    if proc_iterate:
        log("Found proc_iterate at " + str(proc_iterate.getEntryPoint()))
        allproc = find_adrp_ldr_global(program, proc_iterate)
        if allproc:
            log("allproc = 0x%x" % allproc)
    else:
        log("proc_iterate not found by name (symbols stripped).")

    # 2. Find proc_find -> pid_hash_descriptor
    proc_find = get_function_by_name_or_start(program, ["proc_find"])
    if proc_find:
        log("Found proc_find at " + str(proc_find.getEntryPoint()))
        pid_hash = find_adrp_ldr_global(program, proc_find)
        if pid_hash:
            log("pid_hash_descriptor = 0x%x" % pid_hash)

    # 3. Find convert_port_to_task -> platform_task_policy
    convert = get_function_by_name_or_start(program, ["convert_port_to_task"])
    if convert:
        log("Found convert_port_to_task at " + str(convert.getEntryPoint()))
        policy = find_adrp_ldr_global(program, convert)
        if policy:
            log("platform_task_policy = 0x%x" % policy)

    # 4. Find shared_region_update_task -> task_shared_region_slide offset
    shared = get_function_by_name_or_start(program, ["shared_region_update_task"])
    if shared:
        log("Found shared_region_update_task at " + str(shared.getEntryPoint()))
        # Slide offset is usually a store operand; print instructions for manual check
        for insn in program.getListing().getInstructions(shared.getBody(), True):
            s = insn.toString()
            if "str" in s.lower() and "#" in s:
                log("  store: " + s)

    log("Done. Check output above for derived values.")
    log("If symbols are stripped, use the comments in offsets_24a94425.h to locate")
    log("the exact code sites (ADRP/LDR operands) manually in Ghidra.")

main()
