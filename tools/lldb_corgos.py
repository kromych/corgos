"""After gdb-remote, run 'command script import tools/lldb_corgos.py' and 'corgos-relocate'."""

import re
import struct

import lldb


def relocate(debugger, command, result, internal_dict):
    """Load symbols for the attached kernel, using its private RSP qOffsets reply."""
    reply = lldb.SBCommandReturnObject()
    debugger.GetCommandInterpreter().HandleCommand("process plugin packet send qOffsets", reply)
    match = re.search(r"Text=([0-9a-fA-F]{1,16});Data=\1;Bss=\1\b", reply.GetOutput() or "")
    if not reply.Succeeded() or not match:
        result.SetError("Expected uniform kernel section offsets from qOffsets")
        return
    slide = int(match[1], 16)
    if not slide:
        result.SetError("Kernel at its link address")
        return
    target = debugger.GetSelectedTarget()
    module = target.GetModuleAtIndex(0)
    error = target.SetModuleLoadAddress(module, slide)
    if error.Fail():
        result.SetError("Could not relocate kernel symbols")
        return
    result.AppendMessage("CorgOS kernel symbols relocated")


def initial_stop(debugger):
    """Private live-test data. Never forward the debugger transcript to a log."""
    target = debugger.GetSelectedTarget()
    process = target.GetProcess()
    frame = process.GetSelectedThread().GetFrameAtIndex(0)
    register = "r10" if target.GetTriple().startswith("x86_64") else "x10"
    layout = frame.FindRegister(register).GetValueAsUnsigned()
    error = lldb.SBError()
    data = process.ReadMemory(layout, 7 * 8, error)
    if error.Fail():
        raise ValueError("Cannot read the boot layout")
    # corgos_abi::layout::KernelLayout is repr(C) on both little-endian targets.
    windows = struct.unpack("<7Q", data)
    text = target.GetModuleAtIndex(0).FindSection(".text")
    if text.GetLoadAddress(target) != windows[-1]:
        raise ValueError("Debugger load address disagrees with the running kernel")
    return (frame.GetPC() - windows[-1], *windows)


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand("command script add -f lldb_corgos.relocate corgos-relocate")
