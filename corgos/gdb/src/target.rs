//! Dual-architecture `gdbstub::target::Target` implementations for CorgOS:
//! - `CorgosX64Target`: `gdbstub_arch::x86::X86_64_SSE` with `int3` (`0xCC`) SW breakpoints and single-step
//! - `CorgosArm64Target`: `gdbstub_arch::aarch64::AArch64` with `brk #0` (`0xD420_0000`) SW breakpoints and single-step
//!
//! Each target tracks up to `MAX_SW_BREAKPOINTS` (32) active software breakpoints;
//! ARM64 breakpoints require 4-byte alignment. Hardware breakpoints and watchpoints
//! are not implemented.

use crate::ResumableTarget;
use gdbstub::common::Signal;
use gdbstub::target::ext::base::singlethread::{
    SingleThreadBase, SingleThreadResume, SingleThreadResumeOps, SingleThreadSingleStep,
    SingleThreadSingleStepOps,
};
use gdbstub::target::ext::base::BaseOps;
use gdbstub::target::ext::breakpoints::{Breakpoints, BreakpointsOps, SwBreakpoint, SwBreakpointOps};
use gdbstub::target::ext::section_offsets::{Offsets, SectionOffsets, SectionOffsetsOps};
use gdbstub::target::{Target, TargetError, TargetResult};
use gdbstub_arch::aarch64::reg::AArch64CoreRegs;
use gdbstub_arch::aarch64::AArch64;
use gdbstub_arch::x86::reg::X86_64CoreRegs;
use gdbstub_arch::x86::X86_64_SSE;

pub const MAX_SW_BREAKPOINTS: usize = 32;
pub const X64_INT3_OPCODE: u8 = 0xCC;
pub const ARM64_BRK0_INSN: [u8; 4] = 0xD420_0000u32.to_le_bytes();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeAction {
    Continue,
    SingleStep,
}

/// Safe virtual/physical memory accessor used by the GDB target (never faults on bad addresses).
pub trait DebugMemory {
    /// Runtime image base minus the ELF link base, modulo the target word size.
    fn image_slide(&self) -> u64;
    fn read_byte(&self, addr: u64) -> Option<u8>;
    fn write_byte(&mut self, addr: u64, val: u8) -> bool;
}

fn image_offsets(slide: u64) -> Offsets<u64> {
    Offsets::Sections {
        text: slide,
        data: slide,
        bss: Some(slide),
    }
}

#[derive(Clone, Copy)]
struct SwBpEntry<const N: usize> {
    active: bool,
    addr: u64,
    saved: [u8; N],
}

impl<const N: usize> SwBpEntry<N> {
    const EMPTY: Self = Self {
        active: false,
        addr: 0,
        saved: [0; N],
    };
}

// ============================================================================
// x86-64-v3 GDB Target (`X86_64_SSE`)
// ============================================================================

pub struct CorgosX64Target<M: DebugMemory> {
    pub regs: X86_64CoreRegs,
    pub mem: M,
    resume_action: ResumeAction,
    bps: [SwBpEntry<1>; MAX_SW_BREAKPOINTS],
}

impl<M: DebugMemory> CorgosX64Target<M> {
    pub fn new(regs: X86_64CoreRegs, mem: M) -> Self {
        Self {
            regs,
            mem,
            resume_action: ResumeAction::Continue,
            bps: [SwBpEntry::EMPTY; MAX_SW_BREAKPOINTS],
        }
    }

    pub fn active_breakpoint_count(&self) -> usize {
        self.bps.iter().filter(|b| b.active).count()
    }

    pub fn has_sw_breakpoint(&self, addr: u64) -> bool {
        self.bps.iter().any(|b| b.active && b.addr == addr)
    }

    pub fn clear_all_sw_breakpoints(&mut self) {
        for slot in self.bps.iter_mut() {
            if slot.active {
                let _ = self.mem.write_byte(slot.addr, slot.saved[0]);
                slot.active = false;
            }
        }
    }
}

impl<M: DebugMemory> ResumableTarget for CorgosX64Target<M> {
    fn take_resume_action(&mut self) -> ResumeAction {
        let a = self.resume_action;
        self.resume_action = ResumeAction::Continue;
        a
    }
}

impl<M: DebugMemory> Target for CorgosX64Target<M> {
    type Arch = X86_64_SSE;
    type Error = &'static str;

    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::SingleThread(self)
    }

    fn support_breakpoints(&mut self) -> Option<BreakpointsOps<'_, Self>> {
        Some(self)
    }

    fn support_section_offsets(&mut self) -> Option<SectionOffsetsOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SectionOffsets for CorgosX64Target<M> {
    fn get_section_offsets(&mut self) -> Result<Offsets<u64>, Self::Error> {
        Ok(image_offsets(self.mem.image_slide()))
    }
}

impl<M: DebugMemory> SingleThreadBase for CorgosX64Target<M> {
    fn read_registers(&mut self, regs: &mut X86_64CoreRegs) -> TargetResult<(), Self> {
        *regs = self.regs.clone();
        Ok(())
    }

    fn write_registers(&mut self, regs: &X86_64CoreRegs) -> TargetResult<(), Self> {
        self.regs = regs.clone();
        Ok(())
    }

    fn read_addrs(&mut self, start_addr: u64, data: &mut [u8]) -> TargetResult<usize, Self> {
        let mut count = 0usize;
        for (i, slot) in data.iter_mut().enumerate() {
            let Some(addr) = start_addr.checked_add(i as u64) else {
                break;
            };
            match self.mem.read_byte(addr) {
                Some(b) => {
                    *slot = b;
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }

    fn write_addrs(&mut self, start_addr: u64, data: &[u8]) -> TargetResult<(), Self> {
        for (i, &b) in data.iter().enumerate() {
            let addr = start_addr.checked_add(i as u64).ok_or(TargetError::NonFatal)?;
            if !self.mem.write_byte(addr, b) {
                return Err(TargetError::NonFatal);
            }
        }
        Ok(())
    }

    fn support_resume(&mut self) -> Option<SingleThreadResumeOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SingleThreadResume for CorgosX64Target<M> {
    fn resume(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        self.resume_action = ResumeAction::Continue;
        Ok(())
    }

    fn support_single_step(&mut self) -> Option<SingleThreadSingleStepOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SingleThreadSingleStep for CorgosX64Target<M> {
    fn step(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        self.resume_action = ResumeAction::SingleStep;
        Ok(())
    }
}

impl<M: DebugMemory> Breakpoints for CorgosX64Target<M> {
    fn support_sw_breakpoint(&mut self) -> Option<SwBreakpointOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SwBreakpoint for CorgosX64Target<M> {
    fn add_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        if self.bps.iter().any(|b| b.active && b.addr == addr) {
            return Ok(true);
        }
        let Some(orig) = self.mem.read_byte(addr) else {
            return Ok(false);
        };
        let Some(slot) = self.bps.iter_mut().find(|b| !b.active) else {
            return Ok(false);
        };
        if !self.mem.write_byte(addr, X64_INT3_OPCODE) {
            return Ok(false);
        }
        *slot = SwBpEntry {
            active: true,
            addr,
            saved: [orig],
        };
        Ok(true)
    }

    fn remove_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        let Some(slot) = self.bps.iter_mut().find(|b| b.active && b.addr == addr) else {
            return Ok(false);
        };
        let ok = self.mem.write_byte(addr, slot.saved[0]);
        slot.active = false;
        Ok(ok)
    }
}

// ============================================================================
// ARMv8.4-A GDB Target (`AArch64`)
// ============================================================================

pub struct CorgosArm64Target<M: DebugMemory> {
    pub regs: AArch64CoreRegs,
    pub mem: M,
    resume_action: ResumeAction,
    bps: [SwBpEntry<4>; MAX_SW_BREAKPOINTS],
}

impl<M: DebugMemory> CorgosArm64Target<M> {
    pub fn new(regs: AArch64CoreRegs, mem: M) -> Self {
        Self {
            regs,
            mem,
            resume_action: ResumeAction::Continue,
            bps: [SwBpEntry::EMPTY; MAX_SW_BREAKPOINTS],
        }
    }

    pub fn active_breakpoint_count(&self) -> usize {
        self.bps.iter().filter(|b| b.active).count()
    }

    pub fn has_sw_breakpoint(&self, addr: u64) -> bool {
        self.bps.iter().any(|b| b.active && b.addr == addr)
    }

    pub fn clear_all_sw_breakpoints(&mut self) {
        for slot in self.bps.iter_mut() {
            if slot.active {
                for (i, &b) in slot.saved.iter().enumerate() {
                    let _ = self.mem.write_byte(slot.addr + i as u64, b);
                }
                slot.active = false;
            }
        }
    }
}

impl<M: DebugMemory> ResumableTarget for CorgosArm64Target<M> {
    fn take_resume_action(&mut self) -> ResumeAction {
        let a = self.resume_action;
        self.resume_action = ResumeAction::Continue;
        a
    }
}

impl<M: DebugMemory> Target for CorgosArm64Target<M> {
    type Arch = AArch64;
    type Error = &'static str;

    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::SingleThread(self)
    }

    fn support_breakpoints(&mut self) -> Option<BreakpointsOps<'_, Self>> {
        Some(self)
    }

    fn support_section_offsets(&mut self) -> Option<SectionOffsetsOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SectionOffsets for CorgosArm64Target<M> {
    fn get_section_offsets(&mut self) -> Result<Offsets<u64>, Self::Error> {
        Ok(image_offsets(self.mem.image_slide()))
    }
}

impl<M: DebugMemory> SingleThreadBase for CorgosArm64Target<M> {
    fn read_registers(&mut self, regs: &mut AArch64CoreRegs) -> TargetResult<(), Self> {
        *regs = self.regs.clone();
        Ok(())
    }

    fn write_registers(&mut self, regs: &AArch64CoreRegs) -> TargetResult<(), Self> {
        self.regs = regs.clone();
        Ok(())
    }

    fn read_addrs(&mut self, start_addr: u64, data: &mut [u8]) -> TargetResult<usize, Self> {
        let mut count = 0usize;
        for (i, slot) in data.iter_mut().enumerate() {
            let Some(addr) = start_addr.checked_add(i as u64) else {
                break;
            };
            match self.mem.read_byte(addr) {
                Some(b) => {
                    *slot = b;
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }

    fn write_addrs(&mut self, start_addr: u64, data: &[u8]) -> TargetResult<(), Self> {
        for (i, &b) in data.iter().enumerate() {
            let addr = start_addr.checked_add(i as u64).ok_or(TargetError::NonFatal)?;
            if !self.mem.write_byte(addr, b) {
                return Err(TargetError::NonFatal);
            }
        }
        Ok(())
    }

    fn support_resume(&mut self) -> Option<SingleThreadResumeOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SingleThreadResume for CorgosArm64Target<M> {
    fn resume(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        self.resume_action = ResumeAction::Continue;
        Ok(())
    }

    fn support_single_step(&mut self) -> Option<SingleThreadSingleStepOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SingleThreadSingleStep for CorgosArm64Target<M> {
    fn step(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        self.resume_action = ResumeAction::SingleStep;
        Ok(())
    }
}

impl<M: DebugMemory> Breakpoints for CorgosArm64Target<M> {
    fn support_sw_breakpoint(&mut self) -> Option<SwBreakpointOps<'_, Self>> {
        Some(self)
    }
}

impl<M: DebugMemory> SwBreakpoint for CorgosArm64Target<M> {
    fn add_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        if (addr & 3) != 0 {
            return Ok(false);
        }
        if self.bps.iter().any(|b| b.active && b.addr == addr) {
            return Ok(true);
        }
        let mut orig = [0u8; 4];
        for (i, dst) in orig.iter_mut().enumerate() {
            let Some(b) = self.mem.read_byte(addr + i as u64) else {
                return Ok(false);
            };
            *dst = b;
        }
        let Some(slot) = self.bps.iter_mut().find(|b| !b.active) else {
            return Ok(false);
        };
        for (i, &b) in ARM64_BRK0_INSN.iter().enumerate() {
            if !self.mem.write_byte(addr + i as u64, b) {
                return Ok(false);
            }
        }
        *slot = SwBpEntry {
            active: true,
            addr,
            saved: orig,
        };
        Ok(true)
    }

    fn remove_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        let Some(slot) = self.bps.iter_mut().find(|b| b.active && b.addr == addr) else {
            return Ok(false);
        };
        let mut ok = true;
        for (i, &b) in slot.saved.iter().enumerate() {
            if !self.mem.write_byte(addr + i as u64, b) {
                ok = false;
            }
        }
        slot.active = false;
        Ok(ok)
    }
}
