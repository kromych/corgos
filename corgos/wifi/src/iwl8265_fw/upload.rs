//! Flow Handler (FH) upload protocol for the Intel 8000 family. The caller
//! supplies the transport. No PCI, DMA or interrupt operations live here.
//! See iwlwifi pcie/gen1_2/trans.c and iwl-fh.h for sequencing and size limits.

use super::Image;
use crate::iwl7265_fw::{FW_MEM_EXTENDED_END, FW_MEM_EXTENDED_START};

pub const FH_CHUNK_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FhOperation<'a> {
    /// Release the secure boot processor before sending the first section.
    ReleaseCpuReset,
    /// Complete one transfer before acknowledging this operation. The extended
    /// address-space selection applies only for the duration of this chunk.
    Chunk {
        dst_addr: u32,
        data: &'a [u8],
        extended: bool,
    },
    /// OR the cumulative mask into FH_UCODE_LOAD_STATUS.
    SectionDone(u32),
    EnableInterrupts,
    /// Write the final FH_UCODE_LOAD_STATUS value for this CPU.
    CpuDone(u32),
}

pub trait FhTransport<'a> {
    type Error;

    /// Return success only on completion. A transport must bound every wait
    /// and report an error if the current operation times out.
    fn execute(&mut self, op: FhOperation<'a>) -> Result<(), Self::Error>;
}

impl<'a> Image<'a> {
    /// Sequence one validated INIT or runtime image. On failure, stop immediately.
    /// The caller must quiesce the transport before recycling any staging memory.
    pub fn upload<T: FhTransport<'a>>(&self, transport: &mut T) -> Result<(), T::Error> {
        use FhOperation::*;

        transport.execute(ReleaseCpuReset)?;
        let mut status = 0;
        for (shift, sections) in [(0, self.cpu1()), (16, self.cpu2())] {
            for (index, section) in sections.iter().enumerate() {
                let mut dst_addr = section.dst_addr;
                let mut remaining = section.data;
                while !remaining.is_empty() {
                    // The parser checked that the whole section fits in u32.
                    // Never cross an address-space boundary on a single request.
                    let extended =
                        (FW_MEM_EXTENDED_START..=FW_MEM_EXTENDED_END).contains(&dst_addr);
                    let limit = if dst_addr < FW_MEM_EXTENDED_START {
                        FW_MEM_EXTENDED_START
                    } else if extended {
                        FW_MEM_EXTENDED_END + 1
                    } else {
                        u32::MAX
                    };
                    let len = remaining
                        .len()
                        .min(FH_CHUNK_BYTES)
                        .min((limit - dst_addr) as usize);
                    let (data, rest) = remaining.split_at(len);
                    transport.execute(Chunk {
                        dst_addr,
                        data,
                        extended,
                    })?;
                    dst_addr += len as u32;
                    remaining = rest;
                }
                status |= 1 << (shift + index);
                transport.execute(SectionDone(status))?;
            }
            transport.execute(EnableInterrupts)?;
            status |= 0xffff << shift;
            transport.execute(CpuDone(status))?;
        }
        Ok(())
    }
}
