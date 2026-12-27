//! Intel 8000 host paging layout. See iwlwifi fw/api/paging.h, fw/img.h
//! and fw/paging.c. This prepares buffers and the command body only. The
//! driver must own and pin each DMA mapping until the device is quiescent.

use super::{FirmwareError, Paging, MAX_PAGING_BYTES, PAGE_BYTES};

pub const FW_PAGING_BLOCK_CMD: u8 = 0x4f;
pub const PAGING_GROUP: u8 = 1; // IWL_ALWAYS_LONG_GROUP

const BLOCK_BYTES: usize = 8 * PAGE_BYTES;
const ADDRESS_SLOTS: usize = 1 + MAX_PAGING_BYTES / BLOCK_BYTES;
const COMMAND_BYTES: usize = 12 + ADDRESS_SLOTS * 4;
const DMA_LIMIT: u64 = 1 << 36;
const ENABLED: u32 = 1 << 8;
const SECURED: u32 = 1 << 9;

pub struct PagingBlock<'a> {
    data: &'a [u8],
    allocation_bytes: usize,
}

impl PagingBlock<'_> {
    /// The final block requires a complete allocation even for one valid page.
    pub fn allocation_bytes(&self) -> usize {
        self.allocation_bytes
    }

    /// Clear all slack before exposing the CSS page or last block to DMA.
    pub fn copy_into(&self, dst: &mut [u8]) -> Result<(), FirmwareError> {
        if dst.len() != self.allocation_bytes {
            return Err(FirmwareError::PagingSize);
        }
        let (head, tail) = dst.split_at_mut(self.data.len());
        head.copy_from_slice(self.data);
        tail.fill(0);
        Ok(())
    }
}

impl<'a> Paging<'a> {
    /// CSS first, followed by up to 32 blocks of eight pages each. The order
    /// is also the required order of addresses in the paging command.
    pub fn blocks(&self) -> Result<impl ExactSizeIterator<Item = PagingBlock<'a>>, FirmwareError> {
        let css = self.css.data;
        let pages = self.pages.data;
        if !(1..=PAGE_BYTES).contains(&css.len())
            || !(PAGE_BYTES..=MAX_PAGING_BYTES).contains(&pages.len())
            || !pages.len().is_multiple_of(PAGE_BYTES)
        {
            return Err(FirmwareError::PagingSize);
        }
        let count = pages.len().div_ceil(BLOCK_BYTES);
        Ok((0..count + 1).map(move |index| {
            if index == 0 {
                PagingBlock {
                    data: css,
                    allocation_bytes: PAGE_BYTES,
                }
            } else {
                let offset = (index - 1) * BLOCK_BYTES;
                PagingBlock {
                    data: &pages[offset..(offset + BLOCK_BYTES).min(pages.len())],
                    allocation_bytes: BLOCK_BYTES,
                }
            }
        }))
    }

    /// Body of the wide FW_PAGING_BLOCK_CMD. Each address is the DMA base of
    /// one contiguous allocation. Check full spans before encoding page numbers.
    pub fn command(&self, addresses: &[u64]) -> Result<[u8; COMMAND_BYTES], FirmwareError> {
        let blocks = self.blocks()?;
        if addresses.len() != blocks.len() {
            return Err(FirmwareError::PagingLayout);
        }
        let count = blocks.len() - 1;
        let final_pages = (self.pages.data.len() - (count - 1) * BLOCK_BYTES) / PAGE_BYTES;
        let mut cmd = [0; COMMAND_BYTES];
        cmd[0..4].copy_from_slice(&(SECURED | ENABLED | final_pages as u32).to_le_bytes());
        cmd[4..8].copy_from_slice(&BLOCK_BYTES.ilog2().to_le_bytes());
        cmd[8..12].copy_from_slice(&(count as u32).to_le_bytes());
        let mut ends = [0; ADDRESS_SLOTS];
        for (i, (block, &addr)) in blocks.zip(addresses).enumerate() {
            let length = block.allocation_bytes() as u64;
            if addr == 0 || !addr.is_multiple_of(PAGE_BYTES as u64) || addr > DMA_LIMIT - length {
                return Err(FirmwareError::PagingAddress);
            }
            let end = addr + length;
            if addresses[..i]
                .iter()
                .zip(&ends[..i])
                .any(|(&start, &stop)| addr < stop && start < end)
            {
                return Err(FirmwareError::PagingAddress);
            }
            ends[i] = end;
            let at = 12 + 4 * i;
            cmd[at..at + 4].copy_from_slice(&((addr / PAGE_BYTES as u64) as u32).to_le_bytes());
        }
        Ok(cmd)
    }
}
