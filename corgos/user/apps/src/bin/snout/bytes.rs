use alloc::vec::Vec;

pub(crate) struct PrivateBytes(pub Vec<u8>);

impl Drop for PrivateBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}
