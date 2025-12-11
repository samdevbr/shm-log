pub fn hash(seq: u32) -> u64 {
    let crc = unsafe { std::arch::x86_64::_mm_crc32_u32(0, seq) };

    ((seq as u64) << 32) | (crc as u64)
}
