//! XTS-AES over whole 512-byte sectors, written so the CPU can work on
//! many blocks at once.
//!
//! XTS encrypts each 16-byte block independently: `C = E(P ^ T) ^ T`,
//! where the tweak `T` for block `j` of a sector is `E2(sector) * x^j`
//! in GF(2^128). Nothing in one block depends on another block's
//! output. A block-at-a-time implementation throws that away: it
//! encrypts one block, waits for it, then starts the next, and the AES
//! unit sits mostly idle. Here all 32 tweaks of a sector are derived
//! first (shifts and XORs, no AES), and the 32 blocks go to the cipher
//! in a single `encrypt_blocks` call, which lets the `aes` crate's
//! backend keep 8 or more blocks in flight.
//!
//! The output is bit-for-bit what the `xts-mode` crate produces; the
//! tests below compare the two directly, and the IEEE 1619, ACVP and
//! cryptsetup known-answer tests run against whichever implementation
//! the engine is built with.
//!
//! Scope: data units whose length is a multiple of 16 bytes. Sectors
//! always are, so ciphertext stealing is not implemented.

use cipher::consts::U16;
use cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt};

use crate::iv::{plain64_iv, IV_SECTOR_SIZE};

const BLOCK: usize = 16;
const SECTOR: usize = IV_SECTOR_SIZE as usize;
/// Blocks handed to the cipher per call: one sector.
const BATCH: usize = SECTOR / BLOCK;
/// Sector tweaks encrypted per call. Their AES work is independent
/// too, so it is batched the same way as the data blocks.
const TWEAK_BATCH: usize = 8;

type Block = Array<u8, U16>;

/// A keyed XTS instance: `data` encrypts the blocks, `tweak` encrypts
/// the sector number (IEEE 1619's Key1 and Key2).
pub struct BatchedXts<C> {
    data: C,
    tweak: C,
}

/// Multiply by `x` in GF(2^128) with the XTS polynomial, on the
/// little-endian reading of the 16 tweak bytes.
#[inline(always)]
fn double(t: u128) -> u128 {
    (t << 1) ^ ((t >> 127) * 0x87)
}

#[inline(always)]
fn xor_tweaks(blocks: &mut [Block], tweaks: &[u128]) {
    for (block, tweak) in blocks.iter_mut().zip(tweaks) {
        let mixed = u128::from_le_bytes((*block).into()) ^ tweak;
        *block = Block::from(mixed.to_le_bytes());
    }
}

impl<C> BatchedXts<C>
where
    C: BlockCipherEncrypt<BlockSize = U16> + BlockCipherDecrypt<BlockSize = U16>,
{
    pub fn new(data: C, tweak: C) -> Self {
        Self { data, tweak }
    }

    /// Encrypt one data unit in place. `tweak` is the unit's 16-byte
    /// tweak value before encryption (for dm-crypt, the `plain64` IV).
    ///
    /// # Panics
    /// If `buf.len()` is not a multiple of 16.
    pub fn encrypt_unit(&self, tweak: [u8; 16], buf: &mut [u8]) {
        let mut tweak = Block::from(tweak);
        self.tweak.encrypt_block(&mut tweak);
        self.crypt_unit(u128::from_le_bytes(tweak.into()), buf, true);
    }

    /// Decrypt one data unit in place; see [`encrypt_unit`](Self::encrypt_unit).
    pub fn decrypt_unit(&self, tweak: [u8; 16], buf: &mut [u8]) {
        let mut tweak = Block::from(tweak);
        self.tweak.encrypt_block(&mut tweak);
        self.crypt_unit(u128::from_le_bytes(tweak.into()), buf, false);
    }

    /// Encrypt consecutive 512-byte sectors in place, `plain64` tweaks
    /// starting at `first_sector` (which wraps at 2^64, as in the kernel).
    ///
    /// # Panics
    /// If `buf.len()` is not a multiple of 512.
    pub fn encrypt_sectors(&self, first_sector: u64, buf: &mut [u8]) {
        self.crypt_sectors(first_sector, buf, true);
    }

    /// Decrypt consecutive sectors; see [`encrypt_sectors`](Self::encrypt_sectors).
    pub fn decrypt_sectors(&self, first_sector: u64, buf: &mut [u8]) {
        self.crypt_sectors(first_sector, buf, false);
    }

    fn crypt_sectors(&self, first_sector: u64, buf: &mut [u8], encrypt: bool) {
        assert_eq!(buf.len() % SECTOR, 0, "buffer must be sector-aligned");
        let mut sector = first_sector;
        for group in buf.chunks_mut(SECTOR * TWEAK_BATCH) {
            let count = group.len() / SECTOR;
            let mut tweaks = [Block::default(); TWEAK_BATCH];
            for (i, tweak) in tweaks[..count].iter_mut().enumerate() {
                *tweak = Block::from(plain64_iv(sector.wrapping_add(i as u64)));
            }
            self.tweak.encrypt_blocks(&mut tweaks[..count]);
            let (units, _) = group.as_chunks_mut::<SECTOR>();
            for (unit, tweak) in units.iter_mut().zip(&tweaks) {
                self.crypt_unit(u128::from_le_bytes((*tweak).into()), unit, encrypt);
            }
            sector = sector.wrapping_add(count as u64);
        }
    }

    /// `first_tweak` is the already-encrypted tweak of the unit's first
    /// block.
    #[inline]
    fn crypt_unit(&self, first_tweak: u128, buf: &mut [u8], encrypt: bool) {
        let (blocks, rest) = Block::slice_as_chunks_mut(buf);
        assert!(
            rest.is_empty(),
            "XTS data unit must be a multiple of 16 bytes"
        );
        let mut next = first_tweak;
        for batch in blocks.chunks_mut(BATCH) {
            let mut tweaks = [0u128; BATCH];
            for tweak in tweaks[..batch.len()].iter_mut() {
                *tweak = next;
                next = double(next);
            }
            xor_tweaks(batch, &tweaks);
            if encrypt {
                self.data.encrypt_blocks(batch);
            } else {
                self.data.decrypt_blocks(batch);
            }
            xor_tweaks(batch, &tweaks);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::{Aes128, Aes192, Aes256};
    use cipher::KeyInit;
    use xts_mode::Xts128;

    /// Deterministic filler, so a failure reproduces.
    fn bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    fn plain64(sector: u128) -> Block {
        plain64_iv(sector as u64).into()
    }

    macro_rules! differential {
        ($name:ident, $cipher:ty, $key_len:expr) => {
            #[test]
            fn $name() {
                let key = bytes($key_len * 2, 0xC0FFEE);
                let (k1, k2) = key.split_at($key_len);
                let ours = BatchedXts::new(
                    <$cipher>::new(k1.try_into().unwrap()),
                    <$cipher>::new(k2.try_into().unwrap()),
                );
                let reference = Xts128::new(
                    <$cipher>::new(k1.try_into().unwrap()),
                    <$cipher>::new(k2.try_into().unwrap()),
                );

                // Sector counts on both sides of the tweak batch size,
                // and start sectors that cross every interesting
                // boundary, including the 2^64 wrap.
                for sectors in [1usize, 2, 7, 8, 9, 16, 17, 255, 256, 257] {
                    for first in [
                        0u64,
                        1,
                        0xff,
                        0xffff_ffff,
                        0x1_0000_0000,
                        u64::MAX - 3,
                        u64::MAX,
                    ] {
                        let plain = bytes(sectors * SECTOR, first ^ sectors as u64);

                        let mut a = plain.clone();
                        ours.encrypt_sectors(first, &mut a);
                        let mut b = plain.clone();
                        // The reference takes a u128 index; reproduce
                        // the 64-bit wrap sector by sector.
                        for (i, unit) in b.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                            let sector = first.wrapping_add(i as u64);
                            reference.encrypt_sector(unit, plain64(sector as u128));
                        }
                        assert!(
                            a == b,
                            "encrypt differs: sectors={sectors} first={first:#x}"
                        );

                        ours.decrypt_sectors(first, &mut a);
                        assert!(
                            a == plain,
                            "decrypt is not the inverse: sectors={sectors} first={first:#x}"
                        );
                    }
                }
            }
        };
    }

    differential!(matches_xts_mode_aes128, Aes128, 16);
    differential!(matches_xts_mode_aes192, Aes192, 24);
    differential!(matches_xts_mode_aes256, Aes256, 32);

    #[test]
    fn units_of_any_block_multiple_match_xts_mode() {
        let key = bytes(64, 7);
        let (k1, k2) = key.split_at(32);
        let ours = BatchedXts::new(
            Aes256::new(k1.try_into().unwrap()),
            Aes256::new(k2.try_into().unwrap()),
        );
        let reference = Xts128::new(
            Aes256::new(k1.try_into().unwrap()),
            Aes256::new(k2.try_into().unwrap()),
        );
        // Shorter than a batch, exactly one, and spanning several with
        // a ragged last batch: the tweak chain must carry across.
        for blocks in [1usize, 2, 31, 32, 33, 64, 100, 257] {
            let tweak: [u8; 16] = bytes(16, blocks as u64).try_into().unwrap();
            let plain = bytes(blocks * BLOCK, blocks as u64 + 99);
            let mut a = plain.clone();
            ours.encrypt_unit(tweak, &mut a);
            let mut b = plain.clone();
            reference.encrypt_sector(&mut b, tweak.into());
            assert!(a == b, "encrypt differs at {blocks} blocks");
            ours.decrypt_unit(tweak, &mut a);
            assert!(a == plain, "decrypt is not the inverse at {blocks} blocks");
        }
    }

    #[test]
    fn doubling_reduces_with_the_xts_polynomial() {
        assert_eq!(double(1), 2);
        assert_eq!(double(1 << 126), 1 << 127);
        // The top bit falls off and comes back as x^7 + x^2 + x + 1.
        assert_eq!(double(1 << 127), 0x87);
        assert_eq!(double((1 << 127) | 1), 0x87 ^ 2);
    }

    #[test]
    #[should_panic(expected = "sector-aligned")]
    fn a_partial_sector_is_refused() {
        let key = [0x42u8; 32];
        let xts = BatchedXts::new(Aes256::new(&key.into()), Aes256::new(&key.into()));
        xts.encrypt_sectors(0, &mut [0u8; SECTOR + 16]);
    }
}
