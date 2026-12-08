//! The batched AES-XTS in `nocap_crypt_core::xts` against the
//! `xts-mode` crate it replaced as the default: for any key, start
//! sector, sector count and data, both must produce the same
//! ciphertext, and the batched decrypt must invert it. Runs past the
//! tweak-batch size (8 sectors) and across the 2^64 sector wrap.
#![no_main]
use aes::cipher::KeyInit;
use aes::{Aes128, Aes192, Aes256};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nocap_crypt_core::xts::BatchedXts;
use nocap_crypt_core::{plain64_iv, SECTOR_SIZE};
use xts_mode::Xts128;

#[derive(Arbitrary, Debug)]
struct Input {
    key_size: u8,
    key: [u8; 64],
    first_sector: u64,
    sectors: u8,
    fill: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let sectors = usize::from(input.sectors % 20) + 1;
    let mut plain = vec![0u8; sectors * SECTOR_SIZE];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = input
            .fill
            .get(i % input.fill.len().max(1))
            .copied()
            .unwrap_or(i as u8);
    }

    macro_rules! check {
        ($cipher:ty, $half:expr) => {{
            let (k1, k2) = (&input.key[..$half], &input.key[32..32 + $half]);
            let ours = BatchedXts::new(
                <$cipher>::new(k1.try_into().unwrap()),
                <$cipher>::new(k2.try_into().unwrap()),
            );
            let reference = Xts128::new(
                <$cipher>::new(k1.try_into().unwrap()),
                <$cipher>::new(k2.try_into().unwrap()),
            );

            let mut a = plain.clone();
            ours.encrypt_sectors(input.first_sector, &mut a);

            let mut b = plain.clone();
            for (i, unit) in b.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                let sector = input.first_sector.wrapping_add(i as u64);
                reference.encrypt_sector(unit, plain64_iv(sector).into());
            }
            assert_eq!(a, b, "batched XTS disagrees with xts-mode");

            ours.decrypt_sectors(input.first_sector, &mut a);
            assert_eq!(a, plain, "batched decrypt is not the inverse");
        }};
    }

    match input.key_size % 3 {
        0 => check!(Aes128, 16),
        1 => check!(Aes192, 24),
        _ => check!(Aes256, 32),
    }
});
