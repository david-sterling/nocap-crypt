//! For every cipher and key size: decrypt(encrypt(x)) == x, and encrypting a
//! range in one call gives the same ciphertext as encrypting it one sector
//! at a time (the worker splits ranges across threads, so it relies on this).
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nocap_crypt_core::{CipherSpec, SectorEngine, SECTOR_SIZE};

#[derive(Arbitrary, Debug)]
struct Input {
    cbc: bool,
    bits: u16,
    key: Vec<u8>,
    first_sector: u64,
    sectors: u8,
    fill: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let name = if input.cbc {
        "aes-cbc-essiv:sha256"
    } else {
        "aes-xts-plain64"
    };
    let Ok(spec) = CipherSpec::parse(name).unwrap().with_aes_bits(input.bits) else {
        return;
    };
    let mut key = input.key;
    key.resize(spec.required_key_bytes(), 0xA5);
    let Ok(engine) = SectorEngine::new(spec, &key) else {
        return;
    };

    let sectors = usize::from(input.sectors % 8) + 1;
    let mut plain = vec![0u8; sectors * SECTOR_SIZE];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = input
            .fill
            .get(i % input.fill.len().max(1))
            .copied()
            .unwrap_or(i as u8);
    }

    let mut whole = plain.clone();
    engine.encrypt_range(input.first_sector, &mut whole);

    let mut piecewise = plain.clone();
    for (i, chunk) in piecewise.chunks_mut(SECTOR_SIZE).enumerate() {
        engine.encrypt_range(input.first_sector.wrapping_add(i as u64), chunk);
    }
    assert_eq!(whole, piecewise, "range and per-sector encryption differ");

    engine.decrypt_range(input.first_sector, &mut whole);
    assert_eq!(whole, plain, "decrypt(encrypt(x)) != x");
});
