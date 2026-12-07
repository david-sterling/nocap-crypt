//! The first bytes of an arbitrary volume image.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nocap_crypt_luks::detect_luks_header(data);
});
