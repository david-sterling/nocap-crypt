//! Key files are user-supplied: format detection, decoding and validation
//! must never panic, whatever the bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use nocap_crypt_core::CipherSpec;
use nocap_crypt_keymgmt::{detect_format, parse_key, validate_key, KeyFormat};

const SPECS: &[&str] = &["aes-xts-plain64", "aes-cbc-essiv:sha256"];

fuzz_target!(|data: &[u8]| {
    let detected = detect_format(data);
    for format in [detected, KeyFormat::Raw, KeyFormat::Hex, KeyFormat::Base64] {
        if let Ok(key) = parse_key(data, format) {
            for spec in SPECS {
                let spec = CipherSpec::parse(spec).unwrap();
                let _ = validate_key(&spec, &key);
                for bits in [128, 192, 256] {
                    if let Ok(s) = spec.clone().with_aes_bits(bits) {
                        let _ = validate_key(&s, &key);
                    }
                }
            }
        }
    }
});
