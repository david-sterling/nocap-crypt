//! Cipher specs come from the command line and env vars. Parsing must not
//! panic, and whatever parses must print back to a string that parses to
//! the same spec.
#![no_main]
use libfuzzer_sys::fuzz_target;
use nocap_crypt_core::CipherSpec;
use nocap_crypt_luks::{parse_cipher_spec, validate_plain_structural};

fuzz_target!(|input: (&str, u16, u64)| {
    let (text, bits, file_size) = input;
    let _ = validate_plain_structural(file_size, text);
    let _ = parse_cipher_spec(text);
    if let Ok(spec) = CipherSpec::parse(text) {
        let printed = spec.as_str();
        let reparsed = CipherSpec::parse(&printed).expect("as_str() output must parse");
        assert_eq!(reparsed.as_str(), printed);
        if let Ok(sized) = spec.with_aes_bits(bits) {
            let _ = sized.required_key_bytes();
        }
    }
});
