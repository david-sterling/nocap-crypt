//! AES-256-XTS through AWS-LC, for builds with the `aws-lc` or
//! `aws-lc-fips` feature.
//!
//! AWS-LC's XTS is hand-written assembly (an AVX-512/VAES path on CPUs
//! that have it) and measures about two and a half times faster per
//! core than [`crate::xts`]. It is also the implementation AWS-LC's
//! FIPS 140-3 validation covers, which is the other reason to want it.
//! `aws-lc` links the regular library; `aws-lc-fips` links the FIPS
//! module, which runs its self-tests at start-up and operates in FIPS
//! mode ([`fips_mode`] reports it). If both features are on, the FIPS
//! module is used.
//!
//! This is the only `unsafe` code in the crate. The surface is kept
//! small on purpose: one context type that frees itself, and one loop
//! that hands AWS-LC exactly one 512-byte sector at a time.
//!
//! AWS-LC only offers XTS with AES-256, and it refuses a key whose two
//! halves are equal. In both cases the engine uses the Rust
//! implementation instead; the bytes produced are the same.

use std::ffi::c_int;
use std::ptr;

#[cfg(feature = "aws-lc-fips")]
use aws_lc_fips_sys as ffi;
#[cfg(not(feature = "aws-lc-fips"))]
use aws_lc_sys as ffi;
use zeroize::Zeroizing;

use crate::iv::{plain64_iv, IV_SECTOR_SIZE};

const SECTOR: usize = IV_SECTOR_SIZE as usize;
const KEY_LEN: usize = 64;

/// Whether the linked AWS-LC is operating in FIPS mode. Always false
/// for the `aws-lc` feature, true for a healthy `aws-lc-fips` build.
pub fn fips_mode() -> bool {
    // SAFETY: no preconditions; reads a constant of the linked library.
    unsafe { ffi::FIPS_mode() == 1 }
}

/// Fill `buf` from AWS-LC's random generator. In the `aws-lc-fips`
/// build that is the FIPS module's approved DRBG (CTR-DRBG, seeded by
/// the module's own entropy source), which is where a key has to come
/// from for its generation to count as done inside the module. Returns
/// false if the generator reports failure; the buffer must then not be
/// used.
pub fn random_bytes(buf: &mut [u8]) -> bool {
    // SAFETY: `buf` is a valid writable region of exactly `buf.len()`
    // bytes for the duration of the call.
    unsafe { ffi::RAND_bytes(buf.as_mut_ptr(), buf.len()) == 1 }
}

/// The linked library's own description of itself, which includes its
/// AWS-LC version (and `FIPS` for the FIPS module). This is what to
/// compare against a CMVP certificate.
pub fn library_version() -> String {
    // SAFETY: `OpenSSL_version(0)` (OPENSSL_VERSION) returns a pointer
    // to a static NUL-terminated string.
    unsafe {
        std::ffi::CStr::from_ptr(ffi::OpenSSL_version(0))
            .to_string_lossy()
            .into_owned()
    }
}

/// An AES-256-XTS key AWS-LC has accepted.
///
/// Holds the key, not a cipher context: an `EVP_CIPHER_CTX` must not
/// be shared between threads, and the engine is. Each call builds its
/// own context, which costs one key schedule per chunk of sectors.
pub struct AwsLcXts256 {
    key: Zeroizing<[u8; KEY_LEN]>,
}

/// Owns an `EVP_CIPHER_CTX` and frees it on every exit path. AWS-LC
/// zeroizes the context's key material when it is freed.
struct Context(*mut ffi::EVP_CIPHER_CTX);

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `EVP_CIPHER_CTX_new`, is non-null
        // (checked there) and is freed exactly once, here.
        unsafe { ffi::EVP_CIPHER_CTX_free(self.0) }
    }
}

impl AwsLcXts256 {
    /// `None` if `key` is not 64 bytes or AWS-LC rejects it.
    pub fn new(key: &[u8]) -> Option<Self> {
        let key: [u8; KEY_LEN] = key.try_into().ok()?;
        let this = Self {
            key: Zeroizing::new(key),
        };
        // Prove the key is usable now, so `crypt` can rely on it.
        this.context(true)?;
        Some(this)
    }

    /// A context keyed for one direction, with no IV set yet.
    fn context(&self, encrypt: bool) -> Option<Context> {
        // SAFETY: `EVP_CIPHER_CTX_new` has no preconditions. The
        // context is wrapped before anything else can fail, so it is
        // always freed. `EVP_aes_256_xts` returns a static cipher
        // description. The key pointer is valid for the 64 bytes
        // AES-256-XTS reads, and a null IV is allowed at this step.
        unsafe {
            let raw = ffi::EVP_CIPHER_CTX_new();
            if raw.is_null() {
                return None;
            }
            let ctx = Context(raw);
            let ok = if encrypt {
                ffi::EVP_EncryptInit_ex(
                    ctx.0,
                    ffi::EVP_aes_256_xts(),
                    ptr::null_mut(),
                    self.key.as_ptr(),
                    ptr::null(),
                )
            } else {
                ffi::EVP_DecryptInit_ex(
                    ctx.0,
                    ffi::EVP_aes_256_xts(),
                    ptr::null_mut(),
                    self.key.as_ptr(),
                    ptr::null(),
                )
            };
            if ok != 1 {
                // Leave no stale entry on this thread's error queue.
                ffi::ERR_clear_error();
                return None;
            }
            Some(ctx)
        }
    }

    /// Encrypt consecutive 512-byte sectors in place, `plain64` tweaks
    /// from `first_sector` (wrapping at 2^64).
    ///
    /// # Panics
    /// If `buf.len()` is not a multiple of 512.
    pub fn encrypt_sectors(&self, first_sector: u64, buf: &mut [u8]) {
        self.crypt(first_sector, buf, true);
    }

    /// Decrypt consecutive sectors; see [`encrypt_sectors`](Self::encrypt_sectors).
    pub fn decrypt_sectors(&self, first_sector: u64, buf: &mut [u8]) {
        self.crypt(first_sector, buf, false);
    }

    fn crypt(&self, first_sector: u64, buf: &mut [u8], encrypt: bool) {
        assert_eq!(buf.len() % SECTOR, 0, "buffer must be sector-aligned");
        let ctx = self
            .context(encrypt)
            .expect("AWS-LC accepted this key at construction");
        let (sectors, _) = buf.as_chunks_mut::<SECTOR>();
        for (i, sector) in sectors.iter_mut().enumerate() {
            let iv = plain64_iv(first_sector.wrapping_add(i as u64));
            let mut written: c_int = 0;
            // SAFETY: `ctx` is a live, keyed context used only by this
            // thread. Re-initialising with a null cipher and key keeps
            // the key and sets a new 16-byte IV, which `iv` provides.
            // The update reads and writes exactly `SECTOR` bytes of
            // `sector`; XTS produces as many bytes as it consumes, and
            // AWS-LC permits the input and output to be the same
            // buffer.
            let ok = unsafe {
                let init = if encrypt {
                    ffi::EVP_EncryptInit_ex(
                        ctx.0,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null(),
                        iv.as_ptr(),
                    )
                } else {
                    ffi::EVP_DecryptInit_ex(
                        ctx.0,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null(),
                        iv.as_ptr(),
                    )
                };
                let update = if encrypt {
                    ffi::EVP_EncryptUpdate(
                        ctx.0,
                        sector.as_mut_ptr(),
                        &mut written,
                        sector.as_ptr(),
                        SECTOR as c_int,
                    )
                } else {
                    ffi::EVP_DecryptUpdate(
                        ctx.0,
                        sector.as_mut_ptr(),
                        &mut written,
                        sector.as_ptr(),
                        SECTOR as c_int,
                    )
                };
                init == 1 && update == 1
            };
            // Neither call can fail for a keyed context and a whole
            // sector; if one ever does, stopping is the only safe
            // answer, because the buffer would hold a mix of
            // plaintext and ciphertext.
            assert!(
                ok && written as usize == SECTOR,
                "AWS-LC AES-XTS failed on a sector"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xts::BatchedXts;
    use aes::Aes256;
    use cipher::KeyInit;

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

    #[test]
    fn matches_the_rust_implementation() {
        let key = bytes(KEY_LEN, 0xA115);
        let aws = AwsLcXts256::new(&key).expect("a random key is accepted");
        let rust = BatchedXts::new(
            Aes256::new(key[..32].try_into().unwrap()),
            Aes256::new(key[32..].try_into().unwrap()),
        );
        for sectors in [1usize, 2, 7, 8, 9, 255, 256, 257] {
            for first in [0u64, 1, 0xffff_ffff, 0x1_0000_0000, u64::MAX - 3, u64::MAX] {
                let plain = bytes(sectors * SECTOR, first ^ sectors as u64);
                let mut a = plain.clone();
                aws.encrypt_sectors(first, &mut a);
                let mut b = plain.clone();
                rust.encrypt_sectors(first, &mut b);
                assert!(
                    a == b,
                    "encrypt differs: sectors={sectors} first={first:#x}"
                );

                aws.decrypt_sectors(first, &mut a);
                assert!(
                    a == plain,
                    "decrypt is not the inverse: sectors={sectors} first={first:#x}"
                );
            }
        }
    }

    #[test]
    fn a_key_with_equal_halves_is_declined_not_fatal() {
        let mut key = bytes(32, 5);
        key.extend_from_within(..);
        assert!(AwsLcXts256::new(&key).is_none());
        // And the queue is clean: a good key still works afterwards.
        assert!(AwsLcXts256::new(&bytes(KEY_LEN, 9)).is_some());
    }

    #[test]
    fn wrong_key_lengths_are_declined() {
        for len in [0, 32, 48, 63, 65] {
            assert!(AwsLcXts256::new(&bytes(len, 3)).is_none());
        }
    }

    #[test]
    fn usable_from_many_threads_at_once() {
        let key = bytes(KEY_LEN, 77);
        let aws = AwsLcXts256::new(&key).unwrap();
        let plain = bytes(64 * SECTOR, 1);
        let mut expected = plain.clone();
        aws.encrypt_sectors(100, &mut expected);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..50 {
                        let mut buf = plain.clone();
                        aws.encrypt_sectors(100, &mut buf);
                        assert!(buf == expected);
                    }
                });
            }
        });
    }

    #[test]
    fn fips_mode_matches_the_feature_this_was_built_with() {
        assert_eq!(fips_mode(), cfg!(feature = "aws-lc-fips"));
        let version = library_version();
        assert!(version.contains("AWS-LC"), "unexpected version: {version}");
        assert_eq!(version.contains("FIPS"), cfg!(feature = "aws-lc-fips"));
    }
}
