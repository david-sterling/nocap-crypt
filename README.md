[![blazingly fast](https://www.blazingly.fast/api/badge.svg?repo=david-sterling%2Fnocap-crypt)](https://www.blazingly.fast)
[![CI](https://github.com/david-sterling/nocap-crypt/actions/workflows/ci.yml/badge.svg)](https://github.com/david-sterling/nocap-crypt/actions/workflows/ci.yml)
[![cargo-audit](https://github.com/david-sterling/nocap-crypt/actions/workflows/cargo-audit.yml/badge.svg)](https://github.com/david-sterling/nocap-crypt/actions/workflows/cargo-audit.yml)
[![CodeQL](https://github.com/david-sterling/nocap-crypt/actions/workflows/codeql.yml/badge.svg)](https://github.com/david-sterling/nocap-crypt/actions/workflows/codeql.yml)
[![Dependency Review](https://github.com/david-sterling/nocap-crypt/actions/workflows/dependency-review.yml/badge.svg)](https://github.com/david-sterling/nocap-crypt/actions/workflows/dependency-review.yml)
[![Release](https://github.com/david-sterling/nocap-crypt/actions/workflows/release.yml/badge.svg)](https://github.com/david-sterling/nocap-crypt/actions/workflows/release.yml)

# 🧢 nocap-crypt: Make Userspace Great Again (MUGA)

> **Blazingly fast, unprivileged `cryptsetup` replacement for AES-XTS & AES-CBC volume encryption.**

Ever tried to run `cryptsetup` inside a Docker container for your embedded CI/CD pipeline, only to be slapped with `Operation not permitted`? 

The kernel elites have been lying to you. They want you to believe you need `--privileged`. They want you to beg for `CAP_SYS_ADMIN`. They want to trap your CI/CD pipelines in bloated `dm-crypt` bureaucracy. 

**Not anymore. We say: No CAP.**

`nocap-crypt` is a pure userspace `cryptsetup` alternative built specifically for CI/CD pipelines. It performs XTS and CBC AES ciphering of volumes (`squashfs`, `ext4`), fully supporting the classic **`cryptsetup --plain` (headerless)** format. It rips volume encryption out of Ring 0 and puts it where it belongs: unprivileged userspace.

---

## 🎥 The Flex
*(Watch the tinfoil hat go up as we bypass the kernel)*

<p align="center">
  <img src="gifs/demo.gif" alt="nocap-crypt in action" width="800">
</p>

---

## 🦅 Features

`nocap-crypt` isn't just a cryptographic wrapper; it's a terminal experience engineered to flex raw hardware dominance.

* 🚀 **Zero Kernel Dependencies:** Bypasses `dm-crypt` entirely. Runs flawlessly in completely unprivileged Docker/Podman containers.
* 🌪️ **Hardware Accelerated:** Detects your architecture and aggressively utilizes CPU instructions (`AES-NI` for x86_64, `ARMv8 Crypto Extensions` for AArch64).
* 🛡️ **`--plain` Compatibility:** Drop-in support for headerless XTS-AES (the modern standard) and CBC-AES (the old `cryptsetup` default).
* 🦀 **Math-Aware Multi-Threading:** Sectors are split across all CPU cores via Rust's `rayon`, for both XTS and CBC-ESSIV. *(CBC chains block to block, but dm-crypt restarts the chain at every 512-byte sector, so sectors are independent of each other and parallelize just like XTS.)*
* 🇺🇸 **Drain The Swamp:** Keep your cryptography in Ring 3.

## 📦 Installation

Prebuilt binaries are attached to every [release](https://github.com/david-sterling/nocap-crypt/releases):

| Asset | For | AES-XTS backend |
|---|---|---|
| `nocap-crypt-linux-x86_64-static`, `nocap-crypt-linux-arm64-static` | Any Linux of that architecture. Statically linked (musl), no dependency on the system C library: Alpine, minimal containers, older distributions, CI images. **Start here if unsure.** | AWS-LC |
| `nocap-crypt-linux-x86_64`, `nocap-crypt-linux-arm64` | Linked against glibc, for distributions at least as new as the build runner (Ubuntu 24.04) | AWS-LC |
| `nocap-crypt-macos-arm64` | Apple Silicon | AWS-LC |
| `nocap-crypt-windows-x86_64` | Windows | AWS-LC |
| the six above with `-fips` appended | Same platforms, AES-256-XTS done inside the AWS-LC FIPS module. On Windows and macOS the module is a separate library (a DLL / a dylib) shipped in the same archive; keep it beside the executable. | AWS-LC FIPS module |
| `nocap-crypt-linux-armv7` | 32-bit ARM, glibc | **batched Rust** (a different backend) |

From 0.1.0 on, the release binaries use AWS-LC for AES-256-XTS, and each has a `-fips` twin. The ARMv7 binary is the exception: it uses this project's own Rust implementation, because the FIPS module does not exist for 32-bit ARM and the ARMv7 AWS-LC build is not run-tested in CI. There is no ARMv7 `-fips` asset.

All of them produce the same bytes. Every archive has a `BUILD-INFO.txt` naming its backend, and the binary says so itself:

```console
$ nocap-crypt --version
nocap-crypt 0.1.0 (xts: aws-lc)
```

Each archive also contains:

* `BUILD-INFO.txt`: the backend, and what the binary needs from the system it runs on. For the glibc builds that is the minimum glibc version and the shared libraries it loads; for the static builds, nothing; for macOS the minimum OS version; for Windows the DLLs.
* `THIRD-PARTY-LICENSES.txt`: the licence texts of everything linked into that binary, AWS-LC included.

A release is published only when every asset built and passed its checks, together with a `SHA256SUMS` file and a signed build provenance record:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify nocap-crypt-linux-x86_64-static.tar.gz --repo david-sterling/nocap-crypt
```

A `-fips` asset is a build that uses a FIPS module, not a FIPS validation of nocap-crypt: see [what the FIPS build is, and is not](#choosing-the-aes-xts-implementation).

Or with Cargo:

```bash
cargo install --git https://github.com/david-sterling/nocap-crypt nocap-crypt-cli
```
Or build directly from source:
```bash
git clone https://github.com/david-sterling/nocap-crypt.git
cd nocap-crypt
cargo build --release
```

### Choosing the AES-XTS implementation

Three are available at build time. All produce the same bytes; `nocap-crypt --version` says which one a binary has.

| Build | Implementation | One core | Notes |
|---|---|---|---|
| default | This project's batched Rust | about 2.0 GB/s | Pure Rust, no `unsafe`, builds anywhere. What a plain `cargo build` and the ARMv7 release binary use. |
| `--features aws-lc` | [AWS-LC](https://github.com/aws/aws-lc) assembly, for AES-256 keys | about 2.7 GB/s | Needs a C compiler; adds a C library and one small `unsafe` module; binary grows from 1.8 to 4.2 MB. Other key sizes use the Rust code. |
| `--features aws-lc-fips` | The AWS-LC **FIPS module** (3.x), for AES-256 keys | about 2.3 GB/s | Also needs CMake, Go and Perl. An optimized build fails with GCC 15 or newer: use `CC=clang CXX=clang++`. Runs the module's self-tests at start and operates in FIPS mode. |

```bash
cargo build --release                             # batched Rust
cargo build --release --features aws-lc           # AWS-LC
cargo build --release --features aws-lc-fips      # AWS-LC FIPS module
```

The `xts-mode` crate that releases up to 0.0.5 used (about 0.5 GB/s) is no longer a build option; it remains in the test suite and the fuzzer as an independent reference for the Rust implementation.

Figures are end-to-end throughput of `nocap-crypt bench` with one worker on an 11th-gen Core i5. From about four workers up, all of them are limited by disk and memory, not by the cipher, so the choice matters mostly on small core counts and CPU-limited containers.

Where the two AWS-LC builds work. CI builds each cell and runs an encrypt/decrypt round trip with the result (`.github/workflows/backends.yml`):

| Target | `aws-lc` | `aws-lc-fips` | How it is built |
|---|---|---|---|
| Linux x86_64 (glibc) | ✅ | ✅ | Native. FIPS needs clang when the system GCC is 15 or newer. |
| Linux x86_64 static (musl) | ✅ | ✅ | In an Alpine container with clang. Fully static, FIPS mode on. |
| Linux arm64 (glibc) | ✅ | ✅ | Native on an arm64 host, with GCC 13. |
| Linux arm64 static (musl) | ✅ | ✅ | In an Alpine container with clang. |
| Linux ARMv7 | ✅ | ❌ | Cross-compiled; needs `bindgen`. Run in CI under qemu-user. The FIPS module's build does not support 32-bit targets. |
| macOS arm64 | ✅ | ✅ | The FIPS build needs Go installed. Its module is a dylib (`libaws_lc_fips_*_crypto.dylib`) that must be found at run time, e.g. beside the executable. |
| Windows x86_64 | ✅ | ✅ | Native (MSVC). With FIPS the module is a separate DLL, `aws_lc_fips_*_crypto.dll`, which must sit beside the executable or on `PATH`. |

The release binaries use `aws-lc` and, for the `-fips` assets, `aws-lc-fips` (ARMv7: the default); see [Installation](#-installation).

**What the FIPS build is, and is not.** With `aws-lc-fips`, every AES-256-XTS operation is performed by the AWS-LC FIPS module, and each run logs the module's own version and mode:

```
[INFO ] AES-XTS provider: AWS-LC FIPS 4.2.0 (FIPS mode: on)
```

That is evidence of *which module did the cryptography*. It is not a certificate for `nocap-crypt`:

* A FIPS 140-3 validation covers a specific module version, built a specific way, on specific operating environments. Compare the version in that log line and your platform against the module's entry and security policy at [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) before making a compliance claim. We have not done that mapping for you.
* Only AES-256-XTS goes through the module, so a FIPS build does not encrypt anything else. `image encrypt` with AES-128-XTS or CBC-ESSIV fails with exit code 8 (`NC-008`) before any output is written, and tells you to use AES-256-XTS (the default). `image decrypt` of those modes still works, so existing images stay readable, but it runs in Rust code outside the module and prints a warning saying so:

  ```
  [WARN ] decrypting outside the FIPS module: aes-xts-plain64 with a 128-bit AES key is not provided by the FIPS module. This run is not FIPS-approved processing. For new images use AES-256-XTS: ...
  ```

  The `FIPS mode: on` line is printed only for a run the module actually performed.
* `keygen` in a FIPS build draws the key from the module's own approved random generator (DRBG) and says so (`key material source: AWS-LC FIPS module DRBG`). Other builds use the operating system's generator. A key file made elsewhere is used as it is: the tool cannot know how it was generated.
* The entropy check on the output is a sanity check in Rust code, outside the module.
* The governance banner still says "self-assessed, not lab validated", because that remains true of the tool as a whole.

## 🛠️ Usage

### 0. Get a key
```bash
nocap-crypt keygen --output secret.key
```

### 1. The Standard Run (XTS)
Encrypt a headerless volume fast and efficiently using modern XTS (`aes-xts-plain64`, AES-256, the default).
```bash
nocap-crypt image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key
```
The paranoid Apu / Pepe UI is the default: it cycles through the Tech Deep State acronyms while your userspace cryptography bypasses Ring 0. Decrypt with `image decrypt` and the same flags. The ciphertext is padded to the alignment block and a headerless volume doesn't record its content length, so pass the length `image encrypt` printed to get the exact file back:
```bash
nocap-crypt image decrypt --input target.sqfs.enc --output target.sqfs --key-file secret.key --plaintext-len 157286400
```

### 2. The Legacy Mode (CBC)
Need the classic `cryptsetup --plain` behavior with Cipher Block Chaining? We support that too.
CBC takes a 32-byte key, not the 64-byte XTS one, so generate one for it.
```bash
nocap-crypt keygen --cipher aes-cbc-essiv:sha256 --output legacy.key
nocap-crypt image encrypt --input legacy_fs.ext4 --output legacy_fs.ext4.enc \
    --cipher aes-cbc-essiv:sha256 --key-file legacy.key
```

### 3. The Redpill (`--redpill`)
Wake up, Anon. An easter egg, nothing more: it plays a short animation and touches no files.
```bash
nocap-crypt --redpill
```

---

## 🤖 CI Mode (`--ci`)

No ASCII art, no jokes, no interactive redraw — just line-by-line timestamped logs your pipeline can actually parse, ending in a colored pass/fail banner. This is what a `nocap-crypt` step looks like in a GitHub Actions / GitLab CI log viewer.

<p align="center">
  <img src="gifs/demo-ci.gif" alt="nocap-crypt --ci mode" width="800">
</p>

```bash
nocap-crypt --ci image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key
```

`--ci` also drives a fully standalone, environment-variable-configured invocation (no subcommand needed) — see `NOCAP_CRYPT_*` in the CLI's own `--help` output.

What a pipeline can rely on:

* **Exit codes are stable**, and the last line repeats them as a grep-able tag:

  | Exit | Tag | Meaning |
  |---|---|---|
  | 0 | `NC-000` | completed successfully |
  | 2 | `NC-002` | invalid arguments |
  | 3 | `NC-003` | key validation failed |
  | 4 | `NC-004` | entropy check failed |
  | 5 | `NC-005` | alignment check failed |
  | 6 | `NC-006` | LUKS/dm-crypt compatibility check failed |
  | 7 | `NC-007` | I/O error |
  | 8 | `NC-008` | unsupported cipher or key length mismatch |

* **One ordered stream.** Everything, errors included, goes to stdout with a UTC millisecond timestamp and a level (`INFO`, `PROG`, `WARN`, `ERROR`). A `WARN` line is something to look at that did not stop the run.
* **No partial outputs.** `image encrypt` and `image decrypt` write to `<output>.nocap-partial` and rename it into place only after the run has fully succeeded. A failed run leaves nothing under the final name, and an existing output is untouched until its replacement is complete. (Outputs that are not plain files, such as block devices, are written in place.)
* **Skip the entropy pass on big images.** After encrypting, the tool re-reads the output to check it looks random, which takes about as long again. `--no-entropy-check` (or `NOCAP_CRYPT_NO_ENTROPY_CHECK=true`) skips it; it is a sanity check, not a security property.
* **Machine-readable on request.** `--log-format json` prints one JSON object per line and ends with an `outcome` event carrying the same tag.
* **GitHub Actions.** A failed run also emits an `::error::` annotation, so the failure shows on the job summary without opening the log.
* **No color when asked.** `--no-color`, or the standard `NO_COLOR` environment variable, in every mode. Without color the closing banner becomes one ordinary line: `[INFO ] outcome: success [NC-000] completed successfully (7.0s)`.
* **No key on disk needed.** The key can come from a pipe, which keeps a CI secret out of the workspace:

  ```bash
  printf '%s' "$VOLUME_KEY_HEX" | xxd -r -p | nocap-crypt --ci image encrypt --input target.sqfs --output target.sqfs.enc --key-file /dev/stdin
  ```
* **`-q` for scripts.** Silent mode writes nothing at all and reports through the exit code alone.

---

## 👔 For Managers, CTOs, and "Governance" Experts

Are you a manager worried about incorporating a tool called `nocap-crypt` into your CI/CD pipeline? Does the phrase "Make Userspace Great Again" frighten your shareholders? Don't worry.

**`nocap-crypt` strictly follows mathematical standards.**

*   **XTS Mode:** Aligned with **NIST SP 800-38E**.
*   **CBC Mode:** Aligned with **NIST SP 800-38A**.

By using `nocap-crypt`, you achieve enterprise-grade volume encryption without the catastrophic `CAP_SYS_ADMIN` capability risks associated with traditional containerized `dm-crypt`.

### The Boss Key (`--governance`)
If you need to take a screenshot for Jira to prove compliance to your CISO, pass the `--governance` flag. It turns off all MUGA/4chan UI, disables the ASCII animations, and formats the output as an IBM-mainframe-style job log: a message ID with a severity letter on every line, glorious 3270 console colors, the standards each cipher rests on, and a closing return code. Add `--no-color` for black and white.

```text
NCC0010I CIPHER AES-XTS-PLAIN64 KEY AES-256
NCC0011I PER FIPS 197 / NIST SP 800-38E / IEEE STD 1619
NCC0031I PHASE ENCRYPT COMPLETE - ELAPSED 00:00:00.12 - THROUGHPUT 2375.2 MB/S
NCC0040I ENTROPY 8.0000 BITS/BYTE - CHI-SQUARE UNIFORM AT 95 PCT: YES
NCC0098I VALUE DELIVERED. STAKEHOLDERS ALIGNED. SYNERGY IS BUSSIN. NO CAP, FR FR.
NCC0099I JOB ENDED - COMPLETED SUCCESSFULLY - ELAPSED 00:00:00.42 - RETURN CODE 0000
```

<p align="center">
  <img src="gifs/demo-corporate.gif" alt="nocap-crypt --governance mode" width="800">
</p>

```bash
nocap-crypt --governance image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key
```

### ⚖️ Official Lab Validation Disclaimer
*(Legal Disclaimer: None of these NIST SP 800 claims have been validated by an official government laboratory. We did some basic testing on our end and the math checks out, but please don't sue us if Chad from Compliance asks for a literal FIPS certificate. We are a Pepe-themed CLI tool, sir. Furthermore, while `nocap-crypt` guarantees cryptographic execution, it cannot stop your frontend team from committing production AWS keys to public repositories. You're on your own for that one.)*

---

## 🔑 Where the Key Lives on the Device

`nocap-crypt` takes the key as a plain file because that is the right shape on a build host, where the file sits in a vault or a CI secret. On the device it is the wrong shape. **Never store a plain key inside the rootfs, the initramfs or anywhere else on the same flash as the image.** A key beside its ciphertext is obfuscation: anyone who can dump the flash has both.

dm-verity does not change this. It makes a rootfs tamper-evident, not secret, so a key file inside a verity-protected rootfs is perfectly authenticated and perfectly readable.

### Preferred: the key never exists as a file

Keep the key in hardware and let the kernel receive it without userspace ever seeing it:

* **Arm TrustZone / OP-TEE trusted application.** The key is derived from, or wrapped by, the Hardware Unique Key burnt into the SoC fuses, which only the secure world can read. The trusted application releases it only after secure boot has verified the chain.
* **Kernel trusted keys.** Linux exposes TPM 2.0, OP-TEE and NXP CAAM as *trust sources*: the key is created and sealed by the hardware, and Linux only ever holds an encrypted blob. dm-crypt can take such a key straight from the kernel keyring (`:<size>:trusted:<name>` or `:<size>:encrypted:<name>` in place of the hex key), so the plaintext key is never in a file or a process.
* **TPM 2.0 sealing, a secure element, or the SoC vendor's key ladder**, where those are what the board has.

In all of these the image key used on the build host is delivered to the device *wrapped* for that hardware, and unwrapped only inside it.

### Last resort: a plain key file

Use a key file on the device only when the hardware offers nothing above, and be honest about what it buys: protection against casual copying of the image in transit or from a download server, not against someone holding the device and a flash reader.

### The legitimate case: per-device OTAs

A plain *per-update* key is fine when every device gets its own. This is the idea behind Apple's personalized updates, which are worth copying in spirit. Apple does not encrypt an update per device; it **signs** it per device:

1. The device sends the signing server its unique chip ID (ECID), a fresh random nonce and the measurements of the update it wants to install.
2. The server checks the measurements against the versions it allows, adds the ECID, and signs the result.
3. At boot, the chain checks the signature *and* that the ECID in it is this device's.

The ECID means an authorization for one device is useless on another; the nonce means a saved authorization cannot be replayed later to downgrade. Every install needs the server.

The same structure, applied to encryption with this tool:

1. **Device identity.** At manufacturing, each device generates a key pair inside its TEE or secure element, or is given a symmetric key-encryption key there. The backend records the public key (or KEK) against the device ID.
2. **Content key.** For each update, `nocap-crypt keygen` makes a fresh key and `image encrypt` uses it.
3. **Wrap for one device.** The backend wraps that key for the target device: a hybrid KEM to its public key (see the post-quantum note), or AES Key Wrap under its KEK. These are the two methods the IETF SUIT firmware-encryption draft defines.
4. **Personalized manifest.** The backend signs a manifest that binds the image's dm-verity root hash, the device ID, the version (for anti-rollback) and a nonce the device supplied.
5. **On the device.** Secure boot verifies the manifest; the TEE unwraps the key and hands it to dm-crypt through the keyring. Nothing is written to the rootfs.

Two ways to run step 2, with different costs:

| | One ciphertext, per-device wrap | Per-device ciphertext |
|---|---|---|
| Content key | one per release | one per device per release |
| Distribution | CDN-friendly: same image for all | unique download per device |
| If one device's key leaks | that release's plaintext is exposed | only that device's copy |
| Build cost | encrypt once | encrypt per device, which is where a fast userspace encryptor earns its keep |

Sign the root hash of what is actually on flash (the ciphertext), so the device can authenticate an update before any key is released.

---

## ⚛️ Post-Quantum Note (Will a Quantum Computer Cook My Image?)

Short answer: not through the cipher. Through your key handling, maybe.

**The cipher is fine.** `nocap-crypt` only uses AES-256: `aes-xts-plain64` takes a 64-byte key (two AES-256 keys) and `aes-cbc-essiv:sha256` takes a 32-byte key. The best known quantum attack on a symmetric cipher is Grover's algorithm, which halves the effective key strength: AES-256 drops to roughly 128 bits of security. That is still out of reach, and Grover parallelizes badly, so the real-world cost is higher than the number suggests. This is why NIST did not standardize a "post-quantum block cipher": there is nothing to replace. CNSA 2.0 simply requires AES-256, which is what you already get here.

**The NIST post-quantum standards are about keys, not bulk data.** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) replace RSA and elliptic curves, which Shor's algorithm breaks outright. `nocap-crypt` uses neither. The exposure is in whatever *you* use to move or store the key file.

### Where to be careful: key management

* **Key material is wiped from memory.** The key, its encoded form as read from the file, the ESSIV salt key and the expanded AES round keys are overwritten when they go out of use. This narrows the window for a core dump or a memory-scraping bug; it does not protect against swap, the page cache of the key file, or someone who can read the process while it runs.
* **Generate, don't invent.** Use `nocap-crypt keygen` (OS CSPRNG, full 256-bit strength). A key derived from a passphrase is only as strong as the passphrase, with or without quantum computers. If you must, use a memory-hard KDF (Argon2id).
* **Harvest now, decrypt later.** If the key ever travels wrapped with RSA or ECDH (classic TLS, PGP, an RSA-wrapped key blob), someone recording it today can unwrap it once a large quantum computer exists, and then decrypt the image. The image outlives the transport.
* **Wrap keys with a hybrid KEM.** Use X25519 + ML-KEM-768 (for example the `X25519MLKEM768` group in TLS 1.3) so the wrap holds if either one survives. Wrapping under another AES-256 key (a KMS or HSM master key) is also fine.
* **One key per image, rotate on a schedule.** It limits what a single leaked or later-broken wrap exposes. It also matters for a reason that has nothing to do with quantum computers: XTS and CBC-ESSIV are deterministic, so two images under the same key reveal which sectors differ between them.
* **Sign what you ship.** XTS and CBC-ESSIV give confidentiality only; nobody, quantum or not, needs the key to corrupt ciphertext. Authenticate the image separately, see below.

### Integrity: dm-verity and friends

`nocap-crypt` does not authenticate anything, so pair it with an integrity layer. The usual one is dm-verity, and its post-quantum story has two halves:

* **The hash tree is fine.** dm-verity is a Merkle tree over the image (SHA-256 by default). Grover leaves about 128 bits of preimage resistance, and quantum collision search has no practical edge over classical. SHA-512 is there if you want margin.
* **The root-hash signature is the weak point.** It is a PKCS#7 signature, in practice RSA or ECDSA, and Shor breaks both. This is a forgery risk, not harvest-now-decrypt-later: it only bites once a quantum computer exists, but a device whose trust anchor is burned in today will still be in the field then.

Where things stand (December 2026):

* **Linux 7.0** added ML-DSA verification to the kernel's X.509/PKCS#7 code, first used for module signing (verify-only; signing needs OpenSSL 3.5+). **Linux 7.2** extended it to IMA/EVM.
* dm-verity checks its root-hash signature through that same PKCS#7 verifier, so an ML-DSA-signed root hash should work on 7.0+. We have not tested this and found no documentation confirming it; test it on your kernel before you rely on it.
* **Android 17** is adding ML-DSA to Android Verified Boot, the largest dm-verity deployment.
* **systemd** (`systemd-repart`, `systemd-veritysetup`) documents PKCS#7 root-hash signatures only, with no post-quantum option yet.

Recommendations and alternatives:

* dm-verity protects integrity, not secrecy: do not treat a verity-protected rootfs as a safe place for the volume key. See [Where the Key Lives on the Device](#-where-the-key-lives-on-the-device).
* Keep dm-verity for read-only images; move the root-hash signature to ML-DSA where your kernel and tooling allow it, and use the hash-based LMS/XMSS (NIST SP 800-208) for bootloader and firmware roots of trust.
* **composefs** (EROFS + fs-verity + overlayfs) is the alternative gaining ground: the image digest goes into a signed UKI. Same picture: the hashes are fine, the UKI's Secure Boot signature is still classical.
* **fs-verity** is per-file and complements dm-verity on read-write filesystems; it is not a replacement.
* **dm-integrity / authenticated encryption** uses a symmetric key, so there is no signature to break, but it needs a secret on the device and does not prove who built the image.

**TL;DR:** the blocks are quantum-resistant, the envelope around your key and the signature on your root hash might not be. Guard the key file like it is the image, because it is.

---

## 🏗️ Yocto / OpenEmbedded

[`yocto/`](yocto/README.md) holds `meta-nocap-crypt`: a recipe for the tool (target, native and SDK) and an image conversion type, so `IMAGE_FSTYPES += "squashfs.nocap"` encrypts an image during the build. It has not been through a full `bitbake` run yet; see the README there.

---

## 🤝 Contributing
Want to add a new block cipher? Want to add a new Pepe frame? 
Pull Requests are welcome. 

**Where We Encrypt One, We Encrypt All.**
