# nocap-crypt for Yocto / OpenEmbedded

`meta-nocap-crypt` is a small layer that builds `nocap-crypt` 0.1.0 with the
standard `cargo` class and adds an image conversion type, so an image can be
encrypted as a normal step of the build, on the build host, without root, a
loop device or `dm-crypt`.

> **Status: not yet built in a real Yocto tree.** The recipe and class follow
> the oe-core conventions for the release named below, the crate list is
> generated from `Cargo.lock`, and the class's shell function was run by hand
> against the built binary (success, missing key, unreadable key, missing
> input, and a simulated warning line). A full `bitbake` run has not been done. Treat the first build as the
> test, and please report what breaks.

## Layout

```
yocto/meta-nocap-crypt/
├── conf/layer.conf
├── classes/nocap-crypt-image.bbclass          image conversion type "nocap"
└── recipes-security/nocap-crypt/
    ├── nocap-crypt_0.1.0.bb                   target, native and nativesdk
    └── nocap-crypt-crates.inc                 115 crates.io dependencies, with checksums
```

## Requirements

* **Rust 1.89 or newer** in the build. This is the highest minimum among the
  locked dependencies (`aes` 0.9). The layer declares compatibility with
  `whinlatter` (Yocto 5.3) for that reason and relies on that release's
  defaults (no explicit `S` for a git fetch). On an older release you need a
  newer Rust toolchain from another layer, `S = "${WORKDIR}/git"` in a
  bbappend, and your release name added to `LAYERSERIES_COMPAT`.
* `openembedded-core` only. No other layer is needed.
* Network access to github.com and crates.io for `do_fetch`, or a populated
  `DL_DIR` / source mirror.

## Add the layer

```bash
git clone https://github.com/david-sterling/nocap-crypt.git
bitbake-layers add-layer nocap-crypt/yocto/meta-nocap-crypt
```

## Build the tool

```bash
bitbake nocap-crypt-native      # for the build host: this is the one image builds use
bitbake nocap-crypt             # for the target, if a device should decrypt or inspect
bitbake nativesdk-nocap-crypt   # for an SDK
```

The native binary lands in the recipe sysroot of whatever depends on
`nocap-crypt-native`, as `nocap-crypt`.

### Which AES-XTS implementation the recipe builds

By default the recipe builds the project's own Rust implementation
(`nocap-crypt --version` prints `xts: batched`). It needs nothing beyond the
Rust toolchain. The prebuilt release binaries use AWS-LC instead; both produce
the same bytes, so an image encrypted by one is decrypted by the other.

Two `PACKAGECONFIG` options select the other builds. **Neither has been built
under bitbake**:

```
PACKAGECONFIG:pn-nocap-crypt-native = "aws-lc"        # AWS-LC, about a third faster on one core
PACKAGECONFIG:pn-nocap-crypt-native = "aws-lc-fips"   # AWS-LC FIPS module
```

* `aws-lc` compiles AWS-LC from source with the recipe's C compiler. For
  targets without pregenerated bindings (32-bit ARM among them) it also needs
  `bindgen` and libclang, which this layer does not provide.
* `aws-lc-fips` additionally pulls in `cmake-native`, `go-native` and
  `perl-native`, exists for 64-bit x86 and ARM only, and refuses to encrypt
  anything but AES-256-XTS. Using a FIPS module does not make the build a
  validated one; see the main README.

The crate list includes the AWS-LC crates either way, because it mirrors
`Cargo.lock`; they are fetched but not compiled unless an option is set.

## Encrypt an image during the build

In the image recipe, or in `local.conf` for every image:

```
inherit nocap-crypt-image            # in an image recipe
# IMAGE_CLASSES += "nocap-crypt-image"   # or this, in local.conf

IMAGE_FSTYPES += "squashfs.nocap"
NOCAP_CRYPT_KEY_FILE = "/secure/path/volume.key"
```

`nocap` is a conversion type, like `gz` or `xz`, so it chains onto any image
type: `ext4.nocap`, `squashfs-xz.nocap`, and so on. The output is
`<image>.<type>.nocap` in the image deploy directory, next to the plain one.

| Variable | Default | Meaning |
|---|---|---|
| `NOCAP_CRYPT_KEY_FILE` | empty (build fails) | Raw key file: 64 bytes for XTS, 32 for CBC |
| `NOCAP_CRYPT_CIPHER` | `aes-xts-plain64` | Or `aes-cbc-essiv:sha256` |
| `NOCAP_CRYPT_EXTRA_ARGS` | empty | Extra global options, placed before the subcommand |
| `NOCAP_CRYPT_ENCRYPT_ARGS` | empty | Extra `image encrypt` options, e.g. `--no-entropy-check` (0.1.0+) |

Create a key once, outside the build tree:

```bash
nocap-crypt keygen --output /secure/path/volume.key
# CBC needs its own 32-byte key:
nocap-crypt keygen --cipher aes-cbc-essiv:sha256 --output /secure/path/volume-cbc.key
```

### What you see in the build

The class runs the tool as `nocap-crypt --ci --no-color image encrypt ...`.
That mode prints one plain, timestamped line per event and no cursor
redraws, so the task log (`log.do_image_<type>`) reads cleanly:

```
2026-12-08T14:23:07.177Z [INFO ] cipher: aes-xts-plain64 (AES-256)
2026-12-08T14:23:07.198Z [PROG ] progress: 57% (1345.8 MB/s, 0.0s elapsed)
2026-12-08T14:23:07.218Z [INFO ] phase encrypt: 40ms (1185.9 MB/s)
2026-12-08T14:23:07.272Z [INFO ] entropy: 8.0000 bits/byte (chi-square uniform@95%: true)
```

The last line is `[INFO ] outcome: success [NC-000] ...`, or the same with
`[ERROR]` and the failure tag.

Problems are raised the BitBake way:

* **`bbfatal`** for a missing or unreadable key file and for any non-zero exit
  code from the tool. The task fails and the message, with the tool's last
  error line, shows in the build summary:

  ```
  ERROR: ... nocap-crypt failed with exit code 7 while encrypting core-image-minimal-qemux86-64.squashfs:
         outcome: failure [NC-007] I/O error (0.0s)
  ```
* **`bbwarn`** for every line the tool tags `[WARN ]` (0.1.0 and later), for
  example ciphertext that does not look random. The build continues and the
  warning is counted in the summary.

The exit codes are stable and listed in the main README (`NC-003` key
validation, `NC-004` entropy check, `NC-007` I/O, ...).

From 0.1.0 the tool stages its output as `<image>.<type>.nocap.nocap-partial`
and renames it on success, so a failed conversion never leaves a `.nocap`
file in the deploy directory. The class also works with a 0.0.5
binary; it just has no warnings to relay and no staging.

## Use the image on the target

The output is headerless `dm-crypt` plain data, so the stock kernel and
`cryptsetup` open it; the target does not need `nocap-crypt`:

```bash
cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
    --key-file /path/to/volume.key rootfs.squashfs.nocap secure-rootfs
mount /dev/mapper/secure-rootfs /mnt
```

Use `--key-size 256` with `aes-cbc-essiv:sha256`. `nocap-crypt validate` on
the build host checks an output before you ship it.

The tool pads the image to its sector and alignment size. A filesystem image
ignores trailing padding, so nothing else is needed; for a raw payload,
`nocap-crypt image decrypt --plaintext-len <bytes>` restores the exact length.

## Handling the key

* Keep the key file out of `TMPDIR`, `DEPLOY_DIR`, the sstate cache and every
  layer. Point `NOCAP_CRYPT_KEY_FILE` at it from `local.conf`, or pass it from
  the CI environment with `BB_ENV_PASSTHROUGH_ADDITIONS`.
* The same key and the same input give byte-identical output (XTS and
  CBC-ESSIV are deterministic), so the step does not disturb reproducible
  builds.
* **That determinism is also a leak if a key is reused.** Two releases
  encrypted with the same key show an observer exactly which sectors changed
  between them, and an unchanged sector can be copied from an old release
  into a new one undetected. Use a new key for every release (and per device
  where you can), and authenticate the image with dm-verity. Reusing a key is
  only harmless for rebuilding the *same* image.
* The key *path* is part of the conversion command and therefore of the image
  task's signature. Two builders with the key in different places rebuild the
  image step; use the same path everywhere if that matters to you.
* **Do not install the key file into the image.** No recipe in this layer
  does, and yours should not either: a plain key in the rootfs or initramfs
  sits next to the data it protects. On the device the key belongs in
  hardware (an OP-TEE trusted application, kernel trusted keys, a TPM or a
  secure element). A plain key file on the device is a last resort, or the
  per-device OTA case. See "Where the Key Lives on the Device" in the main
  README.
* How the key reaches the device (provisioning, wrapping for the TEE) is
  outside this layer. See the post-quantum note in the main README for what to
  watch when a key is transported.

## Updating the recipe for a release

1. Set `SRCREV` in `nocap-crypt_<version>.bb` to the commit the release tag
   points at, and rename the file if the version changed.
2. If `Cargo.lock` changed, regenerate the crate list:
   `bitbake -c update_crates nocap-crypt`.
3. If `LICENSE` changed, update the `md5` in `LIC_FILES_CHKSUM`.

The recipe has to be updated *after* the tag exists, because it names the
tag's commit: the tagged tree therefore still carries the previous release's
recipe, and the recipe for a release is found on `main`, not in its tag.
