SUMMARY = "Userspace image encryption compatible with dm-crypt plain"
DESCRIPTION = "nocap-crypt encrypts and decrypts disk images in userspace \
with AES-XTS-plain64 or AES-CBC-ESSIV:sha256, producing output that \
cryptsetup --type plain opens on the target. It needs no kernel module, \
no loop device and no CAP_SYS_ADMIN, so it runs inside an unprivileged \
build."
HOMEPAGE = "https://github.com/david-sterling/nocap-crypt"
BUGTRACKER = "https://github.com/david-sterling/nocap-crypt/issues"
SECTION = "security"

# Custom permissive license with a named carve-out, not an SPDX one.
LICENSE = "LicenseRef-nocap-crypt"
NO_GENERIC_LICENSE[LicenseRef-nocap-crypt] = "LICENSE"
LIC_FILES_CHKSUM = "file://LICENSE;md5=6fc823a2927e2b8f47e52f49f473b09f"

SRC_URI = "git://github.com/david-sterling/nocap-crypt.git;protocol=https;branch=main"

# The commit the v0.1.0 tag points at. A tag cannot name the commit that
# contains it, so this is filled in right after the tag is made; until
# then the all-zero value makes do_fetch fail rather than build some
# other revision under this version. When bumping, also regenerate
# nocap-crypt-crates.inc if Cargo.lock changed.
SRCREV = "0000000000000000000000000000000000000000"

inherit cargo cargo-update-recipe-crates

require ${BPN}-crates.inc

# The workspace has ten crates; only the CLI produces the binary.
CARGO_SRC_DIR = "crates/nocap-crypt-cli"

# AES-XTS implementation. With nothing selected the recipe builds the
# project's own Rust code ("xts: batched" in `nocap-crypt --version`):
# no C code, nothing beyond the Rust toolchain. Note that the prebuilt
# release binaries use AWS-LC instead; the output is byte-identical.
#
#   aws-lc       AES-256-XTS by AWS-LC, built from source and linked
#                statically. Needs a C compiler; for targets aws-lc-sys
#                has no pregenerated bindings for (32-bit ARM among
#                them) it also needs bindgen and libclang.
#   aws-lc-fips  AES-256-XTS inside the AWS-LC FIPS module. Also needs
#                CMake, Go and Perl at build time; 64-bit x86 and ARM
#                only. Encrypting anything but AES-256-XTS is refused.
#
# Both are untested under bitbake. Select at most one.
PACKAGECONFIG ??= ""
PACKAGECONFIG[aws-lc] = "--features aws-lc"
PACKAGECONFIG[aws-lc-fips] = "--features aws-lc-fips,,cmake-native go-native perl-native"

# The build host is where images get encrypted; the target and SDK
# variants are there for decrypt/inspect on a device or in an SDK.
BBCLASSEXTEND = "native nativesdk"
