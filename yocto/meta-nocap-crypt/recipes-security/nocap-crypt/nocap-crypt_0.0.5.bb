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

# RELEASE: set this to the commit the v0.0.5 tag points at, and
# regenerate nocap-crypt-crates.inc if Cargo.lock changed since.
# Until the tag exists this is the commit that set the version to 0.0.5.
SRCREV = "850bd3ff7cdf65aee745f045a1d28b2175fe97f5"

inherit cargo cargo-update-recipe-crates

require ${BPN}-crates.inc

# The workspace has ten crates; only the CLI produces the binary.
CARGO_SRC_DIR = "crates/nocap-crypt-cli"

# The build host is where images get encrypted; the target and SDK
# variants are there for decrypt/inspect on a device or in an SDK.
BBCLASSEXTEND = "native nativesdk"
