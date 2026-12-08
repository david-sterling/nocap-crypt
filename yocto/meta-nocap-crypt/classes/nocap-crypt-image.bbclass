# Encrypt an image as a conversion step:
#
#   inherit nocap-crypt-image
#   IMAGE_FSTYPES += "squashfs.nocap"
#   NOCAP_CRYPT_KEY_FILE = "/secure/path/volume.key"
#
# The result, <image>.squashfs.nocap, is headerless dm-crypt plain data:
# on the target, `cryptsetup open --type plain` with the same cipher and
# key maps it. See yocto/README.md in the nocap-crypt repository.

# Raw key file: 64 bytes for aes-xts-plain64, 32 for aes-cbc-essiv:sha256.
# Create one with `nocap-crypt keygen --output <file>`. Keep it outside
# TMPDIR, DEPLOY_DIR and any layer.
NOCAP_CRYPT_KEY_FILE ?= ""
NOCAP_CRYPT_CIPHER ?= "aes-xts-plain64"
# Extra global options, e.g. "--log-format json".
NOCAP_CRYPT_EXTRA_ARGS ?= ""

CONVERSIONTYPES += "nocap"
CONVERSION_DEPENDS_nocap = "nocap-crypt-native"
CONVERSION_CMD:nocap = "nocap_crypt_encrypt ${IMAGE_NAME}.${type}"

# --ci gives one plain line per event (no cursor redraws) and --no-color
# keeps escape codes out of the task log. The tool's exit code is the
# contract: 0 is success, anything else stops the build.
nocap_crypt_encrypt() {
    if [ -z "${NOCAP_CRYPT_KEY_FILE}" ]; then
        bbfatal "NOCAP_CRYPT_KEY_FILE is not set: the 'nocap' image conversion needs a key file"
    fi
    if [ ! -r "${NOCAP_CRYPT_KEY_FILE}" ]; then
        bbfatal "NOCAP_CRYPT_KEY_FILE (${NOCAP_CRYPT_KEY_FILE}) does not exist or is not readable"
    fi
    nocap-crypt --ci --no-color ${NOCAP_CRYPT_EXTRA_ARGS} image encrypt \
        --cipher "${NOCAP_CRYPT_CIPHER}" \
        --key-file "${NOCAP_CRYPT_KEY_FILE}" \
        --input "$1" \
        --output "$1.nocap" \
        || bbfatal "nocap-crypt failed with exit code $? while encrypting $1 (the NC-0xx line in this log names the cause)"
}
