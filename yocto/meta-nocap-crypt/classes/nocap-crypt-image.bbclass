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
# Extra global options, placed before the subcommand.
NOCAP_CRYPT_EXTRA_ARGS ?= ""
# Extra `image encrypt` options, e.g. "--no-entropy-check" (0.1.0+) to
# skip the statistical pass over the output on large images.
NOCAP_CRYPT_ENCRYPT_ARGS ?= ""

CONVERSIONTYPES += "nocap"
CONVERSION_DEPENDS_nocap = "nocap-crypt-native"
CONVERSION_CMD:nocap = "nocap_crypt_encrypt ${IMAGE_NAME}.${type}"

# --ci gives one plain line per event (no cursor redraws) and --no-color
# keeps escape codes out of the task log. The tool's exit code is the
# contract: 0 is success, anything else stops the build with bbfatal.
# Lines the tool tags [WARN ] (0.1.0+) are repeated as bbwarn, so they
# show in the build summary and not only in the task log.
#
# The tool writes to <output>.nocap-partial and renames on success
# (0.1.0+), so a failed step never leaves a .nocap file behind.
nocap_crypt_encrypt() {
    if [ -z "${NOCAP_CRYPT_KEY_FILE}" ]; then
        bbfatal "NOCAP_CRYPT_KEY_FILE is not set: the 'nocap' image conversion needs a key file"
    fi
    if [ ! -r "${NOCAP_CRYPT_KEY_FILE}" ]; then
        bbfatal "NOCAP_CRYPT_KEY_FILE (${NOCAP_CRYPT_KEY_FILE}) does not exist or is not readable"
    fi
    nocap_log="${T}/nocap-crypt.$1.log"
    nocap_rc=0
    nocap-crypt --ci --no-color ${NOCAP_CRYPT_EXTRA_ARGS} image encrypt \
        --cipher "${NOCAP_CRYPT_CIPHER}" \
        --key-file "${NOCAP_CRYPT_KEY_FILE}" \
        --input "$1" \
        --output "$1.nocap" \
        ${NOCAP_CRYPT_ENCRYPT_ARGS} > "$nocap_log" 2>&1 || nocap_rc=$?
    cat "$nocap_log"
    grep -F '[WARN ]' "$nocap_log" | while IFS= read -r nocap_line; do
        bbwarn "nocap-crypt: ${nocap_line#*\[WARN \] }"
    done
    if [ "$nocap_rc" -ne 0 ]; then
        bbfatal "nocap-crypt failed with exit code $nocap_rc while encrypting $1: $(grep -F '[ERROR]' "$nocap_log" | tail -n 1 | sed 's/^.*\[ERROR\] //')"
    fi
}
