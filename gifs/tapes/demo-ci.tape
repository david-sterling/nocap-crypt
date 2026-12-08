# Re-record from the repo root (release binary must exist in target/release):
#   mkdir -p target/gifwork/ci
#   head -c 4G /dev/urandom > target/gifwork/ci/target.sqfs
#   vhs gifs/tapes/demo-ci.tape
# Delete target/gifwork/ci afterwards.

Output gifs/demo-ci.gif

Set Shell bash
Set FontSize 16
Set Width 1200
Set Height 420
Set Padding 20
Set TypingSpeed 40ms

Hide
Type `export PATH="$PWD/target/release:$PATH"` Enter
Type `export PS1='$ '` Enter
Type `cd target/gifwork/ci` Enter
Type `rm -f secret.key target.sqfs.enc` Enter
Type `nocap-crypt -q keygen --output secret.key` Enter
Type `clear` Enter
Sleep 1s
Show

Sleep 500ms
Type "nocap-crypt --ci image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key"
Sleep 500ms
Enter
Wait+Screen@60s /NC-000/
Sleep 4s
