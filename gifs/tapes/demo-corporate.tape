# Re-record from the repo root (release binary must exist: target/release/nocap-crypt):
#   mkdir -p target/gifwork/corporate
#   head -c 4G /dev/urandom > target/gifwork/corporate/target.sqfs
#   vhs gifs/tapes/demo-corporate.tape
# Delete target/gifwork/ afterwards.

Output gifs/demo-corporate.gif

Set Shell bash
Set FontSize 16
Set Width 1200
Set Height 520
Set Padding 20
Set TypingSpeed 40ms

Hide
Type `export PATH="$PWD/target/release:$PATH"` Enter
Type `export PS1='$ '` Enter
Type `cd target/gifwork/corporate` Enter
Type `rm -f secret.key target.sqfs.enc` Enter
Type `nocap-crypt -q keygen --output secret.key` Enter
Type `clear` Enter
Sleep 500ms
Show

Sleep 500ms
Type "nocap-crypt --governance image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key"
Sleep 500ms
Enter
Wait+Screen@60s /RETURN CODE/
Sleep 4s
