# Demo for the README: default output mode (animated Pepe + sector map).
#
# Re-record from the repository root (release binary must exist in target/release):
#   mkdir -p target/gifwork/demo
#   head -c 4G /dev/urandom > target/gifwork/demo/target.sqfs
#   vhs gifs/tapes/demo.tape
# Afterwards remove the work directory: rm -rf target/gifwork/demo

Output gifs/demo.gif

Set Shell bash
Set FontSize 16
Set Width 1200
Set Height 700
Set Padding 20
Set TypingSpeed 40ms

Hide
Type 'export PATH="$PWD/target/release:$PATH"'
Enter
Type "export PS1='$ '"
Enter
Type "cd target/gifwork/demo"
Enter
Type "rm -f secret.key target.sqfs.enc"
Enter
Type "clear"
Enter
Sleep 500ms
Show

Sleep 500ms
Type "nocap-crypt keygen --output secret.key"
Sleep 400ms
Enter
Sleep 2s

Type "nocap-crypt image encrypt --input target.sqfs --output target.sqfs.enc --key-file secret.key"
Sleep 400ms
Enter
Wait+Screen@90s /entropy/
Sleep 3s
