#!/bin/sh
set -eu
binary=$(realpath "${1:?rustbox binary required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir generated
printf '%%token NUM\n%%%%\nstart: NUM;\n' >parser.y
"$binary" bison -o generated/parser.c parser.y
test -s generated/parser.c
printf 'keep\n' >original
ln -s ../original generated/link.c
if "$binary" bison -o generated/link.c parser.y; then exit 1; fi
printf 'keep\n' >expected
cmp original expected
"$binary" dd if=original iflag=nofollow of=copy status=none
cmp copy original
if "$binary" dd if=generated/link.c iflag=nofollow of=discard status=none 2>err; then exit 1; fi
test ! -s discard
grep -q 'Too many levels of symbolic links' err
mkdir -p tree/nested
printf 'leaf\n' >tree/nested/file
chmod 644 tree/nested/file
"$binary" chmod -R 700 tree
test "$(stat -c %a tree/nested/file)" = 700
ln -s ../../original tree/nested/link
"$binary" rm -r tree
test ! -e tree
cmp original expected
mkdir -p protected/child
touch protected/child/file
chmod 000 protected/child
"$binary" chmod -R 700 protected 2>err
test ! -s err
test "$(stat -c %a protected/child/file)" = 700
if test "$(id -u)" != 0; then
    chmod 444 protected/child/file
    export binary
    printf 'n\n' | script -qec '"$binary" rm -r protected' /dev/null >transcript
    grep -q 'write-protected' transcript
    test -f protected/child/file
    printf 'n\n' | script -qec '"$binary" rm --interactive=never protected/child/file' /dev/null >transcript
    test ! -e protected/child/file
    if grep -q 'write-protected' transcript; then exit 1; fi
fi
