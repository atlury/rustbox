#!/bin/bash
# Run in a fresh Linux build directory. Supply the staged ELF tools as the first argument.
set -euo pipefail
bin=$(realpath "${1:?staged tools}")
printf 'int first(void) { return 17; }\n' >first.c
printf 'int second(void) { return 25; }\n' >second.c
printf 'int first(void), second(void); int main(void) {return first()+second()!=42;}\n' >main.c
gcc -g -c first.c second.c
# Check thin headers and alignment between several regular members.
printf x >odd
for flags in cDPrsT rcD; do
    "$bin/ar" "$flags" "$flags.a" first.o odd second.o
    "$bin/ar" t "$flags.a" >listing
    printf '%s\n' first.o odd second.o >names
    cmp names listing
    if [[ -n ${GNU_AR:-} ]]; then
        "$GNU_AR" "$flags" "$flags.gnu" first.o odd second.o
        cmp "$flags.gnu" "$flags.a"
    fi
done
# Exercise long names, an odd payload and both sides of the 256 MiB boundary.
mv first.o a-long-member-name.o
truncate -s 268435457 a-long-member-name.o
printf '%s\n' a-long-member-name.o second.o >names
members=(a-long-member-name.o second.o)
(ulimit -v 409600; "$bin/ar" rc lib.a "${members[@]}")
(ulimit -v 409600; "$bin/ar" t lib.a) >listing
cmp names listing
gcc main.c lib.a -o linked
./linked
"$bin/ranlib" lib.a
gcc main.c lib.a -o reindexed
./reindexed
mkdir extracted
(cd extracted && "$bin/ar" x ../lib.a)
for f in "${members[@]}"; do cmp "$f" "extracted/$f"; done
if [[ -n ${GNU_AR:-} ]]; then
    "$GNU_AR" rcD reference.a "${members[@]}"
    cmp reference.a lib.a
    echo GNU_AR_MATCH
fi
# Keep the original bytes after a rejected operand, even for an existing output.
truncate -s 1073741825 huge
if "$bin/ar" r lib.a huge 2>error; then exit 1; fi
grep -Fx "archive input exceeds size limit" error
"$bin/ar" t lib.a >listing
cmp names listing
if [[ -n ${GNU_AR:-} ]]; then cmp reference.a lib.a; fi
echo "LARGE_AR_PASS $(stat -c %s lib.a)"
