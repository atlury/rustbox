#!/bin/sh
# Linux developer-image differential checks using GCC and GNU binutils.
# Optional arguments are linked Rust wave-clock executables with debug info.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
reference=${GNU_ADDR2LINE:-addr2line}
"$reference" --version | grep -q "^GNU addr2line"
check() {
    elf=$1
    pc=$(nm "$elf" | awk -v pat="$2" '$3 ~ pat {print $1; exit}')
    test -n "$pc"
    inside=$(printf '%x' "$((0x$pc + 1))")
    for opt in -f -afsp; do
        "$reference" "$opt" -e "$elf" "$pc" 0 "0x$pc" "$inside" >expected
        /rb/addr2line "$opt" -e "$elf" "$pc" 0 "0x$pc" "$inside" >out
        diff -u expected out
        printf '%s\n' "$pc" 0 "0x$pc" "$inside" | /rb/addr2line "$opt" -e "$elf" >out
        diff -u expected out
    done
}
for input in "$@"; do check "$input" wave_clock4main; done
cat >sample.c <<'EOF'
int square(int x) {
    return x*x;
}
int main(void) { return square(3); }
EOF
for v in 4 5; do
    gcc -gdwarf-"$v" -O0 sample.c -o sample
    check sample '^square$'
    check sample '^main$'
done
if /rb/addr2line -e sample invalid; then exit 1; fi
if /rb/addr2line -e sample.c 123; then exit 1; fi
echo ADDR2LINE_PASS
