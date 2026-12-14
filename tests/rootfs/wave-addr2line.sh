#!/bin/sh
# Linux developer-image differential checks using GCC and GNU binutils.
# Optional arguments are linked Rust wave-clock executables with debug info.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
reference=${GNU_ADDR2LINE:-addr2line}
copy=${GNU_OBJCOPY:-objcopy}
reader=${GNU_READELF:-readelf}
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
    base=$("$reader" -WS "$elf" | awk '{for(i=1;i<=NF;i++) if($i==".text") {print $(i+2);exit}}')
    offset=$(printf '%x' "$((0x$pc-0x$base))")
    "$reference" -afsp -e "$elf" -j .text "$offset" 0 fffffffff >expected
    /rb/addr2line -afsp -e "$elf" -j .text "$offset" 0 fffffffff >out
    diff -u expected out
    /rb/addr2line -afsp -e "$elf" --section=.text "$offset" 0 fffffffff >out
    diff -u expected out
}
# Change just one header or payload byte in a fresh copy of the ELF.
# The malformed stream must fail before any address is printed.
mutate() {
    cp packed bad
    printf "\\$(printf '%03o' "$2")" | dd of=bad bs=1 seek="$1" conv=notrunc 2>/dev/null
    rc=0
    /rb/addr2line -f -e bad "$pc" >out 2>log || rc=$?
    test "$rc" = 1 && test ! -s out || exit 1
    grep -q "$3" log
}
byte() { od -An -tu1 -j "$1" -N 1 packed; }
corrupt() {
    # Section table coordinates for a linked little-endian ELF64.
    set -- $("$reader" -WS packed | sed -n 's/^ *\[ *\([0-9][0-9]*\)\] */\1 /p' |
        awk '$2 == ".zdebug_info" || ($2 == ".debug_info" && $8 == "C") {print $1, $2, $5, $6;exit}')
    test "$#" = 4
    start=$((0x$3))
    end=$((start+0x$4))
    if [ "$2" = .zdebug_info ]; then
        low=$((start+11))
        high=$((start+4))
    else
        low=$((start+8))
        high=$((start+15))
    fi
    # Adler-32, declared size, excessive declared size, truncation, trailing byte.
    mutate "$((end-1))" "$(($(byte "$((end-1))") ^ 1))" 'invalid zlib stream'
    mutate "$low" "$(($(byte "$low") ^ 1))" 'size mismatch'
    mutate "$high" 255 'exceeds 256 MiB'
    table=$(od -An -tu8 -j 40 -N 8 packed)
    field=$((table+64*$1+32))
    size=$(byte "$field")
    test "$size" -gt 0 && test "$size" -lt 255 || exit 1
    mutate "$field" "$((size-1))" 'size mismatch'
    mutate "$field" "$((size+1))" 'size mismatch'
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
    for fmt in zlib-gabi zlib-gnu; do
        "$copy" --compress-debug-sections="$fmt" sample packed
        check packed '^square$'
        corrupt
    done
done
if /rb/addr2line -e sample -j .nonexistent 0; then exit 1; fi
if /rb/addr2line -e sample invalid; then exit 1; fi
if /rb/addr2line -e sample.c 123; then exit 1; fi
echo ADDR2LINE_PASS
