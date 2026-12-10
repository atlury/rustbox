#!/bin/sh
# Run with the matching Linux architecture's retained Kbuild output.
set -eu
export LC_ALL=C
box=$(realpath "$1")
src=$(realpath "$2")
out=$(realpath "$3")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
ln -s "$box" nm
readelf -h "$box" | grep 'Machine:'
readelf -lW "$box" >programs
readelf -dW "$box" >dynamic
if grep -q INTERP programs || grep -Fq '(NEEDED)' dynamic; then exit 1; fi
nm -n "$out/vmlinux" >reference
./nm -n "$out/vmlinux" >actual
cmp reference actual
sed -f "$src/scripts/mksysmap" actual >System.map
cmp "$out/System.map" System.map
wc -l actual System.map
if grep -qx 'CONFIG_KALLSYMS=y' "$out/.config"; then
    set --
    if grep -qx 'CONFIG_KALLSYMS_ALL=y' "$out/.config"; then set -- "$@" --all-symbols; fi
    if grep -qx 'CONFIG_KALLSYMS_ABSOLUTE_PERCPU=y' "$out/.config"; then set -- "$@" --absolute-percpu; fi
    for image in "$out"/.tmp_vmlinux[123]; do
        ./nm -n "$image" >actual
        sed -f "$src/scripts/mksysmap" actual >pass.syms
        cmp "$image.syms" pass.syms
        "$out/scripts/kallsyms" "$@" pass.syms >pass.S
        cmp "$image.kallsyms.S" pass.S
    done
fi
cat >symbols.c <<'SRC'
int zero;
const int ro = 3;
static int value = 4;
int common __attribute__((common));
extern int missing;
extern int optional __attribute__((weak));
int weak_object __attribute__((weak)) = 7;
int fn(void) { return value + ro + missing + (&optional ? optional : 0); }
SRC
cc -c -O0 -g symbols.c -o ./-symbols
for order in '' '-n'; do
    nm $order -- -symbols >reference
    "$box" nm $order -- -symbols >actual
    cmp reference actual
done
raw=$(printf '\377')
cp ./-symbols "$raw"
./nm -n "$raw" >actual
cmp reference actual
objcopy --strip-all ./-symbols stripped
nm stripped >reference 2>referr
./nm stripped >actual 2>err
cmp reference actual
cmp referr err
for file in empty truncated huge missing; do
    case "$file" in
        empty) : > "$file" ;;
        truncated) head -c 63 ./-symbols >"$file" ;;
        huge) truncate -s 268435457 "$file" ;;
    esac
    if ./nm -n "$file" >actual 2>err; then exit 1; fi
    test ! -s actual
    test -s err
    if [ "$file" = huge ]; then grep -Fq 'ELF exceeds 256 MiB' err; fi
done
if ./nm --unknown ./-symbols >actual 2>err; then exit 1; fi
test ! -s actual
test -s err
# Differentially vary names, storage class, shared addresses and input order.
python3 - "$box" <<'PY'
import random, subprocess, sys
from pathlib import Path
rng = random.Random(0x612)
for case in range(32):
    parts = []
    for unit in range(2):
        lines = []
        for i in range(18):
            section = rng.choice([".text", ".data", ".bss", ".section .rodata"])
            prefix = rng.choice(["tied", "aa", "zz"])
            lines += [section, f".local {prefix}{i}", f"{prefix}{i}:", ".zero 1"]
        Path("sample.s").write_text("\n".join(lines) + "\n")
        part = f"part{unit}.o"
        subprocess.run(["as", "-o", part, "sample.s"], check=True)
        parts.append(part)
    subprocess.run(["ld", "-r", "-o", "sample.o", *parts], check=True)
    for args in ([], ["-n"]):
        ref = subprocess.check_output(["nm", *args, "sample.o"])
        got = subprocess.check_output([sys.argv[1], "nm", *args, "sample.o"])
        if ref != got:
            sys.exit(f"nm differential failed on case {case}, options {args}")
PY
# Exercise the full address width and invalid references within a real ELF table.
python3 - "$box" <<'PY'
import struct, subprocess, sys
from pathlib import Path
box = sys.argv[1]
image = bytearray(Path("sample.o").read_bytes())
order = "<" if image[5] == 1 else ">"
shoff = struct.unpack_from(order + "Q", image, 40)[0]
entsize, count = struct.unpack_from(order + "HH", image, 58)
headers = [shoff + i * entsize for i in range(count)]
symtab = next(h for h in headers if struct.unpack_from(order + "I", image, h + 4)[0] == 2)
offset, size = struct.unpack_from(order + "QQ", image, symtab + 24)
entry = next(i for i in range(offset + 24, offset + size, 24)
             if image[i + 4] & 15 == 0 and struct.unpack_from(order + "I", image, i)[0])
def changed(fmt, at, value):
    data = image.copy()
    struct.pack_into(order + fmt, data, at, value)
    return data
for data in (changed("Q", symtab + 32, size - 1),
             changed("I", entry, 0xffffffff),
             changed("H", entry + 6, 0xffff)):
    Path("bad.o").write_bytes(data)
    result = subprocess.run([box, "nm", "-n", "bad.o"], capture_output=True)
    assert result.returncode == 1 and not result.stdout and result.stderr
for value in (0, 15, 16, 2**63, 2**64 - 1):
    data = changed("Q", entry + 8, value)
    struct.pack_into(order + "H", data, entry + 6, 0xfff1)
    Path("absolute.o").write_bytes(data)
    actual = subprocess.check_output([box, "nm", "-n", "absolute.o"])
    assert actual == subprocess.check_output(["nm", "-n", "absolute.o"])
    assert (f"{value:016x} a ").encode() in actual
# Many symbols reference one long name in a small file.
stridx = struct.unpack_from(order + "I", image, symtab + 40)[0]
for name, message in [(b"listed", b"listing exceeds"), (b"$x.", b"name scan exceeds")]:
    data = image.copy()
    struct.pack_into(order + "H", data, 18, 183)  # AArch64 mapping symbols
    names = b"\0" + name + b"z" * 65536 + b"\0"
    struct.pack_into(order + "QQ", data, headers[stridx] + 24, len(data), len(names))
    data += names
    row = bytearray(image[entry:entry+24])
    struct.pack_into(order + "I", row, 0, 1)
    table = bytes(24) + row * 4097
    struct.pack_into(order + "QQ", data, symtab + 24, len(data), len(table))
    Path("budget.o").write_bytes(data + table)
    result = subprocess.run([box, "nm", "-n", "budget.o"], capture_output=True)
    assert result.returncode == 1 and not result.stdout and message in result.stderr
PY
