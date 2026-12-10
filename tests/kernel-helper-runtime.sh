#!/bin/sh
# Exercise the dtc and genksyms host tools built by Linux 6.12 Kbuild.
set -eu
host=$(realpath "$1/scripts")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf '/dts-v1/;\n/include/ "child.dtsi"\n/ { after = <2>; };\n' > main.dts
printf '/ { bytes = [12 ab]; };\n' > child.dtsi
"$host/dtc/dtc" -I dts -O dtb main.dts > tree.dtb
"$host/dtc/dtc" -I dtb -O dts tree.dtb > tree.dts
grep -Fq 'bytes = [12 ab]' tree.dts
grep -Fq 'after = <0x02>' tree.dts
printf '/dts-v1/;\n/ {\n x = <;\n};\n' > bad.dts
if "$host/dtc/dtc" -I dts -O dtb bad.dts >bad.dtb 2>error; then exit 1; fi
grep -Fq 'bad.dts:3.7-8 syntax error' error
printf '%s\n' 'typedef unsigned long counter; extern counter read_count(counter); __GENKSYMS_EXPORT_SYMBOL(read_count);' |
    "$host/genksyms/genksyms" > crc
printf '#SYMVER read_count 0x94beebf1\n' > expected
cmp expected crc
printf '%s\n' '/dts-v1/; /plugin/; &external { okay; };' |
    "$host/dtc/dtc" -I dts -O dts - > overlay
grep -Fq 'external = "/fragment@0:target:0"' overlay
printf '/dts-v1/; / { child {}; late; };\n' > late.dts
if "$host/dtc/dtc" late.dts >/dev/null 2>error; then exit 1; fi
grep -Fq 'late.dts:1.25-30 Properties must precede subnodes' error
printf '/dts-v1/; / { bytes = [1]; };\n' > bad-byte.dts
if "$host/dtc/dtc" bad-byte.dts >/dev/null 2>&1; then exit 1; fi
printf '%s\n' 'typedef unsigned long counter; extern typeof(counter) read_count(counter); __GENKSYMS_EXPORT_SYMBOL(read_count);' |
    "$host/genksyms/genksyms" > crc
printf '#SYMVER read_count 0x4b971e37\n' > expected
cmp expected crc
