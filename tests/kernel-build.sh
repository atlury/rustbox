#!/bin/sh
# Qualify the two generators through a clean Linux build, one architecture per run.
set -eu
if [ "$#" -ne 5 ]; then
    echo "usage: $0 LINUX_SOURCE x86_64|aarch64 BISON_EXE FLEX_EXE NEW_OUTPUT_DIR" >&2
    exit 2
fi
kernel=$(realpath "$1")
bison=$(realpath "$3")
flex=$(realpath "$4")
test -x "$bison" && test -x "$flex" || exit 2
case $2 in
    x86_64) arch=x86; config=x86_64_defconfig; image=arch/x86/boot/bzImage; machine='Advanced Micro Devices X86-64' ;;
    aarch64) arch=arm64; config=defconfig; image=arch/arm64/boot/Image; machine=AArch64 ;;
    *) echo "unknown target architecture: $2" >&2; exit 2 ;;
esac
# Each run owns a new output tree. Keep partial builds available for diagnosis.
mkdir -- "$5"
out=$(realpath "$5")
unset MAKEFLAGS KBUILD_OUTPUT KCONFIG_CONFIG KBUILD_KCONFIG KCONFIG_ALLCONFIG KCONFIG_DEFCONFIG_LIST
export LC_ALL=C
build() {
    make -C "$kernel" O="$out" ARCH="$arch" YACC="$bison" LEX="$flex" DTC="$out/scripts/dtc/dtc" -j"${JOBS:-$(nproc)}" "$@"
}
case $("$bison" --version) in 'bison (Rustbox LALR generator) '*) ;; *) echo "expected Rustbox bison" >&2; exit 2;; esac
case $("$flex" --version) in 'flex (Rustbox scanner generator) '*) ;; *) echo "expected Rustbox flex" >&2; exit 2;; esac
for tool in "$bison" "$flex"; do readelf -h "$tool" | grep -E "Machine:[[:space:]]+$machine$"; done
version=$(make -s --no-print-directory -C "$kernel" O="$out" ARCH="$arch" kernelversion)
case $version in 6.12|6.12.*) printf 'Linux %s\n' "$version";; *) echo "expected Linux 6.12, got $version" >&2; exit 2;; esac
sha256sum "$bison" "$flex"
build "$config"
"$kernel/scripts/config" --file "$out/.config" -e OF -e MODULES -e MODVERSIONS
build olddefconfig
for setting in DTC MODULES MODVERSIONS; do grep -qx "CONFIG_$setting=y" "$out/.config"; done
grep '^CONFIG_CC_VERSION_TEXT=' "$out/.config"
sha256sum "$out/.config"

# Build host helpers first to surface generator failures before kernel compilation.
build scripts
sh "$(dirname "$0")/kernel-helper-runtime.sh" "$out"
if ! build all >"$out/compile.log" 2>&1; then
    tail -n 80 "$out/compile.log" >&2
    exit 1
fi
if grep -E 'version generation failed|has no CRC!' "$out/compile.log" >&2; then exit 1; fi
for artifact in vmlinux "$image" Module.symvers modules.order; do test -s "$out/$artifact"; done
readelf -h "$out/vmlinux" | grep -E "Machine:[[:space:]]+$machine$"
for helper in kconfig/conf genksyms/genksyms dtc/dtc; do test -x "$out/scripts/$helper"; done
for stem in kconfig/parser genksyms/parse dtc/dtc-parser; do
    test -s "$out/scripts/$stem.tab.c"
    test -s "$out/scripts/$stem.tab.h"
    # Kbuild records the command under the first grouped target it built.
    dir="$out/scripts/${stem%/*}"
    base=${stem##*/}
    cmd="$bison -o scripts/$stem.tab.c "
    if ! grep -Fq -e "$cmd" "$dir/.$base.tab.c.cmd" 2>/dev/null &&
       ! grep -Fq -e "$cmd" "$dir/.$base.tab.h.cmd" 2>/dev/null; then
        echo "missing Kbuild generation record for $stem" >&2
        exit 1
    fi
done
for stem in kconfig/lexer genksyms/lex dtc/dtc-lexer; do
    test -s "$out/scripts/$stem.lex.c"
    grep -Fq -e "$flex -oscripts/$stem.lex.c " "$out/scripts/${stem%/*}/.${stem##*/}.lex.c.cmd"
done
while IFS= read -r module; do test -s "$out/${module%.o}.ko"; done < "$out/modules.order"
module=$(head -n 1 "$out/modules.order")
readelf -SW "$out/${module%.o}.ko" | grep -w __versions
awk '$1 ~ /^0x[0-9a-fA-F]+$/ && $1 !~ /^0x0+$/ { found=1 } END { exit !found }' "$out/Module.symvers"
printf '/dts-v1/; / { compatible = "rustbox,qualification"; };\n' |
    "$out/scripts/dtc/dtc" -I dts -O dtb -o "$out/qualification.dtb" -
"$out/scripts/dtc/dtc" -I dtb -O dts "$out/qualification.dtb" | grep -F 'rustbox,qualification'
if [ "$arch" = arm64 ]; then
    build dtbs
    test -n "$(find "$out/arch/arm64/boot/dts" -name '*.dtb' -type f -size +0c -print -quit)"
fi
cat "$out/include/config/kernel.release"
# Preserve the actual compiler commands chosen by Kbuild in the run log.
head -n 1 "$out/scripts/kconfig/.conf.o.cmd"
make --version | head -n 1
sha256sum "$out/vmlinux" "$out/$image" "$out/Module.symvers"
