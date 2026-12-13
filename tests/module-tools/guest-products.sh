#!/bin/bash
# Check a completed guest.sh run and capture the exact files for QEMU.
set -euo pipefail
bin=$(realpath "${1:?staged usr/bin}")
log=${3:?combined build log}
grep -q '^KBUILD_PASS ' "$log"
if grep -Ei 'not found|no such file|unsupported option|warning:|error:|skipping depmod|version generation failed|has no CRC!' "$log";then
    exit 1
fi
cd "${2:?guest build directory}"
case $(uname -m) in
    aarch64) image=arch/arm64/boot/Image ;;
    x86_64) image=arch/x86/boot/bzImage ;;
    *) exit 2 ;;
esac
release=$(cat obj/include/config/kernel.release)
test "$release" = 6.12.0
tree=root/lib/modules/"$release"
test -s "$tree/modules.dep"
test -s obj/"$image"
test -s obj/Module.symvers
test -s obj/System.map
for stem in kconfig/parser genksyms/parse dtc/dtc-parser;do
    grep -hF "$bin/bison -o scripts/$stem.tab.c " obj/scripts/"${stem%/*}"/."${stem##*/}".tab.*.cmd
done
for stem in kconfig/lexer genksyms/lex dtc/dtc-lexer;do
    grep -hF "$bin/flex -oscripts/$stem.lex.c " obj/scripts/"${stem%/*}"/."${stem##*/}".lex.c.cmd
done
test "$("$bin/modinfo" -b "$PWD/root" -k "$release" -F filename brd)" = "$PWD/$tree/kernel/drivers/block/brd.ko"
diff -u <(cut -d : -f1 "$tree/modules.dep" | LC_ALL=C sort) <(LC_ALL=C sort "$tree/modules.order")
for fs in msdos vfat; do
    grep -Fx "kernel/fs/fat/$fs.ko: kernel/fs/fat/fat.ko" "$tree/modules.dep"
    test "$("$bin/modinfo" -F depends "$tree/kernel/fs/fat/$fs.ko")" = fat
done
sha256sum obj/.config obj/"$image" "$tree"/modules.dep
while read -r file; do
    cmp "obj/${file#kernel/}" "$tree/$file"
    sha256sum "$tree/$file"
done <"$tree/modules.order"
mkdir products
cp obj/.config products/config
cp "obj/$image" products/kernel
mkdir -p "products/lib/modules/$release"
cp -a "$tree"/{kernel,modules.*} "products/lib/modules/$release/"
echo KBUILD_PRODUCTS_PASS
