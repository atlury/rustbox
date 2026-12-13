#!/bin/bash
# Use a fresh guest result disk or an isolated builder with pre-staged sources.
set -euo pipefail
case ${1:-} in
    --archive) test -s kernel/Makefile ;;
    "") [[ $(</sys/block/vda/serial) == RBKERNEL && $(</sys/block/vda/size) == 131072 ]]
        echo KERNEL_EXTRACT
        if [[ -d parts ]]; then
            for part in parts/*.tar.gz; do
                echo "KERNEL_PART $part"
                tar xzf "$part"
            done
            for manifest in parts/check.*; do sha256sum --quiet -c "$manifest"; done
            echo "KERNEL_SOURCES_PASS $(cat parts/check.* | wc -l)"
        else
            tar xzf kernel.tar.gz
        fi ;;
    *) exit 2 ;;
esac
export JOBS=${JOBS:-6}
echo KERNEL_BUILD
bash guest.sh /usr/bin kernel build --developer 2>&1 | tee build.log
bash guest-products.sh /usr/bin build build.log
tar czf kernel-out.tar.gz -C build/products .
size=$(stat -c %s kernel-out.tar.gz)
((size > 0 && size < 67108864))
sha256sum kernel-out.tar.gz
if [[ ${1:-} != --archive ]]; then
    cat kernel-out.tar.gz >/dev/vda
    sync
fi
echo "KERNEL_PASS $size"
