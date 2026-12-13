#!/bin/bash
# Only inside the development guest with its fresh 64 MiB result disk.
set -euo pipefail
[[ $(</sys/block/vda/serial) == RBKERNEL && $(</sys/block/vda/size) == 131072 ]]
export JOBS=6
echo KERNEL_EXTRACT
tar xzf kernel.tar.gz
echo KERNEL_BUILD
bash guest.sh /usr/bin kernel build --developer 2>&1 | tee build.log
bash guest-products.sh /usr/bin build build.log
tar czf kernel-out.tar.gz -C build/products .
size=$(stat -c %s kernel-out.tar.gz)
((size > 0 && size < 67108864))
sha256sum kernel-out.tar.gz
cat kernel-out.tar.gz >/dev/vda
sync
echo "KERNEL_PASS $size"
