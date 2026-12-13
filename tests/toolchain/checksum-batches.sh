#!/bin/bash
# Supply a fresh working directory and an absolute path to rustbox-hash.
set -euo pipefail
trap 'echo "checksum test failed at line $LINENO" >&2' ERR
bin=${1:?rustbox-hash}
cd "${2:?empty test directory}"
ulimit -Sn 32
abc=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
empty=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
files=()
for ((i=0;i<1397;i++)); do
    name="item $i"
    files+=("$name")
    printf abc >"$name"
    printf '%s  %s\n' "$abc" "$name"
done >want
"$bin" sha256sum "${files[@]}" >got
cmp want got
# stdin is one stream across consecutive workers. A bad path must not hide later output.
args=("${files[@]:0:15}" - - missing "${files[@]:15}")
{
    head -15 want
    printf '%s  -\n' "$abc" "$empty"
    tail -n +16 want
} >mixed
if printf abc | "$bin" sha256sum "${args[@]}" >got 2>err;then exit 1;else test "$?" = 1;fi
grep -q 'missing' err
cmp mixed got
printf '%s  item 0\n' "$abc" >manifest
checks=()
for ((i=0;i<33;i++));do checks+=(manifest);echo "'item 0': OK";done >verified
"$bin" sha256sum -c "${checks[@]}" >got
cmp verified got
printf '%s  item 0\n' "$empty" >wrong
checks[16]=wrong
if "$bin" sha256sum -c "${checks[@]}" >got 2>err;then exit 1;else test "$?" = 1;fi
sed '17s/OK/FAILED/' verified >expected
cmp expected got
if "$bin" cksum -a sha256 --raw "${files[@]}" >got 2>err;then exit 1;fi
test ! -s got
grep -q 'multiple files' err
echo CHECKSUM_BATCHES_PASS
