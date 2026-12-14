#!/bin/bash
# Run on Linux with Bash, the installed links, and a known gzip stream.
set -euo pipefail
bin=$(cd "$1" && pwd)
fixtures=$(cd "$2" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
cd "$root"
umask 027
"$bin/mkdir" directory
[[ $("$bin/stat" -c %a directory) == 750 ]]
"$bin/install" -m 640 /dev/null directory/empty
[[ ! -s directory/empty && $("$bin/stat" -c %a directory/empty) == 640 ]]
for code in 0 1 127 128 254 255; do
    status=0
    "$bin/timeout" 10 /bin/bash -c "exit $code" || status=$?
    [[ $status == "$code" ]]
done
"$bin/gzip" -dc <"$fixtures/reference.gz" >decoded
"$bin/cmp" "$fixtures/plain" decoded
"$bin/gzip" -c <"$fixtures/plain" >encoded.gz
"$bin/gzip" -dc <encoded.gz >decoded
"$bin/cmp" "$fixtures/plain" decoded
echo WORDS_PASS
