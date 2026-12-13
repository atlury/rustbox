#!/bin/bash
# Link only the test program to native GNU libc and the Rust sanitizer runtime.
set -euo pipefail
arch=$(uname -m)
gcc -no-pie -Wl,--gc-sections -o rustbox-archive "target/archive-codecs/san/$arch/cli.a" -lpthread -ldl -lm -lrt
dd if=/dev/zero bs=1048576 count=3 of=thread-input status=none
./rustbox-archive gzip -T2 -c <thread-input >thread-output.gz
/usr/bin/gzip -dc thread-output.gz | cmp thread-input -
echo "$arch GNU libc threaded compression passed"
for mode in checked address memory; do
    dir=target/archive-codecs/san/$arch/$mode
    runtime=()
    if [[ $mode != checked ]]; then runtime=(-Wl,--whole-archive "$dir/runtime.a" -Wl,--no-whole-archive); fi
    gcc -no-pie -Wl,--gc-sections -o "$mode" "${runtime[@]}" "$dir/main.a" -lpthread -ldl -lm -lrt
    echo "$arch $mode"
    if [[ $mode == memory ]]; then
        python3 - <<'PY'
import subprocess as sp,sys
startup = (b"FATAL: MemorySanitizer: unable to disable ASLR (perhaps sandboxing is enabled?).\n"
           b"FATAL: Please rerun without sandboxing and/or ASLR.\n")
for attempt in range(40):
    p=sp.run(["./memory"],stderr=sp.PIPE)
    if p.returncode==1 and p.stderr==startup: continue
    sys.stderr.buffer.write(p.stderr)
    print("MSan startup retries",attempt)
    sys.exit(p.returncode or int(b"Sanitizer:" in p.stderr))
sys.exit("MSan could not initialize")
PY
    else
        ./"$mode"
    fi
done
for tool in valgrind rr afl-fuzz gcov; do command -v "$tool" || echo "$tool unavailable"; done
if command -v valgrind >/dev/null; then
    valgrind --error-exitcode=91 --leak-check=full --errors-for-leak-kinds=definite,indirect ./checked
fi
