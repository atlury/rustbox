#!/bin/bash
# Run in a fresh Linux test directory with host reference tools available.
set -euo pipefail
bin=$(realpath "$1")
cp tests/archive-codecs/layout.c .
gcc -std=c11 -Wall -Werror -O0 --coverage -fsanitize=undefined -fno-sanitize-recover=undefined layout.c -o layout
printf 'end' >after
export BIN="$bin"
python3 - <<'PY'
import random,os,subprocess as sp
from pathlib import Path
rng=random.Random(20261212)
bin=Path(os.environ["BIN"])
cases=[0,1,3,4,511,512,513,8191,16384,16385,65535]+[rng.randrange(65536) for _ in range(21)]
for n in cases:
    Path("x").write_bytes(rng.randbytes(n))
    sp.run([bin/"tar","-cf","test.tar","x","after"],check=True)
    sp.run([bin/"cpio","-o","-H","newc","-F","test.cpio"],input=b"x\nafter\n",check=True)
    sp.run(["./layout"],check=True)
print(len(cases)*2,"GNU tar format and newc archives validated by the C consumer")
PY
gcov -b layout.c
if command -v afl-fuzz >/dev/null; then
    mkdir corpus
    printf 'sample contents\n' > corpus/data
    cat > compare <<'SCRIPT'
#!/bin/bash
set -euo pipefail
cat > original
"$BIN/gzip" -c <original | /usr/bin/gzip -dc > recovered || { touch mismatch; exit 1; }
cmp original recovered || { touch mismatch; exit 1; }
echo pass >> comparisons
SCRIPT
    chmod +x compare
    ret=0
    AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
      timeout -k 4s 50s afl-fuzz -n -V 35 -t 5000 -i corpus -o results -- ./compare >afl.log 2>&1 || ret=$?
    case "$ret" in
        0) echo 'AFL++ finished';;
        124|137) echo 'External timeout ended the AFL++ run';;
        *) tail -12 afl.log; exit "$ret";;
    esac
    test ! -e mismatch
    test -s comparisons
    wc -l comparisons
    find results -name fuzzer_stats -exec grep -E '^(execs_done|saved_crashes|saved_hangs)' {} \;
fi
