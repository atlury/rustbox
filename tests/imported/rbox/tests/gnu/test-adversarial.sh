#!/usr/bin/env bash
# Parser depth, hostile bytes, locale, access-control, and scale checks for GNU test/[.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_test=${RBOX_GNU_TEST:-/opt/gnu/coreutils-9.11/bin/test}
gnu_bracket=${RBOX_GNU_BRACKET:-/opt/gnu/coreutils-9.11/bin/[}
[[ -x $rbox && -x $gnu_test && -x $gnu_bracket ]] || exit 2
root=$(mktemp -d /tmp/rbox-test-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
printf payload >"$root/file"
: >"$root/empty"
ln "$root/file" "$root/hard"
ln -s file "$root/link"
ln -s missing "$root/dangling"
mkdir "$root/dir"
touch -a -d '@1000000000.100000000' "$root/file"
touch -m -d '@1000000000.900000000' "$root/file"
touch -a -d '@1000000000.900000000' "$root/empty"
touch -m -d '@1000000000.100000000' "$root/empty"
pass=0 fail=0

compare() {
    local name=$1 applet=$2 locale=$3
    shift 3
    local reference=$gnu_test gs=0 rs=0
    [[ $applet == '[' ]] && reference=$gnu_bracket
    set +e
    (cd "$root" && timeout 20s env LC_ALL="$locale" TZ=UTC0 "$reference" "$@") \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    (cd "$root" && timeout 20s env LC_ALL="$locale" TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS="$applet" "$rbox" "$applet" "$@") \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL test adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.out" "$root/r.out" | sed -n '1,120p' || :
        diff -u "$root/g.err" "$root/r.err" | sed -n '1,120p' || :
    fi
}

huge=$(printf '%065536d' 0)
compare '65-KiB arbitrary-precision integer' test C "$huge" -eq +0
compare 'locale-aware integer whitespace' test en_US.utf8 $'\u2003+1\u2003' -eq 1
compare 'Swedish collation rather than byte order' test sv_SE.utf8 $'\u00e4' '>' z
if file "$rbox" | grep -q 'dynamically linked'; then
    compare 'glibc locale collation differs from byte order' test en_US.utf8 $'\u00e4' '<' z
fi
compare 'non-UTF-8 diagnostic quoting' test C $'\xff' -eq 1
compare 'newline diagnostic quoting' test C $'line\nname' unexpected value
compare 'dangling symlink primaries' test C -L dangling -a '!' -e dangling
compare 'inode and nanosecond timestamps' test C file -ef hard -a file -nt empty
compare 'missing files use GNU invalid timestamp sentinel' test C missing -ot file -o file -nt missing
compare 'false left operand does not suppress invalid integer' test C '' -a invalid -eq x
compare 'true left operand does not suppress invalid integer' test C x -o invalid -eq x
compare 'large invalid descriptor is a false predicate' test C -t 999999999999999999999999999999999
compare 'overlong path is a false file predicate' test C -e "$huge"
compare 'bracket terminator remains structural' '[' C '(' x -o '' ')' ']'
compare 'bracket missing terminator diagnostic' '[' C '(' x -o '' ')'

negated=()
for ((index=0; index<2048; index++)); do negated+=('!'); done
negated+=(x)
compare '2048 iterative negations avoid recursion growth' test C "${negated[@]}"

chain=(x)
for ((index=0; index<1024; index++)); do chain+=(-a x -o ''); done
compare '3073-token precedence state machine' test C "${chain[@]}"

nested=()
for ((index=0; index<50000; index++)); do nested+=('('); done
nested+=(x -a y)
for ((index=0; index<50000; index++)); do nested+=(')'); done
compare '50000 explicit parenthesis frames do not exhaust the call stack' test C "${nested[@]}"

if command -v setfacl >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1; then
    cp "$rbox" "$root/rbox"
    chmod 755 "$root" "$root/rbox"
    printf acl >"$root/acl"
    chmod 000 "$root/acl"
    setfacl -m u:nobody:r "$root/acl"
    gs=0 rs=0
    set +e
    (cd "$root" && setpriv --reuid=nobody --regid=nogroup --clear-groups \
        env LC_ALL=C "$gnu_test" -r acl) >"$root/g.out" 2>"$root/g.err"; gs=$?
    (cd "$root" && setpriv --reuid=nobody --regid=nogroup --clear-groups \
        env LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=test "$root/rbox" test -r acl) \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "FAIL test adversarial: effective-ID ACL access status=$gs/$rs"; fi
fi

if command -v script >/dev/null 2>&1; then
    gs=0 rs=0
    set +e
    script -qec "'$gnu_test' -t 0" /dev/null >"$root/g.out" 2>"$root/g.err"; gs=$?
    script -qec "env _RBOX_TEST_NATIVE_COREUTILS=test '$rbox' test -t 0" /dev/null \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "FAIL test adversarial: PTY descriptor status=$gs/$rs"; fi
fi

echo "GNU test/[ adversarial: $pass pass, $fail fail"
((fail == 0))
