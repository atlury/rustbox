#!/usr/bin/env bash
# Seeded, grammar-aware differential fuzzing against GNU Coreutils 9.11.
#
# This complements (and does not replace) coreutils-small.sh.  Every generated
# argv is run against the pinned GNU binary and Rbox with identical input,
# environment, and filesystem fixtures.  A mismatch prints the seed and exact
# shell-escaped argv needed to reproduce it.
set -Eeuo pipefail

if [[ ! -f /etc/apk/repositories ]]; then
    echo "fuzz-coreutils-options: refusing to run outside the apk.static chroot" >&2
    exit 2
fi

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_FUZZ_ITERATIONS:-100}
initial_seed=${RBOX_GNU_FUZZ_SEED:-20260822}
command_filter=${1:-completed}
manifest=${RBOX_GNU_MANIFEST:-/src/tests/gnu/coreutils-9.11.tsv}

[[ -x $runner ]] || { echo "fuzz-coreutils-options: runner is not executable: $runner" >&2; exit 2; }
[[ $iterations =~ ^[1-9][0-9]*$ ]] || { echo "fuzz-coreutils-options: iterations must be positive" >&2; exit 2; }
[[ $initial_seed =~ ^[0-9]+$ ]] || { echo "fuzz-coreutils-options: seed must be unsigned decimal" >&2; exit 2; }

# An explicit LCG makes a seed replay the same argv independently of Bash's
# process-global RANDOM state.  Helpers return values through REPLY so command
# substitutions cannot accidentally fork and lose PRNG state.
state=$((initial_seed & 2147483647))
rand()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$state
}

rand_below()
{
    rand
    REPLY=$((REPLY % $1))
}

pick()
{
    local array_name=$1
    local -n array_ref=$array_name
    rand_below "${#array_ref[@]}"
    REPLY=${array_ref[$REPLY]}
}

shuffle()
{
    local i j value
    for ((i=${#argv[@]}-1; i>0; i--)); do
        rand_below $((i + 1))
        j=$REPLY
        value=${argv[$i]}
        argv[$i]=${argv[$j]}
        argv[$j]=$value
    done
}

quote_argv()
{
    local value
    printf '%q' "$command_name"
    for value in "${argv[@]}"; do printf ' %q' "$value"; done
    printf '\n'
}

fixture=$(mktemp -d /tmp/rbox-gnu-fuzz-fixture.XXXXXX) || exit 2
readlink_fixture=$(mktemp -d /tmp/rbox-gnu-readlink-fuzz.XXXXXX) || exit 2
touch_fixture=$(mktemp -d /tmp/rbox-gnu-touch-fuzz.XXXXXX) || exit 2
split_fixture=$(mktemp -d /tmp/rbox-gnu-split-fuzz.XXXXXX) || exit 2
trap 'rm -rf "$fixture" "$readlink_fixture" "$touch_fixture" "$split_fixture"' EXIT HUP INT TERM
printf 'alpha\nbeta\n' >"$fixture/a"
: >"$fixture/empty"
printf 'alpha\nbeta\n' >"$split_fixture/a"
: >"$split_fixture/empty"
mkdir "$fixture/dir"
printf 'nested\n' >"$fixture/dir/file"
ln -s a "$fixture/symlink-a"
ln "$fixture/a" "$fixture/test-hard"
mkfifo "$fixture/test-fifo"
mkdir -p "$fixture/du-dir/sub"
printf payload >"$fixture/du-dir/file"
printf nested >"$fixture/du-dir/sub/leaf"
ln "$fixture/du-dir/file" "$fixture/du-dir/hard"
ln -s sub "$fixture/du-dir/link-sub"
printf '*.skip\n' >"$fixture/du-excludes"
printf 'du-dir\0empty\0du-dir/file\0' >"$fixture/du-names0"
printf 'a\tb\tc\n\tleading\tinner\n' >"$fixture/expand-input"
printf 'word  word.   next\tword end\nsecond line with several words to wrap.\n' >"$fixture/fmt-input"
printf 'alpha beta\tgamma delta epsilon\nsecond line with words\n' >"$fixture/fold-input"
printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\n' >"$fixture/head-input"
printf 'x\0y\0z\0last' >"$fixture/head-nul"
printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\n' >"$fixture/tail-input"
printf 'x\0y\0z\0last' >"$fixture/tail-nul"
printf 'alpha\nbeta\n' >"$readlink_fixture/a"
: >"$readlink_fixture/empty"
mkdir -p "$readlink_fixture/readlink-dir/sub"
printf nested >"$readlink_fixture/readlink-dir/sub/file"
ln -s a "$readlink_fixture/readlink-relative"
ln -s readlink-missing "$readlink_fixture/readlink-broken"
ln -s readlink-self "$readlink_fixture/readlink-self"
ln -s readlink-cycle-b "$readlink_fixture/readlink-cycle-a"
ln -s readlink-cycle-a "$readlink_fixture/readlink-cycle-b"
printf target >"$touch_fixture/target"
printf other >"$touch_fixture/other"
printf reference >"$touch_fixture/ref"
ln -s target "$touch_fixture/link"
ln -s missing "$touch_fixture/dangling"
mkdir "$touch_fixture/dir"
(cd "$fixture" && "${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/b2sum" a >b2-list)
cp "$fixture/b2-list" "$fixture/b2-mixed"
printf 'junk\n' >>"$fixture/b2-mixed"
printf 'junk\n' >"$fixture/b2-bad"
(cd "$fixture" && "${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/cksum" -a md5 a >cksum-list \
    && "${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/cksum" -a sha1 --base64 a >cksum-base64)
cp "$fixture/cksum-list" "$fixture/cksum-mixed"
printf 'junk\n' >>"$fixture/cksum-mixed"
printf 'junk\n' >"$fixture/cksum-bad"
for digest_command in md5sum sha1sum sha224sum sha256sum sha384sum sha512sum; do
    (cd "$fixture" && "${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/$digest_command" a >"$digest_command-list")
    cp "$fixture/$digest_command-list" "$fixture/$digest_command-mixed"
    printf 'junk\n' >>"$fixture/$digest_command-mixed"
    printf 'junk\n' >"$fixture/$digest_command-bad"
done
printf '%s\n' 'DIR 01;34' '.foo 02' '*~ 03' 'LEFT x:y=z' \
    'RIGHT a\:b^:c' "END apostrophe's" >"$fixture/dircolors-simple"
printf '%s\n' 'DIR 00' 'TERM xterm*' 'DIR 01' '.x 02' 'TERM dumb' \
    'DIR 03' 'COLORTERM true*' 'SOCK 04' >"$fixture/dircolors-terms"
printf '%s\n' 'TERM xterm*' 'BOGUS 01' >"$fixture/dircolors-unknown"
printf '%s\n' 'DIR' 'TERM' '.foo' >"$fixture/dircolors-missing"
printf '1000\n2K\nbad\n3000' >"$fixture/numfmt-input"
printf 'y\nn\ny\ny\ny\n' >"$fixture/rm-stdin"
printf '@0\n1999-06-01 05:00:00 UTC\ninvalid\n' >"$fixture/date-input"
printf '1 a A\n2 b B\n2 c C\n4 d D\n' >"$fixture/join-left"
printf '1 x X\n2 y Y\n3 z Z\n4 q Q\n' >"$fixture/join-right"
printf 'alpha\n\nbravo 12\n\\:\\:\\:\nhead\n\\:\\:\nbody\n\\:\nfoot\n' >"$fixture/nl-input"
printf 'p1\np2\np3\np4\n' >"$fixture/paste-input"
dd if=/dev/zero bs=65536 count=1 2>/dev/null | tr '\0' U >"$fixture/shred-random"
printf 'alpha\nbeta\n\ngamma\nlast' >"$fixture/shuf-input"
dd if=/dev/zero bs=65536 count=1 2>/dev/null >"$fixture/shuf-random"
printf 'alpha\nbeta\n\ngamma\nlast' >"$fixture/tac-input"
printf 'a d\na c\nb e\nb d\nc f\nd f\ne f\nf b\na c\n' >"$fixture/tsort-input"
printf 'z 10\na 2\nB 3\na~ 4\na10 5\na2 6\n' >"$fixture/sort-input"
printf '0123456789abcdef' >"$fixture/sort-random"
printf 'sort-input\0a\0' >"$fixture/sort-names0"
printf '        lead\n1234567   middle\naa\b   tail\n' >"$fixture/unexpand-input"
printf 'A alpha\nA alpha\nB alpha\nB beta\nB beta\nlast' >"$fixture/uniq-input"
printf 'one two\nthree\tfour\nlast' >"$fixture/wc-input"
printf 'a\0empty\0' >"$fixture/wc-names0"
printf '0 1 2 12 97 3000\n' >"$fixture/factor-input"
printf 'alpha  0011\nBETA\txyz...\n' >"$fixture/tr-input"
printf 'REF1 The quick brown fox.  Jumps over THE lazy dog!\nREF2 alpha_beta 123 gamma?\tDelta epsilon\n' >"$fixture/ptx-input"
printf ' _0123456789\t\n' >"$fixture/ptx-break"
printf 'the\nfox\nalpha\n' >"$fixture/ptx-ignore"
printf 'quick\nbrown\nDelta\nepsilon\n' >"$fixture/ptx-only"
printf 'one\ttwo\nthree four\n' >"$fixture/pr-input"
mkdir -p "$fixture/rmdir-empty/parent/child" "$fixture/rmdir-nonempty"
printf x >"$fixture/rmdir-nonempty/file"
# GNU runs first in same-cwd listing cases. Future atimes keep its directory
# reads from changing the metadata that the Rbox invocation subsequently sees.
find "$fixture" -exec /opt/gnu/coreutils-9.11/bin/touch -a -h \
    -d '2030-01-02 03:04:05.123456789 UTC' '{}' +

pass=0
fail=0
run_case()
{
    local status environment=default
    if [[ $command_name == echo || $command_name == hostid || $command_name == logname \
        || $command_name == whoami || $command_name == link || $command_name == unlink \
        || $command_name == sum || $command_name == readlink \
        || $command_name == realpath \
        || $command_name == mkfifo || $command_name == mknod \
        || $command_name == mktemp || $command_name == mkdir \
        || $command_name == nohup || $command_name == truncate \
        || $command_name == tee || $command_name == rm || $command_name == cat \
        || $command_name == chcon || $command_name == chgrp || $command_name == chmod \
        || $command_name == chown || $command_name == comm || $command_name == cp \
        || $command_name == csplit || $command_name == split || $command_name == stat || $command_name == od || $command_name == ptx || $command_name == df || $command_name == cut \
        || $command_name == date || $command_name == fmt \
        || $command_name == fold || $command_name == head || $command_name == tail || $command_name == id \
        || $command_name == install || $command_name == join || $command_name == ln \
        || $command_name == mv || $command_name == nl || $command_name == paste \
        || $command_name == printf || $command_name == shuf || $command_name == tac \
        || $command_name == touch \
        || $command_name == sort || $command_name == tsort || $command_name == unexpand \
        || $command_name == uniq || $command_name == wc || $command_name == who \
        || $command_name == cksum || $command_name == md5sum \
        || $command_name == sha1sum || $command_name == sha224sum \
        || $command_name == sha256sum || $command_name == sha384sum \
        || $command_name == sha512sum || $command_name == factor \
        || $command_name == hostname || $command_name == uname \
        || $command_name == nice || $command_name == rmdir \
        || $command_name == sleep || $command_name == dd \
        || $command_name == dir || $command_name == ls \
        || $command_name == pr || $command_name == stty \
        || $command_name == vdir ]] \
        && ((iteration % 2 == 0)); then
        environment=POSIXLY_CORRECT
    elif [[ $command_name == dircolors ]]; then
        case $((iteration % 4)) in
            0) environment=SHELL-sh ;;
            1) environment=SHELL-csh ;;
            2) environment=TERM-xterm ;;
            3) environment=COLORTERM-truecolor ;;
        esac
    fi
    printf 'FUZZ seed=%s iteration=%s environment=%s argv=' \
        "$initial_seed" "$iteration" "$environment"
    quote_argv

    case $command_name in
        echo|nohup)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else
                    status=$?
                fi
            elif "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        sum)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_STDIN="$fixture/a" \
                    "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else
                    status=$?
                fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        yes)
            if RBOX_GNU_PREFIX_BYTES=4096 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        link|unlink|sync)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                posix_assignment=(RBOX_GNU_POSIXLY_CORRECT=1)
            else
                posix_assignment=()
            fi
            if env "${posix_assignment[@]}" RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        pwd)
            if RBOX_GNU_SAME_CWD=1 RBOX_GNU_LOGICAL_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        b2sum|base64|base32|basenc)
            if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        cksum)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=cksum RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=cksum RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        md5sum|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE="$command_name" RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE="$command_name" RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        factor)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=factor RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_STDIN="$fixture/factor-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=factor RBOX_GNU_STDIN="$fixture/factor-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        tr)
            if RBOX_GNU_NATIVE=tr RBOX_GNU_STDIN="$fixture/tr-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        dircolors)
            if case $environment in
                    SHELL-sh) RBOX_GNU_SHELL=/bin/sh RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}" ;;
                    SHELL-csh) RBOX_GNU_SHELL=/bin/tcsh RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}" ;;
                    TERM-xterm) RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=xterm-256color RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}" ;;
                    COLORTERM-truecolor) RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=dumb RBOX_GNU_COLORTERM=truecolor RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}" ;;
                esac; then
                status=0
            else
                status=$?
            fi
            ;;
        numfmt)
            if RBOX_GNU_STDIN="$fixture/numfmt-input" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        readlink|realpath)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_SAME_CWD=1 \
                    RBOX_GNU_FIXTURE="$readlink_fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else
                    status=$?
                fi
            elif RBOX_GNU_SAME_CWD=1 RBOX_GNU_FIXTURE="$readlink_fixture" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        mkfifo|mknod|mkdir)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else
                    status=$?
                fi
            elif RBOX_GNU_FIXTURE="$fixture" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        truncate)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else
                    status=$?
                fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
        tee)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_STDIN="$fixture/a" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0; else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        rm)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_STDIN="$fixture/rm-stdin" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0; else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/rm-stdin" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        cat)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_STDIN="$fixture/a" "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        chcon)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        chgrp|chmod|chown|chroot|comm)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        cp)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
                    RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                    status=0
                else status=$?; fi
            elif RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        csplit)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=csplit RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=csplit RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        split)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=split RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$split_fixture" RBOX_GNU_STDIN="$split_fixture/a" \
                    RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=split RBOX_GNU_FIXTURE="$split_fixture" \
                RBOX_GNU_STDIN="$split_fixture/a" RBOX_GNU_COMPARE_TREE=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        stat)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=stat RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=stat RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_SAME_CWD=1 "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        od)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=od RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_STDIN="$fixture/a" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=od RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        ptx)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=ptx RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/ptx-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=ptx RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/ptx-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        cut)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=cut RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=cut RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/a" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        date)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=date RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=date RBOX_GNU_FIXTURE="$fixture" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        du)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=du RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/du-names0" \
                    RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=du RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/du-names0" \
                RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        env)
            if RBOX_GNU_NATIVE=env RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        expand)
            if RBOX_GNU_NATIVE=expand RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/expand-input" \
                RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        expr)
            if RBOX_GNU_NATIVE=expr "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        fmt)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=fmt RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/fmt-input" \
                    RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=fmt RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/fmt-input" RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        fold)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=fold RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/fold-input" \
                    RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=fold RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/fold-input" RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        head)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=head RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/head-input" \
                    RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=head RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/head-input" RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        tail)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=tail RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/tail-input" \
                    RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=tail RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/tail-input" RBOX_GNU_SAME_CWD=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        id)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=id RBOX_GNU_POSIXLY_CORRECT=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=id "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        install)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=install RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=install RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        join)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=join RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/join-left" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=join RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/join-left" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        ln)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=ln RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=ln RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        mv)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=mv RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=mv RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        nl)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=nl RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/nl-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=nl RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/nl-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        paste)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=paste RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/paste-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=paste RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/paste-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        printf)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=printf RBOX_GNU_POSIXLY_CORRECT=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=printf "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        seq)
            if RBOX_GNU_NATIVE=seq "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        shred)
            if RBOX_GNU_NATIVE=shred RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        shuf)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=shuf RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/shuf-input" \
                    RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=shuf RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/shuf-input" RBOX_GNU_COMPARE_TREE=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        tac)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=tac RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/tac-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=tac RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/tac-input" "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        touch)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=touch RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$touch_fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=touch RBOX_GNU_FIXTURE="$touch_fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        sort)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=sort RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/sort-input" \
                    RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=sort RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/sort-input" RBOX_GNU_COMPARE_TREE=1 \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        tsort)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=tsort RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/tsort-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=tsort RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/tsort-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        unexpand)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=unexpand RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/unexpand-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=unexpand RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/unexpand-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        uniq)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=uniq RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/uniq-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=uniq RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/uniq-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        wc)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=wc RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/wc-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=wc RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/wc-input" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        who)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=who RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=who RBOX_GNU_FIXTURE="$fixture" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        test|'[')
            if RBOX_GNU_NATIVE="$command_name" RBOX_GNU_FIXTURE="$fixture" \
                "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        df)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=df RBOX_GNU_POSIXLY_CORRECT=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=df "$runner" "$command_name" "${argv[@]}"; then status=0
            else status=$?; fi
            ;;
        hostid|logname|whoami|hostname|uname|nice|sleep|stty)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=all RBOX_GNU_POSIXLY_CORRECT=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=all "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        rmdir|dd)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=all RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_COMPARE_TREE=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        ls|dir|vdir)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=all RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_SAME_CWD=1 "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        pr)
            if [[ $environment == POSIXLY_CORRECT ]]; then
                if RBOX_GNU_NATIVE=all RBOX_GNU_POSIXLY_CORRECT=1 \
                    RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/pr-input" \
                    "$runner" "$command_name" "${argv[@]}"; then status=0
                else status=$?; fi
            elif RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
                RBOX_GNU_STDIN="$fixture/pr-input" \
                "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else status=$?; fi
            ;;
        *)
            if "$runner" "$command_name" "${argv[@]}"; then
                status=0
            else
                status=$?
            fi
            ;;
    esac

    if ((status == 0)); then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'REPRO: environment=%q RBOX_GNU_FUZZ_SEED=%q RBOX_GNU_FUZZ_ITERATIONS=%q %q %q\n' \
            "$environment" "$initial_seed" "$iteration" "$0" "$command_name"
        printf 'EXACT ARGV: '
        quote_argv
    fi
}

# Add between MIN and MAX independently selected tokens, preserving duplicates.
tokens()
{
    local pool_name=$1 min=$2 max=$3 count index
    rand_below $((max - min + 1))
    count=$((min + REPLY))
    for ((index=0; index<count; index++)); do
        pick "$pool_name"
        argv+=("$REPLY")
    done
}

generate_boolean()
{
    local pool=(--help --version --hel --vers --he --ver --help=x --version=x --unknown ---help -x -xy - '' ignored --)
    argv=()
    tokens pool 0 6
}

generate_echo()
{
    local pool=(-n -e -E -ne -en -nE -Ee -nnn -eEn -nex -x - -- --help --version --hel --vers --help=x --version=x '' plain 'a b' 'a\nb' 'a\tb' 'x\cy' '\a\b\e\f\n\r\t\v\\' '\x0\x41\x4a\xz' '\0\00\000\0000\0123\0777' '\1\12\123\1234\8\E' $'a\nb' $'a\tb')
    argv=()
    tokens pool 0 8
}

generate_sum()
{
    local options=(-r -s -rr -ss -rs -sr -rsr -rx -xr --sysv --s --sy --sysv=x --help --version --hel --vers --help=x --version=x --unknown -x -xy --)
    local operands=(a empty dir missing - '' '-r' '-s' '--sysv' '--help' 'a b' $'a\nb' $'a\tb')
    argv=()
    tokens options 0 6
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_pathchk()
{
    local name255 name256
    printf -v name255 '%*s' 255 ''
    printf -v name256 '%*s' 256 ''
    name255=${name255// /a}
    name256=${name256// /a}
    local options=(-p -P -pp -PP -pP -Pp -pPx -xp --portability --p --po --port --portability=x --help --version --hel --vers --help=x --version=x --unknown -x -xy --)
    local operands=(. .. portable missing missing/path valid/name abcdefghijklmn abcdefghijklmno "$name255" "$name256" '' - -foo a/-b 'a b' 'a:b' $'a\nb' $'a\tb' '--help' '-p' '-P')
    argv=()
    tokens options 0 5
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_coreutils()
{
    local options=(--help --version --hel --vers --he --ver --help=x --version=x --unknown -x -xy -- --coreutils-prog --coreutils-prog= --coreutils-prog=echo --coreutils-prog=pathchk --coreutils-prog=missing --coreutils-prog-shebang=echo --coreutils-prog-shebang=missing)
    local operands=(operand second echo pathchk missing '' - '--help' '--version' 'a b' $'a\nb')
    argv=()
    tokens options 0 5
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_no_operand()
{
    local pool=(--help --version --hel --vers --he --ver --help=x --version=x --unknown ---help -x -xy - '' extra --)
    argv=()
    tokens pool 0 6
}

generate_hostname()
{
    local options=(--help --version --hel --vers --help=x --version=x
        --unknown -f -x)
    local operands=(one two '' - --help --version)
    argv=()
    tokens options 0 6
    # Never generate exactly one NAME: GNU hostname would call sethostname(2).
    rand_below 4
    if ((REPLY == 1)); then tokens operands 2 4; fi
}

generate_uname()
{
    local options=(-a -s -n -r -v -m -p -i -o -asnrvmpio -x -sx
        --all --kernel-name --sysname --nodename --kernel-release --release
        --kernel-version --machine --processor --hardware-platform
        --operating-system --sys --node --mach --proc --oper
        --kernel --k --h --all=x --help --version --help=x --version=x
        --unknown --)
    local operands=(operand second - --help --version '')
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY)); then shuffle; fi
}

generate_nice()
{
    local options=(-n0 -n1 -n+1 -n-1 -n999 -n-999 -n -5 --5 -+5
        --adjustment=0 --adjustment=1 --adjustment=-1 --adjustment=999
        --a=1 --adjustment --a --help --version --help=x --version=x
        --unknown -x -vn --)
    local trailing=(plain -n --help --version '' 'a b')
    argv=()
    tokens options 0 6
    argv+=(/bin/true)
    tokens trailing 0 3
}

generate_rmdir()
{
    local options=(-p -v -pv -vp -x --parents --path --verbose
        --ignore-fail-on-non-empty --p --par --i --v --help --version
        --help=x --version=x --unknown --)
    local operands=(rmdir-empty rmdir-empty/parent/child rmdir-empty/parent
        rmdir-nonempty missing dir symlink-a '' - --help)
    argv=()
    tokens options 0 6
    tokens operands 0 4
    rand_below 2
    if ((REPLY)); then shuffle; fi
}

generate_sleep()
{
    local options=(--help --version --help=x --version=x --unknown -x --)
    local operands=(0 0s 0m 0h 0d .0 0. +0 -0 00e999 0x0p999
        0e-9999 0.0000000001 0.000001s nan NaN -1 0x 0ms ''
        ' 0' '0 ' 0,0 bad --help --version)
    argv=()
    tokens options 0 4
    tokens operands 0 6
    rand_below 2
    if ((REPLY)); then shuffle; fi
}

generate_dd()
{
    local options=(ibs=1 ibs=3 ibs=1KiB obs=1 obs=5 obs=1kB bs=1 bs=7 bs=512 bs=1M cbs=0 cbs=4
        skip=0 skip=1 iseek=0 iseek=1 seek=0 seek=1 oseek=0 oseek=1
        count=0 count=1 count=1B count=0x1 count=0xbad
        count=00x18446744073709551616 count=-1 count=x
        conv=notrunc conv=sparse conv=swab conv=lcase conv=ucase
        conv=sync conv=fdatasync conv=fsync conv=block conv=unblock
        conv=unknown iflag=fullblock iflag=direct iflag=nocache iflag=noatime iflag=nofollow
        iflag=count_bytes iflag=skip_bytes iflag=unknown
        oflag=append oflag=direct oflag=nocache oflag=dsync oflag=sync oflag=seek_bytes oflag=unknown
        status=none status=noxfer status=progress status=unknown
        if=a if=empty if=missing of=dd-output of=empty
        --help --version --help=x --version=x --unknown operand)
    argv=(count=0 status=none)
    tokens options 0 8
    rand_below 2
    if ((REPLY)); then shuffle; fi
    # Transfer elapsed time and throughput are intentionally nondeterministic
    # between sequential oracle runs. Keep progress/noxfer in the generated
    # precedence grammar, but make the final selected status byte-silent.
    argv+=(status=none)
}

generate_listing()
{
    local options=(-a -A -B -b -C -c -d -F -f -G -g -h -H -i -k -L
        -l -m -N -n -o -p -q -Q -r -R -s -S -t -T0 -T1 -U -u -v
        -w0 -w20 -x -X -Z -1 --author --block-size=1K
        --classify=always --classify=never --color=always --color=never
        --dired --file-type --format=vertical --format=horizontal
        --format=commas --format=long --full-time
        --group-directories-first --hide='*.txt' --hyperlink=never
        --ignore='a*' --ignore-backups --indicator-style=none
        --indicator-style=slash --inode --kibibytes --literal
        --numeric-uid-gid --quoting-style=shell-escape --recursive
        --reverse --si --size --sort=name --sort=size --sort=time
        --sort=version --sort=extension --sort=width --tabsize=8
        --time=atime --time=ctime --time=mtime --time=birth
        --time-style=full-iso --time-style=long-iso --time-style=iso
        --width=80 --zero --help --version --help=x --version=x
        --sort=bad --time=bad --unknown --)
    local operands=(. a empty dir symlink-a missing - --help)
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY)); then shuffle; fi
}

generate_pr()
{
    local options=(-T -t -a -b -d -c -v -e -e.4 -i -i:5 -n -n.3
        -n:7 -o0 -o4 -r -W20 -W72 -w35 -l1 -l12 -l66 -f -F -J
        -S: -S:--: -s -s: -N1 -N-9 -DX -hH -2 -3 -4
        --pages=1:3 --columns=2 --help --version --help=x --version=x
        --pages=0 --columns=0 --unknown -Z --)
    local operands=(pr-input a empty missing - --help)
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY)); then shuffle; fi
}

generate_stty()
{
    local options=(-a -g --all --save speed size raw -raw cooked -cooked
        sane cbreak -cbreak echo -echo parenb -parenb parodd -parodd
        cs7 cs8 ignbrk -ignbrk icrnl -icrnl ixon -ixon opost -opost
        isig -isig icanon -icanon iexten -iexten tabs -tabs
        --help --version --help=x --version=x nonsense 12345)
    argv=()
    tokens options 0 9
}

generate_dirname()
{
    local options=(-z -zz -zzz -zx -xz --zero --zer --z --zero=x --help --version --help=x --version=x --unknown -x -xy --)
    local operands=('a/b' '/usr/bin/' '/' '//' '///' '.' '..' '' '-' '-z' '--zero' 'a b/c' $'a\nb/c')
    argv=()
    tokens options 0 4
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_link()
{
    local options=(--help --version --hel --vers --help=x --version=x --unknown ---help -x -xy -- -)
    local operands=(a empty symlink-a dir/file missing new new2 dir/new '' '-x')
    argv=()
    tokens options 0 3
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_unlink()
{
    local options=(--help --version --hel --vers --help=x --version=x --unknown ---help -x -xy -- -)
    local operands=(a empty symlink-a dir dir/file missing '' '-x')
    argv=()
    tokens options 0 3
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_tty()
{
    local pool=(-s -ss -sss -sx -xs --silent --silen --s --silent=x --quiet --qu --q --quiet=x --help --version --help=x --version=x --unknown -x -xy -- - '' extra)
    argv=()
    tokens pool 0 7
}

generate_printenv()
{
    local options=(-0 -00 -000 -0x -x0 -i -u -uNAME --null --nul --n --null=x --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(HOME PATH USER LOGNAME RBOX_GNU_MISSING '' A=B - -0 --null)
    argv=()
    tokens options 0 4
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_yes()
{
    local pool=(--help --version --hel --vers --he --ver --help=x --version=x --unknown ---help -x -xy -- - '' y yes 'a b' $'a\nb')
    argv=()
    tokens pool 0 6
}

generate_nproc()
{
    local pool=(--all --a --al --all=x --ignore=0 --ignore=1 --ignore=2 --ignore=999999 --ignore=18446744073709551615 --ignore=18446744073709551616 --ignore=-1 --ignore=+1 --ignore=x --ignore '' 0 1 02 999999 -1 +1 x $' 1' $'1 ' --help --version --help=x --version=x --unknown -x -xy -- - extra)
    argv=()
    tokens pool 0 7
}

generate_sync()
{
    local options=(-d -f -dd -ff -df -fd -dx -xd --data --d --file-system --f --file-s --data=x --file-system=x --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(a empty dir dir/file symlink-a missing '' - '-d' '--data')
    argv=()
    tokens options 0 5
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_pwd()
{
    local options=(-L -P -LL -PP -LP -PL -LPx -xLP --logical --l --log --physical --p --phy --logical=x --physical=x --help --version --help=x --version=x --unknown -x -xy --)
    local operands=('' operand second - '-L' '--logical' 'a b' $'a\nb')
    argv=()
    tokens options 0 6
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_users()
{
    local options=(--help --hel --he --version --vers --ver --help=x --version=x --unknown ---help -x -xy --)
    local operands=('/tmp/does-not-exist' '/dev/null' '' one two - '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 4
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_groups()
{
    local options=(--help --hel --he --version --vers --ver --help=x --version=x --unknown ---help -x -xy --)
    local operands=(root nobody missing '' - '--help' 'a b' $'a\nb' $'a\tb' "a'b" 'a\b')
    argv=()
    tokens options 0 4
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_basename()
{
    local options=(-a -z -aa -zz -az -za -s -s.h -as.h -azs.h -sx -ax --multiple --m --mul --zero --z --suffix --s --suf --suffix=.h --suffix= --multiple=x --zero=x --help --version --help=x --version=x --unknown -x -xy --)
    local operands=('/usr/bin/sort' 'include/stdio.h' '.h' 'one.h' 'two.h' '/' '//' '///' '' - '-a' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 5
    tokens operands 0 6
}

generate_base_codec()
{
    local options=(-d -i -w0 -w1 -w5 -w76 -di -id -dw0 -iw1 -diw5 -w -w-1 -wx --decode --d --ignore-garbage --i --wrap=0 --wrap=1 --wrap=76 --wrap=+1 '--wrap= 1' '--wrap=1 ' --wrap=9223372036854775807 --wrap=9223372036854775808 --wrap=18446744073709551616 --wrap=-1 --wrap=x --wrap --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(a empty missing - '' '-d' '--decode' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 6
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_basenc()
{
    local options=(--base64 --base64url --base58 --base32 --base32hex --base16 --base2msbf --base2lsbf --z85 --base --base6 --base3 --base2 --z -d -i -w0 -w1 -w76 -di -iw1 -w -wx --decode --ignore-garbage --wrap=0 --wrap=1 --wrap=+1 '--wrap= 1' '--wrap=1 ' --wrap=9223372036854775807 --wrap=9223372036854775808 --wrap=18446744073709551616 --wrap=-1 --wrap=x --wrap --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(a empty missing - '' '--base16' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 7
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_stdbuf()
{
    local options=(-i0 -i1 -iL -o0 -o1 -oL -e0 -e1 -eL -ioL -oe0 -i -o -e --input=0 --input=L --input --output=0 --output=1 --output=L --output=1K --output=1KB --output=1KiB '--output= 1K' '--output=1K ' --output=K --output=Kx --output=1R --output=9223372036854775808 --output --error=0 --error=L --error --help --version --help=x --version=x --unknown -x -xy --)
    local commands=(/bin/true /bin/false /bin/echo missing-command /tmp)
    local trailing=(plain -oL --output=0 --help '' 'a b' $'a\nb')
    argv=()
    tokens options 0 7
    rand_below 5
    if ((REPLY != 0)); then
        pick commands
        argv+=("$REPLY")
        tokens trailing 0 4
    fi
}

generate_b2sum()
{
    local options=(-b -c -t -w -z -bc -bt -cw -cz -l -l0 -l1 -l7 -l8 -l256 -l512 -l520 -lx -cl8 -bl256 --binary --check --text --warn --tag --zero --ignore-missing --quiet --status --strict --length=0 --length=1 --length=8 --length=256 --length=512 --length=520 --length=+8 --length=08 --length=x --length --b --c --i --q --w --z --s --st --t --h --v --help --version --help=x --version=x --binary=x --q=x --unknown -x -xy --)
    local operands=(a empty missing - b2-list b2-mixed b2-bad '' '-b' '--check' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 8
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_cksum()
{
    local options=(-b -c -t -w -z -bc -bt -cw -cz -a -l -amd5 -asha1 -ablake2b -l0 -l7 -l8 -l224 -l256 -l384 -l512 -l513 -lx
        --algorithm=bsd --algorithm=sysv --algorithm=crc --algorithm=crc32b --algorithm=md5 --algorithm=sha1
        --algorithm=sha224 --algorithm=sha256 --algorithm=sha384 --algorithm=sha512 --algorithm=sha2
        --algorithm=sha3 --algorithm=blake2b --algorithm=sm3 --algorithm=bad --algorithm
        --base64 --check --length=0 --length=7 --length=8 --length=224 --length=256 --length=384
        --length=512 --length=513 --length=x --length --raw --tag --untagged --zero --ignore-missing
        --quiet --status --strict --warn --debug --binary --text --a --b --c --l --r --t --u --z
        --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(a empty missing - dir cksum-list cksum-base64 cksum-mixed cksum-bad '' '-b' '--check' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 9
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_digest_sum()
{
    local options=(-b -c -t -w -z -bc -bt -cw -cz -bctwz -x -bx -xb
        --binary --check --tag --text --warn --zero --ignore-missing --quiet --status --strict
        --b --bi --c --ch --t --ta --te --w --z --i --ig --q --qu --s --st --str
        --help --version --help=x --version=x --binary=x --check=x --tag=x --text=x
        --warn=x --zero=x --ignore-missing=x --quiet=x --status=x --strict=x
        --unknown ---help -x -xy --)
    local operands=(a empty missing - dir "$command_name-list" "$command_name-mixed"
        "$command_name-bad" '' '-b' '--check' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 9
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_factor()
{
    local options=(-h -hh -x -hx --exponents --e --ex --exp --help --version
        --he --ver --help=x --version=x --exponents=x --unknown ---help
        ---debug ---debug=x --)
    local operands=(0 1 2 9 12 97 3000 4294967293 158909489063877810457
        340282366920938463463374607431768211456
        340283387768039226278764997555590506601633891 +7 -1 a '' '  +7')
    argv=()
    tokens options 0 7
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_tr()
{
    local options=(-A -c -C -d -s -t -cd -cs -ds -dst -cCdstA -x -cx
        --complement --delete --squeeze-repeats --truncate-set1
        --c --d --s --t --help --version --he --ver --help=x --version=x
        --complement=x --delete=x --squeeze-repeats=x --truncate-set1=x
        --unknown ---help --)
    local operands=(a b '' a-z z-a A-Z '[:lower:]' '[:upper:]' '[:digit:]'
        '[:alnum:]' '[:bad:]' '[=a=]' '[==]' '[x*]' '[x*0]' '[x*3]'
        '[x*03]' '[x*08]' '\0-\377' '\n' 'a\-z' -H --help -d)
    argv=()
    tokens options 0 7
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_dircolors()
{
    local options=(-b -c -p -bc -cb -bp -cp -bcp --bourne-shell --bourne --b --sh --s --csh --c-shell --c --print-database --print-ls-colors --print --p --help --version --help=x --version=x --print-database=x --sh=x --unknown -x -xy --)
    local operands=(dircolors-simple dircolors-terms dircolors-unknown dircolors-missing missing - '' '-b' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 7
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_pinky()
{
    local options=(-s -f -w -i -q -b -h -l -p -sf -wiq -bhlp -ls -sl -lq -ql --lookup --loo --l --help --version --help=x --version=x --lookup=x --unknown -x -xy --)
    local operands=(root nobody missing '' - '-l' '--lookup' '--help' 'a b' $'a\nb')
    argv=()
    tokens options 0 8
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_numfmt()
{
    local options=(-z -zz -d, -d: -d -dx --zero-terminated --delimiter=, --delimiter=: --delimiter= --delimiter=ab --delimiter --field=1 --field=2 --field=1-3 --field=- --field=1,3- --field=0 --field=3-2 --field=A --field --from=none --from=auto --from=si --from=iec --from=iec-i --from=x --from --from-unit=1 --from-unit=512 --from-unit=K --from-unit=Ki --from-unit=0 --from-unit=x --to=none --to=si --to=iec --to=iec-i --to=x --to --to-unit=1 --to-unit=512 --to-unit=K --to-unit=0 --round=up --round=down --round=from-zero --round=towards-zero --round=nearest --round=x --padding=8 --padding=-8 --padding=0 --padding=x --suffix= --suffix=Foo --unit-separator= --unit-separator=_ --unit-separator=:: --grouping --header --header=1 --header=2 --header=0 --header=x --format=%f --format=%.0f --format=%.2f --format=%08.2f --format=pre%8fpost --format=x --invalid=abort --invalid=fail --invalid=warn --invalid=ignore --invalid=x --debug --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(0 1 1.0 .5 999 1000 1024 3501 -6000 1K 1Ki 4Mi 4MJ 999Q 1000Q 915339622755539213 10000000000000000000 abc '' - '--help' '1,1000,2' 'A 1000 2000 B' '4 K' 'a b' $'a\nb')
    argv=()
    tokens options 0 9
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_readlink()
{
    local options=(-e -f -m -n -q -s -v -z -ef -fe -fm -mf -nqv -vnz -efmnqsvz \
        --canonicalize --canonicalize-existing --canonicalize-missing \
        --no-newline --quiet --silent --verbose --zero --canon \
        --canonicalize-e --canonicalize-m --no --q --s --verb --z \
        --c --canonicalize- --v --help --version --help=x --version=x \
        --canonicalize=x --verbose=x --unknown -x -xy --)
    local operands=(readlink-relative readlink-broken readlink-self \
        readlink-cycle-a readlink-dir readlink-dir/sub/file \
        readlink-dir/sub/missing a empty missing readlink-relative/ \
        readlink-relative/. readlink-relative/.. readlink-missing/ \
        readlink-missing/. readlink-missing/.. '' - '-v' '--zero' \
        'a b' $'a\nb')
    argv=()
    tokens options 0 7
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_mkfifo()
{
    local options=(-Z -ZZ -m600 -mu+x -m --mode=644 --mode=u=rw,g=u,o=g \
        --mode --m=+x --con --con=ctx --context --context=ctx \
        --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(f g existing dir/f symlink-a '-m' '--mode=600' '' - \
        'space name' $'line\nname')
    argv=()
    tokens options 0 8
    tokens operands 0 6
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_mknod()
{
    local options=(-Z -ZZ -m600 -mu+x -m --mode=644 --mode=u=rw,g=u,o=g \
        --mode --m=+x --con --con=ctx --context --context=ctx \
        --help --version --help=x --version=x --unknown -x -xy --)
    local operands=(f p pipe b block c character u unbuffered 0 1 03 0x3 \
        4294967296 bad existing dir/f '-m' '--mode=600' '' -)
    argv=()
    tokens options 0 8
    tokens operands 0 7
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_mktemp()
{
    local options=(-d -u -q -t -dq -du -ptmp --directory --dry-run --quiet \
        --suffix=.x --suffix= --tmpdir --tmpdir=tmp --di --dr --q --s --t \
        --version -V --help=x --version=x --unknown -x -xy)
    argv=()
    tokens options 0 9
    # Keep this registry layer byte-comparable despite random successful names.
    # Two literal templates after `--` force a deterministic parser failure;
    # even a preceding required-argument option can consume only the `--`.
    # The dedicated mktemp-complex suite fuzzes successful templates/effects.
    argv+=(-- template-one template-two)
}

generate_nohup()
{
    local standard=(--help --hel --he --version --vers --ver)
    local invalid=(--help=x --version=x --unknown -x -xy)
    local exit_value
    rand_below 64
    exit_value=$REPLY
    rand_below 12
    case $REPLY in
        0) argv=() ;;
        1) pick standard; argv=("$REPLY") ;;
        2) pick invalid; argv=("$REPLY") ;;
        3) argv=(--) ;;
        4) argv=(/bin/sh -c 'exit "$1"' child "$exit_value") ;;
        5) argv=(-- /bin/sh -c 'printf "<%s>|<%s>" "$1" "$2"; exit "$3"' child "arg with spaces" "--dash=$exit_value" "$exit_value") ;;
        6) argv=(/bin/sh -c 'printf "out:%s" "$1"; printf "err:%s" "$2" >&2' child "quote'and\\slash" $'line\nbreak') ;;
        7) argv=("no-such-nohup-command-$exit_value" "arg with spaces" --literal) ;;
        8) argv=(/tmp) ;;
        9) argv=(-) ;;
        10) argv=(/bin/sh -c 'kill -HUP $$; printf survived; exit "$1"' child "$exit_value") ;;
        *) argv=(/bin/sh -c 'printf "%s|%s|%s" "$1" "$2" "$3"' child --help --version --unknown) ;;
    esac
}

generate_kill()
{
    local self=$$
    local signals=(EXIT HUP INT TERM SIGTERM Cont cont IOT CLD IO POLL 0 1 15 \
        31 32 34 35 49 50 64 65 127 128 143 255 256 271 RTMIN RTMIN+1 \
        RTMIN+14 RTMAX RTMAX-1 RTMAX-14 INVALID -1 '')
    local invalid=(--unknown --help=x --version=x --list=x --table=x -x -xy \
        -LT -l1 -lTERM)
    local count i option
    rand_below 10
    case $REPLY in
        0|1)
            [[ $REPLY == 0 ]] && argv=(-l) || argv=(-t)
            rand_below 7
            count=$REPLY
            for ((i=0; i<count; i++)); do
                pick signals
                argv+=("$REPLY")
            done
            ;;
        2)
            rand_below 2
            [[ $REPLY == 0 ]] && option=--list || option=--table
            pick signals
            argv=("$option" "$REPLY")
            ;;
        3)
            rand_below 5
            case $REPLY in
                0) argv=(-0 "$self") ;;
                1) argv=(-s0 "$self") ;;
                2) argv=(-n 0 "$self") ;;
                3) argv=(--signal=0 "$self") ;;
                *) argv=("$self" --signal 0) ;;
            esac
            ;;
        4)
            pick invalid
            argv=("$REPLY")
            ;;
        5) argv=(-l -t) ;;
        6) argv=(-0 99999999 -9) ;;
        7) argv=(--help) ;;
        8) argv=(--version) ;;
        *) argv=() ;;
    esac
}

generate_mkdir()
{
    local options=(-p -v -Z -pv -pm700 -m700 -m u+x --mode=644 --mode \
        u=rw,g=u,o=g --parents --verbose --context --context=ctx --m=+x \
        --con=ctx --help --version --help=x --version=x --unknown -x --)
    local operands=(mkdir-a mkdir-b dir dir/sub a/b/c '-m' '--mode=600' \
        'space name' $'line\nname' '')
    argv=()
    tokens options 0 8
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_realpath()
{
    local options=(-E -e -m -L -P -q -s -z -em -Pqz --canonicalize \
        --canonicalize-existing --canonicalize-missing --logical --physical \
        --quiet --strip --no-symlinks --zero --relative-to=. \
        --relative-to=readlink-dir --relative-base=. \
        --relative-base=readlink-dir --help --version --help=x --unknown --)
    local operands=(. .. / readlink-dir readlink-dir/sub readlink-dir/sub/file \
        readlink-relative readlink-broken readlink-self readlink-cycle-a \
        missing missing/a '' '-dash' 'space name' $'line\nname')
    argv=()
    tokens options 0 8
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_truncate()
{
    local options=(-c -o -co -s0 -s3 -s+2 -s-2 '-s<8' '-s>8' -s/4 -s%4 \
        -s1K --no-create --io-blocks --size=0 --size=7 --size=+3 \
        --size=-3 '--size=<9' '--size=>9' --size=/8 --size=%8 \
        --size=2KB --size=2KiB --reference=a -ra --help --version \
        --help=x --version=x --unknown -x --)
    local operands=(a empty dir new-a new-b missing/child '-dash' \
        '--size=4' 'space name' '')
    argv=()
    tokens options 0 8
    tokens operands 0 5
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_tee()
{
    local options=(-a -i -p -ai -aip --append --ignore-interrupts \
        --output-error --output-error=warn --output-error=warn-nopipe \
        --output-error=exit --output-error=exit-nopipe --output-error=w \
        --help --version --help=x --version=x --unknown -x --)
    local operands=(a empty dir tee-a tee-b missing/child - --append \
        'space name' '')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_uptime()
{
    local options=(--help --version --hel --vers --he --ver --help=x \
        --version=x --unknown ---help -x -xy --)
    local operands=(a b /dev/null /no/such '' - '-dash' '--help' \
        'space name' $'line\nname')
    local terminal=(--help --version --unknown)
    argv=(); tokens options 0 5; tokens operands 0 3
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
    # Keep the registry layer byte-stable despite the live clock/load fields.
    # uptime-complex.sh separately fuzzes successful dynamic output.
    pick terminal; argv+=("$REPLY")
}

generate_runcon()
{
    local options=(-c -cc -rrole -ttype -uuser -lrange -crrole -r -t -u -l
        --compute --role=role --type=type --user=user --range=range
        --ro=role --ra=range --r --help --version --help=x --version=x
        --unknown -x --)
    local operands=(context command arg '' - '--help' 'space name' $'line\nname')
    argv=(); tokens options 0 7; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_rm()
{
    local options=(-d -f -i -I -r -R -v -rf -ri -rI -fv -if -fi -Rdv
        --force --interactive --interactive=never --interactive=once
        --interactive=always --interactive=n --interactive=o --interactive=a
        --one-file-system --no-preserve-root --preserve-root
        --preserve-root=all --recursive --dir --verbose ---presume-input-tty
        --fo --inter --one --pres --rec --v --ver --help --version
        --help=x --version=x --unknown -x --)
    local operands=(a empty dir dir/file symlink-a missing - '' '-dash'
        '--help' 'space name' $'line\nname')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_cat()
{
    local options=(-A -b -e -E -n -s -t -T -u -v -ben -AET -vET -ns -bs
        --show-all --number-nonblank --number --squeeze-blank --show-nonprinting
        --show-ends --show-tabs --n --squ --show-e --show-t --show-a --show-n
        --show --num --help --version --help=x --version=x --unknown -x --)
    local operands=(a empty dir symlink-a missing - '' '-dash' '--help'
        'space name' $'line\nname')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_chcon()
{
    local options=(-H -L -P -R -h -v -RH -RL -RP -Rv -u -uuser -r -rrole
        -t -ttype -l -lrange --recursive --dereference --no-dereference
        --no-preserve-root --preserve-root --reference --reference=a --user
        --user=user --role --role=role --type --type=type --range --range=range
        --verbose --rec --ref=a --u=user --r --help --version --help=x
        --version=x --unknown -x --)
    local operands=(context user:role:type:range a empty dir symlink-a missing
        - '' '-dash' '--help' 'space name' $'line\nname')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_chgrp()
{
    local options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
        --recursive --changes --dereference --from --from=0 --from=:0
        --from=0:0 --from=0.0 --no-dereference --no-preserve-root
        --preserve-root --quiet --silent --reference --reference=a --verbose
        --rec --ch --der --fr=:0 --no-d --no-p --pres --q --s --ref=a
        --v --r --help --version --help=x --version=x --unknown -x --)
    local operands=(0 1 2 +0 00 01 4294967295 bad '' a empty dir symlink-a
        missing - '-dash' '--help' 'space name' $'line\nname')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_chmod()
{
    local options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
        --recursive --changes --dereference --no-dereference --no-preserve-root
        --preserve-root --quiet --silent --reference --reference=a --verbose
        --rec --ch --der --no-d --no-p --pres --q --s --ref=a --v --r
        --help --version --help=x --version=x --unknown -Z --)
    local modes=(0 00 0644 0755 7777 00755 10000 08 '' u+x ug+rw a=rwX
        u+r-w+x g=u o=g u=o a+X u+s,g+s,o+t u-s,g-s,o-t =755 +111
        -022 -w -r -wx u+7 u+q u+ a+r,,g+w)
    local operands=(a empty dir symlink-a missing - '-dash' '--help'
        'space name' $'line\nname')
    argv=(); tokens options 0 7; tokens modes 0 2; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_chown()
{
    local options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
        --recursive --changes --dereference --from --from=0 --from=:0
        --from=0:0 --from=0.0 --no-dereference --no-preserve-root
        --preserve-root --quiet --silent --reference --reference=a --verbose
        --rec --ch --der --fr=:0 --no-d --no-p --pres --q --s --ref=a
        --v --r --help --version --help=x --version=x --unknown -x --)
    local specs=(0 1 2 +0 00 01 +0001 1:2 01:002 +1:+2 :2 :+2 2: root
        root:root :root 4294967295 0:4294967295 bad bad:0 0:bad '' : . 0.0)
    local operands=(a empty dir symlink-a missing - '-dash' '--help'
        'space name' $'line\nname')
    argv=(); tokens options 0 8; tokens specs 0 2; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_chroot()
{
    local options=(-g -g0 -g1 -g0,1 -g' ' -u -u0 -u0:0 -u:0 -u0:
        --groups --groups=0 --groups=0,1 --groups=' ' --groups=bad
        --userspec --userspec=0 --userspec=0:0 --userspec=:0
        --userspec=0: --userspec=bad --skip-chdir --ski --gro=0 --use=0:0
        --help --version --help=x --version=x --unknown -x --)
    # Every non-option root is absent inside the runner's disposable fixture.
    # Thus even when shuffling makes option-looking words command operands, the
    # parser and diagnostics are exercised without starting a shell or command.
    local operands=(missing-root missing-command '' '-dash-root'
        'space root' $'line\nroot')
    argv=(); tokens options 0 8; tokens operands 1 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_comm()
{
    local options=(-1 -2 -3 -z -12 -13 -23 -123 -z123 --check-order
        --nocheck-order --output-delimiter --output-delimiter= --output-delimiter=,
        --output-delimiter=++ --total --zero-terminated --check --nocheck
        --out=, --tot --zero --help --version --help=x --version=x
        --unknown -x --)
    local pairs=('a empty' 'empty a' 'a a' 'a dir/file' 'dir/file a'
        'missing a' 'a missing' 'dir a')
    argv=(); tokens options 0 8
    rand_below "${#pairs[@]}"; read -r first second <<<"${pairs[$REPLY]}"
    rand_below 4
    case $REPLY in
        0) argv+=("$first" "$second") ;;
        1) argv=("$first" "${argv[@]}" "$second") ;;
        2) argv+=("$first" "$second" extra) ;;
        3) argv+=("$first") ;;
    esac
}

generate_cp()
{
    local options=(-a -b -d -f -H -i -l -L -n -P -p -R -r -s -T -u -v -x -Z
        --archive --attributes-only --backup --backup=simple --backup=numbered
        --copy-contents --debug --dereference --force --interactive --link
        --no-clobber --no-dereference --no-preserve=mode --no-target-directory
        --one-file-system --parents --preserve --preserve=mode,timestamps,links
        --recursive --reflink=auto --reflink=never --remove-destination
        --sparse=auto --sparse=always --sparse=never --strip-trailing-slashes
        --suffix=.bak --symbolic-link --target-directory=dir --update=all
        --update=none --update=none-fail --update=older --verbose
        --keep-directory-symlink --context --help --version --help=x
        --version=x --unknown -xyz --)
    local operands=(a empty dir dir/file symlink-a missing - '-dash' '--help' '')
    argv=(); tokens options 0 8; tokens operands 1 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_csplit()
{
    local options=(-k -s -q -z -ksqz -n0 -n2 -n4 -fpre -b%02d -b%#x
        --keep-files --silent --quiet --elide-empty-files --suppress-matched
        --digits=0 --digits=2 --digits=4 --digits=-1 --digits=x
        --prefix= --prefix=pre --suffix-format=%02d --suffix-format=%#x
        --suffix-format=%d%d --keep --sil --qui --elide --suppress-m
        --dig=3 --pre=out --suffix-f=%02x --help --version --help=x
        --version=x --unknown -x --)
    local files=(a empty dir missing - '' '-dash' '--help')
    local patterns=(1 2 3 +1 01 0 -1 x '/alpha/' '/beta/' '/^$/'
        '/alpha/+1' '/beta/-1' '/missing/' '%alpha%' '/alpha' '/[/' '{*}')
    patterns+=('/\(alpha\)\1/' '/\<alpha\>/' '/[[:alpha:]]/')
    local repeats=('{0}' '{1}' '{2}' '{*}' '{' '{}' '{x}')
    argv=(); tokens options 0 8
    pick files; local file=$REPLY
    pick patterns; local pattern=$REPLY
    rand_below 4
    case $REPLY in
        0) argv+=("$file" "$pattern") ;;
        1) argv=("$file" "${argv[@]}" "$pattern") ;;
        2) argv+=("$file" "$pattern"); pick repeats; argv+=("$REPLY") ;;
        3) argv+=("$file") ;;
    esac
}

generate_split()
{
    local options=(-a0 -a1 -a2 -a3 -b1 -b2 -b4 -b1K -C1 -C3 -C7
        -d -e -l1 -l2 -l10 -n1 -n2 -n3 -n1/3 -n2/3 -nl/3 -nl/2/3
        -nr/3 -nr/2/3 -t: -t\\0 -u -x -1 -12 -deux
        --suffix-length=2 --additional-suffix=.part --bytes=4
        --line-bytes=5 --numeric-suffixes --numeric-suffixes=8
        --hex-suffixes --hex-suffixes=e --elide-empty-files
        '--filter=cat >$FILE.f' --filter=false --lines=2 --number=3
        --number=l/3 --number=r/3 --separator=: --unbuffered --verbose
        ---io-blksize=1 ---io-blksize=7 --suf=2 --add=.x --byt=3
        --line-b=4 --num=3 --sep=: --help --version --help=x
        --version=x --unknown -Z --)
    local operands=(a empty missing - out extra --help -dash '')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_cut()
{
    local options=(-b1 -b2- -b1,3 -c1 -c2-4 -f1 -f2- -f1,3 -F1 -F2-
        -n -s -w -z -nsw -d: -d, -d -O: -O '' --bytes=1
        --characters=1 --fields=1 --delimiter=: --no-partial
        --only-delimited --output-delimiter=: --output-delimiter=
        --whitespace-delimited --whitespace-delimited=trimmed
        --whitespace-delimited=bad --zero-terminated --complement
        --byt=2 --char=2 --fie=2 --del=: --no-p --only --out=::
        --white --zero --comp --help --version --help=x --version=x
        --unknown -x --)
    local operands=(a empty dir missing - '' '-dash' '--help' 'space name')
    argv=(); tokens options 1 9; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_date()
{
    # Every anchor either fixes the selected instant, selects a deterministic
    # file/clock property, or exits during option parsing.  This prevents the
    # two independently executed programs from observing different wall time.
    local anchors=(--date=@0 --date=@1.250000000
        '--date=1999-06-01 05:00:00 UTC' '--date=2016-10-31 - 1 month'
        -d@-0.5 -d20130101 -s@0 --set=@1 --reference=a --resolution
        --help --version --unknown)
    local options=(-u -R -I -Idate -Ihours -Iminutes -Iseconds -Ins
        -d@0 -dinvalid -fdate-input -ra -s@0 -ud@1 -Ru
        --debug --date=@0 '--date=1999-06-01 05:00:00+02:30'
        --file=date-input --iso-8601 --iso-8601=date --iso-8601=hours
        --iso-8601=minutes --iso-8601=seconds --iso-8601=ns
        --reference=a --resolution --rfc-email --rfc-822 --rfc-2822
        --rfc-3339=date --rfc-3339=seconds --rfc-3339=ns --set=@0
        --uct --utc --universal --deb --dat=@2 --fi=date-input
        --iso=date --ref=a --res --rfc-e --rfc-8 --rfc-2
        --set=@3 --univ --help --version --help=x --version=x
        --rfc-3339 --rfc-3339=bad --iso-8601=bad --reference --file
        --date --set --unknown -x -d -f -r -s --)
    local operands=('+#' '+%s' '+%s.%N' '+%F %T %:z' '+%3004Y'
        010100001999.00 123123592099.59 invalid a '' '-dash')
    argv=()
    pick anchors; argv+=("$REPLY")
    tokens options 0 8
    tokens operands 0 2
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_du()
{
    local options=(-0 -a -A -b -c -D -H -h -k -L -l -m -P -S -s -x
        -a0 -ac -Sh -d0 -d1 -d2 -B1 -B512 -B4K -t1 -t8K -t-8K
        -Xdu-excludes --null --all --apparent-size --block-size=1
        --block-size=KiB --bytes --total --dereference-args --max-depth=0
        --max-depth=2 --max-depth=0x1 --max-depth=-1
        --files0-from=du-names0 --human-readable --inodes
        --dereference --count-links --no-dereference --separate-dirs --si
        --summarize --threshold=1 --threshold=-8K
        --threshold=9223372036854775808 --threshold=-9223372036854775809 --time
        --time-style=iso --time-style=full-iso
        '--time-style=+%s' '--exclude=*.skip' --exclude-from=du-excludes
        --one-file-system --ap --dereference-a --human --one
        --help --version --help=x --version=x --unknown -q --)
    local operands=(du-dir du-dir/sub du-dir/file du-dir/hard
        du-dir/link-sub empty missing - '' '--help')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_env()
{
    local options=(-i -0 -v -iv -vi -i0 -uUSER -uPATH -azero -C/tmp
        '-S-i A=one /usr/bin/env' --ignore-environment --null --debug
        --unset=USER --argv0=zero --chdir=/tmp
        '--split-string=-i A=one /usr/bin/env'
        --ignore-signal=PIPE --ignore-signal= --ignore-signal=RTMIN
        --ignore-signal=,PIPE,,TERM, --default-signal=PIPE
        --block-signal=TERM --block-signal=RTMIN --list-signal-handling --ignore --block
        --help --version --help=x --version=x --unknown -q --)
    local operands=(A=one B=two /bin/true /usr/bin/env missing-command '' -)
    argv=(); tokens options 0 7; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_expand()
{
    local options=(-i -3 -4 -8 -11 -90 -3,9 -i3 -it4 -t2 -t4
        --initial --tabs= --tabs=3 --tabs=3,6,9 '--tabs=3 6 9'
        --tabs=1,/5 --tabs=1,+5 --tabs=/5 --tabs=+5
        --tabs=0 --tabs=3,3 --tabs=a --ini --tab=4
        --help --version --help=x --version=x --unknown -q --)
    local operands=(a dir/file empty missing dir - '' --tabs=4 -3)
    argv=(); tokens options 0 7; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_expr()
{
    local tokens_pool=(-- --help --he --version --ver --unknown --help=x
        + length match substr index '(' ')' '|' '&' '<' '<=' '=' '=='
        '!=' '>=' '>' + - '*' / % : 0 00 -0 1 -1 2 9 abc ''
        'a\(b\)' 'a\{,2\}' 'a\(' 98782897298723498732987928734)
    argv=()
    tokens tokens_pool 1 9
}

generate_fmt()
{
    local options=(-c -s -t -u -cs -tu -cstu -0 -1 -20 -72 -2500 -2501
        -w0 -w1 -w20 -w2500 -w2501 -w-1 -w1x
        -g0 -g1 -g20 -g76 -g-1 -g1x -p -p'' -p'>' -p'  '
        --crown-margin --split-only --tagged-paragraph --uniform-spacing
        --width=0 --width=20 --width=2500 --width=2501
        --goal=0 --goal=20 --goal=76 --prefix= --prefix='>'
        --crown --split --tagged --uniform --wid=12 --goa=10 --pre='>'
        --help --version --help=x --version=x --unknown -x --)
    local operands=(fmt-input a empty dir missing - '' '-dash' '--help')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_fold()
{
    local options=(-b -c -s -bc -cb -bs -cs -bcs -1 -2 -8 -10 -80 -2500
        -b10 -c10 -s10 -w1 -w8 -w80 -w2500 -w0 -w-1 -w1x
        --bytes --characters --spaces --width=1 --width=8 --width=80
        --width=0 --width=18446744073709551606
        --width=18446744073709551607 --byt --char --spa --wid=12
        --help --version --help=x --version=x --bytes=x --unknown -q --)
    local operands=(fold-input a empty dir missing - '' '-dash' '--help')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_head()
{
    local options=(-q -v -z -qv -vq -qvz -n0 -n1 -n5 -n-0 -n-1 -n-5
        -n1K -n1kB -n1KiB -n1M -n2048m -ninvalid
        -c0 -c1 -c8 -c-0 -c-1 -c-8 -c1K -c1MB -c1MiB -cinvalid
        -1 -2c -2b -1k -1m -2l -2q -2v -1z -2cq -2kv -2lz
        --bytes=1 --bytes=-1 --bytes=1KiB --lines=1 --lines=-1
        --quiet --silent --verbose --zero-terminated ---presume-input-pipe
        --byt=2 --lin=-2 --qui --sil --verb --zero
        --help --version --help=x --version=x --quiet=x --unknown -x --)
    local operands=(head-input head-nul a empty dir missing - '' '-dash' '--help')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_tail()
{
    local options=(-q -v -z -qv -vq -qvz -n0 -n1 -n5 -n+1 -n+5
        -n-0 -n-1 -n1k -n1K -n1kB -n1KiB -n1m -n1M -ninvalid
        -c0 -c1 -c8 -c+1 -c+8 -c-0 -c-1 -c1K -c1MB -c1MiB -cinvalid
        -1 -2c -2b -2l +1 +2c +2b +2l
        --bytes=1 --bytes=+1 --bytes=-1 --bytes=1KiB
        --lines=1 --lines=+1 --lines=-1 --debug
        --quiet --silent --verbose --zero-terminated
        ---presume-input-pipe ---disable-inotify
        --max-unchanged-stats=0 --pid=0 --retry --sleep-interval=.01
        --byt=2 --lin=+2 --deb --qui --sil --verb --zero
        --help --version --help=x --version=x --quiet=x
        --follow=bad --max-unchanged-stats=x --pid=-1
        --sleep-interval=x --unknown -x --)
    local operands=(tail-input tail-nul a empty dir missing - '' '-dash' '--help')
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_id()
{
    local options=(-a -Z -g -G -n -r -u -z -au -un -ur -urn -gn -gr -grn
        -Gn -Gr -Grn -uzz -uuu -ug -uG -gG -nr
        --context --group --groups --name --real --user --zero
        --con --gro --group --nam --rea --use --zer
        --help --version --help=x --version=x --user=x --zero=x
        --unknown -x --)
    local operands=(root 0 +0 nobody 65534 +65534 sshd '' missing-user
        999999999999999999999 +999999999999999999999 -u --user)
    argv=(); tokens options 0 8; tokens operands 0 4
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_install()
{
    local options=(-b -c -C -d -D -p -s -T -v -Z -bcCDpTvZ
        -g0 -m0 -m755 -m2755 -m+w -mug+rw,o+r -o0 -S.bak -tout
        --backup --backup=none --backup=simple --backup=existing
        --backup=numbered --compare --directory --debug --group=0
        --mode=0 --mode=640 --mode=2755 --mode=ug+rw,o+r
        --owner=0 --preserve-timestamps --strip --strip-program=true
        --strip-program=false --suffix=.bak --target-directory=dir
        --no-target-directory --verbose --preserve-context --context
        --context=foo --back --comp --direc --gro=0 --mod=755
        --own=0 --preserve-t --strip-pro=true --suf=.bak --target-d=dir
        --no-target --verb --help --version --help=x --version=x
        --backup=bad --unknown -x --)
    local operands=(a empty symlink-a dir dir/file missing z new/a/b - ''
        '-dash' '--help' '--mode=755')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_join()
{
    local options=(-i -z -a1 -a2 -v1 -v2 -11 -12 -21 -22 -j1 -j2 -j3
        -eEMPTY -t: -t, '-t\0' -o0 -o1.2 -o2.2 -o0,1.2,2.2 -oauto
        --ignore-case --check-order --nocheck-order --header --zero-terminated
        --ign --check --noch --hea --zero --help --version --help=x
        --version=x --unknown -x --)
    local operands=(join-left join-right a empty dir missing - '' '-dash'
        '--help' '1.2' '2.2')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_ln()
{
    local options=(-b -d -F -f -i -L -n -P -r -s -T -v -S.bak -tdir
        --backup --backup=none --backup=simple --backup=existing
        --backup=numbered --directory --force --interactive --logical
        --physical --relative --symbolic --no-dereference
        --no-target-directory --suffix=.bak --target-directory=dir --verbose
        --back --direc --for --inter --log --phys --rel --sym
        --no-deref --no-target --suf=.bak --target-d=dir --verb
        --help --version --help=x --version=x --backup=bad --unknown -x --)
    local operands=(a empty symlink-a dir dir/file missing new '' '-dash'
        '--help' '--symbolic')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_mv()
{
    local options=(-b -f -i -n -u -v -T -Z -S.bak -tdir
        --backup --backup=none --backup=simple --backup=existing
        --backup=numbered --debug --exchange --force --interactive
        --no-clobber --no-copy --no-target-directory --strip-trailing-slashes
        --suffix=.bak --target-directory=dir --update --update=all
        --update=none --update=none-fail --update=older --verbose
        --back --deb --exch --for --inter --no-clob --no-cop --no-target
        --strip --suf=.bak --target=dir --upd=older --verb
        --help --version --help=x --version=x --backup=bad --update=bad
        --unknown -x --)
    local operands=(a empty symlink-a dir dir/file missing new '' '-dash'
        '--help' '--verbose')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_nl()
{
    local options=(-p -ba -bt -bn '-bp^[a-z]' '-bp[0-9][0-9]' -ha -ht -hn
        -fa -ft -fn -v0 -v-3 -v9 -i0 -i-2 -i4 -l0 -l1 -l3
        -s: -s'' -w1 -w4 -w20 -nln -nrn -nrz '-d\:' -dx -d''
        --body-numbering=a --header-numbering=t --footer-numbering=n
        --starting-line-number=7 --line-increment=3 --no-renumber
        --join-blank-lines=2 --number-separator='::' --number-width=5
        --number-format=rz --section-delimiter=foo --body=a --header=t
        --footer=n --start=7 --line=3 --no-r --join=2 --number-sep=:
        --number-w=5 --number-f=ln --section=x --help --version
        --help=x --version=x --n --unknown -q --)
    local operands=(a empty dir dir/file missing nl-input - '' '-dash'
        '--help' '--number-format=rz')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_paste()
{
    local options=(-s -z -sz -zs -d, -d: -dXYZ -d'' '-d\0,' '-d\n'
        '-d\t' '-d\\' '-d\b' '-d\f' '-d\r' '-d\v' '-d\q' '-d\'
        --serial --zero-terminated --delimiters=, --delimiters=:
        --delimiters='\0,' --ser --zero --del=, --help --version
        --help=x --version=x --serial=x --unknown -q --)
    local operands=(a empty dir dir/file missing paste-input - '' '-dash'
        '--help' '--serial')
    argv=(); tokens options 0 8; tokens operands 0 5
    rand_below 2; if ((REPLY == 1)); then shuffle; fi
}

generate_printf()
{
    local formats=('' literal --help --version --help=x --unknown '%s' '%s:%s\n'
        '%c|%5c' '%d' '%+08d' '%-8.4i' '%u' '%#o' '%#08x' '%#X'
        '%f' '%+12.4e' '%-10.3g' '%a' '%*s' '%.*s' '%*.*d' '%*.*f'
        '%b' '%q' '%2$s:%1$s' '%1$*2$.*3$d' '%s %3$s %s'
        '%%:%s' '\u0032:%s\n' '\x41:%b' '%Q' '%#d' '%0s' '%.2c' '%')
    local values=('' 0 1 -1 7 -42 010 0x10 3.25 inf nan text 12tail abc
        'a b' "'A" 'x\ny' $'line\nnext' 2147483648 9223372036854775808
        '--help' '--version' -x)
    argv=()
    rand_below 5; if ((REPLY == 0)); then argv+=(--); fi
    pick formats; argv+=("$REPLY")
    tokens values 0 7
}

generate_seq()
{
    local options=(-w -s, -s:: -s -f%.0f -f%.2f -f%g -f%a -f
        --equal-width --equal --separator=, --sep=:: --format=%.1f --for=%g
        --help --version --help=x --version=x --equal-width=x --unknown -x --)
    argv=()
    tokens options 0 4
    rand_below 12
    case $REPLY in
        0) ;;
        1) argv+=(3) ;;
        2) argv+=(1 3) ;;
        3) argv+=(3 -1 1) ;;
        4) argv+=(-3 1 3) ;;
        5) argv+=(.8 .1 .9) ;;
        6) argv+=(1 .5 2) ;;
        7) argv+=(0x1 0x1p-1 0x2) ;;
        8) argv+=(1 0 2) ;;
        9) argv+=(nan) ;;
        10) argv+=(invalid) ;;
        11) argv+=(1 2 3 4) ;;
    esac
}

generate_shred()
{
    local options=(-f -u -v -x -z -fu -vx -xz --force --remove=unlink
        --remove=wipe --remove=wipesync --verbose --exact --zero
        --iterations=0 --iterations=1 --iterations=3 --size=0 --size=1
        --size=13 --size=64 --random-source=shred-random --help --version
        --help=x --remove=none --unknown -q --)
    local operands=(a empty missing dir)
    argv=(--random-source=shred-random -x -s64)
    tokens options 0 5
    pick operands; argv+=("$REPLY")
}

generate_shuf()
{
    local options=(-e -r -z -er -ez -rz -erz -n0 -n1 -n2 -n8
        -i0-9 -i10-20 -oout --echo --repeat --zero-terminated
        --head-count=0 --head-count=3 --input-range=1-8 --output=out
        --random-source=shuf-random --help --version --help=x
        --random-source=missing --unknown -x --)
    local operands=(shuf-input empty missing a b '' - '-e' '--help')
    argv=(-n8 --random-source=shuf-random)
    tokens options 0 5
    tokens operands 0 4
}

generate_tac()
{
    local options=(-b -r -br -rb -s: -s:: -s -s^ -s'$' -s'\._+'
        --before --regex --separator=: --separator= --help --version
        --help=x --before=x --unknown -x --)
    local operands=(tac-input a empty missing dir - '-b' '--help' '')
    argv=()
    tokens options 0 6
    tokens operands 0 5
}

generate_sort()
{
    local options=(-b -d -f -g -h -i -M -n -r -R -V -c -C -m -s -u -z
        -k1,1 -k2,2n -t: -oout -S1K -T/tmp -y0
        --ignore-leading-blanks --dictionary-order --ignore-case
        --general-numeric-sort --human-numeric-sort --ignore-nonprinting
        --month-sort --numeric-sort --reverse --random-sort --version-sort
        --random-source=sort-random --sort=numeric --sort=version
        --check --check=quiet --merge --stable --unique --zero-terminated
        --key=1,1f --field-separator=: --output=out --buffer-size=2K
        --batch-size=2 --parallel=1 --temporary-directory=/tmp
        --files0-from=sort-names0 --debug --help --version
        --sort=bad --check=bad --batch-size=0 --parallel=0
        --buffer-size=x --help=x --version=x --unknown -x --)
    local operands=(sort-input a empty missing - '' '-b' '--help')
    # Random sort intentionally consumes fresh entropy by default.  Pin the
    # source so a byte-for-byte differential compares the implementations,
    # not two unrelated random seeds (the default-entropy path is exercised
    # by sort's dedicated and unchanged-upstream suites).
    argv=(--random-source=sort-random)
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_tsort()
{
    local options=(-w -ww -www -wwww -wx -x --help --hel --he --h
        --version --vers --ver --v --help=x --version=x --unknown
        ---help --)
    local operands=(- tsort-input missing '' '-w' '--help' 'space graph')
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_unexpand()
{
    local options=(-a -aa -a3,9 -t -t1 -t2 -t3 -t8 -t3,4 -t1,2
        -t3,/9 -t3,+6 -3 -4,9 -11 -3,9 -3 -9 -,3,,9,
        --all --al --a --first-only --first --f --tabs=1 --tabs=3,6,9
        --tabs=3,/9 --tabs=3,+6 --tab=4 -f -x -0 -t0 -t4,3 -t3,3
        -t3x --help --version --help=x --version=x --unknown --)
    local operands=(- unexpand-input missing '' '-a' '--help' 'space file')
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_uniq()
{
    local options=(-c -d -D -i -u -z -cd -du -Di -Dz -f -f0 -f1 -f2
        -s -s0 -s1 -s2 -w -w0 -w1 -w3 -1 -2 -12 +0 +1 +2
        --count --cou --repeated --rep --all-repeated
        --all-repeated=none --all-repeated=prepend --all-repeated=separate
        --all-repeated=bad --group --group=prepend --group=append
        --group=separate --group=both --group=bad --ignore-case --ign
        --unique --uni --skip-fields=0 --skip-fields=1 --skip-fields
        --skip-chars=0 --skip-chars=1 --skip-chars --check-chars=0
        --check-chars=1 --check-chars --zero-terminated --zero
        --help --hel --version --ver --help=x --count=x --unknown -x --)
    local operands=(- uniq-input missing '' '-d' '--help' 'space file')
    argv=()
    tokens options 0 8
    tokens operands 0 3
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_wc()
{
    local options=(-c -m -l -w -L -cl -cm -lm -lw -cLmw
        --bytes --byt --chars --cha --lines --lin --words --wor
        --max-line-length --max --debug --deb
        --files0-from=wc-names0 --files0-from=- --files0-from=missing
        --files0-from --total=auto --total=always --total=only
        --total=never --total=a --total=o --total=n --total=bad --total
        --help --hel --version --ver --help=x --bytes=x --unknown -x --)
    local operands=(- a empty missing dir '' '-c' '--help' 'space file')
    argv=()
    tokens options 0 8
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_who()
{
    local options=(-a -b -d -H -l -m -p -q -r -s -t -T -u -w
        -abdlmpqrstuwHT -qH -mq -aT -ud -x -ax
        --all --boot --count --dead --heading --login --lookup
        --message --mesg --process --runlevel --short --time --users
        --writable --a --b --c --d --hea --log --loo --m --mes
        --p --r --s --t --u --w --help --version --he --h
        --help=x --version=x --unknown ---help --)
    local operands=(a empty missing dir '' - '-a' '--help' 'space name'
        $'line\nname' one two three)
    argv=()
    tokens options 0 8
    tokens operands 0 4
    rand_below 2
    if ((REPLY == 1)); then shuffle; fi
}

generate_test()
{
    local grammar=('' x y 0 1 -1 +1 0002 999999999999999999999 invalid
        '!' '(' ')' -a -o -n -z -e -f -d -b -c -p -S -s -u -g -k
        -O -G -r -w -x -h -L -N -t -l = == '!=' '<' '>'
        -eq -ne -lt -le -gt -ge -nt -ot -ef -- --help --version -q
        a empty dir symlink-a test-hard test-fifo missing /dev/null)
    argv=()
    tokens grammar 0 11
    if [[ $command_name == '[' ]]; then
        rand_below 5
        if ((REPLY != 0)); then argv+=(']'); fi
    fi
}

generate_timeout()
{
    local options=(-f -p -v -fp -fv -pv -fpv -k.01 -k .01 -sTERM -s TERM
        -sINT -s INT -sKILL -s KILL -s0 -s 0 --foreground --preserve-status
        --verbose --kill-after=.01 --kill-after .01 --signal=TERM --signal TERM
        --signal=0 --signal 0 --fore --pres --verb --help --version --ver
        --help=x --unknown -x --)
    local commands=(true false sleep sh no_such_timeout_command .)
    argv=(-k.02)
    tokens options 0 5
    pick commands; local command=$REPLY
    local durations
    case $command in
        sleep) durations=(.001 .005 .01 1e-10000 .0001m);;
        *) durations=(0 1 0s invalid -1 1ss);;
    esac
    pick durations; argv+=("$REPLY" "$command")
    case $command in sleep) argv+=(.1);; sh) argv+=(-c 'exit 3');; esac
}

generate_touch()
{
    local options=(-a -c -f -h -m -ac -am -cm -acfhm --no-create
        --no-dereference --time=atime --time=access --time=use --time=mtime
        --time=modify --time=a --time=m -t202401020304.05 -t 202401020304.05
        -d@1234567890.123456789 -d @1234567890.123456789 -rref -r ref
        --date=@1234567890.123456789 --reference=ref --no-c --no-d
        --help --version --help=x --unknown -x --)
    local operands=(target other new link dangling dir absent - --help -dash)
    argv=()
    tokens options 0 6
    pick operands; argv+=("$REPLY")
}

generate_stat()
{
    local options=(-L -f -t -Lf -Lt -ft -Lft --dereference --file-system
        --terse --cached=default --cached=always --cached=never
        --format='%n|%i|%s|%S|%t|%T' --printf='%n|%i|%s|%S|%t|%T\n'
        -c%F -c%A -c%N -c%Y -c%.6Y -c%Hd:%Ld -c%Hq:%Lq
        --der --file-s --ter --cached=d --cached=a --cached=n
        --help --version --he --ver --f --help=x --version=x
        --cached=bad --cached -c --format --printf -Z --unknown --)
    local operands=(a empty dir missing - --help -L '')
    argv=(-c '%n|%i|%s|%S|%t|%T')
    tokens options 0 8
    tokens operands 1 3
    rand_below 2
    # In POSIX iterations an operand before the format anchor can expose live
    # free-block/inode counters, which necessarily change between the two
    # sequential processes. Operand-first POSIX parsing is covered by the
    # focused suite; keep this registry layer byte-stable.
    if ((REPLY == 1 && iteration % 2 != 0)); then shuffle; fi
}

generate_od()
{
    local options=(-A d -A o -A x -A n --address-radix=d --address-radix=n
        --endian=big --endian=little -j0 -j1 -j 07 --skip-bytes=0x2
        -N0 -N1 -N7 -N 32 --read-bytes=64 -w1 -w2 -w4 -w8 -w16 -w32 -w
        --width=16 --width -v --output-duplicates -a -b -c -d -D -e -F -f
        -H -X -i -I -L -l -O -B -o -s -h -x -t a -t c -t d1 -t d2
        -t d4 -t d8 -t u1 -t u2 -t u4 -t u8 -t o1 -t o2 -t o4
        -t o8 -t x1 -t x2 -t x4 -t x8 -t fB -t fH -t fF -t fD
        -t fL -t x1z --format=c -S1 -S3 -S 8 --strings=4 --traditional
        --help --version --he --ver --help=x --version=x --endian=
        --endian=bad --address-radix=q -jbad -Nbad -w0 -w1K -t q -t x3
        -Sbad --unknown -q --)
    argv=(-N64)
    tokens options 0 8
}

generate_ptx()
{
    local options=(-A -O -R -T -f -r -t -F X -F '' -M zz -g1 -g3
        -g 010 -w1 -w2 -w10 -w33 -w72 -w 100 -S '[.!?][ ]*' -S ''
        -W '[A-Za-z]+' -W '[A-Z]+' -W '\(a\)b\1' -W '[z-a]'
        -b ptx-break -i ptx-ignore -o ptx-only --auto-reference
        --flag-truncation=X --macro-name=zz --format=roff
        --format=tex --right-side-refs --sentence-regexp='[.!?][ ]*'
        --typeset-mode --width=40 --word-regexp='[A-Za-z]+'
        --help --version --auto --form=r --right --types --wid=20
        --help=x --version=x --format= --format=x --unknown -x
        -g0 -g08 -w0 -w08 -W '\(' -W '\1' --)
    argv=()
    tokens options 0 8
}

generate_df()
{
    local options=(-a -B1 -B512 -B1000 -B1K -B2K -B2KB -B2KiB -BK
        -F tmpfs -h -H -i -k -l -m --no-sync -P --total -t tmpfs -T
        -x tmpfs -v --all --block-size=3M --human-readable --inodes
        --local --output --output=source,target --output=file,target
        --portability --print-type --si
        --type=ext4 --exclude-type=ext4 --help --version --out=source,target
        --o=source,target --s --help=x --version=x --output=bad
        --output=target,target -B0 -Bbogus --sync=x --unknown -Z --)
    # Metadata-only base fields keep live filesystem allocation from making a
    # sequential differential comparison flaky; random options may conflict.
    argv=(--output=source,target /)
    tokens options 0 8
}

commands=(true false echo hostid whoami logname dirname link unlink tty printenv yes nproc arch sync pwd users groups basename sum pathchk coreutils base64 base32 basenc stdbuf b2sum cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum factor tr dircolors pinky numfmt readlink mkfifo mknod mktemp nohup kill mkdir realpath truncate tee uptime runcon rm cat chcon chgrp chmod chown chroot comm cp csplit split stat od ptx df cut date du env expand expr fmt fold head tail id install join ln mv nl paste printf seq shred shuf tac test '[' timeout touch sort tsort unexpand uniq wc who hostname nice rmdir sleep uname dd dir ls pr stty vdir)
has_grammar()
{
    local wanted=$1 command
    for command in "${commands[@]}"; do
        [[ $command == "$wanted" ]] && return 0
    done
    return 1
}

audit_grammars()
{
    local required=0 covered=0 missing=0 tier command oracle source
    [[ -f $manifest ]] || { echo "fuzz-coreutils-options: manifest is missing: $manifest" >&2; return 2; }
    while IFS=$'\t' read -r tier command oracle source; do
        [[ -z $tier || $tier == \#* ]] && continue
        required=$((required + 1))
        if has_grammar "$command"; then
            covered=$((covered + 1))
        else
            echo "MISSING FUZZ GRAMMAR: $command ($source)"
            missing=$((missing + 1))
        fi
    done <"$manifest"
    echo "GNU fuzz grammars: $covered/$required covered, $missing missing"
    ((missing == 0))
}

command_seed()
{
    local wanted=$1 index
    for ((index=0; index<${#commands[@]}; index++)); do
        if [[ ${commands[$index]} == "$wanted" ]]; then
            state=$(((initial_seed ^ ((index + 1) * 2654435761)) & 2147483647))
            return
        fi
    done
    return 1
}

case $command_filter in
    --audit) audit_grammars; exit $? ;;
    completed) selected=("${commands[@]}") ;;
    all) audit_grammars || exit $?; selected=("${commands[@]}") ;;
    true|false|echo|hostid|whoami|logname|dirname|link|unlink|tty|printenv|yes|nproc|arch|sync|pwd|users|groups|basename|sum|pathchk|coreutils|base64|base32|basenc|stdbuf|b2sum|cksum|md5sum|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum|factor|tr|dircolors|pinky|numfmt|readlink|mkfifo|mknod|mktemp|nohup|kill|mkdir|realpath|truncate|tee|uptime|runcon|rm|cat|chcon|chgrp|chmod|chown|chroot|comm|cp|csplit|split|stat|od|ptx|df|cut|date|du|env|expand|expr|fmt|fold|head|tail|id|install|join|ln|mv|nl|paste|printf|seq|shred|shuf|tac|test|'['|timeout|touch|sort|tsort|unexpand|uniq|wc|who|hostname|nice|rmdir|sleep|uname|dd|dir|ls|pr|stty|vdir)
        selected=("$command_filter") ;;
    *)
        echo "fuzz-coreutils-options: unsupported completed command: $command_filter" >&2
        echo "selectors: --audit, all, completed, or one of: ${commands[*]}" >&2
        exit 2
        ;;
esac

echo "GNU option fuzz: seed=$initial_seed iterations=$iterations commands=${selected[*]}"
for command_name in "${selected[@]}"; do
    # Give each command an independent stream, so COMMAND plus seed and final
    # iteration count reproduce a failure without running earlier commands.
    command_seed "$command_name"
    for ((iteration=1; iteration<=iterations; iteration++)); do
        case $command_name in
            true|false) generate_boolean ;;
            echo) generate_echo ;;
            hostid|whoami|logname|arch) generate_no_operand ;;
            dirname) generate_dirname ;;
            link) generate_link ;;
            unlink) generate_unlink ;;
            tty) generate_tty ;;
            printenv) generate_printenv ;;
            yes) generate_yes ;;
            nproc) generate_nproc ;;
            sync) generate_sync ;;
            pwd) generate_pwd ;;
            users) generate_users ;;
            groups) generate_groups ;;
            basename) generate_basename ;;
            sum) generate_sum ;;
            pathchk) generate_pathchk ;;
            coreutils) generate_coreutils ;;
            base64|base32) generate_base_codec ;;
            basenc) generate_basenc ;;
            stdbuf) generate_stdbuf ;;
            b2sum) generate_b2sum ;;
            cksum) generate_cksum ;;
            md5sum|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum) generate_digest_sum ;;
            factor) generate_factor ;;
            tr) generate_tr ;;
            dircolors) generate_dircolors ;;
            pinky) generate_pinky ;;
            numfmt) generate_numfmt ;;
            readlink) generate_readlink ;;
            mkfifo) generate_mkfifo ;;
            mknod) generate_mknod ;;
            mktemp) generate_mktemp ;;
            nohup) generate_nohup ;;
            kill) generate_kill ;;
            mkdir) generate_mkdir ;;
            realpath) generate_realpath ;;
            truncate) generate_truncate ;;
            tee) generate_tee ;;
            uptime) generate_uptime ;;
            runcon) generate_runcon ;;
            rm) generate_rm ;;
            cat) generate_cat ;;
            chcon) generate_chcon ;;
            chgrp) generate_chgrp ;;
            chmod) generate_chmod ;;
            chown) generate_chown ;;
            chroot) generate_chroot ;;
            comm) generate_comm ;;
            cp) generate_cp ;;
            csplit) generate_csplit ;;
            split) generate_split ;;
            stat) generate_stat ;;
            od) generate_od ;;
            ptx) generate_ptx ;;
            df) generate_df ;;
            cut) generate_cut ;;
            date) generate_date ;;
            du) generate_du ;;
            env) generate_env ;;
            expand) generate_expand ;;
            expr) generate_expr ;;
            fmt) generate_fmt ;;
            fold) generate_fold ;;
            head) generate_head ;;
            tail) generate_tail ;;
            id) generate_id ;;
            install) generate_install ;;
            join) generate_join ;;
            ln) generate_ln ;;
            mv) generate_mv ;;
            nl) generate_nl ;;
            paste) generate_paste ;;
            printf) generate_printf ;;
            seq) generate_seq ;;
            shred) generate_shred ;;
            shuf) generate_shuf ;;
            tac) generate_tac ;;
            test|'[') generate_test ;;
            timeout) generate_timeout ;;
            touch) generate_touch ;;
            sort) generate_sort ;;
            tsort) generate_tsort ;;
            unexpand) generate_unexpand ;;
            uniq) generate_uniq ;;
            wc) generate_wc ;;
            who) generate_who ;;
            hostname) generate_hostname ;;
            uname) generate_uname ;;
            nice) generate_nice ;;
            rmdir) generate_rmdir ;;
            sleep) generate_sleep ;;
            dd) generate_dd ;;
            ls|dir|vdir) generate_listing ;;
            pr) generate_pr ;;
            stty) generate_stty ;;
        esac
        run_case
    done
done

echo "GNU option fuzz: $pass pass, $fail fail (seed=$initial_seed)"
((fail == 0))
