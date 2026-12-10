#!/bin/sh
# Byte-for-byte differential runner for GNU Coreutils 9.11.
#
# This worker normally refuses to run outside the apk.static-created Alpine
# chroot. Explicit host execution is permitted only for the stateless command
# whitelist below. It compares status, stdout, stderr, and (when requested)
# the resulting fixture tree. A missing Rbox command or GNU oracle is a failure.
set -u

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
manifest=${RBOX_GNU_MANIFEST:-$repo_root/tests/gnu/coreutils-9.11.tsv}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu_build=${RBOX_GNU_BUILD:-/opt/src/coreutils-9.11/src}

die()
{
    echo "test-gnu-coreutils: $*" >&2
    exit 2
}

# These paths are deliberately only created inside the isolated test image.
# In particular, never fall back to /root/bootstrap/sources/rbox-static.
if [ ! -f /etc/apk/repositories ]; then
    case ${1:-} in
        chgrp|chmod|chown|cp|rm|rmdir|shred|shuf|split|tee|touch|truncate|uniq|unlink)
            [ "${RBOX_GNU_ALLOW_HOST_MUTATING:-0}" = 1 ] ||
                die "$1 host mode requires the audited mutating-command gate"
            [ -n "${RBOX_GNU_FIXTURE:-}" ] && [ "${RBOX_GNU_COMPARE_TREE:-0}" = 1 ] ||
                die "$1 host mode requires a disposable fixture and result-tree comparison"
            ;;
        sort)
            [ "${RBOX_GNU_ALLOW_HOST_MUTATING:-0}" = 1 ] ||
                die "$1 host mode requires the audited mutating-command gate"
            [ -n "${RBOX_GNU_FIXTURE:-}" ] ||
                die "$1 host mode requires a disposable fixture"
            ;;
        '['|arch|b2sum|basename|cat|chroot|cksum|comm|dirname|echo|false|groups|hostid|md5sum|nice|nproc|numfmt|pathchk|printenv|pwd|readlink|realpath|seq|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum|sleep|stat|stdbuf|sum|sync|tac|tail|test|timeout|tr|true|tsort|tty|uname|unexpand)
            [ "${RBOX_GNU_ALLOW_HOST:-0}" = 1 ] ||
                die "refusing to run outside the apk.static chroot"
            ;;
        *) die "host mode is restricted to explicitly audited commands" ;;
    esac
fi
[ -d /opt/gnu/coreutils-9.11 ] || die "GNU Coreutils 9.11 oracle is not installed"
[ -x "$rbox" ] || die "Rbox chroot binary is not executable: $rbox"
[ -f "$manifest" ] || die "manifest is missing: $manifest"

lookup()
{
    awk -F '\t' -v wanted="$1" '
        $0 !~ /^#/ && NF >= 4 && $2 == wanted { print $0; found = 1; exit }
        END { if (!found) exit 1 }
    ' "$manifest"
}

oracle_for()
{
    command_name=$1 oracle_name=$2
    if [ -x "$gnu_prefix/bin/$oracle_name" ]; then
        printf '%s\n' "$gnu_prefix/bin/$oracle_name"
    elif [ -x "$gnu_build/$oracle_name" ]; then
        printf '%s\n' "$gnu_build/$oracle_name"
    elif [ "$command_name" = install ] && [ "$oracle_name" = install ] \
        && [ -x "$gnu_prefix/bin/ginstall" ]; then
        # Configure prefixes the build-tree program to avoid replacing the
        # host's bootstrap install.  The caller still links it under the
        # manifest's `install` name so set_program_name diagnostics are exact.
        printf '%s\n' "$gnu_prefix/bin/ginstall"
    else
        return 1
    fi
}

list_scope()
{
    awk -F '\t' '$0 !~ /^#/ && NF >= 4 { print $1 "\t" $2 "\t" $4 }' "$manifest"
}

audit_scope()
{
    tmp=$(mktemp -d /tmp/rbox-gnu-audit.XXXXXX) || exit 2
    trap 'rm -rf "$tmp"' EXIT HUP INT TERM
    "$rbox" --list >"$tmp/rbox-list" 2>"$tmp/rbox-list.err"
    status=$?
    [ "$status" -eq 0 ] || die "rbox --list failed with status $status"
    sort -u "$tmp/rbox-list" >"$tmp/rbox-list.sorted"

    required=0 registered=0 missing_rbox=0 available_oracle=0 missing_oracle=0
    while IFS="$(printf '\t')" read -r tier command_name oracle_name source_path; do
        case "$tier" in ''|'#'*) continue ;; esac
        required=$((required + 1))
        if grep -Fxq -- "$command_name" "$tmp/rbox-list.sorted"; then
            registered=$((registered + 1))
        else
            echo "MISSING RBOX: $command_name"
            missing_rbox=$((missing_rbox + 1))
        fi
        if oracle_for "$command_name" "$oracle_name" >/dev/null; then
            available_oracle=$((available_oracle + 1))
        else
            echo "MISSING ORACLE: $command_name ($oracle_name; $source_path)"
            missing_oracle=$((missing_oracle + 1))
        fi
    done <"$manifest"

    echo "Required commands: $required"
    echo "Registered in Rbox: $registered"
    echo "Available GNU oracles: $available_oracle"
    echo "Missing Rbox commands: $missing_rbox"
    echo "Missing GNU oracles: $missing_oracle"
    [ "$missing_rbox" -eq 0 ] && [ "$missing_oracle" -eq 0 ]
}

usage()
{
    echo "usage: test-gnu-coreutils.sh --list"
    echo "       test-gnu-coreutils.sh --audit"
    echo "       test-gnu-coreutils.sh COMMAND [ARG ...]"
    echo
    echo "Run only inside the apk.static-created Alpine chroot."
    echo "Set RBOX_GNU_STDIN to a file used as stdin for both programs."
    echo "Set RBOX_GNU_FIXTURE to a directory copied into both working trees."
    echo "Set RBOX_GNU_COMPARE_TREE=1 to compare resulting working trees."
    echo "Set RBOX_GNU_PREFIX_BYTES=N for a bounded comparison of endless output."
    echo "Set RBOX_GNU_SAME_CWD=1 for path-reporting commands such as pwd."
    echo "Set RBOX_GNU_LOGICAL_CWD=1 to provide a shared logical PWD symlink."
    echo "Set RBOX_GNU_POSIXLY_CORRECT=1 to test the POSIXLY_CORRECT environment."
    echo "Set RBOX_GNU_POSIX2_VERSION to provide _POSIX2_VERSION to both programs."
    echo "Set RBOX_GNU_LC_ALL or RBOX_GNU_TZ to override the shared C/UTC0 defaults."
    echo "Set RBOX_GNU_SHELL, RBOX_GNU_TERM, or RBOX_GNU_COLORTERM for both programs."
}

case ${1:-} in
    --list) list_scope; exit 0 ;;
    --audit) audit_scope; exit $? ;;
    -h|--help|'') usage; exit 0 ;;
esac

command_name=$1
shift
row=$(lookup "$command_name") || die "command is outside the pinned scope: $command_name"
oracle_name=$(printf '%s\n' "$row" | cut -f 3)
oracle=$(oracle_for "$command_name" "$oracle_name") ||
    die "GNU oracle is unavailable for $command_name ($oracle_name)"

stdin_file=${RBOX_GNU_STDIN:-/dev/null}
fixture=${RBOX_GNU_FIXTURE:-}
compare_tree=${RBOX_GNU_COMPARE_TREE:-0}
prefix_bytes=${RBOX_GNU_PREFIX_BYTES:-0}
same_cwd=${RBOX_GNU_SAME_CWD:-0}
logical_cwd=${RBOX_GNU_LOGICAL_CWD:-0}
posixly_correct=${RBOX_GNU_POSIXLY_CORRECT:-0}
[ -r "$stdin_file" ] || die "stdin fixture is not readable: $stdin_file"
if [ -n "$fixture" ]; then
    [ -d "$fixture" ] || die "fixture directory does not exist: $fixture"
fi
[ "$same_cwd" = 1 ] && [ "$compare_tree" = 1 ] &&
    die "RBOX_GNU_SAME_CWD and RBOX_GNU_COMPARE_TREE cannot be combined"
[ "$logical_cwd" = 1 ] && same_cwd=1

# GNU yes is intentionally endless.  Only a single option-like argument other
# than `--` is safe without a bound (help/version/invalid-option all exit).
# Refuse every other shape before either implementation can fill the chroot.
if [ "$command_name" = yes ] && [ "$prefix_bytes" -le 0 ] 2>/dev/null; then
    if [ "$#" -ne 1 ] || [ "$1" = -- ] || [ "${1#-}" = "$1" ] || [ "$1" = - ]; then
        die "yes requires RBOX_GNU_PREFIX_BYTES for potentially endless output"
    fi
fi

tmp=$(mktemp -d /tmp/rbox-gnu-diff.XXXXXX) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir "$tmp/gnu" "$tmp/rbox" "$tmp/gnu-bin" "$tmp/results" || exit 2
ln -s "$oracle" "$tmp/gnu-bin/$oracle_name" || exit 2
gnu_work=$tmp/gnu
rbox_work=$tmp/rbox
common_pwd=/tmp
if [ "$same_cwd" = 1 ]; then
    mkdir "$tmp/shared" || exit 2
    gnu_work=$tmp/shared
    rbox_work=$tmp/shared
    common_pwd=$tmp/shared
    if [ "$logical_cwd" = 1 ]; then
        ln -s "$tmp/shared" "$tmp/logical" || exit 2
        common_pwd=$tmp/logical
    fi
fi
if [ -n "$fixture" ] && [ "$same_cwd" = 1 ]; then
    "$gnu_prefix/bin/cp" -a "$fixture/." "$tmp/shared/" || exit 2
elif [ -n "$fixture" ]; then
    "$gnu_prefix/bin/cp" -a "$fixture/." "$tmp/gnu/" || exit 2
    "$gnu_prefix/bin/cp" -a "$fixture/." "$tmp/rbox/" || exit 2
fi

common_path="$tmp/gnu-bin:$gnu_prefix/bin:/usr/bin:/bin"
posix_assignment=
[ "$posixly_correct" = 1 ] && posix_assignment=POSIXLY_CORRECT=1
posix2_assignment=
[ "${RBOX_GNU_POSIX2_VERSION+x}" = x ] && posix2_assignment="_POSIX2_VERSION=$RBOX_GNU_POSIX2_VERSION"
shell_assignment=
term_assignment=
colorterm_assignment=
native_assignment=
loader_assignment=
locale_value=${RBOX_GNU_LC_ALL:-C}
timezone_value=${RBOX_GNU_TZ:-UTC0}
[ "${RBOX_GNU_SHELL+x}" = x ] && shell_assignment="SHELL=$RBOX_GNU_SHELL"
[ "${RBOX_GNU_TERM+x}" = x ] && term_assignment="TERM=$RBOX_GNU_TERM"
[ "${RBOX_GNU_COLORTERM+x}" = x ] && colorterm_assignment="COLORTERM=$RBOX_GNU_COLORTERM"
[ "${RBOX_GNU_NATIVE+x}" = x ] && native_assignment="_RBOX_TEST_NATIVE_COREUTILS=$RBOX_GNU_NATIVE"
[ "${RBOX_GNU_LD_LIBRARY_PATH+x}" = x ] && loader_assignment="LD_LIBRARY_PATH=$RBOX_GNU_LD_LIBRARY_PATH"
if [ "$prefix_bytes" -gt 0 ] 2>/dev/null; then
    (
        cd "$gnu_work" || exit 125
        env -i HOME=/tmp PATH="$common_path" LC_ALL="$locale_value" TZ="$timezone_value" USER=root LOGNAME=root PWD="$common_pwd" \
            ${posix_assignment:+"$posix_assignment"} \
            ${posix2_assignment:+"$posix2_assignment"} \
            ${shell_assignment:+"$shell_assignment"} ${term_assignment:+"$term_assignment"} \
            ${colorterm_assignment:+"$colorterm_assignment"} \
            ${loader_assignment:+"$loader_assignment"} \
            "$oracle_name" "$@" | head -c "$prefix_bytes"
    ) <"$stdin_file" >"$tmp/results/gnu.stdout" 2>"$tmp/results/gnu.stderr"
    gnu_status=$?
    (
        cd "$rbox_work" || exit 125
        env -i HOME=/tmp PATH="$common_path" LC_ALL="$locale_value" TZ="$timezone_value" USER=root LOGNAME=root PWD="$common_pwd" \
            ${native_assignment:+"$native_assignment"} \
            ${posix_assignment:+"$posix_assignment"} \
            ${posix2_assignment:+"$posix2_assignment"} \
            ${shell_assignment:+"$shell_assignment"} ${term_assignment:+"$term_assignment"} \
            ${colorterm_assignment:+"$colorterm_assignment"} \
            ${loader_assignment:+"$loader_assignment"} \
            "$rbox" "$command_name" "$@" | head -c "$prefix_bytes"
    ) <"$stdin_file" >"$tmp/results/rbox.stdout" 2>"$tmp/results/rbox.stderr"
    rbox_status=$?
else
    (
        cd "$gnu_work" || exit 125
        env -i HOME=/tmp PATH="$common_path" LC_ALL="$locale_value" TZ="$timezone_value" USER=root LOGNAME=root PWD="$common_pwd" \
            ${posix_assignment:+"$posix_assignment"} \
            ${posix2_assignment:+"$posix2_assignment"} \
            ${shell_assignment:+"$shell_assignment"} ${term_assignment:+"$term_assignment"} \
            ${colorterm_assignment:+"$colorterm_assignment"} \
            ${loader_assignment:+"$loader_assignment"} \
            "$oracle_name" "$@"
    ) <"$stdin_file" >"$tmp/results/gnu.stdout" 2>"$tmp/results/gnu.stderr"
    gnu_status=$?
    (
        cd "$rbox_work" || exit 125
        env -i HOME=/tmp PATH="$common_path" LC_ALL="$locale_value" TZ="$timezone_value" USER=root LOGNAME=root PWD="$common_pwd" \
            ${native_assignment:+"$native_assignment"} \
            ${posix_assignment:+"$posix_assignment"} \
            ${posix2_assignment:+"$posix2_assignment"} \
            ${shell_assignment:+"$shell_assignment"} ${term_assignment:+"$term_assignment"} \
            ${colorterm_assignment:+"$colorterm_assignment"} \
            ${loader_assignment:+"$loader_assignment"} \
            "$rbox" "$command_name" "$@"
    ) <"$stdin_file" >"$tmp/results/rbox.stdout" 2>"$tmp/results/rbox.stderr"
    rbox_status=$?
fi

failed=0
if [ "$gnu_status" -ne "$rbox_status" ]; then
    echo "STATUS differs: GNU=$gnu_status Rbox=$rbox_status"
    failed=1
fi
if ! cmp -s "$tmp/results/gnu.stdout" "$tmp/results/rbox.stdout"; then
    echo "STDOUT differs (byte counts; first 256 bytes, GNU then Rbox):"
    wc -c "$tmp/results/gnu.stdout" "$tmp/results/rbox.stdout"
    od -An -tx1 -N 256 "$tmp/results/gnu.stdout"
    od -An -tx1 -N 256 "$tmp/results/rbox.stdout"
    echo "STDOUT first textual differences:"
    diff -u "$tmp/results/gnu.stdout" "$tmp/results/rbox.stdout" | sed -n '1,80p'
    failed=1
fi
if ! cmp -s "$tmp/results/gnu.stderr" "$tmp/results/rbox.stderr"; then
    echo "STDERR differs (byte counts; first 256 bytes, GNU then Rbox):"
    wc -c "$tmp/results/gnu.stderr" "$tmp/results/rbox.stderr"
    od -An -tx1 -N 256 "$tmp/results/gnu.stderr"
    od -An -tx1 -N 256 "$tmp/results/rbox.stderr"
    echo "STDERR first textual differences:"
    diff -u "$tmp/results/gnu.stderr" "$tmp/results/rbox.stderr" | sed -n '1,80p'
    failed=1
fi
if [ "$compare_tree" = 1 ]; then
    # GNU diff diagnoses FIFOs instead of comparing them, even when both trees
    # contain the same FIFO.  Compare their relative paths explicitly, then
    # replace only the disposable result-tree copies with regular markers so
    # recursive content comparison can proceed without opening a pipe.
    (cd "$tmp/gnu" && find . -type p -print | LC_ALL=C sort) >"$tmp/results/gnu.fifos"
    (cd "$tmp/rbox" && find . -type p -print | LC_ALL=C sort) >"$tmp/results/rbox.fifos"
    if ! cmp -s "$tmp/results/gnu.fifos" "$tmp/results/rbox.fifos"; then
        echo "RESULTING FIFO SETS differ"
        diff -u "$tmp/results/gnu.fifos" "$tmp/results/rbox.fifos" | sed -n '1,80p'
        failed=1
    else
        while IFS= read -r fifo; do
            rm -- "$tmp/gnu/$fifo" "$tmp/rbox/$fifo"
            : >"$tmp/gnu/$fifo"
            : >"$tmp/rbox/$fifo"
        done <"$tmp/results/gnu.fifos"
    fi
    if ! diff --no-dereference -r "$tmp/gnu" "$tmp/rbox"; then
        echo "RESULTING FILE TREES differ"
        failed=1
    fi
fi

if [ "$failed" -eq 0 ]; then
    echo "PASS: $command_name (status/stdout/stderr byte-identical)"
else
    echo "FAIL: $command_name"
fi
exit "$failed"
