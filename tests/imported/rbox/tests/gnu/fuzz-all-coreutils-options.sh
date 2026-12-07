#!/usr/bin/env bash
# Randomized differential option coverage for every remaining Coreutils applet.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

if [[ ! -f /etc/apk/repositories ]]; then
    echo "fuzz-all-coreutils-options: refusing to run outside the apk.static chroot" >&2
    exit 2
fi

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
manifest=${RBOX_GNU_MANIFEST:-/src/tests/gnu/coreutils-9.11.tsv}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin
iterations=${RBOX_GNU_FUZZ_ITERATIONS:-100}
initial_seed=${RBOX_GNU_FUZZ_SEED:-20260822}
filter=${1:-remaining}

[[ -x $runner && -f $manifest ]] || exit 2
[[ $iterations =~ ^[1-9][0-9]*$ ]] || exit 2
[[ $initial_seed =~ ^[0-9]+$ ]] || exit 2
command -v perl >/dev/null 2>&1 || {
    echo "fuzz-all-coreutils-options: perl is required in the disposable chroot" >&2
    exit 2
}

# These commands already have richer, operand-aware grammars in
# fuzz-coreutils-options.sh. This suite covers every other manifest entry.
already_covered=' true false echo hostid whoami logname dirname link unlink tty printenv yes nproc arch sync pwd users groups basename sum pathchk coreutils base64 base32 basenc stdbuf b2sum dircolors pinky numfmt readlink mkfifo mknod mktemp nohup kill mkdir realpath truncate tee uptime runcon rm cat chcon chgrp chmod chown chroot comm '

fixture=$(mktemp -d /tmp/rbox-gnu-all-fuzz.XXXXXX) || exit 2
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
printf 'alpha beta gamma\nsecond line\n' >"$fixture/a"
printf 'zeta alpha beta\n' >"$fixture/b"
printf 'the quick brown fox\njumps over the lazy dog\n' >"$fixture/words"
printf 'the\nof\nand\n' >"$fixture/ignore"
printf 'quick\nbrown\nfox\n' >"$fixture/only"
printf ' \t\n' >"$fixture/breaks"
mkdir "$fixture/dir"
printf 'nested\n' >"$fixture/dir/file"
ln -s a "$fixture/link-a"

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

# Convert each option declaration from GNU --help into one or two concrete,
# self-contained argv tokens. Required values are attached, so the terminating
# --help/--version remains visible to getopt and no mutating action is reached.
option_tokens()
{
    # `false --help` intentionally exits 1 even though it prints its complete
    # help text.  Treat that status as data here; pipefail must not abort the
    # registry sweep before the remaining 104 commands are generated.
    { "$gnu/$1" --help 2>/dev/null || :; } | perl -ne '
      sub value {
        my ($meta, $name) = @_;
        return "/bin/true" if $meta =~ /COMMAND|PROGRAM/;
        return "TERM" if $meta =~ /SIGNAL/;
        return "never" if $meta =~ /WHEN/;
        return "literal" if $meta =~ /STYLE/;
        return "sha256" if $meta =~ /ALGORITHM/;
        return "%s" if $meta =~ /FORMAT/ && $name !~ /format$/;
        return "name" if $meta =~ /WORD|FORMAT|TYPE/;
        return "a" if $meta =~ /FILE|INPUT|OUTPUT|DIRECTORY|PATH/;
        return "none" if $meta =~ /MODE/;
        return "1";
      }
      next unless /^\s+(?:-|\+)/;
      s/^\s+//;
      my ($decl) = split /\s{2,}/, $_, 2;
      if ($decl =~ /\+FIRST/) { print "+1:2\n"; }
      if ($decl =~ /-COLS/) { print "-2\n"; }
      my ($short) = $decl =~ /(?:^|,\s*)(-[A-Za-z0-9])(?:,|\s|\[|$)/;
      my $long_had_argument = 0;
      while ($decl =~ /--([a-z0-9][a-z0-9-]*)(\[?=([A-Z][A-Z0-9_-]*)[^, ]*\]?)?/g) {
        my ($name, $arg, $meta) = ($1, $2, $3);
        if ($arg) {
          my $v = value($meta || "VALUE", $name);
          print "--$name=$v\n";
          print "--$name\n" if $arg =~ /^\[/;
          if ($short && !$long_had_argument) {
            print "$short$v\n";
            print "$short\n" if $arg =~ /^\[/;
          }
          $long_had_argument = 1;
        } else {
          print "--$name\n";
        }
      }
      print "$short\n" if $short && !$long_had_argument;
    ' | LC_ALL=C sort -u
}

pass=0
fail=0
commands=()
while IFS=$'\t' read -r tier command oracle source; do
    [[ -z $tier || $tier == \#* ]] && continue
    if [[ $filter == remaining && $already_covered == *" $command "* ]]; then
        continue
    fi
    if [[ $filter != remaining && $filter != all && $filter != "$command" ]]; then
        continue
    fi
    commands+=("$command")
done <"$manifest"
[[ ${#commands[@]} -gt 0 ]] || {
    echo "fuzz-all-coreutils-options: unknown selector: $filter" >&2
    exit 2
}

echo "GNU all-option fuzz: seed=$initial_seed iterations=$iterations commands=${#commands[@]}"
for command in "${commands[@]}"; do
    option_tokens "$command" >"$fixture/options"
    mapfile -t options <"$fixture/options"
    options+=(--unknown --help=x --version=x)
    # Give each command an independent random stream for direct reproduction.
    for byte in $(printf '%s' "$command" | od -An -tu1); do
        state=$(((state ^ byte) * 1103515245 + 12345 & 2147483647))
    done
    for ((iteration=1; iteration<=iterations; iteration++)); do
        rand_below 8
        count=$((REPLY + 1))
        argv=()
        for ((index=0; index<count; index++)); do
            rand_below "${#options[@]}"
            argv+=("${options[$REPLY]}")
        done
        rand_below 4
        if ((REPLY == 0)); then argv+=(--version); else argv+=(--help); fi
        prefix=()
        # GNU yes recognizes --help/--version only as a sole operand; random
        # combinations are otherwise intentionally endless output strings.
        [[ $command == yes ]] && prefix=(env RBOX_GNU_PREFIX_BYTES=4096)
        if RBOX_GNU_FIXTURE="$fixture" "${prefix[@]}" "$runner" "$command" "${argv[@]}"; then
            pass=$((pass + 1))
        else
            printf 'FUZZ FAIL seed=%s command=%q iteration=%d argv=' \
                "$initial_seed" "$command" "$iteration"
            printf ' %q' "${argv[@]}"
            printf '\n'
            fail=$((fail + 1))
        fi
    done
done

echo "GNU all-option fuzz: $pass pass, $fail fail (seed=$initial_seed)"
((fail == 0))
