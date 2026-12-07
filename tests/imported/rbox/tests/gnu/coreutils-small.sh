#!/bin/sh
# Exhaustive GNU Coreutils 9.11 option-surface checks for completed small ports.
# Run only inside the apk.static-created Alpine chroot.
set -u

[ -f /etc/apk/repositories ] || { echo "coreutils-small: chroot required" >&2; exit 2; }
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin
[ -x "$runner" ] && [ -x "$rbox" ] || exit 2

pass=0 fail=0
check(){ if "$runner" "$@"; then pass=$((pass+1)); else fail=$((fail+1)); fi; }
check_prefix(){ if RBOX_GNU_PREFIX_BYTES=4096 "$runner" "$@"; then pass=$((pass+1)); else fail=$((fail+1)); fi; }

check true
check true --help
check true --version
check true --help ignored
check false
check false --help
check false --version
check false --help ignored

check echo
check echo hello world
check echo '' ''
check echo -n hello
check echo -nnn hello world
check echo -e 'a\nb' 'c\td'
check echo -e '\a\b\e\f\r\t\v\\'
check echo -e '\c' ignored
check echo -e 'before\cafter' ignored
check echo -e '\x0\x41\x4a\xz'
check echo -e '\0\00\000\0000\0123\0777'
check echo -e '\1\12\123\1234\8\E'
check echo -e -E 'a\nb'
check echo -E -e 'a\nb'
check echo -neE 'a\nb'
check echo -Een 'a\nb'
check echo -nex value
check echo - value
check echo -- value
check echo --help
check echo --version
check echo --hel
check echo --help extra
check echo extra --help
check echo --version extra
RBOX_GNU_POSIXLY_CORRECT=1 check echo
RBOX_GNU_POSIXLY_CORRECT=1 check echo --help
RBOX_GNU_POSIXLY_CORRECT=1 check echo -e 'a\nb'
RBOX_GNU_POSIXLY_CORRECT=1 check echo -n -e 'a\nb'
RBOX_GNU_POSIXLY_CORRECT=1 check echo -n -E 'a\nb'
RBOX_GNU_POSIXLY_CORRECT=1 check echo -nfoo 'a\tb'

check arch
check arch --help
check arch --hel
check arch --version
check arch --vers
check arch extra
check arch -
check arch -x
check arch --unknown
check arch extra --version --help

# GNU hostname deliberately has no legacy net-tools/BusyBox query options.
# Do not exercise its single-NAME success path here: chroot does not isolate
# the UTS namespace, so a privileged sethostname could alter the host.
check hostname
check hostname --help
check hostname --version
check hostname -f
check hostname --unknown
check hostname --help=x
check hostname --version=x
check hostname one two
check hostname -- one two
check hostname first --help
check hostname first --version
check hostname first --unknown

# Every GNU uname field and long alias, plus grouping, abbreviation,
# ambiguity, permutation, delimiter, and diagnostic behavior.
check uname
for option in -a -s -n -r -v -m -p -i -o -asnrvmpio \
    --all --kernel-name --sysname --nodename --kernel-release --release \
    --kernel-version --machine --processor --hardware-platform \
    --operating-system --help --version --sys --node --mach --proc --oper; do
    check uname "$option"
done
check uname --kernel
check uname --k
check uname --h
check uname --all=x
check uname --unknown
check uname -x
check uname -sx
check uname operand
check uname operand --help
check uname operand --version
check uname operand -a
check uname -- operand
check uname -- --help
check uname one two

# GNU nice: obsolete numeric syntax, modern adjustment syntax, clamping,
# option diagnostics, command status propagation, and exec failures.
check nice
check nice --help
check nice --version
check nice -n
check nice -n x
check nice -n 1
check nice -n+1
check nice -5
check nice --5
check nice -+5
check nice --adjustment=1
check nice --a=1
check nice --adjustment
check nice --a
check nice --help=x
check nice --version=x
check nice --unknown
check nice -x
check nice -vn
check nice /bin/true
check nice /bin/false
check nice -- /bin/true
check nice -n 0 /bin/true
check nice -n1 /bin/false
check nice --adjustment=1 /bin/true
check nice --a=-1 /bin/true
check nice -999 /bin/true
check nice --999 /bin/true
check nice -n 999 /bin/true
check nice -n -999 /bin/true
check nice no-such-rbox-nice-command
check nice /tmp
check nice -- -x
check nice /bin/echo -n hello

check rmdir
check rmdir --help
check rmdir --version
check rmdir -p
check rmdir -v
check rmdir --parents
check rmdir --path
check rmdir --verbose
check rmdir --ignore-fail-on-non-empty
check rmdir --p
check rmdir --par
check rmdir --i
check rmdir --v
check rmdir --unknown
check rmdir -x
check rmdir -pv
check rmdir --help=x
check rmdir --version=x

check sleep
check sleep --help
check sleep --version
check sleep -x
check sleep --unknown
check sleep --help=x
check sleep --version=x
check sleep 0
check sleep 0s
check sleep 0m
check sleep 0h
check sleep 0d
check sleep .0
check sleep 0.
check sleep +0
check sleep -- -0
check sleep 00e999
check sleep 0x0p999
check sleep 0e-9999
check sleep 0.0000000001
check sleep 0.000001s
check sleep 0.000001m
check sleep 0.000000001d
check sleep 0 0s 0m 0h 0d
check sleep -- 0 -0 +0
check sleep nan
check sleep NaN
check sleep -- -1
check sleep -1
check sleep 0x
check sleep 0ms
check sleep ''
check sleep ' 0'
check sleep '0 '
check sleep 0,0
check sleep bad worse
check sleep infinity bad
check sleep 1e999 bad
check sleep 0 --help
check sleep 0 --version
check sleep 0 -- --help
check sleep --

# GNU readlink: complete option grammar, abbreviations, conflicts,
# permutation, POSIX parsing, delimiters, and diagnostic policy.
check readlink
check readlink --help
check readlink --version
check readlink --help=x
check readlink --version=x
check readlink --canonicalize
check readlink --canonicalize-existing
check readlink --canonicalize-missing
check readlink --no-newline
check readlink --quiet
check readlink --silent
check readlink --verbose
check readlink --zero
check readlink --canon
check readlink --canonicalize-e
check readlink --canonicalize-m
check readlink --no
check readlink --q
check readlink --s
check readlink --verb
check readlink --z
check readlink --c
check readlink --canonicalize-
check readlink --v
check readlink --unknown
check readlink -x
check readlink -efmnqsvz
check readlink --canonicalize=x
check readlink --verbose=x
check readlink missing
check readlink -v missing
check readlink -v -q missing
check readlink -q -v missing
check readlink -n missing another
check readlink -zn missing
check readlink missing --help
check readlink missing --version
check readlink missing -- -v
RBOX_GNU_POSIXLY_CORRECT=1 check readlink missing
RBOX_GNU_POSIXLY_CORRECT=1 check readlink -q missing
RBOX_GNU_POSIXLY_CORRECT=1 check readlink missing --help
RBOX_GNU_POSIXLY_CORRECT=1 check readlink missing -q

for command in hostid whoami logname; do
    check "$command"
    check "$command" --help
    check "$command" --hel
    check "$command" --version
    check "$command" --vers
    check "$command" extra
    check "$command" -
    check "$command" -x
    check "$command" --unknown
    check "$command" operand --version --help
done

check dirname foo/bar /usr/bin/
check dirname -z foo/bar
check dirname -zz foo/bar
check dirname --zero foo/bar
check dirname --z foo/bar
check dirname foo/bar -z
check dirname -- foo/bar -z
check dirname --help
check dirname --version
check dirname
check dirname -x foo
check dirname --unknown foo

check link --help
check link --version
check link
check link a
check link a b c
check link missing new
check link - new
check link -x
check link '' dir/file missing --hel
check unlink --help
check unlink --version
check unlink
check unlink a b
check unlink missing
check unlink -
check unlink -x

fixture=$(mktemp -d /tmp/rbox-gnu-small.XXXXXX) || exit 2
readlink_fixture=$(mktemp -d /tmp/rbox-gnu-readlink.XXXXXX) || exit 2
trap 'rm -rf "$fixture" "$readlink_fixture"' EXIT HUP INT TERM
printf data >"$fixture/a"
: >"$fixture/empty"
mkdir "$fixture/dir"
head -c 1023 /dev/zero >"$fixture/bytes1023"
head -c 1025 /dev/zero >"$fixture/bytes1025"

mkdir "$fixture/rmdir-empty" "$fixture/rmdir-a" "$fixture/rmdir-b"
mkdir -p "$fixture/rmdir-nonempty" "$fixture/rmdir-parent/a/b/c" \
    "$fixture/rmdir-partial/a/b/c" "$fixture/rmdir-ignore/a/b/c" \
    "$fixture/rmdir-verbose/a/b/c" "$fixture/rmdir-double/a/b/c" \
    "$fixture/rmdir-target" "$fixture/-rmdir-dash"
printf x >"$fixture/rmdir-nonempty/file"
printf x >"$fixture/rmdir-file"
printf x >"$fixture/rmdir-partial/a/file"
printf x >"$fixture/rmdir-ignore/a/file"
ln -s rmdir-target "$fixture/rmdir-link"

# Read-only canonicalization graph: relative, absolute, dangling, recursive,
# cyclic, parent-relative, trailing-separator, and >40-link acyclic cases.
mkdir -p "$readlink_fixture/readlink-dir/sub"
printf payload >"$readlink_fixture/readlink-file"
printf nested >"$readlink_fixture/readlink-dir/sub/file"
ln -s readlink-file "$readlink_fixture/readlink-relative"
ln -s /tmp "$readlink_fixture/readlink-absolute"
ln -s readlink-dir "$readlink_fixture/readlink-directory"
ln -s readlink-missing "$readlink_fixture/readlink-broken"
ln -s readlink-self "$readlink_fixture/readlink-self"
ln -s readlink-cycle-b "$readlink_fixture/readlink-cycle-a"
ln -s readlink-cycle-a "$readlink_fixture/readlink-cycle-b"
ln -s 'readlink-dir/../readlink-file' "$readlink_fixture/readlink-dotdot"
ln -s ../readlink-file "$readlink_fixture/readlink-dir/up-file"
ln -s 'readlink-file/' "$readlink_fixture/readlink-file-slash"
chain=0
while [ "$chain" -lt 50 ]; do
    next=$((chain + 1))
    ln -s "readlink-chain-$next" "$readlink_fixture/readlink-chain-$chain"
    chain=$next
done
ln -s readlink-file "$readlink_fixture/readlink-chain-50"

check_readlink()
{
    if RBOX_GNU_SAME_CWD=1 RBOX_GNU_FIXTURE="$readlink_fixture" "$runner" readlink "$@"; then
        pass=$((pass+1))
    else
        fail=$((fail+1))
    fi
}
check_readlink readlink-relative
check_readlink -n readlink-relative
check_readlink -z readlink-relative
check_readlink -v readlink-file
check_readlink readlink-relative readlink-broken readlink-directory
check_readlink -z readlink-relative readlink-directory
check_readlink -n readlink-relative readlink-directory
check_readlink -- readlink-relative
check_readlink readlink-relative --zero
check_readlink -f readlink-file
check_readlink -e readlink-file
check_readlink -m readlink-file
check_readlink -f readlink-relative
check_readlink -e readlink-relative
check_readlink -m readlink-relative
check_readlink -f readlink-absolute
check_readlink -e readlink-directory/sub/file
check_readlink -m readlink-directory/sub/missing
check_readlink -f readlink-broken
check_readlink -e readlink-broken
check_readlink -m readlink-broken
check_readlink -f readlink-missing
check_readlink -e readlink-missing
check_readlink -m readlink-missing
check_readlink -f readlink-dotdot
check_readlink -e readlink-dotdot
check_readlink -m readlink-dotdot
check_readlink -f readlink-dir/up-file
check_readlink -e readlink-dir/up-file
check_readlink -m readlink-dir/up-file
check_readlink -f readlink-chain-0
check_readlink -e readlink-chain-0
check_readlink -m readlink-chain-0
check_readlink -f readlink-self
check_readlink -e readlink-cycle-a
check_readlink -m readlink-self
check_readlink -m readlink-cycle-a/sub/../leaf
check_readlink -f readlink-file/
check_readlink -f readlink-file/.
check_readlink -f readlink-file/..
check_readlink -m readlink-file/
check_readlink -m readlink-file/.
check_readlink -m readlink-file/..
check_readlink -f readlink-file-slash
check_readlink -m readlink-file-slash
check_readlink -f readlink-missing/
check_readlink -f readlink-missing/.
check_readlink -f readlink-missing/..
check_readlink -m readlink-missing/.
check_readlink -m readlink-missing/..
check_readlink -ef readlink-broken
check_readlink -fe readlink-broken
check_readlink -fm readlink-missing/child
check_readlink -mf readlink-missing/child
check_readlink --canonicalize-existing --canonicalize-missing readlink-broken
check_readlink --canonicalize-missing --canonicalize-existing readlink-broken
if RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_SAME_CWD=1 RBOX_GNU_FIXTURE="$readlink_fixture" \
    "$runner" readlink readlink-relative --zero; then
    pass=$((pass+1))
else
    fail=$((fail+1))
fi
for args in 'rmdir-empty' 'rmdir-a rmdir-b' 'rmdir-nonempty' 'rmdir-missing' \
    'rmdir-file' '-p rmdir-parent/a/b/c' '-p rmdir-partial/a/b/c' \
    '-p --ignore-fail-on-non-empty rmdir-ignore/a/b/c' '-v rmdir-empty' \
    '-pv rmdir-verbose/a/b/c' 'rmdir-empty/' 'rmdir-link/' \
    '--ignore-fail-on-non-empty rmdir-missing' 'rmdir-empty --verbose' \
    '-- -rmdir-dash' '-p rmdir-double/a//b/c/'; do
    # Intentional word splitting supplies the displayed argument vectors.
    # shellcheck disable=SC2086
    if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" rmdir $args; then
        pass=$((pass+1))
    else
        fail=$((fail+1))
    fi
done

if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" link a b; then pass=$((pass+1)); else fail=$((fail+1)); fi
if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" unlink a; then pass=$((pass+1)); else fail=$((fail+1)); fi

check tty
check tty -s
check tty -ss
check tty --silent
check tty --s
check tty --quiet
check tty --q
check tty --help
check tty --version
check tty extra
check tty -x
check tty -ss --quiet extra '' - -x

check printenv
check printenv HOME PATH
check printenv HOME RBOX_GNU_MISSING PATH
check printenv -0 HOME PATH
check printenv -00 HOME
check printenv --null HOME
check printenv --n HOME
check printenv --help
check printenv --version
check printenv -x
check printenv HOME -0
check printenv A=B

check_prefix yes
check_prefix yes alpha beta
check_prefix yes -- --help
check_prefix yes 'a b' y y -x ''
check_prefix yes 'a b' --hel
check yes --help
check yes --version
check yes -x

check nproc
check nproc --all
check nproc --a
check nproc --ignore=1
check nproc --ignore 1
check nproc --i=999999
check nproc --help
check nproc --version
check nproc --ignore
check nproc --ignore=x
check nproc extra
check nproc 0 --ignore=x --ignore=+1 --all - extra -1
check nproc --all '' --ignore -- --ignore=+1

check sync
check sync --help
check sync --version
check sync -d
check sync -f
check sync -df a
check sync --data --file-system a
check sync -x
check sync --data=x a
check sync missing
if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" sync a empty dir/file; then pass=$((pass+1)); else fail=$((fail+1)); fi
if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" sync -d a empty; then pass=$((pass+1)); else fail=$((fail+1)); fi
if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 "$runner" sync -f a dir; then pass=$((pass+1)); else fail=$((fail+1)); fi

check_pwd(){ if RBOX_GNU_SAME_CWD=1 RBOX_GNU_LOGICAL_CWD=1 "$runner" pwd "$@"; then pass=$((pass+1)); else fail=$((fail+1)); fi; }
check_pwd
check_pwd -L
check_pwd -P
check_pwd -LP
check_pwd -PL
check_pwd --logical
check_pwd --l
check_pwd --physical
check_pwd --p
check_pwd operand --logical second
check_pwd -- operand -L
check_pwd --help
check_pwd --version
check_pwd --logical=x
check_pwd -LPx

check users
check users /tmp/does-not-exist
check users ''
check users one two
check users -- one
check users -- --help
check users operand --help
check users --version
check users --help=x
check users -xy
users_newline=$(printf 'a\nb')
users_tab=$(printf 'a\tb')
check users first "$users_newline"
check users first "$users_tab"
check users first "a'b"
check users first 'a\b'

check groups
check groups root
check groups root nobody
check groups missing
check groups root missing nobody
check groups -- root
check groups operand --help
check groups -- --help
check groups --version
check groups --help=x
check groups -xy
check groups first "$users_newline"

check basename /usr/bin/sort
check basename include/stdio.h .h
check basename -s .h include/stdio.h
check basename -a any/str1 any/str2
check basename -z /usr/bin/sort
check basename -azs.h one.h two.h
check basename --multiple one two
check basename --suffix=.h one.h two.h
check basename --suffix .h one.h two.h
check basename operand --help
check basename -- operand --help
check basename ''
check basename // /
check basename one two three
check basename --help
check basename --version
check basename -s
check basename --suffix
check basename --s
check basename --zero=x one
check basename -ax one

check_sum(){ if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" "$runner" sum "$@"; then pass=$((pass+1)); else fail=$((fail+1)); fi; }
check_sum
check_sum a
check_sum empty
check_sum a empty bytes1023 bytes1025
check_sum -r a
check_sum -s a
check_sum --sysv a
check_sum --s a
check_sum -rs a
check_sum -sr a
check_sum a -s empty
check_sum a --sysv empty -r bytes1025
check_sum -- -s
check_sum -
check_sum a - empty
check_sum dir
check_sum missing
check_sum 'a b'
check_sum --help
check_sum --hel
check_sum --version
check_sum --vers
check_sum a --help
check_sum -- --help
check_sum -x
check_sum --unknown
check_sum --sysv=x
RBOX_GNU_POSIXLY_CORRECT=1 check_sum a -s empty

pathchk_name14=abcdefghijklmn
pathchk_name15=abcdefghijklmno
pathchk_path255=$(head -c 255 /dev/zero | tr '\0' a)
pathchk_path256=$(head -c 256 /dev/zero | tr '\0' a)
check pathchk .
check pathchk missing/path
check pathchk -p portable/name-1._
check pathchk -p "$pathchk_name14"
check pathchk -p "$pathchk_name15"
check pathchk -p 'a b'
check pathchk -p 'a:b'
check pathchk -p "$pathchk_path255"
check pathchk -p "$pathchk_path256"
check pathchk -P ''
check pathchk -P -- -foo
check pathchk -P a/-b
check pathchk -pP valid/name
check pathchk --portability valid/name
check pathchk --p valid/name
check pathchk --portability '' -foo 'bad name'
check pathchk operand -p --help
check pathchk -- operand -P
check pathchk
check pathchk --help
check pathchk --version
check pathchk -x name
check pathchk -pPx name
check pathchk --unknown name
check pathchk --portability=x name

check coreutils
check coreutils operand
check coreutils --help
check coreutils --hel
check coreutils --version
check coreutils --vers
check coreutils operand --help second
check coreutils operand --version second
check coreutils -- operand --help
check coreutils -x
check coreutils --unknown
check coreutils --help=x
check coreutils --version=x
check coreutils --coreutils-prog=echo hello
check coreutils --coreutils-prog=pathchk -p name
check coreutils --coreutils-prog=missing argument
check coreutils --coreutils-prog=
check coreutils --coreutils-prog-shebang=echo script argument
check coreutils --coreutils-prog-shebang=echo
check coreutils --coreutils-prog
check coreutils operand --coreutils-prog=echo

printf 'YWxwaGEKYmV0YQo=' >"$fixture/base64-encoded"
printf 'MFWHA2DBBIWGE5DBAAFA====' >"$fixture/base32-encoded"
check_codec(){
    input=$1
    shift
    if RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" "$runner" "$@"; then
        pass=$((pass+1))
    else
        fail=$((fail+1))
    fi
}
for command in base64 base32; do
    check_codec a "$command"
    check_codec a "$command" -w0
    check_codec a "$command" -w1
    check_codec a "$command" -w5
    check_codec a "$command" -w 12
    check_codec a "$command" --wrap=0
    check_codec a "$command" --decode --ignore-garbage
    check_codec a "$command" --help
    check_codec a "$command" --version
    check_codec a "$command" --unknown
    check_codec a "$command" -w
    check_codec a "$command" --wrap=-1
    check_codec a "$command" a b
done
check_codec base64-encoded base64 -d
check_codec base64-encoded base64 -di
check_codec base32-encoded base32 -d
check_codec base32-encoded base32 -di

for encoding in base64 base64url base58 base32 base32hex base16 base2msbf base2lsbf z85; do
    check_codec a basenc --"$encoding"
    check_codec a basenc --"$encoding" -w0
    check_codec a basenc --"$encoding" -w1
done
check_codec a basenc
check_codec a basenc --base16 --base64
check_codec a basenc --base
check_codec a basenc --base6
check_codec a basenc --base16=x
check_codec a basenc --base16 a b
check_codec a basenc --help
check_codec a basenc --version
check_codec a basenc --unknown

(cd "$fixture" && "$gnu/b2sum" a >b2-list && "$gnu/b2sum" --tag a >b2-tag && "$gnu/b2sum" -l8 a >b2-short)
cp "$fixture/b2-list" "$fixture/b2-mixed"
printf 'junk\n' >>"$fixture/b2-mixed"
printf 'junk\n' >"$fixture/b2-bad"
for args in '' 'a' 'empty' 'a empty' '-b a' '-t a' '-bt a' '-tb a' '-l8 a' \
    '-l 256 a' '--length=0 a' '--length=512 a' '--tag a' '--tag -l8 a' \
    '-z a' '-bz a' 'a --tag' '-- a' '--help' '--version' '--length=1' \
    '--length=7' '--length=520' '--length=x' '--length' '--tag --text' \
    '--check --zero' '--check --tag' '--check --binary' '--ignore-missing' \
    '--quiet' '--status' '--strict' '--warn' '-x' '--unknown' '--s' '--st' '--t' \
    '--binary=x' '--q=x' '--=x'; do
    # Intentional word splitting supplies the displayed argument vectors.
    # shellcheck disable=SC2086
    check_codec a b2sum $args
done
check_codec a b2sum --length=x --version=x missing --strict
check_codec a b2sum -b --warn -cw --length=x --unknown --length --text --length -bl256 -b
check_codec a b2sum --length=x -bl256 a b2-mixed empty
check_codec a b2sum -lx --length=+8 --unknown --length=8
check_codec a b2sum -l -c --i --q=x --binary=x
check_codec a b2sum --status -l1 -l --t --q b2-mixed missing --check --help
check_codec a b2sum --length --v -lx - --text --ignore-missing
check_codec a b2sum -lx -xy --b --length=520 --status --text -lx -b a
check_codec a b2sum -l --unknown -l7 --binary -cl8 --q=x --help
for args in '-c b2-list' '-c b2-tag' '-c b2-short' '-c b2-bad' '-cw b2-mixed' \
    '-c --strict b2-mixed' '-c --quiet b2-list' '-c --status b2-list' \
    '-c --length=8 b2-list'; do
    # shellcheck disable=SC2086
    check_codec a b2sum $args
done

printf '%s\n' 'DIR 01;34' '.foo 02' '*~ 03' 'LEFT x:y=z' \
    'RIGHT a\:b^:c' "END apostrophe's" 'OPTIONS ignored' >"$fixture/dircolors-simple"
printf '%s\n' 'DIR 00' 'TERM xterm*' 'DIR 01' '.x 02' 'TERM dumb' \
    'DIR 03' 'COLORTERM true*' 'SOCK 04' >"$fixture/dircolors-terms"
printf '%s\n' 'TERM xterm*' 'BOGUS 01' >"$fixture/dircolors-unknown"
printf '%s\n' 'DIR' 'TERM' '.foo' >"$fixture/dircolors-missing"
for args in '' -b -c -p --print-ls-colors --help --version -bc -cb -bp -cp \
    '-p --print-ls-colors' '-p file' 'a b' -x --unknown --p --c --s --sh \
    --bourne --c-shell --help=x; do
    # shellcheck disable=SC2086
    check dircolors $args
done
RBOX_GNU_SHELL=/bin/sh check dircolors
RBOX_GNU_SHELL=/bin/tcsh check dircolors
RBOX_GNU_SHELL=/bin/sh check dircolors dircolors-simple
check dircolors -b dircolors-simple
check dircolors -c dircolors-simple
check dircolors --print-ls-colors dircolors-simple
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=xterm-256color check dircolors dircolors-terms
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=dumb check dircolors dircolors-terms
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=dumb RBOX_GNU_COLORTERM=truecolor check dircolors dircolors-terms
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=xterm-256color check dircolors dircolors-unknown
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=dumb check dircolors dircolors-unknown
RBOX_GNU_SHELL=/bin/sh check dircolors dircolors-missing
RBOX_GNU_SHELL=/bin/sh RBOX_GNU_TERM=xterm-256color check dircolors --help --bourne-shell

for args in '' root 'nobody missing' '-l root' '-l root nobody' -l -s -f -w -i -q \
    -b -h -p -fw -wiq '-ls root' -sl --lookup --loo --lookup=x --help \
    --version -x --unknown '-- root' 'root -q'; do
    # shellcheck disable=SC2086
    check pinky $args
done

# GNU Coreutils 9.11 numfmt: every documented option plus interacting numeric,
# field, delimiter, padding, format, error-policy, stream, and limit behavior.
for args in '' 0 1234 1.25 .5 '1.' '1e9' 915339622755539213 \
    '-- -1234' '--from=si 1K' '--from=iec 1K' '--from=auto 1Ki' \
    '--from=iec-i 1Ki' '--from=iec-i 12M' '--from-unit=512 4' \
    '--from-unit=Ki 30' '--to-unit=512 2048' '--to=si 999' '--to=si 1000' \
    '--to=si 9999' '--to=iec 1025' '--to=iec-i 2048' \
    '--to=si --round=up 3501' '--to=si --round=down 3501' \
    '--to=si --round=nearest 3550' '--to-unit=1024 --round=towards-zero -- -6000.00' \
    '--padding=10 5' '--padding=-10 5' '--format=%06f 1234' \
    '--format=--%10.2f-- 12.3' '--format=%%x%f%%y 1' \
    '--suffix=Foo --to=si 7000Foo' '--unit-separator=__ --to=iec-i 2048' \
    '-d, --field=2 --to=si 1,1000,2' '--field=2-4 --to=si 1000 2000 3000 4000 5000' \
    '--field=1,2 4 --to=si 1000 2000 3000 4000' '--field=- --to=si 1000 2000' \
    '--invalid=fail abc 1000 bad' '--invalid=warn abc 1000' '--invalid=ignore abc' \
    '--debug --to=si 1000' '--debug --grouping --from=si 4K' \
    '--from=si --to=si 999Q' '--from=si --to=si 1000Q' \
    '--to=si 6543219876543210000000000000000000' \
    '--from=si 4MJ' '--from=auto 4MiJ' '-d: --from=si --unit-separator=  5 K:2' \
    '--fro=si 1' '--from' '--to=x 1' '--round=x 1' '--invalid=x 1' \
    '--from-unit=0 1' '--padding=0 1' '--delimiter=ab 1' '--field=0 1' \
    '--field=3-2 1' '--field=A 1' '--field=1 --field=2 1' '--header=0' \
    '--grouping --to=si 1' '--grouping --format=%f 1' '--format=x 1' \
    '--format=%d 1' '--format=%f%f 1' '--format=% 1' '--format=%.-1f 1' \
    '--help' '--version' '-d' '-x' '--unknown' '--help=x' 'operand --version'; do
    # Intentional word splitting supplies the displayed argument vectors.
    # shellcheck disable=SC2086
    check numfmt $args
done
printf 'name value other\na 1000 x\nb 2048 y\n' >"$fixture/numfmt-lines"
printf 'head\0a,1000\0b,2000\0' >"$fixture/numfmt-nul"
printf '1000\n2K\nbad\n3000' >"$fixture/numfmt-mixed"
check numfmt --delimiter 0 --format=%.2f 915339622755539213 --padding=-8 \
    915339622755539213 999 --unit-separator=:: 1024 --field=1,3-
check_codec numfmt-lines numfmt --header --field=2 --to=si
check_codec numfmt-lines numfmt --header=2 --field=2 --to=iec
check_codec numfmt-nul numfmt -z --header -d, --field=2 --to=si
check_codec numfmt-mixed numfmt --invalid=fail --from=auto --to=si

check stdbuf
check stdbuf --help
check stdbuf --version
check stdbuf -oL
check stdbuf -iL /bin/true
check stdbuf -o
check stdbuf --output
check stdbuf -x
check stdbuf --unknown
check stdbuf -o1
check stdbuf -o1 missing-command
check stdbuf -o1 /tmp
check stdbuf -o1 /bin/true
check stdbuf -o1 /bin/false
check stdbuf -o1 /bin/echo hello -oL
check stdbuf -- -o1 /bin/true
for mode in L 0 00 1 1K 1KB 1KiB 1k 1kB 1M 1MB 1MiB 1G K KB KD -1 +1 ' 1K' '1K ' x 1x Kx 'K ' 1R 1Q 9223372036854775807 9223372036854775808 18446744073709551615 18446744073709551616; do
    check stdbuf -o"$mode" /bin/true
done
check stdbuf -i0 -oL -e0 /bin/sh -c 'printf "ok\n"'

OMP_NUM_THREADS=7 OMP_THREAD_LIMIT=3 "$gnu/nproc" >"$fixture/gnu-nproc"
OMP_NUM_THREADS=7 OMP_THREAD_LIMIT=3 "$rbox" nproc >"$fixture/rbox-nproc"
if cmp -s "$fixture/gnu-nproc" "$fixture/rbox-nproc"; then
    echo "PASS: nproc OpenMP override byte-identical"; pass=$((pass+1))
else
    echo "FAIL: nproc OpenMP override"; fail=$((fail+1))
fi

echo "GNU Coreutils small batch: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
