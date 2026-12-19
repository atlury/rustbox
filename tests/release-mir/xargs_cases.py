"""Check dispatch, stop and drain in each installed Linux profile."""
import shutil, sys
from pathlib import Path
from stream_cases import fixture, guests
from launch_path import observations


def prepare(root, arch, stage, packages):
    fixture(packages,root,arch)
    binary = proofs/arch/"build"/(arch+"-unknown-linux-musl")/"release/rustbox-primitives"
    if (stage/"xargs").read_bytes()!=binary.read_bytes():
        raise ValueError((stage,"xargs differs from proof build"))
    shutil.copy(stage/"xargs",root/"xargs")
    data = bytes(range(1,256))*129
    (root/"binary").write_bytes(data+b"\0")
    (root/"want-binary").write_bytes(data+b"\n")
    (root/"init").write_text(r"""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL-$i; exec /bin/busybox sleep 100' EXIT
i=setup
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /
# The second child succeeds. It cannot erase an earlier failure.
i=0
while test "$i" -lt 256; do
    rc=0
    echo "$i 0" | /xargs -n1 /bin/sh -c 'echo "$1"; exit "$1"' sh >calls 2>err || rc=$?
    echo EXIT "$i" "$rc" "$($B wc -l <calls)"
    if test "$i" = 255; then test -s err; else test ! -s err; fi
    i=$((i+1))
done
check() {
    i=$1
    shift
    rc=0
    /xargs "$@" >calls 2>err || rc=$?
    echo CASE "$i" "$rc" "$($B wc -l <calls)"
}
check missing /not-present </dev/null
test -s err
echo data >plain
check denied /plain </dev/null
test -s err
check empty /bin/busybox echo </dev/null
check skip -r /bin/busybox echo </dev/null
printf 'one\000\000two\000' >items
check nul -0 -r -n1 /bin/busybox echo <items
printf 'one\n\ntwo\n' >want
$B cmp calls want
echo 'a b c' >items
check signal -n1 /bin/sh -c 'echo "$1"; kill -TERM $$' sh <items
test -s err
# A second job stops admission. The first may only finish after the second
# has started. Neither the third job nor a premature return is acceptable.
for stop in exit signal; do
    $B rm -f started drained
    check "$stop-parallel" -P2 -n1 /bin/sh -c '
        echo "$1"
        case "$1" in
            a) while ! test -e started; do /bin/busybox sleep .01; done
               /bin/busybox sleep .1; echo done >drained; exit 7;;
            b) echo ready >started; if test "$0" = exit; then exit 255; fi; kill -TERM $$;;
        esac' "$stop" <items
    test -s err
    test -s drained
    test "$($B sort calls)" = "$(printf 'a\nb')"
done
printf "a\n'unclosed" >items
check malformed -P2 -n1 /bin/sh -c '/bin/busybox sleep .1; echo "$1" >joined; echo "$1"' sh <items
test -s err
test "$($B cat joined)" = a
# The archived argument cases, with exact output and diagnostics.
i=arguments
export PATH=/bin
for cmd in echo true false; do $B ln -s busybox /bin/$cmd; done
echo 'hello world' | /xargs >calls
test "$($B cat calls)" = 'hello world'
echo "'hello world' end" | /xargs -n1 echo >calls
test "$($B cat calls)" = "$(printf 'hello world\nend')"
echo test | /xargs -I{} echo 'prefix_{}_{}_suffix' >calls
test "$($B cat calls)" = prefix_test_test_suffix
echo hello | /xargs -t echo >calls 2>err
test "$($B cat calls)" = hello
$B grep -q hello err
echo arg | /xargs true
echo arg | /xargs false && exit 1 || test $? = 123
echo arg | /xargs no-such-rustbox-command 2>err && exit 1 || test $? = 127
echo arg | /xargs -I '' echo 2>err && exit 1 || test $? = 2
printf a:b:c | /xargs -d : echo >calls
test "$($B cat calls)" = 'a b c'
echo 'a b c' | /xargs -P2 -n1 echo >calls
test "$($B sort calls)" = "$(printf 'a\nb\nc')"
printf 'one\nSTOP\nignored\n' | /xargs -E STOP echo >calls
test "$($B cat calls)" = one
printf 'a b\nc\n' | /xargs -L1 echo >calls
test "$($B cat calls)" = "$(printf 'a b\nc')"
/xargs -0 echo <binary >calls
$B cmp calls want-binary
for limit in 8 9; do
    rc=0
    echo 'a b' | /xargs -n2 -s"$limit" -x echo >calls 2>err || rc=$?
    echo BUDGET "$limit" "$rc"
    if test "$limit" = 8; then
        test ! -s calls
        test -s err
    else
        test "$($B cat calls)" = 'a b'
    fi
done
echo ARGUMENTS_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def verify(log):
    lines = log.read_text().splitlines()
    codes = [tuple(map(int,s.split()[1:])) for s in lines if s.startswith("EXIT ")]
    cases = [s.split()[1:] for s in lines if s.startswith("CASE ")]
    if ([n for n,_,_ in codes]!=list(range(256)) or lines.count("WAVE_PASS")!=1
            or lines.count("ARGUMENTS_OK")!=1):
        raise ValueError(log)
    claims = [f"example : serial 0 [.exit {n},.exit 0] = ({calls},{rc}) := by decide +kernel"
              for n,rc,calls in codes]
    # Cases count successful starts. An exec error starts no command.
    expected = {
        "missing":"(0,launchError true)", "denied":"(0,launchError false)",
        "empty":"((tailJobs false false false false false).count .submit,0)",
        "skip":"((tailJobs false false true false false).count .submit,0)",
        "nul":"serial 0 [.exit 0,.exit 0,.exit 0]", "signal":"serial 0 [.signal,.exit 0]",
        "exit-parallel":"drain none 0 [.exit 255,.exit 7]",
        "signal-parallel":"drain none 0 [.signal,.exit 7]",
        "malformed":"drain (some 1) 0 [.exit 0]",
    }
    if [case[0] for case in cases]!=list(expected):
        raise ValueError((log,cases))
    for key,rc,calls in cases:
        claims.append(f"example : {expected[key]} = ({int(calls)},{int(rc)}) := by decide +kernel")
    budgets = [s for s in lines if s.startswith("BUDGET ")]
    if budgets!=["BUDGET 8 1","BUDGET 9 0"]:
        raise ValueError((log,budgets))
    for line in budgets:
        _,limit,rc = line.split()
        claims.append(f'example : admit 7 1 {limit} = {str(rc=="0").lower()} := by decide +kernel')
    observations("xargs",proofs,log,claims,267)


if __name__=="__main__":
    proofs = Path(sys.argv.pop())
    guests("xargs",prepare,verify)
