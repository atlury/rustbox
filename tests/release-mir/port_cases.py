"""Check command selection and observable outcomes in an offline Linux guest."""
from offline_guest import run


def prepare(root, _):
    return r"""
cd /tmp
B=/bin/busybox
check() {
    want=$1; shift
    got=0
    "$@" >out 2>err || got=$?
    test "$want" = "$got"
    test ! -s err
}
i=grep-aliases
printf 'ab\na+b\naaab\n' >input
check 0 /rb/egrep '^a+b$' input
printf 'ab\naaab\n' >wanted
$B cmp out wanted
check 0 /rb/fgrep 'a+b' input
test "$($B cat out)" = 'a+b'
check 1 /rb/fgrep '^a+b$' input
test ! -s out
i=pkg-config
export PKG_CONFIG_LIBDIR=/tmp
printf 'Name: local\nDescription: fixture\nVersion: 2.10\nLibs: -llocal\n' >local.pc
check 0 /rb/pkg-config --modversion local
test "$($B cat out)" = 2.10
check 0 /rb/pkg-config --exists 'local >= 2.9'
check 1 /rb/pkg-config --exists 'local >= 2.11'
for prefix in '' 'rustbox-primitives ' 'rustbox-env ' 'rustbox-primitives rustbox-env '; do
    for cmd in true false; do
        i="$prefix$cmd"
        set -- /rb/$prefix$cmd
        rc=0
        if test "$cmd" = false; then rc=1; fi
        check "$rc" "$@"
        test ! -s out
        check "$rc" "$@" --help ignored
        test ! -s out
        check "$rc" "$@" unknown
        test ! -s out
        for flag in --help --version; do
            check "$rc" "$@" "$flag"
            $B grep -q "$cmd" out
            if "$@" "$flag" >/dev/full 2>err; then exit 1; else test $? = 1; fi
            $B grep -q 'write error' err
        done
    done
done
for prefix in '' 'rustbox-primitives ' 'rustbox-fs ' 'rustbox-primitives rustbox-fs '; do
    for cmd in cp mv install ginstall; do
        i="$prefix$cmd"
        set -- /rb/$prefix$cmd
        printf old >dst
        printf new >src
        if "$@" src dst/ 2>err; then exit 1; else test $? = 1; fi
        test "$($B cat dst)" = old
        test "$($B cat src)" = new
        check 0 "$@" src dst
        test "$($B cat dst)" = new
        if test "$cmd" = mv; then test ! -e src; else test "$($B cat src)" = new; fi
        case "$cmd" in
            install|ginstall)
                check 0 "$@" -o 1000 -g 1000 /dev/null owned
                test "$($B stat -c '%u:%g:%s' owned)" = 1000:1000:0
                $B rm owned
                ;;
        esac
    done
done
"""


run("ports", "true false cp mv install ginstall rustbox-env rustbox-fs egrep fgrep pkg-config", prepare)
