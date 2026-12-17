"""Check every source and directory entry after a backup, including NAME_MAX."""
import os, shutil, sys
from pathlib import Path
from launch_path import observations
from stream_cases import fixture, guests


def cases():
    for cmd in ("cp","mv","install","ln","same"):
        for mode in ("numbered","existing"):
            for top in (0,9,10,99,2**64-1,10**31-1,10**249-1):
                yield cmd,mode,top


# (option, seeded entry, original destination). The mode tag matches BackupType.
def collisions():
    for cmd in ("cp","mv","install","ln"):
        for tag,mode in enumerate(("none","simple","existing","numbered")):
            for seed in (0,1):
                for old in (0,1):
                    yield cmd,tag,mode,seed,old


def prepare(root,arch,stage,packages):
    fixture(packages,root,arch)
    shutil.copy(stage/"rustbox-primitives",root/"rb")
    for cmd in ("cp","mv","install","ln"):
        (root/"rb"/cmd).symlink_to(os.readlink(stage/cmd))
    script = """#!/bin/sh
set -eu
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /tmp
$B mkdir dst
check() {
    $B rm -f dst/* key
    printf A >key
    printf B >dst/key
    printf C >dst/key.~099~
    if test "$3" != 0; then printf D >"dst/key.~$3~"; fi
    if test "$3" = 10; then printf E >dst/key.~9~; fi
    rc=0
    case "$1" in
        same) /rb/cp -f --backup="$2" dst/key dst/key 2>err || rc=$? ;;
        ln) /rb/ln -f --backup="$2" key dst/ 2>err || rc=$? ;;
        *) /rb/"$1" --backup="$2" key dst/ 2>err || rc=$? ;;
    esac
    printf 'ROW %s %s %s %s' "$1" "$2" "$3" "$rc"
    for f in key dst/*; do
        if test -f "$f"; then
            test "$($B stat -c %s "$f")" = 1
            printf ' %s:%s' "$f" "$($B cat "$f")"
        fi
    done
    echo
}
"""
    script += "".join(f"check {cmd} {mode} {top}\n" for cmd,mode,top in cases())
    script += """
$B mkdir second
collide() {
    $B rm -f dst/*
    echo A >key
    echo B >second/key
    echo C >other
    if test "$3" = 1; then echo S >dst/key.~1~; fi
    if test "$4" = 1; then echo D >dst/key; fi
    force=
    if test "$1" = ln; then force=-f; fi
    rc=0
    /rb/"$1" $force --backup="$2" key second/key other dst/ 2>err || rc=$?
    printf 'BATCH %s %s %s %s %s' "$1" "$2" "$3" "$4" "$rc"
    for f in key second/key other dst/*; do
        if test -f "$f"; then
            test "$($B stat -c %s "$f")" = 2
            printf ' %s:%s' "$f" "$($B cat "$f")"
        fi
    done
    echo
}
"""
    script += "".join(f"collide {cmd} {mode} {seed} {old}\n" for cmd,_,mode,seed,old in collisions())
    script += """
check_option() {
    expected=$1
    shift
    $B rm -f dst/*
    echo A >key
    echo B >dst/key
    rc=0
    /rb/$cmd $force "$@" key dst/ >out 2>err || rc=$?
    test ! -s out
    if test "$expected" = invalid; then
        test "$rc" = 1 && test -s err && test "$($B cat dst/key)" = B && test "$($B cat key)" = A || exit 1
    else
        test "$rc" = 0 && test "$($B cat dst/key)" = A || exit 1
        if test "$cmd" = mv; then test ! -e key; else test "$($B cat key)" = A; fi
    fi
    set -- dst/*
    case "$expected" in
        invalid|off) test "$#" = 1 ;;
        *) test "$#" = 2 && test "$($B cat "dst/key$expected")" = B || exit 1 ;;
    esac
}
for cmd in cp mv install ln; do
    force=
    if test "$cmd" = ln; then force=-f; fi
    check_option off --backup=off
    check_option '~' --backup=never
    check_option '~' --backup=nil
    check_option '.~1~' --backup=t
    check_option '.orig' -b -S .orig
    check_option '.orig' --backup --suffix=.orig
    export VERSION_CONTROL=numbered
    check_option '.~1~' -b
    unset VERSION_CONTROL
    export SIMPLE_BACKUP_SUFFIX=.bak
    check_option .bak -b
    unset SIMPLE_BACKUP_SUFFIX
    check_option invalid --backup=wrong
    echo OPTIONS "$cmd"
done
"""
    (root/"init").write_text(script+"trap - EXIT\necho WAVE_PASS\nexec $B sleep 100\n")


def verify(log):
    lines = log.read_text().splitlines()
    if [s for s in lines if s.startswith("OPTIONS ")]!=["OPTIONS "+c for c in ("cp","mv","install","ln")]:
        raise ValueError((log,"incomplete option checks"))
    rows = [s.split()[1:] for s in lines if s.startswith("ROW ")]
    if [(c,m,int(t)) for c,m,t,*_ in rows]!=list(cases()):
        raise ValueError((log,"missing backup observations"))
    claims = []
    for cmd,mode,seed,rc,*entries in rows:
        top = int(seed)
        expected = {"key":"A","dst/key":"B","dst/key.~099~":"C"}
        if top:
            expected[f"dst/key.~{seed}~"] = "D"
        if top==10:
            expected["dst/key.~9~"] = "E"
        numbered = mode=="numbered" or top!=0
        name = f"dst/key.~{top+1}~" if numbered else "dst/key~"
        failed = len(Path(name).name)>255
        if not failed:
            expected[name] = "B"
            if cmd!="same":
                expected["dst/key"] = "A"
            if cmd=="mv":
                del expected["key"]
        actual = dict(e.split(":") for e in entries)
        if actual!=expected or int(rc)!=int(failed):
            raise ValueError((log,cmd,mode,seed,rc,actual))
        if numbered and not failed:
            saved, = [n for n,v in actual.items() if v=="B" and n!="dst/key"]
            digits = list((seed if top else "").encode()[::-1])
            observed = list(saved[9:-1].encode()[::-1])
            claims.append(f"example : advance {digits} = {observed} := by decide +kernel")
    rows = [s.split()[1:] for s in lines if s.startswith("BATCH ")]
    if len(rows)!=64:
        raise ValueError((log,"missing collisions"))
    for (cmd,tag,mode,seed,old),row in zip(collisions(),rows):
        # Only explicit numbering permits the second input to replace the first.
        allow = mode=="numbered"
        expected = {"dst/key":"B" if allow else "A","dst/other":"C"}
        if cmd!="mv":
            expected.update({"key":"A","other":"C"})
        if cmd!="mv" or not allow:
            expected["second/key"] = "B"
        if seed:
            expected["dst/key.~1~"] = "S"
        if old and tag:
            simple = mode=="simple" or (mode=="existing" and not seed)
            expected["dst/key~" if simple else f"dst/key.~{seed+1}~"] = "D"
        if allow:
            expected[f"dst/key.~{seed+old+1}~"] = "A"
        if (row[:5]!=[cmd,mode,str(seed),str(old),str(int(not allow))] or
                dict(e.split(":") for e in row[5:])!=expected):
            raise ValueError((log,row,expected))
        events = "[]" if row[4]=="0" else "[.reject]"
        claims.append(f"example : duplicate false true {tag} = {events} := by decide +kernel")
    observations("backup",proofs,log,claims,119)


if __name__=="__main__":
    proofs = Path(sys.argv.pop())
    guests("backup",prepare,verify)
