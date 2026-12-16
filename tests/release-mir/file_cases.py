"""Check errors and preserved state in a disposable guest filesystem."""
import subprocess
from offline_guest import run


def prepare(root, gnu):
    # Capture numeric modes from GNU chmod without relying on host umask.
    path = root/"sample"
    path.touch()
    script = "i=mode\n"
    for initial in (0o600, 0o755, 0o644):
        for rule in ("u+x","g=u","o-rwx","a+X","a=rw","g-w,o=u","u=rw,g=r,o="):
            path.chmod(initial)
            subprocess.run([gnu/"chmod", rule, path], check=True, timeout=5)
            want = path.stat().st_mode & 0o777
            script += f"""chmod {initial:o} sample
chmod {rule} sample
[ "$(/bin/busybox stat -c %a sample)" = {want:o} ]
"""
    (root/"payload").write_bytes(b"A"+bytes(131072)+b"Z"+bytes(32768))
    return script + r'''
i=paths
/bin/busybox mkdir dir
for op in cp mv install; do
    for kind in regular hard symbolic; do
      /bin/busybox rm -f dest peer
      echo before >peer
      case $kind in
        hard) /bin/busybox ln peer dest ;;
        symbolic) /bin/busybox ln -s peer dest ;;
        regular) echo before >dest ;;
      esac
      for suffix in / // /. /./ /./.; do
        echo source >src
        d=$(/bin/busybox stat -c %i dest)
        s=$(/bin/busybox stat -c %i src)
        if /rb/$op src "dest$suffix" 2>err; then exit 1; fi
        [ -s err ]
        [ "$(/bin/busybox cat dest)" = before ]
        [ "$(/bin/busybox cat src)" = source ]
        [ "$(/bin/busybox stat -c %i dest)" = "$d" ]
        [ "$(/bin/busybox stat -c %i src)" = "$s" ]
        [ "$(/bin/busybox cat peer)" = before ]
      done
    done
    /rb/$op src dir/
    [ "$(/bin/busybox cat dir/src)" = source ]
done
i=copy
cp --sparse=always payload copied
/bin/busybox cmp payload copied
cp /dev/null empty
[ ! -s empty ]
install -D -m 0640 payload parents/sub/file
/bin/busybox cmp parents/sub/file payload
[ "$(/bin/busybox stat -c %a parents/sub/file)" = 640 ]
echo old >backup
cp -b payload backup
[ "$(/bin/busybox cat backup~)" = old ]
/bin/busybox cmp payload backup
i=owner
chown 200:201 sample
chgrp 202 sample
[ "$(/bin/busybox stat -c %u:%g sample)" = 200:202 ]
chown 0:0 sample
i=xattr
setfattr -n user.test -v value sample
[ "$(getfattr --only-values -n user.test sample)" = value ]
setfattr -x user.test sample
if getfattr -n user.test sample; then exit 1; fi
i=acl
setfacl -m u:209:rw- sample
getfacl -n sample >got
/bin/busybox grep -qx 'user:209:rw-' got
setfacl -b sample
getfacl -n sample >got
if /bin/busybox grep -q 'user:209:' got; then exit 1; fi
i=signals
[ "$(/rb/kill -l 15)" = TERM ]
'''


run("fileops", "cp mv install chmod chown chgrp getfacl setfacl setfattr getfattr kill", prepare)
