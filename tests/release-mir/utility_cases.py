"""GNU byte comparisons and independent Linux guest state checks."""
import hashlib, shlex, subprocess
from offline_guest import run


def prepare(root, gnu):
    (root/"data").write_bytes(bytes(range(256))*257+b"!")
    (root/"lines").write_bytes(b"one\n\nthree\nfour\nfive")
    checks = [f"{c} data" for c in "cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum".split()]
    checks += [f"{cmd} -w {w} data" for w in (0, 17, 76) for cmd in ("base32", "base64")]
    checks += [f"basenc --{kind} data" for kind in ("base16", "base32hex", "base64url")]
    checks += [f"split -n {mode}{k}/3 lines" for mode in ("", "r/", "l/") for k in range(1,4)]
    checks += ["nl lines", "nl -ba -nrz -w3 lines", "nl -v-2 -i2 lines",
               "numfmt --to=si 0 1000 1023 1024 1048576", "numfmt --to=iec 0 1000 1023 1024 1048576"]
    script = ""
    for i, cmd in enumerate(checks):
        name, *args = shlex.split(cmd)
        want = subprocess.check_output([gnu/name, *args], cwd=root, env={"LC_ALL":"C"}, timeout=15)
        (root/f"want{i}").write_bytes(want)
        script += f"i={i}; /rb/{cmd} >got; /bin/busybox cmp got want{i}\n"
    digest = hashlib.sha1()
    for _ in range(128):
        digest.update(bytes(1024*1024))
    digest.update(b"\0")
    (root/"big.sha1").write_text(digest.hexdigest()+"  big\n")
    return script + r"""
i=sha1
truncate -s 134217729 big
sha1sum -c big.sha1
i=split
split -b 32768 data part-
/bin/busybox cat part-aa part-ab part-ac >joined
/bin/busybox cmp joined data
split -C 7 lines limited-
/bin/busybox cat limited-* >joined
/bin/busybox cmp joined lines
i=codec
base64 -d want13 >got
/bin/busybox cmp got data
base32 -d want12 >got
/bin/busybox cmp got data
i=names
f=$(mktemp /tmp/file.XXXXXXXX)
[ -f "$f" ]
pathchk -p tmp/file.txt
if pathchk -p 'a b'; then exit 1; fi
touch -d @100000 "$f"
[ "$(/bin/busybox stat -c %Y "$f")" = 100000 ]
truncate -s 17 "$f"
truncate -s '%8' "$f"
[ "$(/bin/busybox stat -c %s "$f")" = 24 ]
mv "$f" /tmp/testfile
[ ! -e "$f" ]
shred -n 0 -z -x /tmp/testfile
/bin/busybox dd if=/dev/zero of=zero bs=24 count=1
/bin/busybox cmp zero /tmp/testfile
unlink /tmp/testfile
[ ! -e /tmp/testfile ]
i=directories
/bin/busybox mkdir -p /tmp/dir/sub
mknod /tmp/dir/sub/p p
[ -p /tmp/dir/sub/p ]
rm -r /tmp/dir/sub
[ ! -e /tmp/dir/sub ]
rmdir /tmp/dir
[ ! -e /tmp/dir ]
[ "$(/rb/pwd -P)" = / ]
i=process
nice -n 1 /bin/busybox true
nohup /bin/busybox true </dev/null >got 2>&1
timeout 5 /bin/busybox true
chroot / /bin/busybox true
tty -s </dev/console
stty -g </dev/console >settings
[ -s settings ]
"""


run("utility", "cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum "
    "base32 base64 basenc split nl numfmt truncate mktemp pathchk touch mv shred unlink "
    "mknod rm rmdir pwd nice nohup timeout chroot tty stty", prepare)
