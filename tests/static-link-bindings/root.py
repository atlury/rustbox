#!/usr/bin/env python3
"""Compare both Rustbox dispatch modes in a minimal root with a pinned Linux control executable."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

CASES = [
 ('true',[],b'',0,b''),('false',[],b'',1,b''),('echo',['rustbox'],b'',0,b'rustbox\n'),
 ('printf',['%s:%03d\\n','x','7'],b'',0,b'x:007\n'),('cat',['sample'],b'',0,b'beta\nalpha\n'),
 ('tr',['a-z','A-Z'],b'beta\n',0,b'BETA\n'),('wc',['-l'],b'one\ntwo\n',0,b'2\n'),
 ('head',['-n','1','sample'],b'',0,b'beta\n'),('tail',['-n','1','sample'],b'',0,b'alpha\n'),
 ('grep',['-F','alpha','sample'],b'',0,b'alpha\n'),('grep',['-F','gamma','sample'],b'',1,b''),
 ('sed',['s/a/A/g'],b'gamma\n',0,b'gAmmA\n'),('sort',[],b'beta\nalpha\n',0,b'alpha\nbeta\n'),
 ('basename',['dir/file'],b'',0,b'file\n'),('dirname',['dir/file'],b'',0,b'dir\n'),
 ('cmp',['sample','sample'],b'',0,b''),('diff',['sample','sample'],b'',0,b''),
]


def smoke(control, candidate=None):
    if candidate:
        dynamic = subprocess.check_output(["readelf", "-d", candidate])
        segments = subprocess.check_output(["readelf", "-lW", candidate])
        if b"NEEDED" in dynamic or b"INTERP" in segments:
            raise ValueError("isolated-root checks require a fully static Linux executable")
    names = {case[0] for case in CASES}
    checksum = sha256()
    with TemporaryDirectory() as temp:
        root = Path(temp)
        bindir = root / "bin"
        bindir.mkdir()
        if candidate:
            shutil.copy2(candidate, bindir / "rustbox")
            for name in names:
                (bindir / name).symlink_to("rustbox")
        (root / "sample").write_bytes(b"beta\nalpha\n")
        env = dict(PATH="/bin", LC_ALL="C", TZ="UTC0")
        for name, args, stdin, code, stdout in CASES:
            for public in (["/bin/rustbox", name, *args], ["/bin/" + name, *args]):
                canonical = subprocess.run(public, executable=control, env=env, cwd=root, input=stdin, capture_output=True)
                if (canonical.returncode, canonical.stdout, canonical.stderr) != (code, stdout, b""):
                    raise ValueError(f"control differs for {public}: {canonical}")
                if candidate:
                    actual = subprocess.run(["/usr/sbin/chroot", root, *public], env=env, input=stdin, capture_output=True)
                    if (actual.returncode, actual.stdout, actual.stderr) != (code, stdout, b""):
                        raise ValueError(f"isolated-root result differs for {public}: {actual}")
                checksum.update(stdout + b"\0" + bytes([code]))
    return dict(comparisons=2 * len(CASES), applets=len(names), output_sha256=checksum.hexdigest(),
                control_sha256=sha256(control.read_bytes()).hexdigest(),
                static_sha256=sha256(candidate.read_bytes()).hexdigest() if candidate else None)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    cli.add_argument("--candidate", type=Path)
    args = cli.parse_args()
    print(json.dumps(smoke(args.control.resolve(), args.candidate), indent=2, sort_keys=True))
