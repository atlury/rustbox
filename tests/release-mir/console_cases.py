"""Run existing console and signature fixtures with GNU byte comparisons."""
import shlex, shutil, subprocess
from pathlib import Path
from offline_guest import run


def prepare(root, gnu):
    tests = Path("tests/rootfs")
    shutil.copytree(tests/"fixture", root/"fixture")
    for cmd in ("mktemp cmp grep head awk tr sort wc mkdir cat gzip rm uname dd ln seq sleep timeout cp").split():
        (root/"bin"/cmd).symlink_to("busybox")
    script = """
/bin/busybox mkdir -p /dev/pts
/bin/busybox mount -t devpts devpts /dev/pts
"""
    for name in ("console", "extra-console", "gpgv"):
        test = "wave-"+name+".sh"
        shutil.copy(tests/test, root/test)
        script += f"i={name}; /bin/sh /{test}\n"
    data = bytes(range(256))*257+b"x  y\t\n\nuntouched"
    (root/"data").write_bytes(data)
    for i, cmd in enumerate(["tr a-z A-Z", "tr -s '[:space:]'", "tr -dc '[:digit:]'",
                             "tr -d '\\000-\\037'", "wc", "wc -c", "wc -wl", "wc -L",
                             "sum -r", "sum -s", "factor 0 1 2 97 4096 65537 123456789"]):
        command, *args = shlex.split(cmd)
        # wc sizes columns from the input descriptor. Compare like with like.
        with (root/"data").open("rb") as f:
            want = subprocess.check_output([gnu/command, *args], stdin=f, env={"LC_ALL":"C"}, timeout=15)
        (root/f"want{i}").write_bytes(want)
        script += f"i={i}; /rb/{cmd} <data >got; /bin/busybox cmp got want{i}\n"
        if command == "wc":
            pipe = subprocess.check_output([gnu/command, *args], input=data, env={"LC_ALL":"C"}, timeout=15)
            (root/f"pipe{i}").write_bytes(pipe)
            script += f"i=pipe{i}; /bin/busybox cat data | /rb/{cmd} >got; /bin/busybox cmp got pipe{i}\n"
    return script


run("console", "xxd hexdump rev column uuidgen uuidparse clear reset nroff man vi dc cal ncal "
    "utmpdump users who uptime logname stty script gpgv tr wc sum factor", prepare)
