"""Independent boundary checks for the command paths reached by the archive."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__:
    sys.exit("assertions required")
stage = Path(sys.argv[1]).resolve(strict=True)
count = 0


def run(*args, data=b'', status=0):
    global count
    p = subprocess.run([stage / args[0], *args[1:]], input=data, capture_output=True,
                       env=dict(LC_ALL='C', PATH=str(stage)), timeout=5)
    if args[0] == 'cmp' and str(args[1]).startswith('-n'):
        print('CMP', args[1][2:], p.returncode, flush=True)
    assert p.returncode == status, (args, p.returncode, p.stderr)
    count += 1
    return p.stdout


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    a, b = Path('a'), Path('b')
    a.write_bytes(b'a' * 1023 + b'X')
    b.write_bytes(b'a' * 1023 + b'Y')
    for limit, status in [('1kB', 0), ('1023', 0), ('1K', 1), ('1KiB', 1),
                          ('K', 1), ('0x400', 1), ('1w', 2), ('18446744073709551616', 2)]:
        run('cmp', '-n' + limit, a, b, status=status)
    run('cmp', '-i1KiB:1K', a, b)
    run('cmp', a, b, '1K', '1024')
    a.write_bytes(b'a\na\nb')
    run('uniq', a, b)
    assert b.read_bytes() == b'a\nb\n'
    run('uniq', '-c', a, a)
    assert a.read_bytes() == b'      2 a\n      1 b\n'
    run('uniq', '-z', '-', b, data=b'x\0x\0y')
    assert b.read_bytes() == b'x\0y\0'
    os.symlink('b', 'link')
    run('uniq', a, 'link', status=1)
    run('uniq', 'absent', b, status=1)
    assert os.path.islink('link') and b.read_bytes() == b'x\0y\0'
    assert set(os.listdir()) == {'a', 'b', 'link'}

pid = str(os.getpid())
stat = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()
fields = run('ps', '-p', pid, '-o', 'pid,priority,nice,nlwp', '--no-headers')
assert fields.decode().split() == [pid, *stat[15:18]]
assert run('ps', '-f', '-p', pid).splitlines()[0].split() == b'UID PID PPID S ARGS'.split()
assert run('ps', '-l', '-p', pid).splitlines()[0].split() == b'UID PID PPID S PRIORITY NICE NLWP COMM'.split()
assert run('awk', 'BEGIN {print sqrt(81),int(exp(1)),int(log(10)),int(atan2(1,-1)),sin(0),cos(0)}') == b'9 2 2 2 0 1\n'
assert run('awk', '''BEGIN {
    print srand(42)
    for (i=0;i<128;i++) {a[i]=rand(); if (a[i]<0 || a[i]>=1) exit 2}
    print srand(42)
    for (i=0;i<128;i++) if (a[i]!=rand()) exit 3
    if (a[0]==a[1]) exit 4
    print fflush()
}''') == b'1\n42\n0\n'
print(count, 'boundary checks passed')
