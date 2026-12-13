"""Query the current kernel. Do not open block devices."""
from pathlib import Path
from subprocess import run, PIPE
import sys

program = Path(sys.argv[1]).resolve() / 'lsblk'
def capture(exe, *options):
    p = run([exe, *options], stdout=PIPE, stderr=PIPE, timeout=15)
    assert p.returncode == 0, (exe, options, p)
    return [line.rstrip() for line in p.stdout.splitlines()]

columns = 'NAME,KNAME,PATH,MAJ:MIN,SIZE,RO,RM,TYPE,PKNAME,LOG-SEC,PHY-SEC,ROTA'
queries = [
    ('-brno', columns),
    ('-rnpo', 'NAME,KNAME,PKNAME'),
    ('-bdrno', 'NAME,SIZE,TYPE'),
    ('-rno', 'NAME,TYPE,SIZE,MOUNTPOINTS'),
    ('-ro', 'NAME,MAJ:MIN,RM,SIZE,RO,TYPE,MOUNTPOINT'),
    ('-lnbo', 'NAME,MAJ:MIN,SIZE,TYPE'),
]
for args in queries:
    reference = capture('/usr/bin/lsblk', *args)
    actual = capture(program, *args)
    if 'l' in args[0]:
        reference = [r.split() for r in reference]
        actual = [r.split() for r in actual]
    assert reference and reference == actual, (args, reference, actual)
names = capture(program, '-nro', 'NAME')
for name in names:
    dev = b'/dev/' + name
    assert capture(program, '-bdnro', 'NAME,SIZE', dev) == [
        name + b' ' + str(int((Path('/sys/class/block') / name.decode() / 'size').read_text()) * 512).encode()
    ]
for args in [['-o', 'INVALID'], ['/dev/no-such-device']]:
    p = run([program, *args], stdout=PIPE, stderr=PIPE, timeout=15)
    assert p.returncode == 1 and not p.stdout
print(len(queries), 'util-linux comparisons,', len(names), 'sysfs device sizes and 2 rejection cases passed')
