"""Run only the archived reference comparisons inside a disposable Linux guest."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

stage = Path(sys.argv[1]).resolve(strict=True)
refs = '/usr/bin:/bin'
allowed = 'awk gawk m4 bc grep cat cmp diff sed sort wc head tail cut'.split()
failed = 0
jobs = json.loads(Path(sys.argv[2]).read_bytes())
for i, (app, ref, prefix, args, data, posix, check) in enumerate(jobs, 1):
    if app not in allowed or ref != ('gawk' if app == 'awk' else app):
        raise ValueError((app, ref))
    oracle = Path(shutil.which(ref, path=refs)).resolve(strict=True)
    binary = stage / app
    if binary.samefile(oracle):
        raise ValueError('reference is candidate')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, digit in [('sample.txt', '2'), ('sample2.txt', '9')]:
            (root / name).write_text(f'alpha beta 1 {digit}\ngamma delta 3 4\n')
        args = [a.replace('{DIR}', tmp).replace('{FILE1}', tmp+'/sample.txt')
                 .replace('{FILE2}', tmp+'/sample2.txt') for a in args]

        def run(command, path):
            env = dict(LC_ALL='C', PATH=path)
            if posix:
                env['POSIXLY_CORRECT'] = '1'
            result = subprocess.run(command + args, input=data.encode(), env=env,
                                    cwd=root, capture_output=True, timeout=5)
            return result.returncode, result.stdout, result.stderr

        want = run([oracle, *prefix], refs)
        got = run([binary], str(stage))
        if check == 'nonzero_with_diag':
            ok = all(0 < status < 126 and err for status, _, err in [got, want])
        elif check in ('default', 'stdout_and_rc'):
            ok = got[:2] == want[:2] and 0 <= got[0] < 126
        else:
            raise ValueError(check)
        if not ok:
            failed += 1
            print('MISMATCH', i, app, repr(got)[:140], repr(want)[:140])
print('ORACLES', len(jobs), 'failed', failed)
sys.exit(bool(failed))
