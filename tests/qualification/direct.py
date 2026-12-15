"""Run the archive's explicit status and output checks in a disposable Linux guest."""
import json
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import zipfile

stage, index = map(Path, sys.argv[1:])
jobs = json.loads((index / 'direct.json').read_bytes())
resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
failed = 0
for i, (app, probe, posix) in enumerate(jobs, 1):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        root = Path(tmp)
        mode = probe['mode']
        args = probe['args']
        if mode == 'help_version':
            if args not in (['--help'], ['--version']):
                raise ValueError(args)
        else:
            for name, digit in [('sample.txt', '2'), ('sample2.txt', '9')]:
                (root / name).write_text(f'alpha beta 1 {digit}\ngamma delta 3 4\n')
            if app == 'jq':
                (root / 'sample.json').write_text('{"a":1,"b":[2,3],"s":"hi"}\n')
            if app == 'unzip':
                with zipfile.ZipFile(root / 'sample.zip', 'w') as z:
                    z.write(root / 'sample.txt', 'sample.txt')
            if app == 'cpio':
                (root / 'sample.cpio').write_bytes((index / 'sample.cpio').read_bytes())
            args = [a.replace('{DIR}', tmp).replace('{FILE1}', tmp+'/sample.txt')
                    .replace('{FILE2}', tmp+'/sample2.txt')
                    .replace('/work/work/tmp/candidate-elf/rustbox', str(stage/'rustbox-primitives')) for a in args]
        env = dict(LC_ALL='C', PATH='/usr/bin:/bin')
        if posix:
            env['POSIXLY_CORRECT'] = '1'
        env.update(probe.get('env', {}))
        try:
            rc = subprocess.run([stage/app, *args], input=probe['stdin'].encode(), env=env, cwd=root,
                                stdout=out, stderr=err, timeout=3).returncode
        except subprocess.TimeoutExpired:
            rc = -1
        if mode == 'help_version':
            ok = (rc == 0 or (app == 'false' and rc == 1)) and (out.tell() or err.tell())
        elif mode == 'nonzero_diag':
            ok = 0 < rc < 126 and (err.tell() or not probe.get('need_err', True))
        elif mode == 'zero_and_nonempty_out':
            ok = rc == 0 and out.tell()
        elif mode == 'exact_stdout':
            out.seek(0)
            ok = rc == 0 and out.read() == probe['expect'].encode()
        else:
            raise ValueError(mode)
        if not ok:
            failed += 1
            print('FAILED', i, app, mode, rc, flush=True)
print('DIRECT', len(jobs), 'failed', failed)
sys.exit(bool(failed))
