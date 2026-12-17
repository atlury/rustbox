"""Create per-case ledgers. Exit nonzero for gaps, including missing programs."""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

profile_run = sys.argv[1:2] == ['--profile']
index, *logs = map(Path, sys.argv[2 if profile_run else 1:])
jobs = json.loads((index / 'jobs.json').read_bytes())
with (index / 'commands.csv').open() as src:
    installed = {r['command'] for r in csv.DictReader(src) if r['installed'] == '1'}


def results(log, stage, candidate=False):
    text = log.read_text()
    part = text.split('SUITE_RC ')[0]
    begin, end = f'BEGIN /{stage}/usr/bin\n', f'END /{stage}/usr/bin\n'
    if 'QA_COMPLETE\n' not in text or part.count(begin) != 1 or part.count(end) != 1:
        raise ValueError(f'incomplete guest log {log}')
    body = part.split(begin)[1].split(end)[0]
    rows = {}
    for name, status in re.findall(r'^test (\S+) \.\.\. (ok|FAILED)$', body, re.M):
        suite = 'alternate' if name.startswith('alternate_sed::') else 'registered'
        outcome = 'pass' if status == 'ok' else 'fail'
        if '::getconf::' in name and ('MISSING getconf' in body or 'getconf' not in installed):
            outcome = 'unavailable'
        if (suite,name) in rows:
            raise ValueError(f'duplicate test {name}')
        rows[suite, name] = outcome
    bad = re.findall(r'^MISMATCH (\d+) ', body, re.M)
    if not set(bad) <= {str(i) for i in range(1, len(jobs) + 1)}:
        raise ValueError('unknown job')
    if f'ORACLES {len(jobs)} failed {len(bad)}\n' not in body or len(set(bad)) != len(bad):
        raise ValueError('incomplete reference workload')
    for i in range(1, len(jobs) + 1):
        rows['oracle', str(i)] = 'fail' if str(i) in bad else 'pass'
    for name, rc in re.findall(r'^SCRIPT (\w+) (\d+)$', body, re.M):
        if ('script',name) in rows:
            raise ValueError(f'duplicate script {name}')
        rows['script', name] = 'pass' if rc == '0' else 'fail'
    counts = Counter(k for k, _ in rows)
    if counts != dict(registered=693, alternate=41, oracle=len(jobs), script=8):
        raise ValueError(counts)
    if candidate and profile_run:
        if (body.count('OBLIGATIONS 120 and descriptor follow passed\n') != 1
                or body.count(f'Four publication interleavings passed /{stage}/usr/bin\n') != 1
                or body.count(f'Write failures and successful controls passed /{stage}/usr/bin\n') != 1
                or body.count('38 boundary checks passed\n') != 1
                or body.count('test result: ok. 734 passed; 0 failed; 0 ignored;') != 1):
            raise ValueError(f'incomplete Linux fixture checks in {log} {stage}')
        extra = text.split('SUITE_RC 0\n')
        if (len(extra)!=2 or extra[1].count(begin)!=1 or extra[1].count(end)!=1
                or extra[1].count('EXTENDED_RC 0\n')!=1):
            raise ValueError(f'incomplete suite in {log}')
        extended = extra[1].split(begin)[1].split(end)[0]
        for required in ('DIRECT 1586 failed 0\n','SUBCOMMAND_ERRORS 0\n',
                         'test result: ok. 18 passed; 0 failed; 0 ignored;'):
            if extended.count(required)!=1:
                raise ValueError(f'missing {required!r} in {log} {stage}')
    if candidate:
        checks = re.findall(r'^CONTRACT (\w+)$', body, re.M)
        names = {name.rsplit('::', 1)[-1] for suite, name in rows if suite in ('registered', 'alternate')}
        if (len(checks) != 28 or len(set(checks) & names) != 28
                or body.count('CONTRACTS OK\n') != 1):
            raise ValueError(f'incomplete independent checks in {log} {stage}')
        print(log.name, stage, len(checks), 'independent checks passed')
    print(log.name, stage, dict(sorted(Counter((k, v) for (k, _), v in rows.items()).items())))
    return rows


if len(logs) != 4:
    sys.exit('expected baseline and candidate logs for ARM64, then x86_64')
failed = False
output = index / ('profile.csv' if profile_run else 'results.csv')
with output.open('w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['arch', 'profile', 'suite', 'case', 'before', 'after'])
    for arch, old, new in [('aarch64', *logs[:2]), ('x86_64', *logs[2:])]:
        if new.read_text().count('38 boundary checks passed\n') != 2:
            raise ValueError('incomplete boundary checks')
        for profile in ('full', 'compact'):
            before, after = results(old, profile), results(new, profile, candidate=True)
            if before.keys() != after.keys():
                raise ValueError('changed test population')
            for key, value in after.items():
                writer.writerow([arch, profile, *key, before[key], value])
                failed |= value != 'pass'
sys.exit(failed)
