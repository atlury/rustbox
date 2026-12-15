"""Create per-case ledgers. Exit nonzero for gaps, including missing programs."""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

index, *logs = map(Path, sys.argv[1:])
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
        rows[suite, name] = outcome
    bad = re.findall(r'^MISMATCH (\d+) ', body, re.M)
    if not set(bad) <= {str(i) for i in range(1, len(jobs) + 1)}:
        raise ValueError('unknown job')
    if f'ORACLES {len(jobs)} failed {len(bad)}\n' not in body or len(set(bad)) != len(bad):
        raise ValueError('incomplete reference workload')
    for i in range(1, len(jobs) + 1):
        rows['oracle', str(i)] = 'fail' if str(i) in bad else 'pass'
    for name, rc in re.findall(r'^SCRIPT (\w+) (\d+)$', body, re.M):
        rows['script', name] = 'pass' if rc == '0' else 'fail'
    counts = Counter(k for k, _ in rows)
    if counts != dict(registered=693, alternate=41, oracle=len(jobs), script=8):
        raise ValueError(counts)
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
with (index / 'results.csv').open('w', newline='') as f:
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
