"""Summarize the installed sweep per applet. No test count closes a contract."""
import csv, shlex
from pathlib import Path
import sys

sweep, proofs = map(Path, sys.argv[1:])
for model in ('EntryRace','WriterProgress'):
    for suffix in ('.tla','.cfg'):
        src = Path(__file__).resolve().parents[2]/'proofs'/(model+suffix)
        if src.read_bytes() != (proofs/model/src.name).read_bytes():
            sys.exit('stale model '+src.name)
    logs = {'tlc':'Model checking completed. No error has been found.', 'Stuck':'Deadlock reached'}
    if model=='EntryRace':
        logs['Replace'] = 'Invariant Preserved is violated'
    for tag,expected in logs.items():
        if expected not in (proofs/f'{model}.{tag}.log').read_text():
            sys.exit('missing model result '+model+' '+tag)

# Cross-check the blocked and failing processes against each other and the sweep.
observed, replayed = {},set()
for arch in ('aarch64','x86_64'):
    log = (sweep/(arch+'-effects.log')).read_text().splitlines()
    for mode in ('full','compact'):
        section = log[log.index('BEGIN '+mode):log.index('END '+mode)]
        passed = {s.rstrip() for s in section}
        for line in section:
            if line.startswith('EFFECT ') and ' write-pair-' in line:
                _,name,label,result = line.split()
                key = arch,mode,name,label
                if result!='pass' or key in replayed:
                    sys.exit('invalid output replay '+line)
                replayed.add(key)
            if not line.startswith('PRESSURE '):
                continue
            _,name,label,normal,broken,cmd = line.split(maxsplit=5)
            key = arch,mode,name,label
            code = int(normal)
            wanted = {'printenv':2,'tty':3}.get(name,1) if label.endswith('-stdout') else code or 1
            if (key in observed or shlex.split(cmd)[0]!=name or not 0<=code<=255
                    or int(broken)!=wanted or f'EFFECT {name} {label} pass' not in passed):
                sys.exit('invalid observation '+line)
            observed[key] = f'{cmd} ({normal}/{broken})'

rows = {}
with (sweep/'effects.csv').open() as f:
    for r in csv.DictReader(f):
        key = r['arch'],r['profile']
        name = r['name']
        cases = set(r['checks'].split())
        group = rows.setdefault(name,{})
        if key in group or 'boundary' not in cases or len(cases)<2:
            sys.exit(f'duplicate or incomplete evidence {name} {key}')
        group[key] = cases

if len(rows)!=310 or not {'objdump','link','unlink'} <= rows.keys():
    sys.exit('incomplete command inventory')
pairs = {f'mixed-{p}-{d}-{i}' for p in range(2) for d in range(4) for i in range(2)}
pairs.update(f'contend{i}' for i in range(8))
report = []
for name,group in sorted(rows.items()):
    profiles = ['full'] if name=='objdump' else ['full','compact']
    expected = {(a,m) for a in ('aarch64','x86_64') for m in profiles}
    cases = next(iter(group.values()))
    if expected!=group.keys() or any(v!=cases for v in group.values()):
        sys.exit('inconsistent release observations for '+name)
    primary = cases & {'pair-stdout','pair-stderr','pair-silent'}
    pressure = sorted(k for k in cases if k.startswith('pair-') and k.endswith(('-stdout','-stderr')))
    if len(primary)!=1 or not pressure:
        sys.exit('missing output or diagnostic pressure for '+name)
    outcomes = []
    for case in pressure:
        items = {observed.pop((a,m,name,case),None) for a,m in group}
        if None in items or len(items)!=1:
            sys.exit('inconsistent observed command or status for '+name)
        outcomes.append(items.pop())
    if name in ('true','false'):
        for flag in ('--help','--version'):
            if not {'pair-info'+flag+'-stdout','pair-ignored'+flag+'-silent'} <= cases:
                sys.exit('missing argument class for '+name)
    if name=='time' and not {'pair-child-failure-stderr','pair-child-success-stderr'} <= cases:
        sys.exit('missing timing result')
    if name=='blkid' and 'pair-ambiguous-stderr' not in cases:
        sys.exit('missing ambiguous disk')
    replays = {k for k in cases if k.startswith('write-pair-')}
    for a,m in group:
        for label in replays:
            key = a,m,name,label
            if key not in replayed:
                sys.exit('missing output replay for '+name)
            replayed.remove(key)
    race = 'partial: two callers in one directory'
    sinks = {k.split('-')[-1] for k in pressure}
    if replays or name=='yes':
        sinks.add('stdout')
    fault = 'partial: rejected '+' and '.join(sorted(sinks))
    progress = 'partial: blocked write resumed and both exited'
    if name in ('link','unlink'):
        if not pairs <= cases:
            sys.exit('missing interleavings for '+name)
        for a,m in group:
            if f"'Checked.{name}' depends on axioms:" not in (sweep/f'{a}-{m}.proof').read_text():
                sys.exit(f'missing {name} trace for {a} {m}')
        race = 'partial: one slot, two callers'
        fault += ' and denied directory writes'
        progress += ' + fair EntryRace model'
    regular = sorted(k for k in cases if k not in replays and not k.startswith(('pair-','mixed-','contend')))
    report.append((name,' '.join(profiles),'partial: '+' '.join(regular),race,fault,progress,
                   ' '.join(sorted(k.removeprefix('write-pair-') for k in replays)),' | '.join(outcomes)))

if observed or replayed:
    sys.exit('unexpected pressure observations')
if sum(bool(r[-2]) for r in report)!=154:
    sys.exit('incomplete successful-output coverage')
writer = csv.writer(sys.stdout)
writer.writerow(['applet','profiles','correctness','races','faults','deadlocks','positive output replay','boundary command (resumed/failed sink exit)'])
writer.writerows(report)
