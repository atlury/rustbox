"""Summarize the installed sweep per applet. No test count closes a contract."""
import csv
from pathlib import Path
import sys

sweep, proofs = map(Path, sys.argv[1:])
model = 'EntryRace'
for suffix in ('.tla','.cfg'):
    src = Path(__file__).resolve().parents[2]/'proofs'/(model+suffix)
    if src.read_bytes() != (proofs/model/src.name).read_bytes():
        sys.exit('stale model '+src.name)
for tag,expected in [('tlc','Model checking completed. No error has been found.'),
                     ('Replace','Invariant Preserved is violated'),('Stuck','Deadlock reached')]:
    if expected not in (proofs/f'{model}.{tag}.log').read_text():
        sys.exit('missing model result '+tag)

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
    race = progress = fault = 'open'
    if name=='yes' or any(k.startswith('write-') for k in cases):
        fault = 'partial: rejected stdout'
    if name in ('link','unlink'):
        if not pairs <= cases:
            sys.exit('missing interleavings for '+name)
        for a,m in group:
            if f"'Checked.{name}' depends on axioms:" not in (sweep/f'{a}-{m}.proof').read_text():
                sys.exit(f'missing {name} trace for {a} {m}')
        race = 'partial: one slot, two callers'
        fault = 'partial: denied directory writes'
        progress = 'partial: fair EntryRace model'
    report.append((name,' '.join(profiles),'partial: installed sweep',race,fault,progress))

writer = csv.writer(sys.stdout)
writer.writerow(['applet','profiles','correctness','races','faults','deadlocks'])
writer.writerows(report)
