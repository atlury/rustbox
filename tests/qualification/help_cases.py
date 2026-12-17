"""Reconcile help replays with a separate installed command sweep."""
import csv, hashlib, json, sys
from pathlib import Path
from installed_names import arches, profiles, inventory
from help_replay import collect

if len(sys.argv)!=4:
    sys.exit('help_cases.py HELP SWEEP STAGE')
folder,sweep,stage = (Path(s).resolve(strict=True) for s in sys.argv[1:])
installed = inventory(stage)
logs = {a:(folder/(a+'.log')).read_text().splitlines() for a in arches}
rows = collect(logs,installed)
with (folder/'help.csv').open() as f:
    table = csv.reader(f)
    if next(table)!=['arch','profile','name','binary','sha256','stream','status','output sha256',
                     'full','close first','drain first','nonblocking','one byte']:
        sys.exit('invalid help table')
    if list(table)!=[[*row,*(['']*(13-len(row)))] for row in rows]:
        sys.exit('help table differs from replay or installation')
before = dict(installed)
with (sweep/'effects.csv').open() as f:
    for row in csv.DictReader(f):
        key = row['arch'],row['profile'],row['name']
        if before.pop(key,None)!=(row['binary'],row['sha256']):
            sys.exit('sweep binary mismatch '+str(key))
if before:
    sys.exit('incomplete sweep')

# Use the original help bytes, including the installation path printed by m4.
lost = []
references = {}
for arch in arches:
    lines = (sweep/(arch+'-effects.log')).read_text().splitlines()
    for mode in profiles:
        for line in lines[lines.index('BEGIN '+mode)+1:lines.index('END '+mode)]:
            if line.startswith('ADVERTISE '):
                name,rc,out,err = json.loads(line[10:])
                key = arch,mode,name
                if key in references or (out and err):
                    sys.exit('invalid advertisement '+str(key))
                references[key] = (str(1 if out else 2 if err else 0),str(rc),
                                   hashlib.sha256((out or err).encode()).hexdigest())
for arch,mode,name,_,_,stream,rc,digest,*codes in rows:
    if references.pop((arch,mode,name),None)!=(stream,rc,digest):
        sys.exit(f'changed help output {arch} {mode} {name}')
    if stream=='1' and '0' in codes:
        sys.exit('unreported stdout failure '+name)
    if stream=='2' and rc!='0' and codes!=[rc]*5:
        sys.exit('changed rejection status '+name)
    if stream=='2' and rc=='0' and '0' in codes:
        lost.append((arch,mode,name))
        print('OPEN',arch,mode,name,'reported success after stderr failure')
if references:
    sys.exit('unmatched advertisements')

rejected = 0
for arch in arches:
    src = logs[arch]
    i, = [i for i,s in enumerate(src) if s.startswith('HELPCASE compact link ')]
    j, = [j for j,s in enumerate(src) if s.startswith('INITUSAGE compact -h ')]
    k, = [k for k,s in enumerate(src) if s.startswith('HELPCASE full rust-init ')]
    for offset in (j,k):
        bad = src[:offset]+[src[offset][:-1]+'0']+src[offset+1:]
        try:
            collect({**logs,arch:bad},installed)
        except ValueError:
            rejected += 1
        else:
            sys.exit('accepted silent help failure '+arch)
    line = src[i]
    for replacements in ([],[line,line],[line.replace('compact','full')],[line[:-1]+'0'],
                         [line.rsplit(' ',1)[0]],[line,'WAVE_FAIL']):
        try:
            collect({**logs,arch:src[:i]+replacements+src[i+1:]},installed)
        except ValueError:
            rejected += 1
        else:
            sys.exit('accepted damaged help results '+arch)
print(len(rows),'help observations matched and',rejected,'damaged reports rejected')
if lost:
    sys.exit(f'{len(lost)} successful help calls lost required stderr output')
