"""Reconcile help replays with a separate installed command sweep."""
import csv, hashlib, json, sys
from pathlib import Path
from installed_names import arches, profiles, inventory, damaged_aliases
from help_replay import collect, info_names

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
for arch,mode,name,_,_,stream,rc,digest,*_ in rows:
    if references.pop((arch,mode,name),None)!=(stream,rc,digest):
        sys.exit(f'changed help output {arch} {mode} {name}')
if references:
    sys.exit('unmatched advertisements')

rejected = 0


def reject(bad,label):
    global rejected
    try:
        collect(bad,installed)
    except ValueError:
        rejected += 1
    else:
        sys.exit('accepted damaged help results '+label)


# Even a consistent wrong status across both profiles and targets must fail.
positions = {}
for arch,src in logs.items():
    for i,line in enumerate(src):
        if line.startswith('HELPCASE '):
            positions.setdefault(line.split()[2],[]).append((arch,i))
for name,sites in positions.items():
    bad = {a:lines.copy() for a,lines in logs.items()}
    for arch,i in sites:
        line = logs[arch][i]
        # Silent test has no short-write result. Supply a spurious one.
        bad[arch][i] = (line+' 1' if name=='test' else
                        line.rsplit(' ',1)[0]+(' 2' if line.endswith(' 1') else ' 1'))
    reject(bad,name)
    if name in info_names:
        for arch,i in sites:
            fields = logs[arch][i].split()
            fields[6] = '0'*64
            bad[arch][i] = ' '.join(fields)
        reject(bad,name+' message')

for arch in arches:
    src = logs[arch]
    for damaged in damaged_aliases(src):
        reject({**logs,arch:damaged},arch)
    i, = [i for i,s in enumerate(src) if s.startswith('HELPCASE compact link ')]
    for marker in ('INITUSAGE compact -h ','INITUSAGE full version ','HELPCASE full rust-init ',
                   'INFOWRITE compact ncal ','INFOWRITE full users '):
        offset, = [j for j,s in enumerate(src) if s.startswith(marker)]
        reject({**logs,arch:src[:offset]+[src[offset][:-1]+'0']+src[offset+1:]},arch)
    line = src[i]
    wrong = line.replace(installed[arch,'compact','link'][1],'0'*64)
    for replacements in ([],[line,line],[wrong],[line.replace('compact','full')],[line[:-1]+'0'],
                         [line.rsplit(' ',1)[0]],[line,'WAVE_FAIL']):
        reject({**logs,arch:src[:i]+replacements+src[i+1:]},arch)
print(len(rows),'help observations matched and',rejected,'damaged reports rejected')
