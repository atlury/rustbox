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


def reject(bad,label):
    global rejected
    try:
        collect(bad,installed)
    except ValueError:
        rejected += 1
    else:
        sys.exit('accepted damaged help results '+label)


# Even a consistent wrong status across both profiles and targets must fail.
for name in 'agetty getty logger syslogd klogd crontab udhcpc'.split():
    reject({arch:[s[:-1]+'2' if s.startswith('HELPCASE ') and s.split()[2]==name else s for s in src]
            for arch,src in logs.items()},name)

for arch in arches:
    src = logs[arch]
    i, = [i for i,s in enumerate(src) if s.startswith('HELPCASE compact link ')]
    for marker in ('INITUSAGE compact -h ','INITUSAGE full version ','HELPCASE full rust-init '):
        offset, = [j for j,s in enumerate(src) if s.startswith(marker)]
        reject({**logs,arch:src[:offset]+[src[offset][:-1]+'0']+src[offset+1:]},arch)
    line = src[i]
    wrong = line.replace(installed[arch,'compact','link'][1],'0'*64)
    for replacements in ([],[line,line],[wrong],[line.replace('compact','full')],[line[:-1]+'0'],
                         [line.rsplit(' ',1)[0]],[line,'WAVE_FAIL']):
        reject({**logs,arch:src[:i]+replacements+src[i+1:]},arch)
print(len(rows),'help observations matched and',rejected,'damaged reports rejected')
if lost:
    sys.exit(f'{len(lost)} successful help calls lost required stderr output')
