"""Reject incomplete, misattributed or inconsistent version evidence."""
import csv, hashlib
from pathlib import Path
import sys
import advertised
from installed_names import arches, inventory
import versions

if len(sys.argv)!=4:
    sys.exit('version_cases.py VERSIONS SWEEP STAGE')
folder,sweep,stage = (Path(s).resolve(strict=True) for s in sys.argv[1:])
installed = inventory(stage)
logs = {a:(folder/(a+'.log')).read_text().splitlines() for a in arches}
rows = versions.collect(logs,installed)
with (folder/'versions.csv').open() as f:
    table = csv.reader(f)
    if next(table)!=['arch','profile','name','binary','sha256','normal','failed','bytes','output sha256']:
        sys.exit('wrong version table header')
    if list(table)!=[list(row) for row in rows]:
        sys.exit('wrong version table or installed executable')

# Help was captured separately. Reconcile the advertised spellings as
# well as the executable bytes used for the other operation checks.
with (sweep/'effects.csv').open() as f:
    for row in csv.DictReader(f):
        key = row['arch'],row['profile'],row['name']
        if installed.pop(key,None)!=(row['binary'],row['sha256']):
            sys.exit('inconsistent sweep '+str(key))
if installed:
    sys.exit('incomplete sweep')
installed = inventory(stage)
surface = advertised.collect(sweep,{name for _,_,name in installed})
if {name for name,(_,out,err) in surface.items() if '--version' in out+err}!=versions.advertised.keys():
    sys.exit('inconsistent version advertisements')

count = 0


def reject(bad,case):
    global count
    try:
        versions.collect(bad,installed)
    except ValueError:
        count += 1
    else:
        sys.exit('damaged version result accepted '+case)


# Agreement across all four installations cannot identify a wrong banner.
wrong = hashlib.sha256(b'rust-init 1.0.1\n').hexdigest()
for name in sorted(versions.banners):
    reject({arch:[line.rsplit(' ',1)[0]+' '+wrong if ' '+name+' ' in line else line for line in lines]
            for arch,lines in logs.items()},name)

for arch in arches:
    original = logs[arch]
    for marker in ('ALIAS full init ','ALIAS compact sbin/init ','ALIAS full bin/mount '):
        reject({**logs,arch:[s for s in original if not s.startswith(marker)]},marker)
    i, = [i for i,s in enumerate(original) if s.startswith('VERSION compact false ')]
    line = original[i]
    prefix,digest = line.rsplit(' ',1)
    reject({**logs,arch:[x.replace(installed[arch,'compact','rust-init'][1],'0'*64)
                        if x.startswith('VERSION compact rust-init ') else x for x in original]},arch)
    for change in ([],[line,line],[line.replace('compact','full')],[line.replace(' 1 1 ',' 0 1 ')],
                   [line.replace(' 1 1 ',' 1 0 ')],[prefix+' '+('0' if digest[0]!='0' else '1')+digest[1:]],
                   [line,'WAVE_FAIL']):
        bad = {**logs,arch:original[:i]+change+original[i+1:]}
        reject(bad,arch)
print(len(rows),'version rows matched and',count,'damaged reports rejected')
