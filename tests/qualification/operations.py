"""Combine the observed interfaces, per-name review and fresh release projections."""
import csv
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import sys

import advertised
from installed_names import arches, inventory
import lexical

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'release-mir'))
import abi, components, diagnostic_status, file_results, linux_io, option_steps
import output_path, port_paths, primitive_bytes, startup
import boolean_messages


def implementation(arch):
    base = proofs/arch
    work = dest/arch
    work.mkdir()
    bins = [stage/arch/m/'usr/bin' for m in ('full','compact')]
    subprocess.run([sys.executable,here.parent/'release-mir/installed.py',arch,base,compact/arch,*bins],check=True)
    files = sorted((base/'build'/(arch+'-unknown-linux-musl/release/deps')).glob('*.mir'))
    for reader in (components,option_steps,diagnostic_status,primitive_bytes,abi,linux_io,startup,file_results):
        reader.validate(arch,files,work)
    covered = boolean_messages.validate(arch,base)
    # PortPaths includes unrelated copy theorems. Lean rechecks this
    # prerequisite in the combined file along with the fresh ABI projection.
    shutil.copy(base/(arch+'-copy-status.lean'),work)
    (work/'build').symlink_to(base/'build')
    try:
        port_paths.validate(arch,work)
        output_path.validate(arch,work)
    finally:
        (work/'build').unlink()
    return covered


def families(names):
    result = {}
    with (here/'families.tsv').open() as f:
        for row in csv.DictReader(f,delimiter='\t'):
            for name in row['installed names'].split():
                if name in result:
                    sys.exit('duplicate family assignment '+name)
                result[name] = row['family']
    if result.keys()!=set(names):
        sys.exit('unaccounted family names '+str(sorted(result.keys()^set(names))))
    return result


def contracts(name,covered):
    # Each tuple names the status and the required Lean claims for a
    # single dimension. The guest and compiled checks are prerequisites.
    if name in ('true','false'):
        for op in ('silent','--help','--version'):
            if (name,op) not in covered:
                sys.exit('missing compiled Boolean operation '+name+' '+op)
            if op=='silent':
                yield op,'Boolean status commands',(
                    ('pass','boolRun boolStatus'),('pass','boolRun'),
                    ('pass','boolRun boolExit'),('pass','boolRun boolStatus'))
            else:
                yield op,'Boolean status commands',(
                    ('pass','boolRun boolStatus booleanStreams'),('pass','booleanIsolation'),
                    ('pass','write_all_sys_failure booleanStreams'),('pass','write_all_sys_bound servicedWrite'))
    elif name in lexical.usage:
        parsing = 'options priority longOption shortOption rawArgument commandLine literalTail separateSuffix pathEntry'
        for op,_,_ in lexical.cases(name):
            value = parsing+' returnedWrite'
            if op in ('help','version'):
                value += ' info'
            else:
                value += ' pathPart ordered maximal '
                value += 'baseName removeEnding withSuffix' if name=='basename' else 'dirName'
            yield op,'Lexical paths',(
                ('pass',value),('pass','booleanIsolation returnedWrite'),
                ('pass','returnedWrite booleanStreams write_all_sys_failure attachedValue'),
                ('pass','remaining servicedWrite write_all_sys_bound'))
        yield 'invalid arguments','Lexical paths',(
            ('pass',parsing+' pathPart errorResult'),('pass','scheduledReplies errorResult'),
            ('pass','errorResult write_all_sys_failure attachedValue'),
            ('pass','remaining servicedWrite write_all_sys_bound'))
    else:
        yield 'inventory open','Per-applet review',(('open',''),)*4


def write_reports(names,surfaces,covered):
    rows,totals = [],{}
    groups = families(names)
    verified = {}
    for arch in arches:
        verified[arch] = set()
        for part in ('ports','output','components','optionsteps','diagnosticstatus','file-results'):
            # Only the fresh, positive Lean checks produced above are eligible.
            log = (dest/arch/(arch+'-'+part+'.log')).read_text()
            verified[arch].update(re.findall(r"^'Checked\.(\w+)' ",log,re.M))
    for name in sorted(names):
        family = groups[name]
        for op,scope,contract in contracts(name,covered):
            decisions,claims = zip(*contract)
            for status,evidence in contract:
                if status!='open' and not evidence:
                    sys.exit('unsourced decision '+name+' '+op)
                for arch in arches:
                    if not set(evidence.split())<=verified[arch]:
                        sys.exit('missing implementation claims '+arch+' '+name+' '+op)
            complete = decisions==('pass',)*4
            rows.append((family,name,op,*decisions,*claims,scope))
            row = totals.setdefault(family,dict(names=set(),passed=0,partial=0,unknown=False))
            row['names'].add(name)
            if not complete:
                row['unknown'] = True
            if any(claims):
                row['passed' if complete else 'partial'] += 1
    with (dest/'advertisements.json').open('w') as f:
        json.dump(surfaces,f,sort_keys=True,indent=2)
        f.write('\n')
    with (dest/'operations.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['family','applet','operation','correctness','races','faults','deadlocks',
                         'correctness claims','race claims','fault claims','progress claims','scope in README'])
        writer.writerows(rows)
    with (dest/'families.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['family','names','total','passed','failed','partial','untested'])
        for family,row in sorted(totals.items()):
            unknown = row['unknown']
            total = 'unknown' if unknown else row['passed']+row['partial']
            writer.writerow([family,len(row['names']),total,row['passed'],'unknown' if unknown else 0,row['partial'],
                             'unknown' if unknown else 0])


if __name__=='__main__':
    if len(sys.argv)!=7:
        sys.exit('operations.py SWEEP MODELS STAGE PROOFS COMPACT NEW_DIRECTORY')
    sweep,models,stage,proofs,compact,dest = (Path(s).resolve() for s in sys.argv[1:])
    dest.mkdir(parents=True)
    before = inventory(stage)
    with (dest/'review.csv').open('w') as f:
        subprocess.run([sys.executable,here/'review.py',sweep,models,stage],stdout=f,check=True)
    families({name for _,_,name in before})
    with ThreadPoolExecutor(2) as pool:
        covered = set.intersection(*pool.map(implementation,arches))
    if before!=inventory(stage):
        sys.exit('installed files changed during review')
    names = {}
    for (_,_,name),(binary,_) in before.items():
        if names.setdefault(name,binary)!=binary:
            sys.exit('inconsistent provider '+name)
    write_reports(names,advertised.collect(sweep,names),covered)
    print(len(names),'names accounted for. Unreviewed operations block release.')
