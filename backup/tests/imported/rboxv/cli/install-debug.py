#!/usr/bin/env python3
"""Original 0BSD. GNU debug stdout, copy effects, and per-attempt reset on real files."""
import hashlib,itertools,json,os,shutil,sys,tempfile
from pathlib import Path
from cp_data_cases import PATTERNS
from install_debug_cases import run
R=Path(__file__).resolve().parents[1];out=Path(sys.argv[1]).resolve();assert not out.exists()
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
B=R/'.lake/build/bin/rboxv';G=R/'.tools/gnu-coreutils-9.11/build/src/ginstall';OLD=R/'logs/install-debug-baseline-rboxv'
pins={str(p):sha(p) for p in [B,G,OLD,Path(__file__),R/'tests/install_debug_cases.py',R/'tests/cp_data_cases.py']}
profiles=[*itertools.product(PATTERNS,['absent','preserve','backup']),*itertools.product(['dense','hole-only'],['existing','compare-skip','compare-change','strip','strip-fail','missing-source','missing-parent','directory','mixed'])]
rows=[]
with tempfile.TemporaryDirectory(prefix='rboxv-install-debug-') as td:
 os.chmod(td,0o755);binaries={}
 for label,p in [('candidate',B),('gnu',G),('baseline',OLD)]:
  dest=Path(td)/label;shutil.copyfile(p,dest);dest.chmod(0o755);binaries[label]=[str(dest)]+(['install'] if label!='gnu' else [])
 for profile,ordinary,raw in itertools.product(profiles,[False,True],[False,True]):rows.append(run(profile,binaries,td,ordinary,raw))
assert all(sha(p)==h for p,h in pins.items())
data=dict(count=len(rows),matches=sum(r['match'] for r in rows),accepted=sum(r['match'] for r in rows),documented_differences=0,repairs=sum(r['match'] and not r['baseline_match'] for r in rows),regressions=sum(not r['match'] and r['baseline_match'] for r in rows),rows=rows,artifacts=pins)
out.write_text(json.dumps(data,indent=2)+'\n');print({k:v for k,v in data.items() if k not in ['rows','artifacts']});assert data['matches']==data['count']
