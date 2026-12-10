#!/usr/bin/env python3
"""0BSD. Finite public contracts for cyclic prohibited-node removal.
Independent path enumeration determines acceptance; the pinned GNU reference
is only a comparison and is allowed to time out as an explicit failure.
"""
import hashlib,itertools,json,subprocess,sys
from pathlib import Path
from sed_nested_contract import lit,group,seq,repeat,ref
from sed_reporting_contract import witnesses
from printf_native_runtime import selected_runtime
from valgrind_baseline import inspect
R=Path(__file__).resolve().parents[1];OUT=Path(sys.argv[1]).resolve();assert not OUT.exists()
D=OUT.with_suffix('');D.mkdir()
B=R/'.lake/build/bin/rboxv';OLD=R/'logs/sed-close-constraint-baseline-rboxv';G=R/'.tools/gnu-sed-4.10/build/sed/sed'
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
pins={str(p):sha(p) for p in [B,OLD,G,Path(__file__),R/'tests/sed_reporting_contract.py',R/'tests/sed_nested_contract.py',R/'tests/valgrind_baseline.py']}
runtime=selected_runtime(B,pins)
def execute(command,data,locale,timeout=60):
 try:
  p=subprocess.run(command,input=data,capture_output=True,timeout=timeout,
   env={'PATH':'/usr/bin:/bin','LC_ALL':locale,'LEAN_NUM_THREADS':'1'})
  return dict(status=p.returncode,stdout=p.stdout.hex(),stderr=p.stderr.hex(),timeout=False)
 except subprocess.TimeoutExpired as e:
  return dict(status=None,stdout=(e.stdout or b'').hex(),stderr=(e.stderr or b'').hex(),timeout=True)
def command(binary,pattern,extended):
 if not extended:pattern=''.join('\\'+c if c in '()?{}' else c for c in pattern)
 return [str(binary),*(['sed'] if binary!=G else []),*(['-E'] if extended else []),'s#'+pattern+'#<&|\\1|\\2|\\3>#']
rows=[];batches=[];singles=[];profiles=[];gnu=[]
for locale,a,b in [('C','a','b'),('C.UTF-8','a','b'),('C.UTF-8','α','β')]:
 texts=[''.join(cs) for n in range(5) for cs in itertools.product(a+b,repeat=n)]
 for lo,hi in [(2,2),(1,2),(2,3),(1,3)]:
  pattern=f'((({a})?\\3?)*\\2?)'+'{'+str(lo)+','+str(hi)+'}'
  tree=repeat(group(1,seq(repeat(group(2,seq(repeat(group(3,lit(a)),0,1),repeat(ref(3),0,1)))),repeat(ref(2),0,1))),lo,hi)
  for anchored in [False,True]:
   p='^'+pattern+'$' if anchored else pattern
   expr=seq(('start',),tree,('end',)) if anchored else tree
   expected=[witnesses(expr,3,t) for t in texts]
   data=('\n'.join(texts)+'\n').encode()
   for extended in [False,True]:
    before=execute(command(OLD,p,extended),data,locale)
    actual=execute(command(B,p,extended),data,locale)
    assert actual['status']==0 and not actual['stderr'],(p,locale,actual)
    old=bytes.fromhex(before['stdout']).splitlines();new=bytes.fromhex(actual['stdout']).splitlines()
    assert len(new)==len(texts) and len(old)<=len(new)
    for i,(t,w,value) in enumerate(zip(texts,expected,new)):
     valid=any(value.hex()==x['output'] for x in w)
     rows.append(dict(pattern=p,locale=locale,extended=extended,input=t,actual=value.hex(),witnesses=w,valid=valid,
      before=old[i].hex() if i<len(old) else None,preserved=i>=len(old) or value==old[i]))
    batches.append(dict(pattern=p,locale=locale,extended=extended,before=before,actual=actual))
    if not anchored:
     sample=(a*4+'\n').encode()
     beforeOne=execute(command(OLD,p,extended),sample,locale)
     afterOne=execute(command(B,p,extended),sample,locale)
     singles.append(dict(pattern=p,locale=locale,extended=extended,before=beforeOne,actual=afterOne,
      repaired=beforeOne['status']==4 and afterOne['status']==0))
    if lo==hi==2 and extended and locale=='C.UTF-8':
     data=((a*4+'\n')*8).encode();cmd=command(B,p,True)
     ordinary=execute(cmd,data,locale)
     expectedSet={bytes.fromhex(w['output']) for w in witnesses(expr,3,a*4)}
     lines=bytes.fromhex(ordinary['stdout']).splitlines()
     assert ordinary['status']==0 and len(lines)==8 and all(x in expectedSet for x in lines)
     log=D/(str(len(profiles))+'.valgrind')
     instrumented=execute(['valgrind','--leak-check=full','--show-leak-kinds=all','--track-fds=yes','--error-exitcode=97','--log-file='+str(log)]+cmd,data,locale,180)
     assert instrumented==dict(ordinary,status=97),(p,instrumented,ordinary)
     baseline=inspect(log.read_text(),log)
     profiles.append(dict(pattern=p,locale=locale,records=8,ordinary=ordinary,instrumented=instrumented,reports=baseline,log=dict(path=str(log),sha256=sha(log))))
     print('runtime',len(profiles),baseline,flush=True)
  print(locale,pattern,'accepted',flush=True)
 for anchored in [False,True]:
  p=f'((({a})?\\3?)*\\2?)'+'{2}'
  if anchored:p='^'+p+'$'
  gnu.append(dict(pattern=p,locale=locale,input=a*4,actual=execute(command(G,p,True),(a*4+'\n').encode(),locale,2)))
counts=dict(records=len(rows),valid=sum(r['valid'] for r in rows),preserved_available=sum(r['before'] is not None and r['preserved'] for r in rows),
 before_available=sum(r['before'] is not None for r in rows),batches=len(batches),before_failed_batches=sum(r['before']['status']!=0 for r in batches),
 individual_cases=len(singles),individual_repairs=sum(r['repaired'] for r in singles),runtime_profiles=len(profiles))
assert all(sha(p)==h for p,h in pins.items())
OUT.write_text(json.dumps(dict(artifacts=pins,runtime=runtime,counts=counts,rows=rows,batches=batches,singles=singles,runtime_profiles=profiles,gnu=gnu,scope=__doc__),separators=(',',':'))+'\n')
print(counts)
assert all(r['valid'] and r['preserved'] for r in rows)
