#!/usr/bin/env python3
"""UNZIP dispatcher, wrapper and applet-owned help routes."""
from pathlib import Path
import subprocess,json,hashlib,os,tempfile,zipfile
ROOT=Path(__file__).resolve().parents[1];b=ROOT/'.lake/build/bin/rboxv';rows=[]
with tempfile.TemporaryDirectory(prefix='rboxv-unzip-wrapper-') as td:
 wrapper=Path(td)/'bin';wrapper.mkdir();archive=Path(td)/'test.zip'
 body=b'route'
 with zipfile.ZipFile(archive,'w',compression=8) as z:z.writestr('a',body)
 r=subprocess.run(['sh',str(ROOT/'scripts/install-symlinks.sh'),str(b.parent),str(wrapper)],capture_output=True,env={**os.environ,'RBOXV_INSTALL_SAFETY':'1'},timeout=15);assert r.returncode==0,r.stderr
 paths=[[str(b),'unzip'],[str(b),'rboxv','unzip'],[str(b),'rboxv','rboxv','unzip'],[str(wrapper/'unzip')]]
 for route in paths:
  p=subprocess.run(route+['-p',str(archive)],capture_output=True,timeout=10);assert p.returncode==0 and not p.stderr and p.stdout==body
  rows.append(dict(route=[x.replace(td,'<TMP>') for x in route],status=p.returncode,stdout_sha256=hashlib.sha256(p.stdout).hexdigest()))
 for route in [r+['--help'] for r in paths]+[[str(b),'help','unzip'],[str(b),'--help','unzip']]:
  p=subprocess.run(route,capture_output=True,timeout=10);assert p.returncode==0 and not p.stderr and b'Usage: unzip' in p.stdout
  rows.append(dict(route=[x.replace(td,'<TMP>') for x in route],status=p.returncode,stdout_sha256=hashlib.sha256(p.stdout).hexdigest()))
r=dict(binary_sha256=hashlib.sha256(b.read_bytes()).hexdigest(),script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),count=len(rows),cases=rows)
(ROOT/'logs/unzip-invocation.json').write_text(json.dumps(r,indent=2)+'\n');print(len(rows),'wrapper/dispatch/help checks passed')
