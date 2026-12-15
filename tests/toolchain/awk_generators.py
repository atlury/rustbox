"""Compare real glibc 2.39 scripts without relying on a particular Awk hash order."""
import os,re,subprocess as sp,sys
from pathlib import Path
if not __debug__:sys.exit("assertions required")
bin,ref,src=[Path(p).resolve() for p in sys.argv[1:4]]
trace_path=Path(sys.argv[4]).absolute()
os.chdir(src)
def invoke(tool,args,data=b''):
    p=sp.run([tool,*args],input=data,capture_output=True,timeout=15,env=dict(PATH='/usr/bin:/bin',LC_ALL='C'))
    assert p.returncode==0 and not p.stderr,(args,p.returncode,p.stderr[:160])
    return p.stdout
def sections(data,pattern):
    rows=re.findall(pattern,data,re.M)
    assert rows and len(rows)==len(set(rows))
    return re.sub(pattern,b'',data,flags=re.M),sorted(rows)
def tunables(data):
    a=re.findall(rb'TUNABLE_ENUM_NAME\(([^)]*)\),',data)
    b=re.findall(rb'TUNABLE_NAME_S\(([^)]*)\),',data)
    assert a==b and a and len(a)==len(set(a))
    return sections(data,rb'^  (?:TUNABLE_ENUM_NAME|\{TUNABLE_NAME_S).*\n')
def posix(data):
    text,blocks=sections(data,rb'^#ifndef _[^\n]+\n(?:[^\n]+\n)+?#endif\n\n')
    return blocks,sections(text,rb'^    \{ ".*\n')
def versions(data):
    rest,groups=sections(data,rb'^[^ \n]+ \{\n(?:  .*\n)*\}\n')
    assert rest==b''
    return groups
def compare(name,args,normal=lambda x:x):
    args=['-f','scripts/'+name+'.awk',*args]
    ours=invoke(bin/'awk',args)
    gnu=invoke(ref,args)
    assert normal(ours)==normal(gnu),(name,len(ours),len(gnu))
    print(name,len(ours),'bytes', 'exact' if ours==gnu else 'whole groups match')
compare('sysd-rules',['-v','all_object_suffixes=.o .os','-v','config_sysdirs=sysdeps/generic sysdeps/unix',
    '-v','sysd_rules_patterns=%:% rtld-%:% rtld-%:rtld-%'])
compare('gen-tunables',['elf/dl-tunables.list'],tunables)
compare('gen-posix-conf-vars',['posix/posix-conf-vars.list'],posix)
compare('gen-libc-modules',['soversions.i'],lambda x:sections(x,rb'^#define MODULE_.*\n'))
compare('versionlist',['elf/Versions','math/Versions','nptl/Versions','stdlib/Versions'],versions)
for command in ['sort -o elsewhere','sort > elsewhere','sort -k','sort -t..','sort -T.','cat']:
    p=sp.run([bin/'awk','-v','s='+command,'BEGIN{print 3|s}'],capture_output=True,timeout=3)
    assert p.returncode==2 and not p.stdout and p.stderr,(command,p)
assert not Path("elsewhere").exists()
print('6 unsupported pipe forms rejected')
data=b'alpha.10.B\nalpha.2.Z\nalpha.10.A\nalpha.10.A\nbeta.9.9\nalpha.2.Z\n'
modes=[[],['-ru'],['-s','-k2,2n','-t.'],['-u','-t.','-k','1,1','-k','2n,2n','-k','3'],['-V']]
for opts in modes:
    expected=invoke('/usr/bin/sort',opts,data)
    assert invoke(bin/'sort',opts,data)==expected
    cmd=' '.join(['sort',*opts])
    for end in ['','END{if (close(s)!=0) exit 5}']:
        args=['-v','s='+cmd,'{print $0 | s}'+end]
        assert invoke(bin/'awk',args,data)==invoke(ref,args,data)==expected
print('5 sort comparisons, 10 explicit and implicit Awk pipe completions passed')
# Replay Makeconfig's pipeline with the same generated Versions.v on both targets.
def pipeline(awk):
    def script(name,stdin):
        return invoke(awk,['-f','scripts/'+name+'.awk'],stdin)
    definitions=script('versionlist',Path('Versions.v').read_bytes())
    defaults=bytearray()
    for entry in Path('soversions.i').read_bytes().splitlines():
        fields=entry.split(None,3)
        if len(fields)==4 and fields[0]==b'DEFAULT':
            defaults.extend(fields[1]+b' : '+fields[3]+b'\n')
    all_versions=script('firstversions',defaults+definitions)
    abi=script('abi-versions',all_versions)
    available=script('haveversions',all_versions)
    return [definitions,all_versions,abi,available]

actual,expected=pipeline(bin/'awk'),pipeline(ref)
def abi_sections(text):
    return sections(text,rb'^/\* start [^ \n]+ \*/\n(?:[^\n]*\n)*?/\* end [^ \n]+ \*/\n')
for name,check,x,y in zip(['Versions.def','Versions.all','abi-versions.h','Versions.mk'],
                          [versions,versions,abi_sections,lambda s: sorted(s.splitlines())],actual,expected):
    assert check(x)==check(y),(name,len(x),len(y))
    print(name,len(x),'bytes', 'exact' if x==y else 'whole groups match')
# The record ID distinguishes equal keys. Lean reconstructs the source independently.
data=b''.join(f'{i}.{(i*37+5)%23}\n'.encode() for i in range(257))
with trace_path.open('wb') as trace:
    for opt in ['-s','-u']:
        args=['-v','s=sort '+opt+' -t. -k2n,2n',
              'BEGIN{print "rows {"} {print | s} END{if(close(s))exit 1; print "}"}']
        result=invoke(bin/'awk',args,data)
        assert result==invoke(ref,args,data)
        trace.write(result)
