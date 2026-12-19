"""An omitted method selects its default at that point in argument order."""
import hashlib,os,subprocess


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    data = b'a\na\nb\nc\nc'
    plain = b'a\na\nc\nc\n'
    separated = b'a\na\n\nb\n\nc\nc\n'
    both = b'\n'+separated+b'\n'
    message = b'sort: input is not in order\n'
    methods = [
        ('uniq',data,[
            ('group','--group=both --group',0,separated,b''),
            ('abbr','--group=append --gr',0,separated,b''),
            ('explicit','--group --group=both',0,both,b''),
            ('long','--all-repeated=prepend --all-repeated',0,plain,b''),
            ('short','--all-repeated=separate -D',0,plain,b''),
            ('bundle','--all-repeated=prepend -iD',0,plain,b''),
            ('empty','--group=',1,b'',b'uniq: unknown group method\n'),
            ('invalid','--group=bad --group',1,b'',b'uniq: unknown group method\n')]),
        ('sort',b'z\na\n',[
            ('long','--check=quiet --check',1,b'',message),
            ('short','--check=silent -c',1,b'',message),
            ('bundle','--check=quiet -rc',0,b'',b''),
            ('quiet','--check=diagnose-first -C',1,b'',b''),
            ('diagnose','-C -c',1,b'',message),
            ('explicit','-c --check=quiet',1,b'',b''),
            ('empty','--check=',2,b'',b'sort: invalid check mode\n'),
            ('invalid','--check=bad -C',2,b'',b'sort: invalid check mode\n')])]
    # These four callers accept attached values on short options.
    controls = [
        ('od',b'AB','-An -tx1 --width=1','-An -tx1 -w1',0,b' 41\n 42\n',b''),
        ('pr',b'a\nb\n','-taJ --columns=2 --sep-string=:','-taJ --columns=2 -S:',0,b'a:b\n',b''),
        ('lscpu',b'','--parse=CPU --extended','-pCPU -e',1,b'',b'invalid lscpu arguments\n'),
        ('prlimit',b'','--cpu=1 --cpu','-t1 -t',1,b'',b'duplicate limit\n')]
    for name,source,long,short,code,out,err in controls:
        cases = [('long',long,code,out,err),('short',short,code,out,err)]
        methods.append((name,source,cases))
    with workspace():
        before = snapshot()
        for name,source,cases in methods:
            family = {'lscpu':'fs','prlimit':'env'}.get(name,'text')
            wrapper = 'rustbox-'+family+' '
            for i,prefix in enumerate(('',wrapper,'rustbox-primitives ','rustbox-primitives '+wrapper)):
                exe,*args = (prefix+name).split()
                print('DEFAULT',arch,stage.parts[1],i,name,exe,hashlib.sha256((stage/exe).read_bytes()).hexdigest())
                for tag,opts,code,out,err in cases:
                    p = subprocess.run([stage/exe,*args,*opts.split()],input=source,capture_output=True,env=env,timeout=5)
                    got = p.returncode,p.stdout,p.stderr
                    record(name,f'{i}-{tag}',got==(code,out,err) and snapshot()==before,got)
