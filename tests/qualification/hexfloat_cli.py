"""Shared hexadecimal fraction scale in text, macro and time commands."""
import hashlib, os, subprocess


def check(stage,workspace,files,snapshot,record,env):
    for entry in ('printf','seq','sleep','timeout','watch','m4','rustbox-text','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('HEXFLOAT',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace():
        files()
        before = snapshot()

        def run(name,label,cmd,expected,code=0,data=b''):
            cmd[0] = stage/cmd[0]
            try:
                p = subprocess.run(cmd,input=data,capture_output=True,env=env,timeout=4)
                actual = p.returncode,p.stdout,p.stderr
            except subprocess.TimeoutExpired as e:
                actual = 'deadline',e.stdout,e.stderr
            want = code,expected,b''
            record(name,label,actual==want and snapshot()==before,(actual,want))

        # 8/16^2, 1/16^3 * 2^12 and 1 + 8/16^2 are exact dyadics.
        for idx,route in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
            key = str(idx)+'-'
            run('printf',key+'scale',[*route,'printf','%.5f\n','0x0.08','-0X.08','0x0.001p12','0x1.08'],
                b'0.03125\n-0.03125\n1.00000\n1.03125\n')
            run('seq',key+'first',[*route,'seq','-f','%.5f','0x0.08','0x0.08'],b'0.03125\n')
            run('seq',key+'step',[*route,'seq','-f','%.5f','0','0X.08','0.0625'],b'0.00000\n0.03125\n0.06250\n')
        run('m4','format',['m4'],b'0.03125 1.00000\n',
            data=b"format("+b"\x60%.5f %.5f',\x600x0.08',\x600x0.001p12')\n")

        # m4 accepts long fields on stdin beyond Linux's per-argument limit.
        # Moving the point n hexadecimal places is exactly a factor 2^(4*n).
        for label,n in [('below',249999),('above',250000),('long',262144)]:
            exponent = str(4*(n+1)).encode()
            for side,token in [('left',b'0x1'+b'0'*(n+1)+b'p-'+exponent),
                               ('right',b'0x0.'+b'0'*n+b'1p+'+exponent)]:
                run('m4',label+'-'+side,['m4'],b'1.000\n',
                    data=b"format(\x60%.3f',\x60"+token+b"')\n")

        # The old parser requested 512 s for 8 * 2^(10-28) = 1/32768 s.
        small = '0x0.0000008p10'
        for idx,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            key = str(idx)+'-'
            run('sleep',key+'scale',[*route,'sleep',small],b'')
            run('sleep',key+'decimal',[*route,'sleep','0.000030517578125'],b'')
            run('timeout',key+'scale',[*route,'timeout',small,'/bin/busybox','sleep','0.4'],b'',124)
            run('timeout',key+'control',[*route,'timeout','5','/bin/busybox','true'],b'')
            for label,arg,want in [('scale','0x0.08','0.100'),('power','0x0.001p12','1.000'),
                                   ('control','0x1.08','1.031')]:
                run('watch',key+label,[*route,'watch','-n',arg,'-x','-e','/bin/busybox','false'],
                    f'Every {want}s: /bin/busybox false\n\n'.encode(),1)
