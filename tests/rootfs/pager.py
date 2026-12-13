"""Drive a private Linux pty. Read keys from /dev/tty even for piped input."""
import os,pty,termios,fcntl,select,struct,sys,subprocess as sp,time,tempfile,signal
from pathlib import Path
root=Path(sys.argv[1]).resolve()
def page(tool,args,sequence,piped=False):
    master,slave=pty.openpty()
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",5,40,0,0))
    before=termios.tcgetattr(slave)
    def setup():
        os.setsid()
        fcntl.ioctl(1,termios.TIOCSCTTY,0)
    p=sp.Popen([root/tool,*args],stdin=sp.PIPE if piped else slave,stdout=slave,stderr=slave,preexec_fn=setup)
    try:
        if piped:
            p.stdin.write(b'pipe1\npipe2\npipe3\npipe4\n\xe2')
            p.stdin.flush()
        for marker,expect,key in sequence:
            data=b''
            stop=time.monotonic()+5
            while marker not in data:
                assert time.monotonic()<stop and select.select([master],[],[],5)[0],(tool,args,p.poll(),data[-300:])
                data+=os.read(master,4096)
            assert all(s in data for s in expect),(expect,data[-400:])
            assert b'\x1b[31m' not in data
            if key is not None:
                while termios.tcgetattr(slave)[3]&termios.ICANON:
                    assert time.monotonic()<stop
                    time.sleep(.001)
                if isinstance(key,int):p.send_signal(key)
                else:os.write(master,key)
        assert p.wait(timeout=4)==0,p.returncode
        assert termios.tcgetattr(slave)==before
    finally:
        if p.poll() is None:p.kill();p.wait()
        if piped:p.stdin.close()
        os.close(master);os.close(slave)

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    data=b''.join(f'row{i:02d}\n'.encode() for i in range(1,16))
    Path('text').write_bytes(data)
    Path('bytes').write_bytes(bytes(range(256))*257)
    Path('short').write_bytes('café\t日\n'.encode()+b'\x1b[31m\x01\n')
    Path('c1').write_bytes(b'A\xc2\x80B\xc2\x85C\xc2\x9fD\n')
    more=b'--More--'
    end=b'(END)'
    for tool in ['less','more']:
        page(tool,['-F','c1'],[(b'M-^_D',[b'AM-^@BM-^ECM-^_D'],None)])
        for args,expected in [([],data),(['-'],data),(['text','bytes'],data+Path('bytes').read_bytes())]:
            r=sp.run([root/tool,*args],input=data,capture_output=True,timeout=4)
            assert r.returncode==0 and r.stdout==expected,(r.returncode,r.stderr)
        page(tool,['text'],[(more,[b'row01',b'row04'],b' '),(more,[b'row05',b'row08'],b'b'),
             (more,[b'row01'],b'\n'),(more,[b'row02',b'row05'],b'q')])
        page(tool,[],[(more,[b'pipe4'],b'q')],True)
        page(tool,['text'],[(more,[],signal.SIGTERM)])
    page('less',['text'],[(more,[],b'/row09\n'),(more,[b'row09',b'row12'],b'n'),
         (b'Pattern not found',[],b'G'),(end,[b'row12',b'row15'],b'g'),(more,[b'row01'],b'q')])
    page('less',['text'],[(more,[],b'/'),(b'/',[],signal.SIGTERM)])
    page('less',['-F','short'],[(b'^A',['café'.encode(),'日'.encode(),b'^[[31m'],None)])
    page('more',['text'],[(more,[],b' '),(more,[],b' '),(more,[],b' '),(b'row15',[],None)])
    print('6 redirected byte comparisons and 12 private terminal sessions passed')
