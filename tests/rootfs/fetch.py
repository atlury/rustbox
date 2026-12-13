"""Download a real source archive over loopback only, using disposable keys."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib,os,socketserver,ssl,subprocess,sys,threading
root=Path(sys.argv[1]).resolve()
body=Path(sys.argv[2]).read_bytes()
trace=Path(sys.argv[3]).resolve() if len(sys.argv)>3 else None
observations=[]
requests=[]
sha=hashlib.sha256(body).hexdigest()
def openssl(args):
    subprocess.run(['openssl',*args.split()],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)

def certs():
    openssl('req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign')
    openssl('req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 1 -subj /CN=OtherRoot -addext basicConstraints=critical,CA:TRUE')
    openssl('req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj /CN=localhost')
    Path('ext').write_text('basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n')
    openssl('x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -out leaf.pem -extfile ext')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['http/1.1'])
    ctx.load_cert_chain('leaf.pem','leaf.key')
    return ctx
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock=self.request
        sock.settimeout(20)
        try:
            if self.server.ctx:
                sock=self.server.ctx.wrap_socket(sock,server_side=True)
            req=b''
            while b'\r\n\r\n' not in req:
                more=sock.recv(4096)
                if not more:return
                req+=more
                assert len(req)<32768
            method,path,version=req.split(b'\r\n')[0].split()
            assert method==b'GET' and version==b'HTTP/1.1'
            status=b'HTTP/1.1 200 OK\r\n'
            requests.append(path)
            if path.startswith(b'/hop/'):
                n=int(path.rsplit(b'/',1)[1])
                target=b'/hop/%d'%(n-1) if n>1 else b'/source.tar.gz'
                code=[301,302,303,307,308][n%5]
                sock.sendall(b'HTTP/1.1 %d Moved\r\nLocation: %s\r\nContent-Length: 4\r\n\r\nskip'%(code,target))
                return
            routes={
                b'/a/start':b'../folder/..//result?dest=https://example.test#local',
                b'/up':(https+'/source.tar.gz').encode(),
                b'/down':(http+'/source.tar.gz').encode(),
                b'/credentials':http.replace('://','://name@').encode()+b'/source.tar.gz',
                b'/duplicate':b'/source.tar.gz\r\nLocation: /source.tar.gz',
                b'/loop':b'/loop',
                b'/long':b'/'+b'a'*4000,
                b'/cut':b'/short',
            }
            if path in routes:
                sock.sendall(b'HTTP/1.1 302 Moved\r\nlOcAtIoN: '+routes[path]+b'\r\nContent-Length: 4\r\n\r\nskip')
            elif path in (b'/source.tar.gz',b'//result?dest=https://example.test'):
                sock.sendall(status+f'Content-Length: {len(body)}\r\n\r\n'.encode())
                sock.sendall(body)
            elif path==b'/chunked':
                sock.sendall(status+b'Transfer-Encoding: chunked\r\n\r\n')
                for i in range(0,len(body),8191):
                    chunk=body[i:i+8191]
                    sock.sendall(b'%x\r\n'%len(chunk)+chunk+b'\r\n')
                sock.sendall(b'0\r\n\r\n')
            elif path==b'/short':
                sock.sendall(status+b'Content-Length: 70\r\n\r\npart')
            else:
                sock.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
        except (ConnectionError,ssl.SSLError):pass
        finally:sock.close()

def start(ctx):
    s=socketserver.ThreadingTCPServer(('127.0.0.1',0),Handler)
    s.ctx=ctx
    s.daemon_threads=True
    threading.Thread(target=s.serve_forever,daemon=True).start()
    return ('https://localhost:' if ctx else 'http://127.0.0.1:')+str(s.server_address[1])
def call(tool,*args,ok=True):
    requests.clear()
    p=subprocess.run([root/tool,*args],capture_output=True,timeout=40)
    assert p.returncode==int(not ok),(p.args,p.returncode,p.stderr[:300])
    if out in args:
        actual=out.read_bytes()
        assert actual in [b'preserve',body]
        observations.append(f'{p.returncode} {int(actual==body)} {len(requests)}')
    return p.stdout

with TemporaryDirectory(dir='.') as tmp:
    os.chdir(tmp)
    http=start(None)
    https=start(certs())
    out=Path('result')
    for base in [http,https]:
        ca=['--cacert','ca.pem'] if base==https else []
        url=base+'/source.tar.gz'
        if Path('/usr/bin/curl').exists():
            ref=subprocess.run(['/usr/bin/curl','--noproxy','*','-fsS',*ca,url],capture_output=True,timeout=20)
            assert ref.returncode==0 and ref.stdout==body,ref.stderr
            print('system curl matched',base.split(':')[0],flush=True)
        assert call('curl','-fsS',*ca,url)==body
        assert call('wget','-qO-',*(['--ca-certificate=ca.pem'] if ca else []),url)==body
        out.write_bytes(b'preserve')
        call('curl','-f',*ca,'-o',out,'--sha256',sha,base+'/chunked')
        assert out.read_bytes()==body
        out.write_bytes(b'preserve')
        for options,path in [(['--sha256','0'*64],url),([],base+'/short'),([],base+'/missing')]:
            call('curl',*ca,'-o',out,*options,path,ok=False)
            assert out.read_bytes()==b'preserve'
        print(base.split(':')[0],'matched stdout, wget, SHA-256, chunked and preservation checks',flush=True)
    for ca,url in [('ca.pem',https.replace('localhost','127.0.0.1')),('other.pem',https)]:
        call('curl','--cacert',ca,'-o',out,url+'/source.tar.gz',ok=False)
        assert out.read_bytes()==b'preserve'
    if trace:trace.write_text(chr(10).join(s.rsplit(" ",1)[0] for s in observations)+chr(10))
    observations.clear()
    assert call('curl',http+'/hop/1')==b'skip'
    for base in [http,https]:
        ca=['--cacert','ca.pem'] if base==https else []
        assert call('curl','-fsSL',*ca,base+'/a/start')==body
        assert call('wget','-qO-',*(['--ca-certificate=ca.pem'] if ca else []),base+'/hop/2')==body
        if Path('/usr/bin/curl').exists():
            ref=subprocess.run(['/usr/bin/curl','--noproxy','*','-fsSL',*ca,base+'/a/start'],capture_output=True,timeout=20)
            assert ref.returncode==0 and ref.stdout==body,(ref.stderr,requests[-2:])
        call('curl','--location',*ca,'-o',out,'--sha256',sha,base+'/hop/10')
        assert out.read_bytes()==body
        out.write_bytes(b'preserve')
        for path,hops in [('/loop',11),('/hop/11',11),('/long',1),('/duplicate',1),('/cut',2)]:
            old=out.stat()
            call('curl','-L',*ca,'-o',out,base+path,ok=False)
            assert len(requests)==hops,(path,requests)
            assert out.read_bytes()==b'preserve' and out.stat().st_ino==old.st_ino
    call('curl','-L','--cacert','ca.pem','-o',out,http+'/up')
    assert out.read_bytes()==body
    out.write_bytes(b'preserve')
    for base,path,cert in [(https,'/down','ca.pem'),(http,'/credentials','ca.pem'),(http,'/up','other.pem')]:
        call('curl','-L','--cacert',cert,'-o',out,base+path,ok=False)
        assert requests==[path.encode()] and out.read_bytes()==b'preserve',requests
    if trace:trace.with_suffix('.redirect').write_text(chr(10).join(observations)+chr(10))
    print('16 named redirects and HTTP/HTTPS body, request count and identity checks passed',flush=True)
    call('curl','-f','-o','missing',http+'/short',ok=False)
    assert not Path('missing').exists()
    for link in [os.link,os.symlink]:
        link(out,'alias')
        call('curl','-o','alias',http+'/source.tar.gz',ok=False)
        assert out.read_bytes()==b'preserve'
        os.unlink('alias')
    assert not list(Path('.').glob('.rustbox-*'))
    print('wrong name and untrusted CA refused, no temporary files',len(body),sha)
