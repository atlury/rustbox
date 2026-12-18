"""Deterministic loopback DNS fixture. No system resolver changes or Internet access."""
import ipaddress,json,socket,socketserver,struct,subprocess,sys,threading
from pathlib import Path
reference=sys.argv[1]=='--bind'
root=Path('/usr/bin') if reference else Path(sys.argv[1]).resolve()
peer='127.0.0.1'
ip='192.0.2.19'
ip6='2001:db8::19'
def domain(name):
    return b''.join(bytes([len(label)])+label for label in name.split(b'.'))+b'\0'
def answer(q,tcp):
    end=q.index(0,12)+5
    parts=[]
    i=12
    while q[i]:
        parts.append(q[i+1:i+1+q[i]])
        i+=q[i]+1
    name=b'.'.join(parts).lower()
    kind=int.from_bytes(q[end-4:end-2],'big')
    flags=0x8580
    question=q[12:end]
    answers=[]
    def rr(ty,payload,owner=b'\xc0\x0c'):
        answers.append(owner+struct.pack('!HHIH',ty,1,300,len(payload))+payload)
    if name.startswith(b'case') and name.endswith(b'.test'):
        case=int(name[4:-5])
        if case&1: flags|=3
        owner=domain(b'else.test') if case&2 else b'\xc0\x0c'
        if case&4:
            rr(5,domain(b'alias.test'))
            if not case&2: owner=domain(b'alias.test')
        if case&8:rr(28,ipaddress.ip_address(ip6).packed,owner)
        else:rr(1,ipaddress.ip_address(ip).packed,owner)
    elif name==b'tcp.test' and not tcp:
        flags|=0x200
    elif name==b'missing.test':
        flags|=3
    elif name in (b'alias.test',b'www.test',b'tcp.test',b'wrong.test',b'other.test'):
        owner=b'\xc0\x0c'
        if name==b'alias.test':
            owner=domain(b'www.test')
            rr(5,owner)
        if name==b'wrong.test':
            question=question.replace(b'wrong',b'xrong')
        if name==b'other.test':
            owner=domain(b'else.test')
        if kind==1:rr(1,ipaddress.ip_address(ip).packed,owner)
        if kind==28:rr(28,ipaddress.ip_address(ip6).packed,owner)
    elif kind==12 and name in (ipaddress.ip_address(a).reverse_pointer.encode() for a in (ip,ip6)):
        rr(12,domain(b'www.test'))
    return q[:2]+struct.pack('!5H',flags,1,len(answers),0,0)+question+b''.join(answers)

class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        sock.sendto(answer(data,False),self.client_address)
class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        size=self.rfile.read(2)
        if size:
            body=answer(self.rfile.read(int.from_bytes(size,'big')),True)
            self.wfile.write(struct.pack('!H',len(body))+body)
class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
tcp=TCP((peer,0 if reference else 53),Stream)
port=tcp.server_address[1]
udp=socketserver.UDPServer((peer,port),Datagram)
servers = (tcp,udp)
threads = [threading.Thread(target=s.serve_forever,daemon=True) for s in servers]
for thread in threads:
    thread.start()

def call(tool,*args,ok=0):
    opts=[] if not reference else (['-port='+str(port)] if tool=='nslookup' else ['-p',str(port)])
    p=subprocess.run([root/tool,*opts,*args],capture_output=True,timeout=8)
    assert p.returncode==ok,(p.args,p.returncode,p.stdout,p.stderr)
    return p.stdout.decode().strip()

if sys.argv[2:]==['--hostid'] and root in (Path('/full/usr/bin'),Path('/compact/usr/bin')):
    import hostid_cli
    hostid_cli.addresses(root)
    sys.exit(0)

rows=[]
for args in [('www.test','A'),('www.test.','AAAA'),('alias.test','CNAME'),('alias.test','A'),
             ('tcp.test','A'),('+tcp','www.test','AAAA'),('-x',ip),('-x',ip6),
             ('missing.test','A'),('www.test','PTR')]:
    out=call('dig','@'+peer,'+short',*args)
    rows.append([x for x in out.splitlines() if x and not x.startswith(';;')])
for kind in ['A','AAAA']:
    out=call('dig','@'+peer,'www.test',kind)
    rows.append([s.split() for s in out.splitlines() if s.startswith('www.test.')])
    if not reference:
        out=call('host','-t',kind,'www.test',peer)
        assert out==('www.test has address '+ip if kind=='A' else 'www.test has IPv6 address '+ip6),out
    out=call('nslookup','-type='+kind,'www.test',peer)
    rows.append([s.split()[-1] for s in out.splitlines() if (s.startswith('Address:') and '#' not in s and peer not in s) or 'has AAAA address' in s])
assert all(rows[:8]) and not any(rows[8:10]) and all(rows[10:]),rows
trace=Path(sys.argv[2])
if reference:
    trace.write_text(json.dumps(rows,indent=2)+'\n')
else:
    assert rows==json.loads(trace.read_text()),rows
    assert not call('dig','@'+peer,'+short','other.test')
    assert not call('dig','@'+peer,'+short','wrong.test',ok=1)
    assert not call('host','missing.test',peer,ok=1)
    assert not call('nslookup','missing.test',peer,ok=1)
    assert 'NXDOMAIN' in call('dig','@'+peer,'missing.test')
    assert ip in call('host','-T','-t','A','www.test',peer)
    assert 'www.test.' in call('host',ip6,peer)
    assert 'www.test.' in call('nslookup',ip,peer)
    assert not call('dig','@'+peer,'-x','invalid',ok=1)
    assert not call('dig','@'+peer,'bad..name',ok=1)
    if len(sys.argv)>3:
        with open(sys.argv[3],'w') as f:
            for case in range(16):
                for kind in ['A','AAAA']:
                    answer_text=call('dig','@'+peer,'+short',f'case{case}.test',kind)
                    print(case,kind,*answer_text.split(),file=f)
for server,thread in zip(servers,threads):
    server.shutdown()
    server.server_close()
    thread.join()
print('BIND observations recorded' if reference else '14 BIND comparisons and 12 independent DNS checks passed')
