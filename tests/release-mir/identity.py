"""Decode Linux system fields, host identifier reads and address selections."""
import re
from abi import graph, capture
from sys_calls import check
from values import bodies, check_lean, declarations, here, instructions

site = r"\{closure@([^:]+):\d+:\d+: \d+:\d+\}"
labels = dict(decoded="F", nonzero="N", unsigned="U", linkNode="LINK", hosts="HOSTS", ipv4="V4",
              answers="ANSWER", aRecord="FIND", address="PEER", hasAddress="ADDR")


def validate(arch,files,out):
    arm = arch=="aarch64"
    tables = declarations(out/(arch+".types"))
    def layout(crate,key):
        tab, = [t for p,t in tables.items() if p.startswith(crate+"-")]
        return tab[key]
    fields = "named sysname nodename release version machine"
    check(layout("libc","utsname")==[[fields+" domainname"]] and
          layout("rustbox_sys","primitives::UtsName")==[[fields]],"uname fields")
    check(layout("rustbox_primitive_core","dns::Record")==[["named owner ttl answer"]],"answer slot")
    for ty,names in [("IpAddr","V4 V6"),("DnsAnswer","A Aaaa Cname Ptr")]:
        check(layout("rustbox_primitive_core","dns::"+ty)==[[v,str(i),"tuple 0"] for i,v in enumerate(names.split())],ty)
    entries, hits, params, claims = {}, {}, {}, []
    cast = "_0 = copy (*_2);" if arm else "_3 = copy (*_2); _0 = copy _3 as u8 (IntToInt);"
    text = (here/"Identity.mir.in").read_text().replace("CHAR","u8" if arm else "i8")
    for part in text.replace("BYTECAST",cast+" return;").strip().split("\n\n"):
        claim, item = part.split(" ",1)
        claims.append(claim)
        for i in range(1,6) if claim=="field" else [0]:
            head, code = item.replace("INDEX",str(i)).split("\n",1)
            entries[head.split("(")[0]] = head,code,claim
    for path in files:
        if path.name.split("-")[0] not in ("rustbox_primitive_core","rustbox_sys","rustbox_primitives"):
            continue
        raw = path.read_text()
        if path.name.startswith("rustbox_primitive_core-"):
            digits, = re.findall(r'^const HEX: &\[u8; 16\] = const b"([0-9a-f]+)";$',raw,re.M)
            params["hex"] = str(list(digits.encode()))
        matched, refs = [], {}
        for pos,sig,body in bodies(raw):
            norm = re.sub(r"<impl at crates/rustbox-sys/src/primitives(?:/environment)?\.rs:\d+:\d+: \d+:\d+>","SYS",sig)
            name = norm.split("(")[0]
            if name not in entries:
                continue
            head,code,claim = entries.pop(name)
            if claim in labels or claim=="field":
                m, = re.finditer(site,norm)
                source = {"field":"uname_arch","linkNode":"ls"}.get(claim)
                file = ("crates/rustbox-sys/src/primitives.rs" if "SYS::" in name else
                        "applets/primitives/src/../ports/"+source+".rs" if source else "applets/primitives/src/hostid.rs")
                check(m[1]==file and m[0] not in refs,sig)
                refs[m[0]] = labels.get(claim,"VIEW")
                norm = norm.replace(m[0],refs[m[0]])
            check(norm==head,sig)
            if claim=="hosts":
                check(re.findall(r"debug (\w+) => \(\*\(_1\.(\d+):",body)==[("hosts","0"),("name","1")],sig)
            matched.append((sig,body,pos,code,claim))
        for sig,body,pos,code,claim in matched:
            obs = re.sub(site,lambda m:refs[m[0]],graph(body))
            data = capture(code,obs)
            check(data is not None and not data.keys() & params.keys(),(sig,obs[:115]))
            params.update(data)
            if claim=="four":
                host_id(arch,files,out,path,instructions(body))
            # Recheck inputs to the proof even if a general rule owns the body.
            if claim in ("nonzero","littleEndian") or not arm and claim in ("decoded","unsigned"):
                continue
            hits[path.name,raw.count("\n",0,pos)+1,sig] = "identity",claim
    check(not entries and len(hits)==17+2*arm,entries.keys())
    source = re.sub(r"@(\w+)@",lambda m:params.pop(m[1]),(here/"Identity.lean.in").read_text())
    check(not params,params)
    proof = out/(arch+"-identity.lean")
    proof.write_text(source+"".join(f"#print axioms {n}\n" for n in claims)+"end Checked\n")
    check_lean(proof,claims)
    print(arch,len(hits),"system name and host identifier contracts")
    return hits


def host_id(arch,files,out,path,read):
    from launch_path import group, project, verify
    app,_ = group([path],None,'ConsoleTools',1,__name__,lambda key:key=='hostid')
    db,_ = group(files,None,'Platform',1,__name__,lambda key:key=='login')
    def extract(c):
        return dict(
            options=project(c['hostid'],{2:'bad',8:'failed',9:'printed',14:'empty',19:'denied'},
                            {0:'parse',4:'info',15:'confine'},0,
                            {5:'[.fail]',10:'[.fail]',12:'[.done]',16:'[.fail]',21:'[.fail]',20:'[.pin]'}),
            finish=project(c['hostid'],{30:'denied'},{28:'confine',66:'format',67:'write'},28,
                           {32:'[.fail]',68:'[.done]'}),
            fd=re.search(r'write_fd\(const (\d+)_i32',c['hostid'][67][-1])[1],
            database=project(c['login'],{1:'failed',3:('missing',2,5),5:'optional',8:'invalid'},
                             {0:'pin',6:'check'},0,{4:'[.fail]',9:'[.ready]',10:'[.fail]',12:'[.absent]'}),
            prepare=project(c['read'],{2:'failed',4:'present',10:'statError',14:'short',18:'openError'},
                            {0:'pin',8:'size',16:'openFile'},0,
                            {5:'[.fail]',7:'[.absent]',12:'[.fail]',15:'[.absent]',19:'[.ready]',20:'[.fail]'}),
            chunk=project(c['read'],{26:'failed',27:('eof',0,1)},{24:'read'},24,
                          {28:'[.fail]',31:'[.fail]',32:'[.next]'}),
            choose=project(c['hostid'],{24:'failed',25:'found'},{},24,
                           {26:'[.fail]',28:'[.file]',35:'[.lookup]'}))
    verify(arch,out,'HostId',dict(app,**db,read=read),{},extract,'pin',(
        ('hostid',2,'1: bb5','1: bb4','args true false true true false = [.parse,.fail]'),
        ('hostid',8,'1: bb10','1: bb9','args false true true true false = [.parse,.info,.fail]'),
        ('hostid',9,'0: bb13','0: bb12','args false false false false false = [.parse,.info,.fail]'),
        ('hostid',14,'0: bb16','0: bb15','args false false false false false = [.parse,.info,.fail]'),
        ('hostid',19,'1: bb21','1: bb20','args false false false true true = [.parse,.info,.confine,.fail]'),
        ('hostid',30,'1: bb32','1: bb31','finish true = [.confine,.fail]'),
        ('hostid',67,'1_i32','2_i32','fd = 1'),
        ('login',3,'2: bb5','2: bb4','database true true true false = [.pin,.absent]'),
        ('login',3,'otherwise: bb4','otherwise: bb5','database true false true false = [.pin,.fail]'),
        ('login',5,'0: bb4','0: bb12','database true true false false = [.pin,.fail]'),
        ('read',2,'1: bb5','1: bb7','prepare true false false false false = [.pin,.fail]'),
        ('read',10,'1: bb12','1: bb15','prepare false true true false false = [.pin,.size,.fail]'),
        ('read',18,'1: bb20','1: bb19','prepare false true false false true = [.pin,.size,.openFile,.fail]'),
        ('read',26,'1: bb28','1: bb32','chunk true false = [.read,.fail]'),
        ('read',27,'0: bb30','0: bb32','chunk false true = [.read,.fail]'),
        ('hostid',24,'1: bb26','1: bb35','choose true false = [.fail]'),
        ('hostid',25,'1: bb28','1: bb35','choose false true = [.file]')))
