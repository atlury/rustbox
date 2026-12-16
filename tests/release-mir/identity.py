"""Decode Linux system fields, host identifier reads and address selections."""
import re
from abi import graph, capture
from sys_calls import check
from values import bodies, check_lean, declarations, here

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
            # Recheck inputs to the proof even if a general rule owns the body.
            if claim=="nonzero" or not arm and claim in ("decoded","unsigned"):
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
