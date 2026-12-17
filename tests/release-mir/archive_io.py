"""Compose the three compressed tail drains and the exact-read adapter with archive I/O."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def validate(arch, files, out):
    c,hits = group(files,None,"CoreData",2,__name__,{"fill","copy"}.__contains__)
    src, = [p for p in files if p.name.startswith("rustbox_primitive_core-")]
    body, = [b for _,s,b in bodies(src.read_text()) if s.startswith("fn exact(")]
    exact = instructions(body)
    # Resolve then_some and ok_or_else at the actual call sites, including
    # the Continue projection and residual conversion of fill's result.
    require([len(b) for b in exact],[1,1,2,1,2,2,1,1,1,1])
    require(exact[0],["_5 = fill(move _1, move _2) -> [return: bb1, unwind unreachable];"])
    require(exact[1],["_4 = <core::result::Result<bool, String> as Try>::branch(move _5) -> [return: bb2, unwind unreachable];"])
    require(exact[2][0],"_6 = discriminant(_4);")
    require(exact[4],["_8 = copy ((_4 as Continue).0: bool);",
        "_3 = core::bool::<impl bool>::then_some::<()>(move _8, const ()) -> [return: bb7, unwind unreachable];"])
    require(exact[5],["_7 = move ((_4 as Break).0: core::result::Result<core::convert::Infallible, alloc::string::String>);",
        "_0 = <core::result::Result<(), String> as FromResidual<core::result::Result<Infallible, String>>>::from_residual(move _7) -> [return: bb6, unwind unreachable];"])
    require(bool(re.fullmatch(r"_0 = Option::<\(\)>::ok_or_else::<String, (\{closure@[^}]+\})>\(move _3, const ZeroSized: \1\) -> \[return: bb8, unwind unreachable\];",exact[7][-1])),True)
    c["exact"] = exact
    drivers,owners = group(files,None,"CompressionTools",3,__name__,
                      {"poolDecode","legacyDecode","decodeWith"}.__contains__)
    src, = [p for p in files if p.name.startswith("rustbox_compression-")]
    funcs = {s:b for _,s,b in bodies(src.read_text())}
    prefix = []
    for name,pc,fn,idx,ns in (("decodeWith",109,"decode_with",2,"Stream"),
                              ("legacyDecode",15,"legacy_decode",0,"Legacy"),
                              ("poolDecode",15,"::decode_slice",0,"Deflate")):
        block = drivers[name][pc]
        call = block[-1]
        require(bool(re.fullmatch(r"_0 = rustbox_primitive_core::archive::copy\(move _\d+, move _\d+, const core::option::Option::<u64>::None\) -> .*",call)),True)
        owner, = [funcs[k[2]] for k,(_,n) in owners.items() if n == name]
        # Match both borrowed closure locals, including the zero-sized sink.
        for i in (0,2):
            child = fn+"::{closure#"+str(idx+i//2)+"}"
            local, = re.findall(r"&mut (_\d+);",block[i])
            closure, = re.findall(r"let mut "+local+r": (\{closure@[^}]+\});",owner)
            callback, = [b for s,b in funcs.items() if s.split("(")[0].endswith(child) and closure in s]
            if i == 2:
                require(graph(callback),"_0 = Result::<(), String>::Ok(const ()); return;")
        defs = (out/(arch+"-"+ns.lower()+"path.lean")).read_text().split("\ntheorem ")[0]
        prefix.append("namespace "+ns+defs.split("namespace Checked")[1]+"\nend "+ns)
    require(c["fill"][20][-1],"goto -> bb1;")
    require(c["copy"][30][-1],"goto -> bb1;")

    def extract(c):
        size, = re.findall(r"const (\d+)_u64",c["copy"][2][-1])
        return dict(drivers="\n".join(prefix),size=size,
            fill=project(c["fill"],{2:"empty",6:"bad",8:("eof",0,1),11:"first",19:"large"},
                         {3:"done",4:"read",9:"fail",12:"absent",14:"fail",21:"fail"},
                         1,{20:"[.advance,.again]"}),
            exact=project(c["exact"],{2:"bad"},{0:"fill",4:"test",5:"fail",7:"convert"}),
            copy=project(c["copy"],{3:("empty",0,1),8:"bad",10:("eof",0,1),14:"unlimited",
                         19:"large",25:"sinkErr",26:("unlimited",0,1)},
                         {4:"done",6:"read",11:"fail",15:"done",17:"fail",22:"fail",
                          23:"write",27:"fail",29:"debit"},1,{30:"[.again]"}))
    verify(arch,out,"ArchiveIo",c,hits,extract,"fill",(
        ("fill",11,"bb12","bb13","load false false true true false = [.read,.absent]"),
        ("fill",19,"bb21","bb20","load false false false true true = [.read,.fail]"),
        ("exact",2,"bb5","bb4","adapt true = [.fill,.fail]"),
        ("copy",8,"bb11","bb15","drain [] true = false"),
        ("copy",14,"bb16","bb15","send false false true false false false = [.read,.fail]"),
        ("copy",19,"bb20","bb21","drain [16385] false = false"),
        ("copy",25,"bb27","bb26","send false false false true false true = [.read,.write,.fail]"),
        ("copy",26,"bb29","bb30","send false false false false false false = [.read,.write,.debit,.again]")))
