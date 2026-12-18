"""Match arena iteration, callback identity, ownership and the projected fields."""
from abi import capture, graph
from values import bodies, check_lean, here
import re


def contract(owner,method):
    # Return the constructor graph, optional callback graph and corresponding theorem.
    if owner=="&partitions::MbrHeader":
        entry = "partitions::MbrEntry"
        return (f"_5 = &((*_1).1: [{entry}; 4]); _4 = copy _5 as &[{entry}] (PointerCoercion(Unsize, Implicit)); "
                f"_3 = core::slice::<impl [{entry}]>::iter(move _4) =>\n"
                f"_2 = <core::slice::Iter<'_, {entry}> as Iterator>::enumerate(move _3) =>\n"
                f"_0 = <Enumerate<core::slice::Iter<'_, {entry}>> as Iterator>::map::<(usize, &{entry}), @fn@>"
                "(move _2, const ZeroSized: @fn@) =>\nreturn;",
                f"_3 = copy (_2.0: usize); _4 = copy (_2.1: &{entry}); _5 = Add(copy _3, const 1_usize); "
                "_0 = (move _5, copy _4); return;", "partitions")
    if "FxSet" in owner and method=="iter":
        return "_2 = &((*_1).0: fxhash::FxMap<K, ()>); _0 = FxMap::<K, ()>::keys(move _2) =>\nreturn;", None,"keys"
    owned = not owner.startswith("&")
    mutable = owner.startswith("&mut ")
    prefix = "_1" if owned else "(*_1)"
    elem,field = "(u64, K, V)",1
    pair = "_3 = &((*_2).1: K); _4 = &((*_2).2: V); _0 = (copy _3, copy _4); return;"
    if "FxSet" in owner:
        prefix = f"({prefix}.0: fxhash::FxMap<K, ()>)"
        elem = "(u64, K, ())"
        result,projection,claim = ("K","_0 = move (_2.1: K); return;","keys") if owned else (
                                    "&K","_0 = &((*_2).1: K); return;","keys")
    elif "FxMap" in owner:
        if owned:
            result,projection,claim = "(K, V)", "_3 = move (_2.1: K); _4 = move (_2.2: V); _0 = (copy _3, copy _4); return;", "pairs"
        else:
            result,projection,claim = {
                "iter": ("(&K, &V)",pair,"pairs"), "into_iter": ("(&K, &V)",pair,"pairs"),
                "keys": ("&K","_0 = &((*_2).1: K); return;","keys"),
                "values": ("&V","_0 = &((*_2).2: V); return;","vals"),
                "values_mut": ("&mut V","_0 = &mut ((*_2).2: V); return;","edits"),
                "iter_mut": ("(&K, &mut V)","// DBG: _3 = &((*_2).1: K); _4 = &mut ((*_2).2: V); _5 = &((*_2).1: K); _0 = (copy _5, copy _4); return;","edits"),
            }[method]
    elif owner=="&ByteMap<V>":
        field,elem,result,projection,claim = 0,"(alloc::vec::Vec<u8>, V)","&V","_0 = &((*_2).1: V); return;","byteValues"
    elif owner=="&ControlServer":
        field,elem,result,claim = 2,"ControlClient","i32","clients"
        projection = "_3 = &((*_2).0: rustbox_init_abi::fs::File); _0 = rustbox_init_abi::fs::File::as_raw_fd(move _3) =>\nreturn;"
    elif owner=="&NotifyManager":
        field,elem,result,claim = 0,"(alloc::string::String, UnixDatagram, Notification)","(&str, i32)","sockets"
        projection = ("_3 = &((*_2).0: alloc::string::String); // DBG: _4 = &((*_2).1: rustbox_init_abi::net::UnixDatagram); "
                      "_5 = alloc::string::String::as_str(move _3) =>\n"
                      "_7 = &(((*_2).1: rustbox_init_abi::net::UnixDatagram).0: rustbox_init_abi::fs::File); "
                      "_6 = rustbox_init_abi::fs::File::as_raw_fd(move _7) =>\n_0 = (copy _5, move _6); return;")
    else:
        raise ValueError(owner)
    full = elem.replace("ControlClient","signal::ControlClient").replace("UnixDatagram","rustbox_init_abi::net::UnixDatagram").replace("Notification","rustbox_init_core::Notification")
    entries = f"({prefix}.{field}: alloc::vec::Vec<{full}>)"
    vec = ("Vec" if "Fx" in owner else "alloc::vec::Vec")+f"<{elem}>"
    if owned:
        start = f"_3 = move {entries}; _2 = <{vec} as IntoIterator>::into_iter(move _3) =>\n"
        it = f"alloc::vec::IntoIter<{elem}>"
        stop = f"drop(({prefix}.0: alloc::vec::Vec<usize>)) =>\n"
    else:
        m,op,ref = ("Mut","_mut","&mut ") if mutable else ("","","&")
        start = (f"_4 = {ref}{entries}; _3 = <{vec} as Deref{m}>::deref{op}(move _4) =>\n"
                 f"_2 = core::slice::<impl [{elem}]>::iter{op}(move _3) =>\n")
        it,stop = f"core::slice::Iter{m}<'_, {elem}>",""
    kind,fn = "@fn@","const ZeroSized: @fn@"
    if method=="into_iter":
        kind = f"fn({'' if owned else '&'}{elem}) -> {result}"
        reg = "_4" if owned else "_5"
        start += f"{reg} = const ZeroSized: @fn@ as {kind} (PointerCoercion(ClosureFnPointer(Safe), Implicit)); "
        fn = "move "+reg
    return start+f"_0 = <{it} as Iterator>::map::<{result}, {kind}>(move _2, {fn}) =>\n"+stop+"return;",projection,claim


def validate(arch,files,out):
    hits = {}
    fx = {("&FxMap<K, V>",m) for m in ("iter","values","into_iter")}
    contracts = {
        "lilytub_lalr": fx,
        "rustbox_primitive_core": fx | {
            ("&FxMap<K, V>","keys"),("&mut FxMap<K, V>","iter_mut"),("&mut FxMap<K, V>","values_mut"),
            ("FxMap<K, V>","into_entries"),("FxMap<K, V>","into_iter"),("&FxSet<K>","iter"),
            ("&FxSet<K>","into_iter"),("FxSet<K>","into_iter")},
        "rustbox_primitives": {("&partitions::MbrHeader","iter")},
        "rustbox_sys": {("&ByteMap<V>","values")},
        "rust_init": {("&NotifyManager","poll_fds"),("&ControlServer","client_fds")},
    }
    for crate,wanted in contracts.items():
        sources = ((p,p.read_text()) for p in files if p.name.startswith(crate+"-"))
        (path,text), = [(p,t) for p,t in sources if " -> Map<" in t]
        entries = list(bodies(text))
        seen = set()
        for pos,sig,body in entries:
            m = re.fullmatch(r"(fn .*::(\w+))\(_1: (.*?)\) -> Map<.*> \{",sig)
            if not m or (m[3],m[2]) not in wanted:
                continue
            wanted.remove((m[3],m[2]))
            code,callback,claim = contract(m[3],m[2])
            raw = graph(body)
            if callback:
                cb, = [(s,b) for _,s,b in entries if s.startswith(m[1]+"::{closure#0}(")]
                marker, = re.findall(r"\{closure@[^}]+\}",cb[0])
                if capture(callback,graph(cb[1])) is None or marker in seen:
                    raise ValueError(cb[0])
                seen.add(marker)
                code = code.replace("@fn@",marker)
            if capture(code,raw) is None:
                raise ValueError(sig)
            hits[path.name,text.count("\n",0,pos)+1,sig] = "iteration",claim
        if wanted:
            raise ValueError(wanted)
    proof = out/(arch+"-iteration.lean")
    proof.write_text((here/"Iteration.lean").read_text())
    check_lean(proof,["steps","pairs","keys","vals","edits","byteValues","clients","sockets","partitions"])
    print(arch,len(hits),"collection and service iterators")
    return hits
