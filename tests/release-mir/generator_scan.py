"""Match the complete generator-source crate, including the promoted opening brace."""
import re
from abi import graph
from values import bodies, check_lean, here


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("generator_source-")]
    text = path.read_text()
    brace, = re.findall(r"^const block::promoted\[0\]: &Option<&u8> = \{\n(.*?)^}", text, re.M|re.S)
    expected = (here/"Generator.mir.in").read_text().strip().split("\n\n")
    if expected.pop() != "block\n"+graph(brace):
        raise ValueError("opening brace")
    claims = {"quoted": "quotedEnd", "block": "nesting", "trim": "trim"}
    hits = {}
    for pos,sig,body in bodies(text):
        name = sig[3:].split("(",1)[0]
        if not expected or expected.pop(0) != sig+"\n"+graph(body):
            raise ValueError(sig)
        hits[path.name,text.count("\n",0,pos)+1,sig] = "generator_scan", claims.pop(name)
    if claims or expected:
        raise ValueError("incomplete generator scanner")
    dest = out/(arch+"-generator_scan.lean")
    dest.write_text((here/"Generator.lean.in").read_text())
    check_lean(dest,["escapes","limit","comment","line","nesting","stride","trim","quotedEnd"])
    print(arch,len(hits),"generator scanner loops")
    return hits
