"""Project both callback paths and final flush from the checked release MIR."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    # Stop exactly on the backedge. CompressionTools.mir.in binds slice
    # ranges, closure captures, calls and the state updates to these blocks.
    require(c["chunkFeed"][34],["goto -> bb1;"])
    return {
        "step": project(c["chunkFeed"],
            {2:"empty",5:"vacant",6:"large",10:"bad",24:"filled",28:"bad"},
            {3:"done",7:"takeWidth",8:"direct",12:"dropWidth",13:"error",15:"advance",
             19:"count",20:"takeCount",21:"append",22:"dropCount",23:"advance",
             25:"pending",26:"buffer",29:"clear",30:"error"},stops={34:"[.again]"}),
        "finish": project(c["chunks"],{3:"feedErr",8:"empty"},
            {0:"init",1:"feed",6:"error",9:"done",11:"flush"})
    }


def validate(arch,files,out):
    code,hits = group(files,None,"CompressionTools",2,__name__,{"chunks","chunkFeed"}.__contains__)
    path, = [p for p in files if p.name.startswith("rustbox_compression-")]
    # Both compiled call sites supply a positive width.
    calls = re.findall(r" = chunks\([^,]+, ([^,]+),",path.read_text())
    require(sorted(calls),["const 16384_usize","const 8388608_usize"])
    verify(arch,out,"CompressionPath",code,hits,extract,"chunkFeed",(
        ("chunkFeed",10,"1: bb13","1: bb12",
         "turn 2 [] [1,2,3] true = .reject [1,2]"),
        ("chunkFeed",28,"1: bb30","1: bb29",
         "turn 2 [1] [2,3] true = .reject [1,2]"),
        ("chunkFeed",24,"0: bb32","0: bb25",
         "turn 3 [1] [2] false = .more [1,2] [] none"),
        ("chunkFeed",15,"goto -> bb34","goto -> bb36",
         "turn 2 [] [1,2,3] false = .more [] [3] (some [1,2])"),
        ("chunkFeed",29,"return: bb33","return: bb36",
         "run 2 (fun _ => false) false 2 0 [1] [[2]] = ⟨[[1,2]],.ok⟩"),
        ("chunks",8,"0: bb10","0: bb9",
         "finish [1] false true = ⟨[],.sink [1]⟩"),
        ("chunks",3,"1: bb6","1: bb5",
         "finish [1] true false = ⟨[],.source⟩")))
    return hits
