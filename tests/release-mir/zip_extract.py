"""Follow the ZIP visitor into the shared regular-file writer, including hole extension."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from values import bodies


def extract(c):
    b = c["linkGroup"]
    threshold, = re.findall(r"const (\d+)_usize",b[17][0])
    return dict(
        select=project(c["deferred"],{0:"zip"},{2:"readZip",5:"decode"}),
        forward=project(c["linkTarget"],{},{0:"visit"}),
        publish=project(c["unpackCpio"],{188:"same",194:"failed"},{186:"stat",192:"publish"},186,
                        {189:"[.reject]",195:"[.insert]",196:"[.reject]"}),
        threshold=threshold,
        read=project(b,{3:"bad",5:("eof",0,1),13:"over"},{1:"read",6:"reject",15:"reject"},
                     1,{8:"[.endFile]",14:"[.advance]"}),
        data=project(b,{14:"cpio",17:"large",21:"zeros",24:"seek",31:"bad"},
                     {22:"seek",25:"hole",29:"write",33:"reject"},14,{1:"[.again]"}),
        finish=project(b,{8:"mismatch",36:"gap",42:"badSeek",47:"badWrite"},
                       {35:"reject",38:"back",43:"pad",44:"reject",49:"reject",51:"done"},8))


def validate(arch,files,out):
    names = {"linkGroup","linkTarget","deferred","unpackCpio"}
    c,hits = group(files,arch,"ArchiveTools",4,__name__,names.__contains__)
    stem = 'fn archives::unpack::{closure#1}::{closure#4}::{closure#'
    require([graph(b) for _,sig,b in bodies(files[0].read_text()) if sig.startswith(stem)],[
        "_3 = copy (*_2); _5 = no_retag copy (_1.0: &u64); _4 = copy (*_5); _0 = Le(copy _3, move _4); return;",
        "_3 = copy (*_2); _0 = Eq(copy _3, const 0_u8); return;"])
    verify(arch,out,"ZipExtract",c,hits,extract,"deferred",(
        ("deferred",0,"bb1","bb4","select true = [.readZip]"),
        ("unpackCpio",188,"bb189","bb191","publish true false = [.stat,.reject]"),
        ("unpackCpio",194,"bb196","bb195","publish false true = [.stat,.publish,.reject]"),
        ("linkGroup",3,"bb6","bb5","read true true false = [.read,.reject]"),
        ("linkGroup",13,"bb15","bb14","read false false true = [.read,.reject]"),
        ("linkGroup",17,"bb28","bb18","data false false true true false = [.write,.again]"),
        ("linkGroup",21,"bb27","bb22","data false true false true false = [.write,.again]"),
        ("linkGroup",24,"bb26","bb25","data false true true false false = [.seek,.write,.again]"),
        ("linkGroup",31,"bb33","bb32","data true false false false true = [.write,.reject]"),
        ("linkGroup",8,"bb35","bb36","finish true false false false = [.reject]"),
        ("linkGroup",42,"bb44","bb43","finish false true true false = [.back,.reject]"),
        ("linkGroup",47,"bb49","bb48","finish false true false true = [.back,.pad,.reject]")))
    return hits
