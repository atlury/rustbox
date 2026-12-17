"""Capture visible CLI surfaces without inferring a contract from a help token."""
import json
import standard_cli
from booleans import information
from lexical import usage


def read(section,mode):
    results = {}
    for line in section:
        if not line.startswith('ADVERTISE '):
            continue
        name,code,out,err = json.loads(line[10:])
        if (name in results or type(code)!=int or not 0<=code<=255 or
                not isinstance(out,str) or not isinstance(err,str)):
            raise SystemExit('invalid advertisement '+str(name))
        if name=='m4':
            out = out.replace('/'+mode+'/usr/bin/m4','/usr/bin/m4')
        if name in ('true','false'):
            want = (int(name=='false'),information(name,'--help').decode(),'')
        elif name in standard_cli.authors:
            want = (0,standard_cli.info(name,'help').decode(),'')
        elif name in usage:
            want = (0,usage[name].decode(),'')
        else:
            want = None
        if want is not None and (code,out,err)!=want:
            raise SystemExit('incorrect installed help '+name)
        results[name] = (code,out,err)
    return results


def collect(sweep,names):
    common = {}
    for arch in ('aarch64','x86_64'):
        lines = (sweep/(arch+'-effects.log')).read_text().splitlines()
        for mode in ('full','compact'):
            begin,end = 'BEGIN '+mode,'END '+mode
            if lines.count(begin)!=1 or lines.count(end)!=1:
                raise SystemExit('missing advertisement section')
            group = read(lines[lines.index(begin)+1:lines.index(end)],mode)
            if group.keys()!=set(names)-({'objdump'} if mode=='compact' else set()):
                raise SystemExit('incomplete advertisement inventory '+arch+' '+mode)
            for name,row in group.items():
                if common.setdefault(name,row)!=row:
                    raise SystemExit('inconsistent advertisement '+name)
    return common
