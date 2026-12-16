"""Generate reference results with jq, then replay identical inputs on each target."""
import json,random,subprocess as sp,sys,tempfile
from pathlib import Path
if not __debug__:sys.exit('assertions required')
tool,ref=[Path(p).absolute() for p in sys.argv[1:3]]
record=sys.argv[3:]==['--record']
doc={'name':'Rustbox','data':[{'arch':'x86_64','bytes':16},{'arch':'arm64','bytes':10}],'flag':True,'empty':None}
samples=[]
def add(query,obj=doc,opts=('-c',)):
    samples.append([*opts,query,json.dumps(obj,ensure_ascii=False)])
for q in ['.', '.name', '.data[].arch', '.data[-1]', '.data[1:]', '.missing // "fallback"',
          'keys','keys_unsorted','has("empty")','has("missing")','length',
          '.data | map(.bytes) | add', '.data | sort_by(.bytes) | map(.arch)',
          '.data | map(select(.bytes>10) | .arch)','[.data[] | {arch, size: .bytes}]',
          '.data[] | "\\(.arch):\\(.bytes)"', '.data[].bytes += 1', '.name = "Box"',
          'del(.empty)', 'del(.data[0])', '.empty.x=1','.data[0:1]=[]','to_entries|from_entries',
          '.data|map(.arch)|join(",")','[.data[]|.bytes]|min,max', '[.[]|type]',
          'reduce .data[] as $d (0; .+$d.bytes)', 'if .flag then .name else "" end',
          'tojson|fromjson','[.data[]|.bytes]|all(.>0)', 'path(.data[1].arch)',
          '.data|map(.bytes)|reverse', 'try .name.foo catch "bad"']:
    add(q)
for q in ['.', '.data', '.name']: add(q,opts=())
for opts in [('-r',),('-j',),('-cS',),('-S',)]:add('.name,.data',opts=opts)
for q in ['true','false','null','empty','false,true','true,null','0','[]','""']:
    add(q,opts=('-ne',))
add('[$s,$a]',opts=('-nc','--arg','s','hi','--argjson','a','[1,2]'))
add('[range(0;6) | .*.]',opts=('-nc',))
add('[1+2, 4/2, 5%3, "α"*2, [1,2]-[1], {k:1}+{k:2}]',opts=('-nc',))
for ops,terms in [("+-*/%", ("20","4","3")),
                  (("==","!=","<","<=",">",">="), ("1","2","3")),
                  (("=","|=","+=","-=","*=","/=","%=","//="), (".a",".b","3"))]:
    x,y,z=terms
    for a in ops:
        for b in ops:
            add(f"{x} {a} {y} {b} {z}")
for q in ["1 < 2 + 3 == 4", "1 < 2 and 2 < 3", "1 < 2, 2 < 3", "(1 < 2) == true",
          "true == (2 < 3)", ".a = 1 < 2", ".a = .b < 3 = 1", ".a = (.b = 2)",
          ".a = false // 3", ".a // .b = 2", "null // false // 3", "1 < 2 | . == true"]:
    add(q)
add('.', ''.join(map(chr,range(32)))+'\x7f')
add('length','🤗é')
add('.[1:3]', 'aébc')
add('split(",")','one,two,three')
add('map(tonumber)', ['1','2','-4.5'])
samples += [['-cs','add','1\n2\n3\n'],['-c','.','null true "hi" 4\n'],['-e','.',''],['-c','.','{"bad":}'],
            ['-c','.','[1,]'],['-c','badfunction','{}'],['-c','.foo','4'],['-c','.[','{}']]
wide=[2**53+1,2**53,2**64-1,-(2**63)-1,2**100,0,1]
add('.',wide)
add('.[0]',wide)
add('.id',{'id':wide[2]})
add('map(type)',wide)
add('sort',wide)
rng=random.Random(2048)
for _ in range(16):
    a=[rng.randrange(-10000,10000) for i in range(rng.randrange(1,65))]
    add('[sort,unique,add,map(.+3),map(select(.>=0))]',a)
for data in ('', '\n', '\n\n', 'last', 'one\r\n\ntwo', 'a\0b\n', 'α🙂\n',
             'x'*16383+'🙂\nend', 'a'*16383+'\n'+'b'*16384+'\n\n'):
    for opts in ('-Rec', '-Rsec'):
        samples.append([opts,'.',data])
samples += [['--raw-input','--compact-output','split("=")','CC=gcc\nLD=ld\n'],
            ['-Rj','.','x\ny\n'], ['-Rn','.', 'ignored'], ['-R','fromjson | .n','{"n":4}\n']]
def run(args,stdin):
    return sp.run([tool,*args],input=stdin.encode(),capture_output=True,timeout=6)
if record:
    rows=[]
    for *args,data in samples:
        p=run(args,data)
        rows.append([args,data,p.returncode,p.stdout.decode()])
    ref.write_text(json.dumps(rows))
    print(len(rows),'jq sessions recorded')
else:
    rows=json.loads(ref.read_text())
    assert len(rows)==len(samples)
    bad=0
    for args,data,status,out in rows:
        p=run(args,data)
        if (p.returncode,p.stdout)!=(status,out.encode()):
            if bad<6:print(args,status,out[:75],p.returncode,p.stdout[:75],p.stderr[:130])
            bad+=1
    assert bad==0,(bad,len(rows))
    trace=[]
    for a in [2**53-1,2**53,2**53+1,2**64-1,-(2**63)-1,2**100]:
        q=run(['-c','[.+2,.-3,.*4,.%7]'],str(a))
        assert q.returncode==0 and json.loads(q.stdout)==[a+2,a-3,a*4,(a%7 if a>=0 else -((-a)%7))],(a,q)
        trace.append(' '.join([str(a),*map(str,json.loads(q.stdout))]))
    Path(sys.argv[3]).write_text('\n'.join(trace)+'\n')
    for i in range(32):
        q=run(['-c','.'],'"'+chr(i)+'"')
        assert q.returncode and not q.stdout,(i,q)
    print('24 exact integer results and 32 unescaped control refusals passed')
    print(len(rows),'jq status and stdout comparisons passed')
    with tempfile.TemporaryDirectory() as d:
        a,b=Path(d,'one'),Path(d,'two')
        a.write_text('{"n":2}')
        b.write_text('{"n":3}')
        r=run(['-s','map(.n)|add',a,b],'')
        assert (r.returncode,r.stdout)==(0,b'5\n'),r
        r=run(['-c','.',a,'-',b],'true')
        assert (r.returncode,r.stdout)==(0,b'{"n":2}\ntrue\n{"n":3}\n'),r
        print('two named files and mixed stdin passed')
        a.write_bytes(b'first\npar')
        b.write_bytes(b't\r\n\nend')
        for args,expected in [('-Rr', b'first\npart\r\n\nend\n'), ('-Rsj', a.read_bytes()+b'tial'+b.read_bytes())]:
            r=run([args,'.',a,'-',b], 'tial' if 's' in args else '')
            assert (r.returncode,r.stdout)==(0,expected),r
        a.write_bytes(b'\xf0\x9f')
        b.write_bytes(b'\x99\x82\n\xff')
        r=run(['-R','.',a,b],'')
        assert (r.returncode,r.stdout)==(0,'"🙂"\n"�"\n'.encode()),r
        print('three raw file boundary checks passed')
    data=''.join('\n' if m>>i&1 else 'x' for m in range(256) for i in range(8))+'z'
    r=run(['-R','length'],data)
    assert r.returncode==0 and list(map(int,r.stdout.splitlines()))==[len(x) for x in data.split('\n')]
    Path(sys.argv[3]+'.lines').write_bytes(r.stdout)
    # Wait for a record while the writer still holds the pipe open.
    import select
    with sp.Popen([tool,'-Rr','.'],stdin=sp.PIPE,stdout=sp.PIPE) as child:
        try:
            child.stdin.write(b'first\nsec')
            child.stdin.flush()
            assert select.select([child.stdout],[],[],10)[0]
            assert child.stdout.readline()==b'first\n'
            assert child.communicate(b'ond',timeout=10)[0]==b'second\n'
            assert child.returncode==0
        finally:
            if child.poll() is None:child.kill()
    print('raw input produced a complete record before EOF')
