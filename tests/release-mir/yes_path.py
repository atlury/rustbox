"""Project the repeated byte builder and the intentional output loop."""
import ast, re
from compose import require
from launch_path import group, project, verify


def extract(c):
    y,r = c['yes'],c['repeated']
    def value(pc,kind):
        n, = re.findall(r'const (\d+)_'+kind,' '.join(r[pc]))
        return n
    def entry(event):
        return project(y,{3:'bad',11:'present',12:event},
                       {7:'diagnose',8:'fail',15:'version',16:'help',18:'send',21:'send',23:'build'},
                       stops={25:'[.write]',14:'[.next]'})
    default, = re.findall(r'const (b".*?") as',r[3][1])
    require(y[32][0],'_0 = const 1_i32;')
    require(y[25][1],'_37 = &_31;')
    require(r[12][0],'_35 = no_retag copy (*_1)[_17];')
    require(r[20][1],'_26 = Mul(copy _24, copy _21);')
    return dict(help=entry(1),version=entry(2),
        turn=project(y,{27:'bad'},{26:'write',30:'diagnose',32:'fail'},26,{25:'[.again]'}),
        empty=project(r,{2:'empty'},{3:'defaultLine',5:'start'},2,{16:'[.pack]',6:'[.next]'}),
        operand=project(r,{6:'more',7:'later'},{8:'space',12:'operand',14:'lf'},6,{13:'[.next]',16:'[.pack]'}),
        single=project(r,{17:'large'},{},17,{18:'true',19:'false'}),
        step=project(r,{22:'more'},{24:'append',26:'done'},22,{25:'[.next]'}),
        default=str(list(ast.literal_eval(default))),space=value(8,'u8'),lf=value(14,'u8'),
        threshold=value(17,'usize'),capacity=value(20,'usize'),
        advance='['+','.join(value(i,'usize') for i in (5,13,21,25))+']')


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    c,hits = group([port],arch,'Operands',1,__name__,lambda n:n=='yes')
    code,more = group(files,None,'CoreTools',1,__name__,lambda n:n=='repeated')
    c.update(code)
    hits.update(more)
    verify(arch,out,'YesPath',c,hits,extract,'yes',(
        ('yes',3,'bb5','bb6','helpPath true false = [.diagnose,.fail]'),
        ('yes',11,'bb13','bb12','helpPath false false = [.build,.write]'),
        ('yes',12,'bb16','bb15','helpPath false true = [.help,.send]'),
        ('yes',12,'bb15','bb16','versionPath false true = [.version,.send]'),
        ('yes',27,'bb28','bb33','turn true = [.write,.diagnose,.fail]'),
        ('yes',27,'bb33','bb28','turn false = [.write,.again]'),
        ('repeated',2,'bb3','bb5','beginLine true = [.defaultLine,.pack]'),
        ('repeated',(3,1),'b"y','b"n','fallback = [121,10]'),
        ('repeated',6,'bb14','bb7','piece false false = [.lf,.pack]'),
        ('repeated',7,'bb8','bb10','piece true true = [.space,.operand,.next]'),
        ('repeated',8,'32_u8','33_u8','space = 32'),
        ('repeated',14,'10_u8','13_u8','lf = 10'),
        ('repeated',(13,0),'1_usize','0_usize','increments = [0,1,0,1]'),
        ('repeated',(17,0),'4096','4095','count 4096 = 2'),
        ('repeated',17,'bb18','bb19','count 8193 = 1'),
        ('repeated',(20,0),'8192','8191','count 1 = 8192'),
        ('repeated',22,'bb26','bb23','packStep false = [.done]'),
        ('repeated',(25,0),'1_usize','0_usize','increments = [0,1,0,1]')))
    return hits
