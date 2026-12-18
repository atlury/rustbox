"""Follow the mcookie spelling from the shared dispatcher to the single write."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from primitive_bytes import constant
from values import bodies, instructions


def extract(c):
    p,a,r = c['process'],c['admin'],c['random']
    def spelling(offset,tests):
        tests.update(enumerate(b'mcookie',offset))
        return tests
    size, = re.findall(r'\[const 0_u8; (\d+)\]',a[62][0])
    lf, = re.findall(r'const (\d+)_u8',c['hex'][2][-1])
    fd, = re.findall(r'const (\d+)_i32',c['hex'][4][-1])
    return dict(
        dispatch=project(p,spelling(82,{2:'failed',4:7,25:7,43:7,81:7}),{0:'enter'},
                         stops={5:'[.reject]',7:'[.other]',134:'[.admin]'}),
        arguments=project(a,spelling(34,{0:7,11:7,23:7,33:7,49:'invalid',55:'broken',56:'printed',61:'empty'}),
                          {42:'options',51:'info'},stops={1:'[.other]',52:'[.reject]',57:'[.reject]',
                          59:'[.finish]',62:'[.random]',63:'[.reject]'}),
        generate=project(a,{67:'failed',72:'denied'},{62:'random',68:'confine'},62,
                         {69:'[.reject]',74:'[.reject]',76:'[.encode]'}),
        step=project(r,{2:'done',7:'failed',9:('interrupted',4,5),13:('empty',0,1)},{6:'call'},
                     stops={3:'[.finish]',10:'[.retry]',12:'[.reject]',14:'[.zero]',16:'[.advance]'}),
        size=size,lf=lf,fd=fd,line=project(c['hex'],{},{1:'encode',2:'newline',4:'write'}))


def validate(arch,files,out):
    app, = [f for f in files if f.name.startswith('rustbox_primitives-') and 'fn admin::run(' in f.read_text()]
    c,_ = group([app],None,'SystemTools',2,__name__,{'process','admin'}.__contains__)
    rng,_ = group(files,None,'FileBindings',1,__name__,lambda key:key=='random')
    text = app.read_text()
    constant(text,'admin::run::promoted[4]','&[(u8, &[u8]); 0]')
    constant(text,'admin::run::promoted[3]','&[&[u8]; 0]')
    admin = {sig.split('(')[0]:body for _,sig,body in bodies(text) if sig.startswith('fn admin::')}
    require(graph(admin['fn admin::run::{closure#0}']),'_0 = const "kernel random source unavailable"; return;')
    hex_body = admin['fn admin::hex']
    c.update(rng,hex=instructions(hex_body))
    require(graph(hex_body),'''_2 = alloc::vec::Vec::<u8>::new() -> [return: bb1, unwind unreachable];
_4 = &mut _2; _3 = append_hex_lower(move _4, move _1) -> [return: bb2, unwind unreachable];
_6 = &mut _2; _5 = alloc::vec::Vec::<u8>::push(move _6, const 10_u8) -> [return: bb3, unwind unreachable];
_8 = &_2; _7 = <alloc::vec::Vec<u8> as Deref>::deref(move _8) -> [return: bb4, unwind unreachable];
_0 = rustbox_sys::write_fd(const 1_i32, move _7) -> [return: bb5, unwind unreachable];
drop(_2) -> [return: bb6, unwind unreachable];
return;''')
    verify(arch,out,'CookiePath',c,{},extract,'route',(
        ('process',88,'101: bb134','101: bb7','dispatch false = [.enter,.admin]'),
        ('admin',40,'101: bb42','101: bb1','arguments false false false true = [.options,.info,.random]'),
        ('admin',49,'1: bb52','1: bb51','arguments true false false true = [.options,.reject]'),
        ('admin',55,'1: bb57','1: bb56','arguments false true true true = [.options,.info,.reject]'),
        ('admin',56,'bb59','bb60','arguments false false true true = [.options,.info,.finish]'),
        ('admin',61,'bb63','bb62','arguments false false false false = [.options,.info,.reject]'),
        ('admin',67,'1: bb69','1: bb68','generate true false = [.random,.reject]'),
        ('admin',72,'1: bb74','1: bb73','generate false true = [.random,.confine,.reject]'),
        ('random',2,'bb3','bb4','step true false false false = [.finish]'),
        ('random',9,'4: bb10','4: bb11','step false true true false = [.call,.retry]'),
        ('random',9,'bb11','bb10','step false true false false = [.call,.reject]'),
        ('random',13,'0: bb14','0: bb15','step false false false true = [.call,.zero]'),
        ('hex',2,'10_u8','0_u8','lf = 10'),
        ('hex',4,'1_i32','2_i32','fd = 1'),
        ('admin',(62,0),'16','15','count * 2 + 1 = 33')))
