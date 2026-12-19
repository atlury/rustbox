"""Project decimal steps and all four loop back edges of parse_proc_loadavg."""
import re
from compose import require
from flow import edges
from launch_path import project,verify


def extract(code):
    g = code['loadavg']
    def number(pc,i=-1):
        n, = re.findall(r'const (\d+)_(?:u8|u32|i32|usize)',g[pc][i])
        return n
    # The exact CoreTools graph fixes the source slice, checked operators,
    # discriminants, counter destinations and array index. Cut only at the
    # next loop head, the next phase or an early return.
    for pc,head in ((7,3),(25,11),(44,36),(72,1)):
        require(edges(g[pc]),[head])
    require(g[72][0],'_2[_70] = copy _69;')
    require('::Some(move _2)' in g[73][0],True)
    for pc in (20,26,66,71):
        require('::from_residual(' in g[pc][-1] and '::None)' in g[pc][-1],True)
    def checked(start,mul,add,ok,fail1,fail2):
        return project(g,{mul:'product > max32',add:'total > max32'},{},start,
                       {ok:'some total',fail1:'none',fail2:'none'})
    dot, = map(int,re.findall(r"(\d+): bb",g[34][-1]))
    return dict(
        slots=number(1,1),nextSlot=number(72,1),
        field=project(g,{1:'i < slots'},{},1,{2:'true',73:'false'}),
        spaces=project(g,{3:'more',6:'space'},{},3,{7:number(7,0),10:'0'}),
        integer=project(g,{11:'more',14:'digit'},{},11,{15:'true',30:'false'}),
        required=project(g,{30:('empty',0,1)},{},30,{31:'false',32:'true'}),
        point=project(g,{32:'more',34:(f'byte = {dot}',dot,0)},{},32,
                      {35:number(35,0),55:'0'}),
        decimals=project(g,{36:'more',39:'digit'},{},36,{40:'true',47:'false'}),
        wholeCount=number(25,1),wholeStep=number(25,2),fracCount=number(44,0),fracStep=number(44,1),
        tens=number(15),zero=number(22,1),whole=checked(15,17,24,25,20,26),
        fraction=project(g,{40:f'count < {number(40,1)}'},{},40,
                         {42:f'value * {number(41,0)} + (byte - {number(42,1)})',43:'value'}),
        pad=project(g,{47:('count = 0',0,1),49:'count = 1'},{},47,
                    {48:'none',50:f'some (value * {number(50,0)})',51:'some value'}),
        scale=number(62),combine=checked(62,64,69,70,66,71))


def validate(arch,code,out):
    verify(arch,out,'LoadPath',code,{},extract,'scan',[
        ('loadavg',*change) for change in changes])


changes = (
    ((1,1),'3_usize','2_usize','slots = 3'),
    (1,'0: bb73','0: bb2','field 3 = false'),
    ((72,1),'1_usize','0_usize','nextSlot 1 = 2'),
    (3,'0: bb9','0: bb4','spaces false true = 0'),
    ((7,0),'1_usize','0_usize','spaces true true = 1'),
    (11,'0: bb29','0: bb12','integer false true = false'),
    (14,'0: bb28','0: bb15','integer true false = false'),
    (30,'0: bb31','0: bb32','required true = false'),
    (34,'46: bb35','47: bb35','point true 46 = 1'),
    ((35,0),'1_usize','0_usize','point true 46 = 1'),
    (36,'0: bb46','0: bb37','decimals false true = false'),
    (39,'0: bb45','0: bb40','decimals true false = false'),
    ((25,1),'1_i32','0_i32','wholeNext 0 0 = (1,1)'),
    ((25,2),'1_usize','0_usize','wholeNext 0 0 = (1,1)'),
    ((44,0),'1_i32','0_i32','fracNext 0 0 = (1,1)'),
    ((44,1),'1_usize','0_usize','fracNext 0 0 = (1,1)'),
    (15,'10_u32','9_u32','appendDigit 4 49 = some 41'),
    ((22,1),'48_u8','47_u8','appendDigit 4 49 = some 41'),
    (17,'0: bb19','0: bb20','appendDigit 1 48 = some 10'),
    (24,'1: bb26','1: bb25','appendDigit 429496729 54 = none'),
    ((40,1),'2_i32','3_i32','pushDigit 2 99 48 = 99'),
    ((41,0),'10_u32','9_u32','pushDigit 1 9 57 = 99'),
    ((42,1),'48_u8','47_u8','pushDigit 1 9 57 = 99'),
    ((50,0),'10_u32','1_u32','pad 1 5 = some 50'),
    (62,'100_u32','10_u32','combine 1 2 = some 102'),
    (69,'1: bb71','1: bb70','combine 42949672 96 = none'))
