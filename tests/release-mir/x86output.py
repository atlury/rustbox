"""Check x86 printing, operand selection and finite XED table walks."""
import re
import struct
from graph_group import certify, check_layouts


def tables(text):
    def require(ok, reason):
        if not ok:
            raise ValueError("x86 table " + reason)

    def read(key, fmt, n):
        match = re.search(r"^alloc\d+ \(static: " + key + r", size: (\d+), align: \d+\) \{\n(.*?)^\}", text, re.M | re.S)
        require(match is not None, key)
        raw = bytearray()
        for row in match[2].splitlines():
            addr, data, _ = row.split("│", 2)
            require(int(addr, 16) == len(raw), key)
            raw.extend(bytes.fromhex(data))
        require(len(raw) == int(match[1]) == n * struct.calcsize("<" + fmt), key)
        return struct.unpack(f"<{n}{fmt}", raw)

    # The page roots include every possible opcode. Descend all children
    # even when not every combination of selectors can occur together.
    dag = read("DAG", "H", 3375)
    rules = read("RULES", "H", 2*10633)
    read("CONJS", "Q", 800)
    end = -1
    ends = {}
    for i in reversed(range(10633)):
        cid, packed = rules[2*i:2*i+2]
        require(cid < 800 and packed & 32767 <= 9611, "rule")
        if packed & 32768:
            end = i
        require(i <= end, "unterminated rule")
        ends[i] = end
    active, heights = set(), {}

    def height(node):
        if node < 0x3000:
            require(node <= 9611, "instruction")
            return 0
        if node < 0xc000:
            require(node - 0x3000 in ends, "rule offset")
            return 0
        if node not in heights:
            require(node not in active, "cycle")
            active.add(node)
            pos = node - 0xc000
            require(pos < len(dag) and dag[pos] < 4, "selector")
            limit = pos + 1 + (16, 8, 8, 4)[dag[pos]]
            require(limit <= len(dag), "children")
            heights[node] = 1 + max(map(height, dag[pos+1:limit]))
            active.remove(node)
        return heights[node]

    depth = max(map(height, read("PAGES", "H", 5120)))
    span = max(end+1-i for i, end in ends.items())
    require(depth <= 2 and span <= 21, "decision bound")
    starts = read("STARTS", "H", 837)
    actions = read("ACTIONS", "H", 2325)
    require(all((v & 1023) <= 364 if v & 32768 else (v & 2047) < 184 for v in actions), "action")
    require(starts[0] == 0 and starts[-1] == len(actions) and tuple(sorted(starts)) == starts, "slices")
    require(max(read("PROG_PAIR_OF", "H", 9611)) < 1296, "pair")
    for key, fmt in (("PROG_PAT", "B"), ("PROG_OPS", "H")):
        require(max(read(key, fmt, 1296)) < len(starts) - 1, key)
    for i, (op, addr) in enumerate(zip(read("OSZ_NONTERM", "B", 24), read("ASZ_NONTERM", "B", 24))):
        mode, o, a, w = i >> 3, i >> 2 & 1, i >> 1 & 1, i & 1
        require(addr == (1 + (mode ^ a) if mode < 2 else 3 - a), "address width")
        require(op == (1 + (mode ^ o) if mode < 2 else 3 if w else 2 - o), "operand width")
    require(max(read("TABLE_INDEX", "B", 128)) < 10, "opcode page")
    require(max(read("SEQUENCES", "H", 6320)) < 613, "operand template")
    offsets = read("REG_OFFS", "H", 365)
    names = re.search(r'^static REG_TEXT: &str = \{[^}]+?_0 = const "([a-zA-Z0-9_()]+)";', text, re.M)
    require(names is not None and offsets[-1] == len(names[1]), "register text")
    require(offsets[0] == 0 and all(a < b for a, b in zip(offsets, offsets[1:])), "register boundaries")
    print("x86 table depth", depth, "nodes", len(heights), "rule span", span)


def validate(arch, files, out):
    crates = ("binbun_x86",)
    path, = [p for p in files if p.name.startswith("binbun_x86-")]
    tables(path.read_text())
    check_layouts(arch, out, crates, {
        "decode::format::Intel": "named instruction address",
        "decode::format::Direct": "tuple 0",
        "decode::format::Line": "named bytes len",
        "decode::format::Printer": "named instruction s out emitted address",
        "decode::operand::OperandTemplate": "named name visibility width element_type conv_off conv_len writemask",
        "decode::InstructionInfo": "tuple 0",
        "decode::Instruction": "named number fields",
        "decoder::Decoder": "named bytes mode base offset",
        "generated::state::Fields": "named pos hint lock disp disp_width brdisp_width rep osz asz eosz easz mod_ rm realmode mode smode imm0signed uimm0 uimm1 imm_width using_default_segment0 using_default_segment1 seg0 base0 index scale seg1 base1 regs nelem element_size nominal_opcode vexvalid bcast zeroing roundc sae dfv",
        "generated::state::State": "named fields buf max seg_ovd need_memdisp rex rexw rexr rexx rexb rex2 rexb4 rexx4 rexr4 prefix66 reg srm sibscale sibbase sibindex error map out_of_bytes last_f2f3 ild_f2 ild_f3 ild_seg has_sib imm1_bytes esrc dummy no_apx vexdest3 vexdest210 vl vex_prefix amd3dnow llrc bcrc vexdest4 mask ubit nd nf scc",
        "ild::LegacyMap": "named second map trailing_opcode",
        "decode::operand::Visibility": "Explicit Implicit Suppressed",
    })
    names = ("relative hexDirect decimalDirect writeChar byteError hexLine decimalLine copyChunks halves "
             "emitInstruction prefixWords pushWord memoryAny memoryVisible stringMemory operand registerOf "
             "registerName emitMask decorations elementWidth memoryFirst memorySecond displacementValue "
             "conversions templates operandWidth codeWidth decode finalize vectorNumber partOne actions run "
             "setRegister byteRegister finalSegment baseTable modRm16 elements immuneW immune66 ignore66 "
             "refining66 default64 sib identify text template name tableIndex lengthOnly load opcodeEntry "
             "head opcodeAt general vector scanPrefixes vexTwo vexThree xop evex rexTwo opcode modRm "
             "displacement immediate").split()
    return certify(arch, out, files, "x86output", "X86Output", "X86OutputConstants", crates, 26, names,
                   ("partOne", "actions", "tableIndex"))
