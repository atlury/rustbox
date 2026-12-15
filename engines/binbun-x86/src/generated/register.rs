//! XED registers and register classes.
use core::fmt;

#[rustfmt::skip]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum Register {
    BNDCFGU = 1, BNDSTATUS = 2, BND0 = 3, BND1 = 4, BND2 = 5, BND3 = 6, CR0 = 7, CR1 = 8,
    CR2 = 9, CR3 = 10, CR4 = 11, CR5 = 12, CR6 = 13, CR7 = 14, CR8 = 15, CR9 = 16,
    CR10 = 17, CR11 = 18, CR12 = 19, CR13 = 20, CR14 = 21, CR15 = 22, DR0 = 23, DR1 = 24,
    DR2 = 25, DR3 = 26, DR4 = 27, DR5 = 28, DR6 = 29, DR7 = 30, FLAGS = 31, EFLAGS = 32,
    RFLAGS = 33, AX = 34, CX = 35, DX = 36, BX = 37, SP = 38, BP = 39, SI = 40,
    DI = 41, R8W = 42, R9W = 43, R10W = 44, R11W = 45, R12W = 46, R13W = 47, R14W = 48,
    R15W = 49, R16W = 50, R17W = 51, R18W = 52, R19W = 53, R20W = 54, R21W = 55, R22W = 56,
    R23W = 57, R24W = 58, R25W = 59, R26W = 60, R27W = 61, R28W = 62, R29W = 63, R30W = 64,
    R31W = 65, EAX = 66, ECX = 67, EDX = 68, EBX = 69, ESP = 70, EBP = 71, ESI = 72,
    EDI = 73, R8D = 74, R9D = 75, R10D = 76, R11D = 77, R12D = 78, R13D = 79, R14D = 80,
    R15D = 81, R16D = 82, R17D = 83, R18D = 84, R19D = 85, R20D = 86, R21D = 87, R22D = 88,
    R23D = 89, R24D = 90, R25D = 91, R26D = 92, R27D = 93, R28D = 94, R29D = 95, R30D = 96,
    R31D = 97, RAX = 98, RCX = 99, RDX = 100, RBX = 101, RSP = 102, RBP = 103, RSI = 104,
    RDI = 105, R8 = 106, R9 = 107, R10 = 108, R11 = 109, R12 = 110, R13 = 111, R14 = 112,
    R15 = 113, R16 = 114, R17 = 115, R18 = 116, R19 = 117, R20 = 118, R21 = 119, R22 = 120,
    R23 = 121, R24 = 122, R25 = 123, R26 = 124, R27 = 125, R28 = 126, R29 = 127, R30 = 128,
    R31 = 129, AL = 130, CL = 131, DL = 132, BL = 133, SPL = 134, BPL = 135, SIL = 136,
    DIL = 137, R8B = 138, R9B = 139, R10B = 140, R11B = 141, R12B = 142, R13B = 143, R14B = 144,
    R15B = 145, R16B = 146, R17B = 147, R18B = 148, R19B = 149, R20B = 150, R21B = 151, R22B = 152,
    R23B = 153, R24B = 154, R25B = 155, R26B = 156, R27B = 157, R28B = 158, R29B = 159, R30B = 160,
    R31B = 161, AH = 162, CH = 163, DH = 164, BH = 165, RIP = 166, EIP = 167, IP = 168,
    K0 = 169, K1 = 170, K2 = 171, K3 = 172, K4 = 173, K5 = 174, K6 = 175, K7 = 176,
    MMX0 = 177, MMX1 = 178, MMX2 = 179, MMX3 = 180, MMX4 = 181, MMX5 = 182, MMX6 = 183, MMX7 = 184,
    SSP = 185, IA32_U_CET = 186, MXCSR = 187, STACKPUSH = 188, STACKPOP = 189, GDTR = 190, LDTR = 191, IDTR = 192,
    TR = 193, TSC = 194, TSCAUX = 195, MSRS = 196, FSBASE = 197, GSBASE = 198, TILECONFIG = 199, DFV0 = 200,
    DFV1 = 201, DFV2 = 202, DFV3 = 203, DFV4 = 204, DFV5 = 205, DFV6 = 206, DFV7 = 207, DFV8 = 208,
    DFV9 = 209, DFV10 = 210, DFV11 = 211, DFV12 = 212, DFV13 = 213, DFV14 = 214, DFV15 = 215, IA32_KERNEL_GS_BASE = 216,
    BSR0 = 217, X87CONTROL = 218, X87STATUS = 219, X87TAG = 220, X87PUSH = 221, X87POP = 222, X87POP2 = 223, X87OPCODE = 224,
    X87LASTCS = 225, X87LASTIP = 226, X87LASTDS = 227, X87LASTDP = 228, ES = 229, CS = 230, SS = 231, DS = 232,
    FS = 233, GS = 234, TMP0 = 235, TMP1 = 236, TMP2 = 237, TMP3 = 238, TMP4 = 239, TMP5 = 240,
    TMP6 = 241, TMP7 = 242, TMP8 = 243, TMP9 = 244, TMP10 = 245, TMP11 = 246, TMP12 = 247, TMP13 = 248,
    TMP14 = 249, TMP15 = 250, TMM0 = 251, TMM1 = 252, TMM2 = 253, TMM3 = 254, TMM4 = 255, TMM5 = 256,
    TMM6 = 257, TMM7 = 258, UIF = 259, ST0 = 260, ST1 = 261, ST2 = 262, ST3 = 263, ST4 = 264,
    ST5 = 265, ST6 = 266, ST7 = 267, XCR0 = 268, XMM0 = 269, XMM1 = 270, XMM2 = 271, XMM3 = 272,
    XMM4 = 273, XMM5 = 274, XMM6 = 275, XMM7 = 276, XMM8 = 277, XMM9 = 278, XMM10 = 279, XMM11 = 280,
    XMM12 = 281, XMM13 = 282, XMM14 = 283, XMM15 = 284, XMM16 = 285, XMM17 = 286, XMM18 = 287, XMM19 = 288,
    XMM20 = 289, XMM21 = 290, XMM22 = 291, XMM23 = 292, XMM24 = 293, XMM25 = 294, XMM26 = 295, XMM27 = 296,
    XMM28 = 297, XMM29 = 298, XMM30 = 299, XMM31 = 300, YMM0 = 301, YMM1 = 302, YMM2 = 303, YMM3 = 304,
    YMM4 = 305, YMM5 = 306, YMM6 = 307, YMM7 = 308, YMM8 = 309, YMM9 = 310, YMM10 = 311, YMM11 = 312,
    YMM12 = 313, YMM13 = 314, YMM14 = 315, YMM15 = 316, YMM16 = 317, YMM17 = 318, YMM18 = 319, YMM19 = 320,
    YMM20 = 321, YMM21 = 322, YMM22 = 323, YMM23 = 324, YMM24 = 325, YMM25 = 326, YMM26 = 327, YMM27 = 328,
    YMM28 = 329, YMM29 = 330, YMM30 = 331, YMM31 = 332, ZMM0 = 333, ZMM1 = 334, ZMM2 = 335, ZMM3 = 336,
    ZMM4 = 337, ZMM5 = 338, ZMM6 = 339, ZMM7 = 340, ZMM8 = 341, ZMM9 = 342, ZMM10 = 343, ZMM11 = 344,
    ZMM12 = 345, ZMM13 = 346, ZMM14 = 347, ZMM15 = 348, ZMM16 = 349, ZMM17 = 350, ZMM18 = 351, ZMM19 = 352,
    ZMM20 = 353, ZMM21 = 354, ZMM22 = 355, ZMM23 = 356, ZMM24 = 357, ZMM25 = 358, ZMM26 = 359, ZMM27 = 360,
    ZMM28 = 361, ZMM29 = 362, ZMM30 = 363, ZMM31 = 364,
}

#[rustfmt::skip]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RegisterClass {
    Bndcfg, Bndstat, Bound, Cr, Dr, Flags, Gpr, Ip, Mask, Mmx,
    Msr, Mxcsr, Pseudo, Pseudox87, Sr, Tmp, Treg, Uif, X87, Xcr,
    Xmm, Ymm, Zmm,
}

impl Register {
    #[inline]
    pub const fn from_raw(raw: u16) -> Option<Self> {
        if raw == 0 || raw as usize > 364 {
            None
        } else {
            Some(REG_ALL[raw as usize - 1])
        }
    }
    #[inline]
    pub fn name(self) -> &'static str {
        let i = self as usize - 1;
        &REG_TEXT[usize::from(REG_OFFS[i])..usize::from(REG_OFFS[i + 1])]
    }
    #[inline]
    pub const fn class(self) -> RegisterClass {
        REG_CLASS[self as usize - 1]
    }
}

impl fmt::Display for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
static REG_TEXT: &str = "bndcfgubndstatusbnd0bnd1bnd2bnd3cr0cr1cr2cr3cr4cr5cr6cr7cr8cr9cr10cr11cr12cr13cr14cr15dr0dr1dr2dr3dr4dr5dr6dr7flagseflagsrflagsaxcxdxbxspbpsidir8wr9wr10wr11wr12wr13wr14wr15wr16wr17wr18wr19wr20wr21wr22wr23wr24wr25wr26wr27wr28wr29wr30wr31weaxecxedxebxespebpesiedir8dr9dr10dr11dr12dr13dr14dr15dr16dr17dr18dr19dr20dr21dr22dr23dr24dr25dr26dr27dr28dr29dr30dr31draxrcxrdxrbxrsprbprsirdir8r9r10r11r12r13r14r15r16r17r18r19r20r21r22r23r24r25r26r27r28r29r30r31alcldlblsplbplsildilr8br9br10br11br12br13br14br15br16br17br18br19br20br21br22br23br24br25br26br27br28br29br30br31bahchdhbhripeipipk0k1k2k3k4k5k6k7mm0mm1mm2mm3mm4mm5mm6mm7sspia32_u_cetmxcsrstackpushstackpopgdtrldtridtrtrtsctscauxmsrsfsbasegsbasetileconfigdfv0dfv1dfv2dfv3dfv4dfv5dfv6dfv7dfv8dfv9dfv10dfv11dfv12dfv13dfv14dfv15ia32_kernel_gs_basebsr0x87controlx87statusx87tagx87pushx87popx87pop2x87opcodex87lastcsx87lastipx87lastdsx87lastdpescsssdsfsgstmp0tmp1tmp2tmp3tmp4tmp5tmp6tmp7tmp8tmp9tmp10tmp11tmp12tmp13tmp14tmp15tmm0tmm1tmm2tmm3tmm4tmm5tmm6tmm7uifst(0)st(1)st(2)st(3)st(4)st(5)st(6)st(7)xcr0xmm0xmm1xmm2xmm3xmm4xmm5xmm6xmm7xmm8xmm9xmm10xmm11xmm12xmm13xmm14xmm15xmm16xmm17xmm18xmm19xmm20xmm21xmm22xmm23xmm24xmm25xmm26xmm27xmm28xmm29xmm30xmm31ymm0ymm1ymm2ymm3ymm4ymm5ymm6ymm7ymm8ymm9ymm10ymm11ymm12ymm13ymm14ymm15ymm16ymm17ymm18ymm19ymm20ymm21ymm22ymm23ymm24ymm25ymm26ymm27ymm28ymm29ymm30ymm31zmm0zmm1zmm2zmm3zmm4zmm5zmm6zmm7zmm8zmm9zmm10zmm11zmm12zmm13zmm14zmm15zmm16zmm17zmm18zmm19zmm20zmm21zmm22zmm23zmm24zmm25zmm26zmm27zmm28zmm29zmm30zmm31";
#[rustfmt::skip]
static REG_ALL: [Register; 364] = [
    Register::BNDCFGU,Register::BNDSTATUS,Register::BND0,Register::BND1,Register::BND2,Register::BND3,
    Register::CR0,Register::CR1,Register::CR2,Register::CR3,Register::CR4,Register::CR5,
    Register::CR6,Register::CR7,Register::CR8,Register::CR9,Register::CR10,Register::CR11,
    Register::CR12,Register::CR13,Register::CR14,Register::CR15,Register::DR0,Register::DR1,
    Register::DR2,Register::DR3,Register::DR4,Register::DR5,Register::DR6,Register::DR7,
    Register::FLAGS,Register::EFLAGS,Register::RFLAGS,Register::AX,Register::CX,Register::DX,
    Register::BX,Register::SP,Register::BP,Register::SI,Register::DI,Register::R8W,
    Register::R9W,Register::R10W,Register::R11W,Register::R12W,Register::R13W,Register::R14W,
    Register::R15W,Register::R16W,Register::R17W,Register::R18W,Register::R19W,Register::R20W,
    Register::R21W,Register::R22W,Register::R23W,Register::R24W,Register::R25W,Register::R26W,
    Register::R27W,Register::R28W,Register::R29W,Register::R30W,Register::R31W,Register::EAX,
    Register::ECX,Register::EDX,Register::EBX,Register::ESP,Register::EBP,Register::ESI,
    Register::EDI,Register::R8D,Register::R9D,Register::R10D,Register::R11D,Register::R12D,
    Register::R13D,Register::R14D,Register::R15D,Register::R16D,Register::R17D,Register::R18D,
    Register::R19D,Register::R20D,Register::R21D,Register::R22D,Register::R23D,Register::R24D,
    Register::R25D,Register::R26D,Register::R27D,Register::R28D,Register::R29D,Register::R30D,
    Register::R31D,Register::RAX,Register::RCX,Register::RDX,Register::RBX,Register::RSP,
    Register::RBP,Register::RSI,Register::RDI,Register::R8,Register::R9,Register::R10,
    Register::R11,Register::R12,Register::R13,Register::R14,Register::R15,Register::R16,
    Register::R17,Register::R18,Register::R19,Register::R20,Register::R21,Register::R22,
    Register::R23,Register::R24,Register::R25,Register::R26,Register::R27,Register::R28,
    Register::R29,Register::R30,Register::R31,Register::AL,Register::CL,Register::DL,
    Register::BL,Register::SPL,Register::BPL,Register::SIL,Register::DIL,Register::R8B,
    Register::R9B,Register::R10B,Register::R11B,Register::R12B,Register::R13B,Register::R14B,
    Register::R15B,Register::R16B,Register::R17B,Register::R18B,Register::R19B,Register::R20B,
    Register::R21B,Register::R22B,Register::R23B,Register::R24B,Register::R25B,Register::R26B,
    Register::R27B,Register::R28B,Register::R29B,Register::R30B,Register::R31B,Register::AH,
    Register::CH,Register::DH,Register::BH,Register::RIP,Register::EIP,Register::IP,
    Register::K0,Register::K1,Register::K2,Register::K3,Register::K4,Register::K5,
    Register::K6,Register::K7,Register::MMX0,Register::MMX1,Register::MMX2,Register::MMX3,
    Register::MMX4,Register::MMX5,Register::MMX6,Register::MMX7,Register::SSP,Register::IA32_U_CET,
    Register::MXCSR,Register::STACKPUSH,Register::STACKPOP,Register::GDTR,Register::LDTR,Register::IDTR,
    Register::TR,Register::TSC,Register::TSCAUX,Register::MSRS,Register::FSBASE,Register::GSBASE,
    Register::TILECONFIG,Register::DFV0,Register::DFV1,Register::DFV2,Register::DFV3,Register::DFV4,
    Register::DFV5,Register::DFV6,Register::DFV7,Register::DFV8,Register::DFV9,Register::DFV10,
    Register::DFV11,Register::DFV12,Register::DFV13,Register::DFV14,Register::DFV15,Register::IA32_KERNEL_GS_BASE,
    Register::BSR0,Register::X87CONTROL,Register::X87STATUS,Register::X87TAG,Register::X87PUSH,Register::X87POP,
    Register::X87POP2,Register::X87OPCODE,Register::X87LASTCS,Register::X87LASTIP,Register::X87LASTDS,Register::X87LASTDP,
    Register::ES,Register::CS,Register::SS,Register::DS,Register::FS,Register::GS,
    Register::TMP0,Register::TMP1,Register::TMP2,Register::TMP3,Register::TMP4,Register::TMP5,
    Register::TMP6,Register::TMP7,Register::TMP8,Register::TMP9,Register::TMP10,Register::TMP11,
    Register::TMP12,Register::TMP13,Register::TMP14,Register::TMP15,Register::TMM0,Register::TMM1,
    Register::TMM2,Register::TMM3,Register::TMM4,Register::TMM5,Register::TMM6,Register::TMM7,
    Register::UIF,Register::ST0,Register::ST1,Register::ST2,Register::ST3,Register::ST4,
    Register::ST5,Register::ST6,Register::ST7,Register::XCR0,Register::XMM0,Register::XMM1,
    Register::XMM2,Register::XMM3,Register::XMM4,Register::XMM5,Register::XMM6,Register::XMM7,
    Register::XMM8,Register::XMM9,Register::XMM10,Register::XMM11,Register::XMM12,Register::XMM13,
    Register::XMM14,Register::XMM15,Register::XMM16,Register::XMM17,Register::XMM18,Register::XMM19,
    Register::XMM20,Register::XMM21,Register::XMM22,Register::XMM23,Register::XMM24,Register::XMM25,
    Register::XMM26,Register::XMM27,Register::XMM28,Register::XMM29,Register::XMM30,Register::XMM31,
    Register::YMM0,Register::YMM1,Register::YMM2,Register::YMM3,Register::YMM4,Register::YMM5,
    Register::YMM6,Register::YMM7,Register::YMM8,Register::YMM9,Register::YMM10,Register::YMM11,
    Register::YMM12,Register::YMM13,Register::YMM14,Register::YMM15,Register::YMM16,Register::YMM17,
    Register::YMM18,Register::YMM19,Register::YMM20,Register::YMM21,Register::YMM22,Register::YMM23,
    Register::YMM24,Register::YMM25,Register::YMM26,Register::YMM27,Register::YMM28,Register::YMM29,
    Register::YMM30,Register::YMM31,Register::ZMM0,Register::ZMM1,Register::ZMM2,Register::ZMM3,
    Register::ZMM4,Register::ZMM5,Register::ZMM6,Register::ZMM7,Register::ZMM8,Register::ZMM9,
    Register::ZMM10,Register::ZMM11,Register::ZMM12,Register::ZMM13,Register::ZMM14,Register::ZMM15,
    Register::ZMM16,Register::ZMM17,Register::ZMM18,Register::ZMM19,Register::ZMM20,Register::ZMM21,
    Register::ZMM22,Register::ZMM23,Register::ZMM24,Register::ZMM25,Register::ZMM26,Register::ZMM27,
    Register::ZMM28,Register::ZMM29,Register::ZMM30,Register::ZMM31,
];
#[rustfmt::skip]
static REG_OFFS: [u16; 365] = [
    0,7,16,20,24,28,32,35,38,41,44,47,50,53,56,59,62,66,70,74,78,82,86,89,92,95,98,101,104,107,110,115,121,127,129,131,133,135,137,139,
    141,143,146,149,153,157,161,165,169,173,177,181,185,189,193,197,201,205,209,213,217,221,225,229,233,237,240,243,246,249,252,255,258,261,264,267,271,275,279,283,
    287,291,295,299,303,307,311,315,319,323,327,331,335,339,343,347,351,355,358,361,364,367,370,373,376,379,381,383,386,389,392,395,398,401,404,407,410,413,416,419,
    422,425,428,431,434,437,440,443,446,449,451,453,455,457,460,463,466,469,472,475,479,483,487,491,495,499,503,507,511,515,519,523,527,531,535,539,543,547,551,555,
    559,563,565,567,569,571,574,577,579,581,583,585,587,589,591,593,595,598,601,604,607,610,613,616,619,622,632,637,646,654,658,662,666,668,671,677,681,687,693,703,
    707,711,715,719,723,727,731,735,739,743,748,753,758,763,768,773,792,796,806,815,821,828,834,841,850,859,868,877,886,888,890,892,894,896,898,902,906,910,914,918,
    922,926,930,934,938,943,948,953,958,963,968,972,976,980,984,988,992,996,1000,1003,1008,1013,1018,1023,1028,1033,1038,1043,1047,1051,1055,1059,1063,1067,1071,1075,1079,1083,1087,1092,
    1097,1102,1107,1112,1117,1122,1127,1132,1137,1142,1147,1152,1157,1162,1167,1172,1177,1182,1187,1192,1197,1201,1205,1209,1213,1217,1221,1225,1229,1233,1237,1242,1247,1252,1257,1262,1267,1272,1277,1282,
    1287,1292,1297,1302,1307,1312,1317,1322,1327,1332,1337,1342,1347,1351,1355,1359,1363,1367,1371,1375,1379,1383,1387,1392,1397,1402,1407,1412,1417,1422,1427,1432,1437,1442,1447,1452,1457,1462,1467,1472,
    1477,1482,1487,1492,1497,
];
#[rustfmt::skip]
static REG_CLASS: [RegisterClass; 364] = [
    RegisterClass::Bndcfg,RegisterClass::Bndstat,RegisterClass::Bound,RegisterClass::Bound,RegisterClass::Bound,RegisterClass::Bound,RegisterClass::Cr,RegisterClass::Cr,
    RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,
    RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Cr,RegisterClass::Dr,RegisterClass::Dr,
    RegisterClass::Dr,RegisterClass::Dr,RegisterClass::Dr,RegisterClass::Dr,RegisterClass::Dr,RegisterClass::Dr,RegisterClass::Flags,RegisterClass::Flags,
    RegisterClass::Flags,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,
    RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Gpr,RegisterClass::Ip,RegisterClass::Ip,RegisterClass::Ip,
    RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,RegisterClass::Mask,
    RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,RegisterClass::Mmx,
    RegisterClass::Msr,RegisterClass::Msr,RegisterClass::Mxcsr,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,
    RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,
    RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,
    RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,RegisterClass::Pseudo,
    RegisterClass::Pseudo,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,
    RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Pseudox87,RegisterClass::Sr,RegisterClass::Sr,RegisterClass::Sr,RegisterClass::Sr,
    RegisterClass::Sr,RegisterClass::Sr,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,
    RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Tmp,
    RegisterClass::Tmp,RegisterClass::Tmp,RegisterClass::Treg,RegisterClass::Treg,RegisterClass::Treg,RegisterClass::Treg,RegisterClass::Treg,RegisterClass::Treg,
    RegisterClass::Treg,RegisterClass::Treg,RegisterClass::Uif,RegisterClass::X87,RegisterClass::X87,RegisterClass::X87,RegisterClass::X87,RegisterClass::X87,
    RegisterClass::X87,RegisterClass::X87,RegisterClass::X87,RegisterClass::Xcr,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,
    RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,
    RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,
    RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,
    RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Xmm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,
    RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,
    RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,
    RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,
    RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Ymm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,
    RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,
    RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,
    RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,
    RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,RegisterClass::Zmm,
];
