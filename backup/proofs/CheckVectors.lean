import RustboxCore

open RustboxCore.Path
open RustboxCore.Passwd
open RustboxCore.Hostid
open RustboxCore.Yes
open RustboxCore.Echo
open RustboxCore.Sleep
open RustboxCore.Mode
open RustboxCore.Base64
open RustboxCore.Factor
open RustboxCore.Base32
open RustboxCore.Sum
open RustboxCore.Randint
open RustboxCore.Relpath
open RustboxCore.Expand
open RustboxCore.ShredExpr
open RustboxCore.CksumNumfmt
open RustboxCore.WcStat
open RustboxCore.ExtFloat
open RustboxCore.BasencCut
open RustboxCore.UtilLinuxText
open RustboxCore.UtilLinuxUuidIso
open RustboxCore.UtilLinuxBits
open RustboxCore.UtilLinuxParse
open RustboxCore.UtilLinuxSys
open RustboxCore.UtilLinuxFsCol
open RustboxCore.UtilLinuxSetarch
open RustboxCore.UtilLinuxCramfsTerm
open RustboxCore.UtilLinuxMinixClock
open RustboxCore.UtilLinuxStoragePriv
open RustboxCore.UtilLinuxCalMount
open RustboxCore.UtilLinuxSwapUnshare
open RustboxCore.UtilLinuxFdiskLsfd
open RustboxCore.PosixAclKmod
open RustboxCore.TextDiffPatch
open RustboxCore.ProcpsShadow
open RustboxCore.DevTextTools
open RustboxCore.ArchiveNetAwk
open RustboxCore.InetIproute
open RustboxCore.E2fsMagic
open RustboxCore.CompressStreams
open RustboxCore.LexerParserGen
open RustboxCore.ScolsFilter
open RustboxCore.TarHeader
open RustboxCore.Ext2Layout
open RustboxCore.LzwRegexBounds

def toHex (bs : List UInt8) : String :=
  String.join <| bs.map fun b =>
    let hi := b.toNat >>> 4
    let lo := b.toNat &&& 15
    let c (n : Nat) : Char :=
      if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)
    String.ofList [c hi, c lo]

def optUInt32Str : Option UInt32 → String
  | none => "none"
  | some u => toString u.toNat

def strBytes (s : String) : List UInt8 :=
  s.toUTF8.data.toList

def main : IO Unit := do
  let pathCases : List (List UInt8 × Option (List UInt8)) :=
    [ ([], none)
    , (strBytes "/", none)
    , (strBytes "//", some (strBytes "/"))
    , (strBytes "///", none)
    , (strBytes "/usr/bin/sort", none)
    , (strBytes "a/", none)
    , (strBytes "a.c", some (strBytes ".c"))
    , (strBytes ".c", some (strBytes ".c"))
    , ([255, 47, 254], none)
    , (strBytes "a/b///", none)
    , (strBytes "plain", none)
    ]
  for (p, sfx) in pathCases do
    let bn := baseName p
    let bs := basenameWithSuffix p sfx
    let dn := dirnameBytes p
    IO.println s!"path:{toHex p}:{sfx.map toHex |>.getD ""}:{toHex bn}:{toHex bs}:{toHex dn}"

  let loginCases : List (List UInt8) :=
    [ strBytes ""
    , strBytes "4294967295\n"
    , strBytes "4294967296\n"
    , strBytes "0\n"
    , strBytes "1000\r\n"
    , strBytes "abc"
    ]
  for bs in loginCases do
    IO.println s!"loginuid:{toHex bs}:{optUInt32Str (parseLoginuid bs)}"

  let hostCases : List UInt32 := [0x11ac0300, 0x0100007f, 0x00000000, 0xffffffff]
  for id in hostCases do
    IO.println s!"hostid:{id.toNat}:{toHex (formatHostid id)}"

  let yesCases : List (List (List UInt8)) :=
    [ []
    , [strBytes "alpha", strBytes "beta"]
    , [[255]]
    ]
  for ops in yesCases do
    let buf := buildYesBuffer ops
    IO.println s!"yes:{ops.length}:{buf.length}:{toHex (buf.take 24)}"

  let echoFlags : List (List UInt8) :=
    [ [], strBytes "-", strBytes "-n", strBytes "-neE", strBytes "-x", strBytes "--" ]
  for f in echoFlags do
    IO.println s!"echoflag:{toHex f}:{isEchoFlagList f}"

  let sleepSuffixes : List (Option UInt8) :=
    [ none, some 115, some 109, some 104, some 100, some 120 ]
  for s in sleepSuffixes do
    let mStr := match suffixMultiplier s with | none => "none" | some n => toString n
    IO.println s!"sleepsfx:{s.map (fun b => toString b.toNat) |>.getD "none"}:{mStr}"

  let devCases : List (UInt32 × UInt32) := [(1, 3), (7, 0), (0x12345678, 0x9abcdef0), (4294967295, 4294967295)]
  for (maj, min) in devCases do
    let d := linuxMakedev maj min
    IO.println s!"dev:{maj.toNat}:{min.toNat}:{d.toNat}:{(linuxMajor d).toNat}:{(linuxMinor d).toNat}"

  let modeCases : List (UInt32 × Bool × UInt32 × List ModeChange) :=
    [ (modeRwUgo, false, 0o022, [⟨.set, .ordinary, chmodModeBits, 0o734, chmodModeBits⟩])
    , (modeRwUgo, false, 0o022,
        [ ⟨.add, .ordinary, 0o6770, 0o0660, 0o0660⟩
        , ⟨.add, .ordinary, 0o1007, 0o0444, 0o0004⟩
        ])
    , (0, false, 0o022,
        [ ⟨.set, .ordinary, chmodModeBits, 0o0555, 0o0555⟩
        , ⟨.add, .ordinary, 0o4700, 0o0222, 0o0200⟩
        ])
    , (0o040, false, 0o022,
        [ ⟨.set, .copyExisting, 0o4700, 0o0070, 0⟩
        , ⟨.add, .ordinary, 0o4700, 0o0111, 0o0100⟩
        ])
    ]
  for (oldm, dir, um, ch) in modeCases do
    IO.println s!"mode:{oldm.toNat}:{dir}:{um.toNat}:{(modeAdjust oldm dir um ch).toNat}"

  let b64Triples : List (UInt8 × UInt8 × UInt8) :=
    [(0x61, 0x62, 0x63), (0x00, 0xff, 0x80), (0x66, 0x6f, 0x6f)]
  for (b0, b1, b2) in b64Triples do
    let enc := encodeBlock3 b0 b1 b2
    let dec := decodeBlock4 enc
    IO.println s!"b64:{b0.toNat}:{b1.toNat}:{b2.toNat}:{enc.toNat}:{dec.toNat}"

  let facNums : List Nat := [0, 1, 2, 12, 97, 120, 65535]
  for n in facNums do
    let fs := String.intercalate "," ((trialFactorize n).map toString)
    IO.println s!"factor:{n}:{fs}"

  let b32Blocks : List (UInt8 × UInt8 × UInt8 × UInt8 × UInt8) :=
    [(0x61, 0x62, 0x63, 0x64, 0x65), (0x00, 0xff, 0x80, 0x7f, 0x01)]
  for (b0, b1, b2, b3, b4) in b32Blocks do
    let enc := encodeBlock5 b0 b1 b2 b3 b4
    let dec := decodeBlock8 enc
    IO.println s!"b32:{b0.toNat}:{b1.toNat}:{b2.toNat}:{b3.toNat}:{b4.toNat}:{enc.toNat}:{dec.toNat}"

  let sumInputs : List (List UInt8) := [[], strBytes "abc\n", [0, 255, 100, 97, 116, 97]]
  for xs in sumInputs do
    IO.println s!"sum:{toHex xs}:{(bsdSum xs).toNat}:{(sysvSum xs).toNat}"

  let randpermCases : List (Nat × Nat) := [(0, 10), (3, 5), (7, 21), (1, 1), (0, 0)]
  for (h, n) in randpermCases do
    IO.println s!"randperm:{h}:{n}:{randpermBound h n}"

  let catByteCases : List (Bool × UInt8) :=
    [ (false, 0), (false, 9), (true, 9), (false, 32), (false, 65)
    , (false, 127), (false, 128), (false, 160), (false, 255)
    ]
  for (st, b) in catByteCases do
    IO.println s!"catbyte:{st}:{b.toNat}:{toHex (catShowByte st b)}"

  let pathPfxCases : List (List UInt8 × List UInt8) :=
    [ (strBytes "/", strBytes "/a")
    , (strBytes "/", strBytes "//a")
    , (strBytes "//", strBytes "//a")
    , (strBytes "/a/b", strBytes "/a/b/c")
    , (strBytes "/a/b", strBytes "/a/bc")
    ]
  for (p, q) in pathPfxCases do
    IO.println s!"pathpfx:{toHex p}:{toHex q}:{pathPrefix p q}"

  let expandCases : List (Nat × Nat × Nat × Nat × List Nat) :=
    [ (1, 8, 0, 0, [])
    , (0, 0, 0, 0, [2, 6])
    , (2, 0, 0, 0, [2, 6])
    , (7, 0, 4, 0, [2, 6])
    , (7, 0, 0, 4, [2, 6])
    , (7, 0, 0, 0, [2, 6])
    ]
  for (col, ts, ext, inc, tabs) in expandCases do
    let csv := String.intercalate "," (tabs.map toString)
    let nxt := nextTabColumn col ts ext inc tabs
    IO.println s!"expandtab:{col}:{ts}:{ext}:{inc}:{csv}:{nxt}"

  let shredRoundCases : List (Nat × Nat) :=
    [(0, 4096), (8, 4096), (4096, 4096), (5000, 4096)]
  for (sz, blk) in shredRoundCases do
    IO.println s!"shredround:{sz}:{blk}:{shredRoundUp sz blk}"

  let shredPatCases : List UInt32 := [0x000, 0xfff, 0x555, 0x249]
  for pat in shredPatCases do
    let (b0, b1, b2) := shredPeriodicBytes pat
    IO.println s!"shredpat:{pat.toNat}:{b0.toNat}:{b1.toNat}:{b2.toNat}"

  let exprNullCases : List (List UInt8) :=
    [ strBytes ""
    , strBytes "0"
    , strBytes "-0"
    , strBytes "000"
    , strBytes "-"
    , strBytes "01"
    , strBytes "abc"
    ]
  for bs in exprNullCases do
    IO.println s!"exprnull:{toHex bs}:{exprIsNullBytes bs}"

  let crcCases : List (List UInt8) :=
    [ strBytes ""
    , strBytes "abc\n"
    , [0, 255, 97, 98, 99]
    ]
  for bs in crcCases do
    IO.println s!"crc32posix:{toHex bs}:{(crc32Posix bs).toNat}"
    IO.println s!"crc32ieee:{toHex bs}:{(crc32Ieee bs).toNat}"

  let numfmtCases : List (Nat × Nat) :=
    [(1000, 1000), (1499, 1000), (1500, 1000), (1024, 1024), (999500, 1000)]
  for (val, base) in numfmtCases do
    IO.println s!"numfmtscale:{val}:{base}:{numfmtScaleTenthsDown val base}:{numfmtScaleTenthsUp val base}"

  for col in [0, 1, 7, 8, 9, 15] do
    IO.println s!"wctab:{col}:{wcTabAdvance col}"

  for m in ([0o100644, 0o120777, 0o040755, 0o004755] : List UInt32) do
    IO.println s!"statperm:{m.toNat}:{(statPermBits m).toNat}"

  for u in ([0o022, 0o027, 0o077, 0o000] : List UInt32) do
    IO.println s!"mkdirmode:{u.toNat}:{(mkdirDefaultMode u).toNat}"

  for b in ([0x0000#16, 0x0100#16, 0x3f80#16, 0xbf80#16, 0x7fc0#16] : List (BitVec 16)) do
    IO.println s!"bf16:{b.toNat}:{(bf16ToF32Bits b).toNat}"

  for (f, i, p) in ([(16, 15, 16), (8, 5, 8), (4, 2, 12), (4, 0, 12)] : List (Nat × Nat × Nat)) do
    IO.println s!"odpad:{f}:{i}:{p}:{odPadAt f i p}"

  for b in ([0x00, 0x41, 0x9f, 0xff] : List UInt8) do
    let hi := b16EncNibble (b >>> 4)
    let lo := b16EncNibble b
    IO.println s!"b16:{b.toNat}:{hi.toNat}:{lo.toNat}"

  for (lo, hi, pos) in ([(1, 3, 0), (1, 3, 2), (2, 0, 5), (2, 4, 5)] : List (Nat × Nat × Nat)) do
    IO.println s!"cutrange:{lo}:{hi}:{pos}:{cutRangeContains lo hi pos}"

  for b in ([0x00, 0x41, 0x9f, 0xff] : List UInt8) do
    let hi := ulHexEncNibble (b >>> 4)
    let lo := ulHexEncNibble b
    IO.println s!"ulhex:{b.toNat}:{hi.toNat}:{lo.toNat}"

  for ct in ([0, 1, 7, 8, 9, 15] : List UInt64) do
    IO.println s!"colrmtab:{ct.toNat}:{(colrmTabAdvance ct).toNat}"

  for (b6, ver) in ([(0x93#8, 5#8), (0xab#8, 3#8), (0xff#8, 4#8), (0x00#8, 7#8)] : List (BitVec 8 × BitVec 8)) do
    IO.println s!"uuidver:{b6.toNat}:{ver.toNat}:{(uuidStampVer b6 ver).toNat}"

  for b8 in ([0x00#8, 0x3f#8, 0x71#8, 0xe2#8, 0xff#8] : List (BitVec 8)) do
    IO.println s!"uuidvar:{b8.toNat}:{(uuidStampVar b8).toNat}"

  for (b0, b1, b2, b3) in ([(0x00#8, 0x08#8, 0x00#8, 0x00#8), (0x01#8, 0x02#8, 0x03#8, 0x04#8)] : List (BitVec 8 × BitVec 8 × BitVec 8 × BitVec 8)) do
    IO.println s!"isole32:{b0.toNat}:{b1.toNat}:{b2.toNat}:{b3.toNat}:{(isoLe32 b0 b1 b2 b3).toNat}"

  for (c, d) in ([(0#32, 4#32), (1#32, 0#32), (2#32, 7#32), (3#32, 0#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"ioprio:{c.toNat}:{d.toNat}:{(ioprioValue c d).toNat}"

  for (acc, mask) in ([(0xaa#64, 0x02#64), (0x0f0f#64, 0x00ff#64)] : List (BitVec 64 × BitVec 64)) do
    IO.println s!"bitsop:{acc.toNat}:{mask.toNat}:{(bitsApplyAnd acc mask).toNat}:{(bitsApplyOr acc mask).toNat}:{(bitsApplyXor acc mask).toNat}:{(bitsApplyClear acc mask).toNat}"

  for nib in ([0#64, 3#64, 15#64] : List (BitVec 64)) do
    IO.println s!"nibble:{nib.toNat}:{(nibbleAt 0x0123456789abcdef#64 nib).toNat}"

  for (col, n) in ([(5, 2), (1, 2), (0, 1)] : List (Nat × Nat)) do
    IO.println s!"colcrtrub:{col}:{n}:{colcrtRub col n}"

  for (b8, b6) in ([(0x00#8, 0x11#8), (0xa7#8, 0x44#8), (0xc0#8, 0x70#8), (0xe0#8, 0xf3#8)] : List (BitVec 8 × BitVec 8)) do
    IO.println s!"uuidvt:{b8.toNat}:{b6.toNat}:{(uuidVariantCode b8).toNat}:{(uuidVersionNibble b6).toNat}"

  for (wm, hl, wh, nh) in ([(3, 7, 9, false), (3, 7, 9, true), (36, 4, 37, false), (0, 4, 31, true)] : List (Nat × Nat × Nat × Bool)) do
    IO.println s!"scolsw:{wm}:{hl}:{wh}:{nh}:{scolsColumnWidth wm hl wh nh}"

  for m in ([0o100644#32, 0o040755#32, 0o120777#32, 0o060660#32, 0o010600#32] : List (BitVec 32)) do
    IO.println s!"modeft:{m.toNat}:{(modeFileType m).toNat}"

  for x in ([0x00000000#32, 0x12345678#32, 0xdeadbeef#32, 0x00000010#32] : List (BitVec 32)) do
    IO.println s!"bswap32:{x.toNat}:{(bswap32 x).toNat}:{profileUpperHalf x}:{profileLowerHalf x}"

  for b in ([0x00#8, 0x07#8, 0x1b#8, 0x7f#8] : List (BitVec 8)) do
    IO.println s!"ctrlcaret:{b.toNat}:{(ctrlCaretChar b).toNat}"

  for tb in [0, 1, 800, 10000, 100000] do
    IO.println s!"bfsino:{tb}:{bfsDefaultInodes tb}:{bfsInodeBlocks (bfsDefaultInodes tb)}"

  for c in ([0#64, 1#64, 7#64, 8#64, 15#64] : List (BitVec 64)) do
    IO.println s!"coltab:{c.toNat}:{(colTabAdvance c).toNat}"

  for (lc, tc) in ([(0, 8), (3, 10), (8, 19)] : List (Nat × Nat)) do
    IO.println s!"coltabcmp:{lc}:{tc}:{colTabCount lc tc}:{colTabRemSpaces tc}"

  for b in ([0x00#8, 0x01#8, 0x02#8, 0xfe#8, 0xff#8] : List (BitVec 8)) do
    IO.println s!"mincorebit:{b.toNat}:{mincoreResidentBit b}"

  for p in ([0x00000000#32, 0x00800000#32, 0x04000008#32, 0x08020008#32] : List (BitVec 32)) do
    IO.println s!"perstype:{p.toNat}:{(persType p).toNat}:{(persOptions p).toNat}"

  for (opts, fl) in ([(0x00840000#32, 0x00040000#32), (0x0c000000#32, 0x04000000#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"persclr:{opts.toNat}:{fl.toNat}:{(persClearOpt opts fl).toNat}:{(persCombine 0x0008#32 opts).toNat}"
  for (nl, off) in ([(0#32, 19#32), (1#32, 23#32), (63#32, 0x03ffffff#32)] : List (BitVec 32 × BitVec 32)) do
    let w2 := cramfsPackWord2 nl off
    IO.println s!"cramfsw2:{nl.toNat}:{off.toNat}:{w2.toNat}:{(cramfsUnpackNamelen w2).toNat}:{(cramfsUnpackOffset w2).toNat}"
  for n in ([0#32, 1#32, 4#32, 5#32, 7#32, 16#32] : List (BitVec 32)) do
    IO.println s!"cramfsalign:{n.toNat}:{(cramfsAlign4 n).toNat}"
  for (s1, s2) in ([(1#32, 0#32), (0x02f5#32, 0x0ed2#32), (0xffff#32, 0x1234#32)] : List (BitVec 32 × BitVec 32)) do
    let a := adler32Pack s1 s2
    IO.println s!"adlerpack:{s1.toNat}:{s2.toNat}:{a.toNat}:{(adler32S1 a).toNat}:{(adler32S2 a).toNat}"
  for fd in ([0#32, 3#32, 42#32, 0x1fffffff#32] : List (BitVec 32)) do
    let cid := fdToClockId fd
    IO.println s!"fdclk:{fd.toNat}:{cid.toNat}:{(clockIdToFd cid).toNat}"
  for err in ([0#32, 22#32, 38#32, 0xffff#32] : List (BitVec 32)) do
    let r := seccompRetErrno err
    IO.println s!"seccomperr:{err.toNat}:{r.toNat}:{(seccompErrnoData r).toNat}:{(seccompActionClass r).toNat}"
  for cnt in ([0#32, 1#32, 8192#32, 8193#32, 65535#32] : List (BitVec 32)) do
    IO.println s!"minixmap:{cnt.toNat}:{(minixMapBlocks cnt).toNat}"
  for (fac, lvl) in ([(0#32, 0#32), (1#32, 5#32), (20#32, 3#32), (0x03ff#32, 7#32)] : List (BitVec 32 × BitVec 32)) do
    let pri := syslogMakePri fac lvl
    IO.println s!"syslogpri:{fac.toNat}:{lvl.toNat}:{pri.toNat}:{(syslogPriFacility pri).toNat}:{(syslogPriLevel pri).toNat}"
  for col in ([0#32, 1#32, 7#32, 8#32, 15#32, 79#32] : List (BitVec 32)) do
    IO.println s!"colnext:{col.toNat}:{(columnNextTabStop col).toNat}"
  for cap in ([0#32, 1#32, 21#32, 31#32, 32#32, 40#32] : List (BitVec 32)) do
    IO.println s!"capbit:{cap.toNat}:{(capWordIndex cap).toNat}:{(capBitMask cap).toNat}"
  for (w, l) in ([(20#32, 12#32), (20#32, 13#32), (20#32, 14#32), (27#32, 13#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"calpad:{w.toNat}:{l.toNat}:{(calCenterLead w l).toNat}:{(calCenterTrail w l).toNat}"
  for (fac, pri) in ([(0#32, 4#32), (1#32, 6#32), (23#32, 7#32)] : List (BitVec 32 × BitVec 32)) do
    let fl := dmesgKmsgPack fac pri
    IO.println s!"kmsgfl:{fac.toNat}:{pri.toNat}:{fl.toNat}:{(dmesgKmsgFac fl).toNat}:{(dmesgKmsgPri fl).toNat}"
  for (s1, s2) in ([(0#32, 0#32), (1#32, 4#32), (8#32, 16#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"fsckst:{s1.toNat}:{s2.toNat}:{(fsckMergeStatus s1 s2).toNat}"
  for fl in ([0xc0ed0001#32, 0xc0ed1020#32, 0x00001000#32] : List (BitVec 32)) do
    IO.println s!"mntmagic:{fl.toNat}:{(mountStripMagic fl).toNat}"
  for (p, d) in ([(0#32, 0#32), (100#32, 0x10000#32), (0x7fff#32, 0x70000#32)] : List (BitVec 32 × BitVec 32)) do
    let fl := swapMakeFlags p d
    IO.println s!"swapfl:{p.toNat}:{d.toNat}:{fl.toNat}:{(swapExtractPrio fl).toNat}:{swapHasPrefer fl}"
  for c in ([102#8, 114#8, 119#8, 104#8, 120#8] : List (BitVec 8)) do
    IO.println s!"chfnbit:{c.toNat}:{(chfnRestrictBit c).toNat}"
  for (a, f) in ([(0#32, 0x10000000#32), (0x00020000#32, 0x20000000#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"unsharefl:{a.toNat}:{f.toNat}:{(unshareMergeClone a f).toNat}"
  for (maj, min) in ([(0#32, 0#32), (8#32, 1#32), (253#32, 16#32), (0x12345#32, 0x6789a#32)] : List (BitVec 32 × BitVec 32)) do
    let d := linuxMakedev maj min
    IO.println s!"devt:{maj.toNat}:{min.toNat}:{d.toNat}:{(linuxMajor d).toNat}:{(linuxMinor d).toNat}"
  for m in ([0o100644#32, 0o040755#32, 0o020666#32] : List (BitVec 32)) do
    IO.println s!"lsfdft:{m.toNat}:{(lsfdFileTypeBits m).toNat}"
  for (s, b) in ([(0x00#8, true), (0x80#8, false), (0x7f#8, true)] : List (BitVec 8 × Bool)) do
    let r := mbrSetBootable s b
    IO.println s!"mbrboot:{s.toNat}:{b}:{r.toNat}:{mbrPartBootable r}"
  for (t, p, idv) in ([(1#16, 6#16, 0xffffffff#32), (2#16, 7#16, 12345#32), (8#16, 5#16, 1000#32)] : List (BitVec 16 × BitVec 16 × BitVec 32)) do
    let w := aclPackEntry t p idv
    IO.println s!"aclpack:{t.toNat}:{p.toNat}:{idv.toNat}:{w.toNat}:{(aclUnpackTag w).toNat}:{(aclUnpackPerm w).toNat}:{(aclUnpackId w).toNat}"
  for (p, m) in ([(7#8, 4#8), (6#8, 5#8), (2#8, 6#8)] : List (BitVec 8 × BitVec 8)) do
    IO.println s!"acleff:{p.toNat}:{m.toNat}:{(aclEffectivePerm p m).toNat}:{(aclMergeMask p m).toNat}"
  for b in ([45#8, 95#8, 97#8, 48#8] : List (BitVec 8)) do
    IO.println s!"kmodnorm:{b.toNat}:{(kmodNormByte b).toNat}"
  for b in ([0#8, 65#8, 127#8, 255#8] : List (BitVec 8)) do
    let hi := cmpOctalHi b
    let mid := cmpOctalMid b
    let lo := cmpOctalLo b
    IO.println s!"cmpoct:{b.toNat}:{hi.toNat}:{mid.toNat}:{lo.toNat}:{(cmpOctalPack hi mid lo).toNat}"
  for (a, b) in ([(0#8, 0#8), (0#8, 1#8), (1#8, 2#8), (2#8, 1#8)] : List (BitVec 8 × BitVec 8)) do
    IO.println s!"diffstatus:{a.toNat}:{b.toNat}:{(diffMergeStatus a b).toNat}"
  for b in ([64#8, 65#8, 90#8, 97#8, 122#8] : List (BitVec 8)) do
    IO.println s!"asciifold:{b.toNat}:{(asciiFoldLower b).toNat}"
  for (f, s, l) in ([(1#32, 2#32, 1#32), (1#32, 2#32, 2#32), (1#32, 2#32, 3#32), (3#32, 0#32, 3#32), (3#32, 0#32, 6#32)] : List (BitVec 32 × BitVec 32 × BitVec 32)) do
    IO.println s!"sedstep:{f.toNat}:{s.toNat}:{l.toNat}:{sedStepMatch f s l}"
  for sec in ([0#64, 86399#64, 86400#64, 1796083200#64] : List (BitVec 64)) do
    IO.println s!"epochdays:{sec.toNat}:{(unixSecToEpochDays sec).toNat}"
  for (cur, minb) in ([(0#64, 100000#64), (165536#64, 100000#64), (50000#64, 100000#64)] : List (BitVec 64 × BitVec 64)) do
    IO.println s!"subidstart:{cur.toNat}:{minb.toNat}:{(subidNextStart cur minb).toNat}"
  for (fa, af) in ([(false, false), (true, false), (true, true)] : List (Bool × Bool)) do
    IO.println s!"pmapexit:{fa}:{af}:{(pmapExitCode fa af).toNat}"
  for (id, ln) in ([(49#8, 22#16), (49#8, 21#16), (53#8, 43#16), (54#8, 86#16), (54#8, 10#16)] : List (BitVec 8 × BitVec 16)) do
    IO.println s!"crypthashlen:{id.toNat}:{ln.toNat}:{cryptHashBodyValidLen id ln}"
  for d in ([(0 : BitVec 16), 10#16, 127#16, 128#16, BitVec.ofInt 16 (-5), BitVec.ofInt 16 (-127), BitVec.ofInt 16 (-128), BitVec.ofInt 16 (-200)] : List (BitVec 16)) do
    let single := locate02IsSingleByte d
    let hi := locate02EscapeHi d
    let lo := locate02EscapeLo d
    let rt := locate02EscapeUnpack hi lo
    IO.println s!"locate02:{d.toNat}:{single}:{hi.toNat}:{lo.toNat}:{rt.toNat}"
  for (nb, bc) in ([(10#32, 2#32), (11#32, 2#32), (35#32, 1#32), (35#32, 2#32)] : List (BitVec 32 × BitVec 32)) do
    IO.println s!"terminfopad:{nb.toNat}:{bc.toNat}:{(terminfoPadBytes nb bc).toNat}"
  for mn in ([0#32, 80#32, 32767#32, 32768#32, 100000#32] : List (BitVec 32)) do
    IO.println s!"terminfomagic:{mn.toNat}:{(terminfoMagic mn).toNat}"
  for (a, b, s) in ([(0, 0, 0), (5, 5, 20), (15, 15, 20), (30, 10, 20)] : List (Nat × Nat × Nat)) do
    IO.println s!"bcmulscale:{a}:{b}:{s}:{bcMulScale a b s}"
  for (neg, sec, ns, rem) in ([(false, 1, 0, true), (true, 1, 250000000, false),
      (true, 0, 0, true), (true, 0, 999999999, true), (true, 9223372036854775808, 0, false)]
      : List (Bool × Nat × Nat × Bool)) do
    let (s, n) := RustboxCore.Epoch.normalize neg sec ns rem
    IO.println s!"epoch-normalize:{s}:{n}"
  for n in ([0, 1, 511, 512, 513, 6144] : List Nat) do
    IO.println s!"ustarpad:{n}:{ustarPadBlocks n}"
  for (s, e, l) in ([(0, 10, 34), (5, 18, 34), (20, 100, 34), (5, 10, 0), (40, 50, 34)] : List (Nat × Nat × Nat)) do
    IO.println s!"httprange:{s}:{e}:{l}:{httpRangeEnd s e l}"
  for (p, r, sl) in ([(0, 3, 5), (1, 3, 5), (2, 10, 5), (6, 2, 5)] : List (Nat × Nat × Nat)) do
    let (off, take) := awkSubstrSpan p r sl
    IO.println s!"awksubstr:{p}:{r}:{sl}:{off}:{take}"
  for (fac, sev) in ([(0, 0), (1, 5), (23, 7), (99, 12)] : List (Nat × Nat)) do
    IO.println s!"inetsyslog:{fac}:{sev}:{inetSyslogPri fac sev}"
  for (v6, p) in ([(false, 0), (false, 24), (false, 64), (true, 64), (true, 200)] : List (Bool × Nat)) do
    IO.println s!"netpfx:{v6}:{p}:{clampPrefixLen v6 p}"
  for (ln, w) in ([(0, 15), (7, 15), (15, 15), (20, 15), (32, 32)] : List (Nat × Nat)) do
    IO.println s!"routelpad:{ln}:{w}:{routelFieldPad ln w}"
  for lb in ([0, 1, 2, 6, 12] : List Nat) do
    IO.println s!"e2fsblk:{lb}:{ext2BlockSize lb}"
  for (bc, fdb, bpg) in ([(0, 0, 8192), (100, 1, 8192), (8193, 1, 8192), (16386, 1, 8192), (32768, 0, 8192)] : List (Nat × Nat × Nat)) do
    IO.println s!"e2fsgrp:{bc}:{fdb}:{bpg}:{ext2GroupCount bc fdb bpg}"
  for (off, ml, dl) in ([(0, 4, 16), (12, 8, 16), (20, 4, 16)] : List (Nat × Nat × Nat)) do
    IO.println s!"magiclen:{off}:{ml}:{dl}:{magicPrefixLen off ml dl}"
  for (l, m) in ([(0, 0), (14, 14), (15, 15), (300, 19)] : List (Nat × Nat)) do
    IO.println s!"lz4tok:{l}:{m}:{lz4PackToken l m}:{lz4VarintBytes l}"
  for n in ([0, 1024, 4294967295, 4294967296, 8589934597] : List Nat) do
    IO.println s!"gzisize:{n}:{gzipIsize n}"
  for d in ([0, 8, 32, 67, 255] : List Nat) do
    IO.println s!"zstdwin:{d}:{zstdWindowSize d}"
  for n in ([0, 1, 2, 3, 4, 13] : List Nat) do
    IO.println s!"xzpad:{n}:{xzPadLen n}"
  for (raw, nc) in ([(0, 0), (0, 12), (5, 12), (300, 12), (256, 300)] : List (Nat × Nat)) do
    IO.println s!"flexec:{raw}:{nc}:{flexEquivClassId raw nc}"
  for n in ([0, 1, 7, 8, 9, 31, 64] : List Nat) do
    IO.println s!"flexpad8:{n}:{flexTblPad8 n}"
  for (b, ec, tl) in ([(0, 1, 10), (9, 0, 10), (9, 1, 10), (10, 2, 12)] : List (Nat × Nat × Nat)) do
    let s := match flexNxtSlot b ec tl with | none => "none" | some v => toString v
    IO.println s!"flexnxt:{b}:{ec}:{tl}:{s}"
  for (d, sym, tl) in ([(-5, 3, 16), (-5, 5, 16), (10, 5, 16), (10, 6, 16)] : List (Int × Nat × Nat)) do
    let s := match bisonPackSlot d sym tl with | none => "none" | some v => toString v
    IO.println s!"bisonpack:{d}:{sym}:{tl}:{s}"
  for (hd, cnt, tot) in ([(0, 0, 10), (3, 4, 10), (6, 4, 10), (7, 4, 10)] : List (Nat × Nat × Nat)) do
    let s := match bisonConflictRange hd cnt tot with | none => "none" | some (lo, hi) => s!"{lo}-{hi}"
    IO.println s!"bisonconfl:{hd}:{cnt}:{tot}:{s}"
  for suf in ([75, 77, 71, 69, 90] : List Nat) do
    let sh := match scolsSizeSuffixShift suf with | none => "none" | some s => toString s
    IO.println s!"scolsshift:{suf}:{sh}"
  for (v, sh) in ([(4, 10), (1, 60), (20, 60), (1, 61)] : List (Nat × Nat)) do
    let out := match scolsScaleBinary v sh with | none => "none" | some x => toString x
    IO.println s!"scolsscale:{v}:{sh}:{out}"
  for (e, z, f) in ([(false, false, false), (true, false, false), (false, true, false), (false, false, true)] : List (Bool × Bool × Bool)) do
    IO.println s!"scolstruth:{e}:{z}:{f}:{scolsCellTruthy e z f}"
  for s in ([0, 1000, 128520, 999999] : List Nat) do
    IO.println s!"ustarchk:{s}:{ustarChecksumWithSpaces s}"
  for b in ([48, 55, 0x80, 0xff] : List Nat) do
    IO.println s!"tarb256:{b}:{tarIsBase256Tag b}"
  for p in ([0, 1, 512, 513, 2048] : List Nat) do
    IO.println s!"tarblks:{p}:{tarRecordBlocks p}"
  for (ino, ipg) in ([(0, 2048), (1, 2048), (2, 2048), (2049, 2048), (8192, 2048)] : List (Nat × Nat)) do
    IO.println s!"ext2ino:{ino}:{ipg}:{ext2InodeGroup ino ipg}:{ext2InodeIndex ino ipg}"
  for (off, fst, mlen) in ([(0, 1, 1024), (1023, 1, 1024), (1024, 1, 1024), (50, 10, 10)] : List (Nat × Nat × Nat)) do
    IO.println s!"jbd2wrap:{off}:{fst}:{mlen}:{jbd2RingWrap off fst mlen}"
  for b in ([5, 9, 12, 16, 20] : List Nat) do
    IO.println s!"lzwmax:{b}:{lzwMaxCode b}"
  for (c, nc, mb) in ([(9, 511, 16), (9, 512, 16), (12, 4096, 12), (12, 4096, 16)] : List (Nat × Nat × Nat)) do
    IO.println s!"lzwstep:{c}:{nc}:{mb}:{lzwStepBits c nc mb}"
  for (lo, hi) in ([(0, none), (3, some 5), (5, some 3), (3, some 256), (255, some 255)] : List (Nat × Option Nat)) do
    let hs := match hi with | none => "none" | some m => toString m
    IO.println s!"breint:{lo}:{hs}:{breIntervalValid lo hi}"
  let limit := USize.size - 1
  for (off, size) in ([(8, 4), (8, 5), (0, limit - 61), (0, limit - 60), (limit, 0)] : List (Nat × Nat)) do
    let result := RustboxCore.Ar.nextMemberOffset limit off size
    IO.println s!"aroffset:{off}:{size}:{result.elim "none" toString}"
  for xs in [[], [2], [4, 1, 3, 2, 0, 1], (List.range 96).reverse] do
    IO.println s!"indexsort:{RustboxCore.IndexSort.sortIndices (· % 3) xs}"
  for (limit, count) in ([(0, 0), (0, 1), (4, 4), (4, 5), (259, 259), (258, 259)] : List (Nat × Nat)) do
    IO.println s!"bzitem:{limit}:{count}:{RustboxCore.Bzip2CpioZip.runFits limit 0 count}"
