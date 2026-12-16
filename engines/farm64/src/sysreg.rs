//! System-register identity and naming.
//!
//! A [`SystemReg`] is a `u16` newtype over the packed
//! `(op0<<14 | op1<<11 | CRn<<7 | CRm<<3 | op2)` key used by `MSR`/`MRS`/`SYS`.
//! Known registers resolve to a `&'static str` by binary search over the
//! common architectural directory (NZCV, FPCR, FPSR, the `EL` banked registers,
//! …); unknown registers resolve to `None`, and the renderer emits the generic
//! `s<op0>_<op1>_c<CRn>_c<CRm>_<op2>` syntax. Forward-compatible with registers
//! added by future ARM revisions.

/// A packed AArch64 system-register selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SystemReg(pub(crate) u16);

impl SystemReg {
    /// Build a [`SystemReg`] from its five fields. Each field uses only its
    /// architectural bit-width (`op0`: 2 bits; `op1`,`op2`: 3 bits; `CRn`,`CRm`: 4 bits).
    #[inline]
    pub const fn from_fields(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> Self {
        SystemReg(
            ((op0 as u16 & 0x3) << 14)
                | ((op1 as u16 & 0x7) << 11)
                | ((crn as u16 & 0xf) << 7)
                | ((crm as u16 & 0xf) << 3)
                | (op2 as u16 & 0x7),
        )
    }

    /// Build a [`SystemReg`] directly from the encoded `op0/op1/CRn/CRm/op2`
    /// fields of an `MSR`/`MRS`/`SYS` instruction word. Alias of
    /// [`SystemReg::from_fields`] using the ARM ARM field order.
    #[inline]
    pub const fn from_encoding(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> Self {
        SystemReg::from_fields(op0, op1, crn, crm, op2)
    }

    /// The raw packed 16-bit key.
    #[inline]
    pub const fn packed(self) -> u16 {
        self.0
    }

    /// The `op0` field (`2` or `3` for real system registers).
    #[inline]
    pub const fn op0(self) -> u8 {
        ((self.0 >> 14) & 0x3) as u8
    }

    /// The `op1` field (3 bits).
    #[inline]
    pub const fn op1(self) -> u8 {
        ((self.0 >> 11) & 0x7) as u8
    }

    /// The `CRn` field (4 bits).
    #[inline]
    pub const fn crn(self) -> u8 {
        ((self.0 >> 7) & 0xf) as u8
    }

    /// The `CRm` field (4 bits).
    #[inline]
    pub const fn crm(self) -> u8 {
        ((self.0 >> 3) & 0xf) as u8
    }

    /// The `op2` field (3 bits).
    #[inline]
    pub const fn op2(self) -> u8 {
        (self.0 & 0x7) as u8
    }

    /// The canonical lowercase name (`"nzcv"`, `"tpidr_el0"`, …) if this is a
    /// recognised register, else `None`.
    pub fn name(self) -> Option<&'static str> {
        // One packed key and cumulative end offset per name, with no pointers.
        macro_rules! directory {
            ($(($a:literal,$b:literal,$c:literal,$d:literal,$e:literal,$name:literal),)*) => {
                const NAMES: &str = concat!($($name),*);
                static TABLE: &[(u16, u16)] = &{
                    let mut t = [$( (SystemReg::from_fields($a, $b, $c, $d, $e).0, $name.len() as u16), )*];
                    let mut i = 1;
                    while i < t.len() {
                        assert!(t[i - 1].0 < t[i].0);
                        t[i].1 += t[i - 1].1;
                        i += 1;
                    }
                    t
                };
            };
        }
        // op0, op1, CRn, CRm, op2, spelling, in encoding order.
        directory! {
            (2, 1, 0, 11, 0, "trcstallctlr"),
            (2, 1, 1, 0, 1, "trcrsctlr16"),
            (2, 1, 1, 15, 0, "trcrsctlr15"),
            (2, 1, 2, 10, 0, "trcacvr5"),
            (2, 1, 3, 0, 0, "trccidcvr0"),
            (3, 0, 0, 0, 0, "midr_el1"),
            (3, 0, 0, 0, 5, "mpidr_el1"),
            (3, 0, 1, 0, 0, "sctlr_el1"),
            (3, 0, 1, 0, 2, "cpacr_el1"),
            (3, 0, 2, 0, 0, "ttbr0_el1"),
            (3, 0, 2, 0, 1, "ttbr1_el1"),
            (3, 0, 2, 0, 2, "tcr_el1"),
            (3, 0, 2, 1, 1, "apiakeyhi_el1"),
            (3, 0, 4, 0, 0, "spsr_el1"),
            (3, 0, 4, 0, 1, "elr_el1"),
            (3, 0, 4, 1, 0, "sp_el0"),
            (3, 0, 4, 2, 0, "spsel"),
            (3, 0, 4, 2, 2, "currentel"),
            (3, 0, 4, 2, 3, "pan"),
            (3, 0, 4, 2, 4, "uao"),
            (3, 0, 5, 2, 0, "esr_el1"),
            (3, 0, 6, 0, 0, "far_el1"),
            (3, 0, 9, 14, 2, "pmintenclr_el1"),
            (3, 0, 10, 2, 0, "mair_el1"),
            (3, 0, 10, 3, 0, "amair_el1"),
            (3, 0, 12, 0, 0, "vbar_el1"),
            (3, 0, 12, 1, 1, "disr_el1"),
            (3, 0, 13, 0, 1, "contextidr_el1"),
            (3, 0, 13, 0, 4, "tpidr_el1"),
            (3, 3, 4, 2, 0, "nzcv"),
            (3, 3, 4, 2, 1, "daif"),
            (3, 3, 4, 2, 5, "dit"),
            (3, 3, 4, 2, 6, "ssbs"),
            (3, 3, 4, 2, 7, "tco"),
            (3, 3, 4, 4, 0, "fpcr"),
            (3, 3, 4, 4, 1, "fpsr"),
            (3, 3, 9, 12, 3, "pmovsclr_el0"),
            (3, 3, 13, 0, 2, "tpidr_el0"),
            (3, 3, 13, 0, 3, "tpidrro_el0"),
            (3, 3, 14, 0, 0, "cntfrq_el0"),
            (3, 3, 14, 0, 1, "cntpct_el0"),
            (3, 3, 14, 0, 2, "cntvct_el0"),
            (3, 3, 14, 8, 7, "pmevcntr7_el0"),
            (3, 3, 14, 9, 4, "pmevcntr12_el0"),
            (3, 3, 14, 11, 0, "pmevcntr24_el0"),
            (3, 3, 14, 13, 0, "pmevtyper8_el0"),
            (3, 4, 4, 0, 0, "spsr_el2"),
            (3, 4, 4, 0, 1, "elr_el2"),
            (3, 4, 4, 1, 0, "sp_el1"),
            (3, 4, 12, 8, 1, "ich_ap0r1_el2"),
            (3, 4, 13, 0, 2, "tpidr_el2"),
            (3, 5, 4, 0, 0, "spsr_el12"),
            (3, 5, 4, 0, 1, "elr_el12"),
            (3, 6, 4, 0, 0, "spsr_el3"),
            (3, 6, 4, 0, 1, "elr_el3"),
            (3, 6, 4, 1, 0, "sp_el2"),
            (3, 6, 12, 12, 7, "icc_igrpen1_el3"),
            (3, 6, 13, 0, 2, "tpidr_el3"),
        }
        let i = TABLE.binary_search_by_key(&self.0, |row| row.0).ok()?;
        let start = if i == 0 { 0 } else { TABLE[i - 1].1 };
        NAMES.get(start as usize..TABLE[i].1 as usize)
    }

    fn text(self, buf: &mut [u8; 14]) -> Option<&str> {
        if let Some(name) = self.name() {
            return Some(name);
        }
        // s3_7_c15_c15_7 is the longest generic token.
        *buf = *b"s0_0_c00_c00_0";
        buf[1] += self.op0();
        buf[3] += self.op1();
        let mut n = 6;
        for v in [self.crn(), self.crm()] {
            if v >= 10 {
                buf[n] = b'1';
                n += 1;
            }
            buf[n] = b'0' + v % 10;
            buf[n + 1] = b'_';
            buf[n + 2] = b'c';
            n += 3;
        }
        buf[n - 1] = b'0' + self.op2();
        core::str::from_utf8(&buf[..n]).ok()
    }

    /// Write the complete register name or generic token.
    pub fn render<W: core::fmt::Write + ?Sized>(self, out: &mut W) -> core::fmt::Result {
        out.write_str(self.text(&mut [0; 14]).ok_or(core::fmt::Error)?)
    }

    /// A short buffer is left unchanged.
    pub fn render_to(self, buf: &mut [u8]) -> Option<&str> {
        let mut tmp = [0; 14];
        let text = self.text(&mut tmp)?;
        let dst = buf.get_mut(..text.len())?;
        dst.copy_from_slice(text.as_bytes());
        core::str::from_utf8(dst).ok()
    }
}
