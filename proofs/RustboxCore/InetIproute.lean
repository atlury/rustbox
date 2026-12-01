/-
  Formal specification and verified arithmetic invariants for Inetutils and IPRoute2:
  1. RFC 5424 syslog PRI packing: `(fac.min 23) * 8 + (sev.min 7) <= 191`.
  2. IPv4 / IPv6 prefix length clamping (`pfx.min 32` / `pfx.min 128`).
  3. `routel` column padding width (`width - min(len, width)`).
-/

namespace RustboxCore.InetIproute

def inetSyslogPri (fac sev : Nat) : Nat :=
  (min fac 23) * 8 + (min sev 7)

theorem inet_syslog_pri_le_191 (fac sev : Nat) :
    inetSyslogPri fac sev ≤ 191 := by
  unfold inetSyslogPri
  omega

theorem inet_syslog_pri_extract (fac sev : Nat) (hf : fac ≤ 23) (hs : sev ≤ 7) :
    inetSyslogPri fac sev / 8 = fac ∧ inetSyslogPri fac sev % 8 = sev := by
  unfold inetSyslogPri
  omega

def clampPrefixLen (isV6 : Bool) (pfx : Nat) : Nat :=
  if isV6 then min pfx 128 else min pfx 32

theorem clamp_prefix_len_bounds (isV6 : Bool) (pfx : Nat) :
    clampPrefixLen isV6 pfx ≤ if isV6 then 128 else 32 := by
  unfold clampPrefixLen
  split <;> omega

def routelFieldPad (len colWidth : Nat) : Nat :=
  if len < colWidth then colWidth - len else 0

theorem routel_field_width_preserved (len colWidth : Nat) :
    len + routelFieldPad len colWidth ≥ colWidth := by
  unfold routelFieldPad
  split <;> omega

end RustboxCore.InetIproute
