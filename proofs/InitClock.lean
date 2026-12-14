import Std

namespace InitClock

-- Linux timespec, signed instants, and Rust Duration have distinct ranges.
def sec : Int := 1000000000
def top : Int := 2^127 - 1
def bottom : Int := -(2^127)
def longest : Int := 2^64 * sec - 1
def valid (d : Nat) : Prop := d ≤ longest
def sat (x : Int) := max bottom (min x top)
def span (x : Int) := min longest.toNat x.toNat

-- An instant may precede boot. Only its elapsed duration is unsigned.
theorem roundTrip (t : Int) (d : Nat) (hd : valid d)
    (lo : bottom ≤ t - d) (hi : t ≤ top) :
    span (t - sat (t - d)) = d ∧ span (sat (t - d) - t) = 0 := by
  unfold valid at hd
  unfold span sat
  omega

theorem elapsed_sat (x : Int) : span (sat x) = span x := by
  unfold span sat longest sec top bottom
  omega

theorem timespec_range (s ns : Int) (hs : -2^63 ≤ s ∧ s < 2^63)
    (hn : 0 ≤ ns ∧ ns < sec) :
    bottom ≤ s * sec ∧ s * sec + ns ≤ top := by
  unfold sec at *
  unfold top bottom
  omega

-- A legal Duration is recovered exactly from its bounded fields.
theorem split_span (x : Int) :
    let n := max 0 (min x longest)
    0 ≤ n / sec ∧ n / sec < 2^64 ∧ 0 ≤ n % sec ∧ n % sec < sec ∧
    (n / sec).toNat * 1000000000 + (n % sec).toNat = span x := by
  unfold span longest sec
  omega

end InitClock
