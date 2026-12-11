import Std

namespace PkgProvides

inductive Op | any | eq | ne | lt | le | gt | ge deriving DecidableEq
open Op

def test (op : Op) (ord : Ordering) : Bool :=
  match op with
  | any => true
  | eq => ord == .eq
  | ne => ord != .eq
  | lt => ord == .lt
  | le => ord != .gt
  | gt => ord == .gt
  | ge => ord != .lt

def lower : Op → Bool
  | lt | le => true
  | _ => false

-- Decision in Dep::accepts after matching the name. The ordering compares
-- the requested endpoint with the advertised endpoint.
def accepts (request offer : Op) (ord : Ordering) : Bool :=
  match request, offer with
  | _, any => false
  | any, _ => true
  | eq, _ => test offer ord
  | _, eq => test request ord.swap
  | ne, _ => !(test offer ord)
  | _, ne => !(test request ord.swap)
  | _, _ => test offer ord && (lower request == lower offer || test request ord.swap)

-- Observed pkgconf 1.8.1 return codes, encoded as bits for LT, EQ and GT.
-- Rows are request operators. Columns are offer operators in declaration order.
def row : Op → List Nat
  | any => [0,7,7,7,7,7,7]
  | eq  => [0,2,5,1,3,4,6]
  | ne  => [0,5,2,6,4,3,1]
  | lt  => [0,4,3,1,3,4,4]
  | le  => [0,6,1,1,3,4,6]
  | gt  => [0,1,6,1,1,4,6]
  | ge  => [0,3,4,1,3,4,6]

def col : Op → Nat
  | any => 0 | eq => 1 | ne => 2 | lt => 3 | le => 4 | gt => 5 | ge => 6

def bit : Ordering → Nat
  | .lt => 0 | .eq => 1 | .gt => 2

theorem matches_reference (request offer : Op) (ord : Ordering) :
    accepts request offer ord = ((row request)[col offer]!).testBit (bit ord) := by
  cases request <;> cases offer <;> cases ord <;> decide

-- This array expression is compiled into the real resolver by Rust's include!.
-- Check the exact file, including row order, against the proven reference rows.
def tableSource : String :=
  "[\n" ++ String.join ([any, eq, ne, lt, le, gt, ge].map fun op =>
    "    [" ++ String.intercalate ", " ((row op).map toString) ++ "],\n") ++ "]\n"

set_option maxRecDepth 8192 in
theorem production_table : (include_str "../applets/pkgconf/src/provider_table.in") = tableSource := by
  decide

end PkgProvides
