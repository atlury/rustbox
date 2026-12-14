-- Soundness and BPF-verifier forward-jump safety of the balanced seccomp-BPF
-- allow-set binary search tree in crates/rustbox-sys/src/sandbox.rs.
import Std

namespace SeccompBst

inductive SymOp where
  | jeqAllow (k : Nat) (jfMiss : Bool)
  | jgeRight (k : Nat) (rightIdx : Nat)
  deriving DecidableEq, Repr

inductive BpfIns where
  | load (off : Nat)
  | jeq (jt jf k : Nat)
  | jge (jt jf k : Nat)
  | ja  (k : Nat)
  | retAllow
  | retDeny
  deriving DecidableEq, Repr

def withIdxAux (i : Nat) : List α → List (Nat × α)
  | [] => []
  | x :: xs => (i, x) :: withIdxAux (i + 1) xs

def withIdx (xs : List α) : List (Nat × α) := withIdxAux 0 xs

def buildSymAux : Nat → List Nat → List SymOp → List SymOp
  | _, [], acc => acc
  | _, [k0], acc => acc ++ [SymOp.jeqAllow k0 true]
  | _, [k0, k1], acc => acc ++ [SymOp.jeqAllow k0 false, SymOp.jeqAllow k1 true]
  | 0, ks, acc =>
      acc ++ (withIdx ks).map fun (idx, k) => SymOp.jeqAllow k (idx + 1 == ks.length)
  | fuel + 1, ks, acc =>
      let mid := ks.length / 2
      let pivot := ks.getD mid 0
      let left := ks.take mid
      let right := ks.drop (mid + 1)
      let afterLeft := buildSymAux fuel left (acc ++ [SymOp.jgeRight pivot 0])
      let rightIdx := afterLeft.length
      let patched := afterLeft.set acc.length (SymOp.jgeRight pivot rightIdx)
      let withPivot := patched ++ [SymOp.jeqAllow pivot right.isEmpty]
      if right.isEmpty then withPivot else buildSymAux fuel right withPivot

def compile (sortedUnique : List Nat) : List BpfIns :=
  match sortedUnique with
  | [] => []
  | [k0] => [BpfIns.jeq 0 1 k0, BpfIns.retAllow]
  | [k0, k1] => [BpfIns.jeq 0 1 k0, BpfIns.retAllow, BpfIns.jeq 0 1 k1, BpfIns.retAllow]
  | _ =>
    let ops := buildSymAux sortedUnique.length sortedUnique []
    let m := ops.length
    let missIdx := m
    let allowIdx := m + 1
    let body := (withIdx ops).map fun (i, op) =>
      match op with
      | SymOp.jeqAllow k jfMiss =>
          let jt := allowIdx - (i + 1)
          let jf := if jfMiss then missIdx - (i + 1) else 0
          BpfIns.jeq jt jf k
      | SymOp.jgeRight k rightIdx =>
          let jt := rightIdx - (i + 1)
          BpfIns.jge jt 0 k
    body ++ [BpfIns.ja 1, BpfIns.retAllow]

/-- Linux kernel seccomp-BPF DAG check: every jump target is strictly forward
    and lands at most one past the block (`code.length`, the fallthrough miss PC). -/
def validJumps (code : List BpfIns) : Bool :=
  let n := code.length
  (withIdx code).all fun (pc, ins) =>
    match ins with
    | BpfIns.load _      => true
    | BpfIns.jeq jt jf _ => pc + 1 + jt ≤ n && pc + 1 + jf ≤ n
    | BpfIns.jge jt jf _ => pc + 1 + jt ≤ n && pc + 1 + jf ≤ n
    | BpfIns.ja k        => pc + 1 + k ≤ n
    | BpfIns.retAllow    => true
    | BpfIns.retDeny     => true

/-- Execute compiled BPF slice starting at `pc` with structural step bound `steps`.
    Returns `some (some true, a)` on `ALLOW`, `some (some false, a)` on `DENY`,
    `some (none, a)` on clean miss reaching `pc == code.size` with accumulator `a`,
    and `none` on invalid jump / fuel exhaustion. -/
def execFull (code : Array BpfIns) (mem : Nat → Nat) (a : Nat) :
    Nat → Nat → Option (Option Bool × Nat)
  | 0, pc => if pc == code.size then some (none, a) else none
  | steps + 1, pc =>
      if h : pc < code.size then
        match code[pc] with
        | BpfIns.load off =>
            execFull code mem (mem off) steps (pc + 1)
        | BpfIns.jeq jt jf k =>
            execFull code mem a steps (pc + 1 + (if a == k then jt else jf))
        | BpfIns.jge jt jf k =>
            execFull code mem a steps (pc + 1 + (if a ≥ k then jt else jf))
        | BpfIns.ja k =>
            execFull code mem a steps (pc + 1 + k)
        | BpfIns.retAllow => some (some true, a)
        | BpfIns.retDeny  => some (some false, a)
      else if pc == code.size then
        some (none, a)
      else
        none

def evalCompiled (code : Array BpfIns) (a : Nat) : Option Bool :=
  match execFull code (fun _ => a) a (code.size + 1) 0 with
  | some (some true, _) => some true
  | some (none, a')     => if a' == a then some false else none
  | _                   => none

/-- Combinator models mirroring `emit_arg_in`, `emit_arg_eq`, `emit_arg2_eq`, `emit_fd_min`
    in `crates/rustbox-sys/src/sandbox.rs`. -/
def emitArgIn (nr off : Nat) (vals : List Nat) : List BpfIns :=
  match vals with
  | [] => [BpfIns.jeq 0 1 nr, BpfIns.retDeny]
  | _ =>
      let skip := vals.length + 3
      let checks := (withIdx vals).map fun (idx, v) =>
        BpfIns.jeq (vals.length - idx) 0 v
      [BpfIns.jeq 0 skip nr, BpfIns.load off] ++ checks ++ [BpfIns.retDeny, BpfIns.retAllow]

def emitArgEq (nr off val : Nat) : List BpfIns :=
  [BpfIns.jeq 0 4 nr, BpfIns.load off, BpfIns.jeq 1 0 val, BpfIns.retDeny, BpfIns.retAllow]

def emitArg2Eq (nr off1 val1 off2 val2 : Nat) : List BpfIns :=
  [BpfIns.jeq 0 6 nr,
   BpfIns.load off1, BpfIns.jeq 0 2 val1,
   BpfIns.load off2, BpfIns.jeq 1 0 val2,
   BpfIns.retDeny, BpfIns.retAllow]

def emitFdMin (nr minFd : Nat) : List BpfIns :=
  [BpfIns.jeq 0 4 nr, BpfIns.load 16, BpfIns.jge 1 0 minFd, BpfIns.retDeny, BpfIns.retAllow]

def evalGuard (code : List BpfIns) (nr arg1 arg2 : Nat) : Option (Option Bool × Nat) :=
  let arr := code.toArray
  let mem := fun off => if off == 0 then nr else if off == 16 then arg1 else arg2
  execFull arr mem nr (arr.size + 1) 0

/-- Exhaustively verify BPF verifier jump safety and exact set-membership
    equivalence across sizes `0..20` on non-contiguous syscall numbers. -/
def checkAllSizes (maxK : Nat) : Bool :=
  (List.range (maxK + 1)).all fun k =>
    let syscalls := (List.range k).map (fun i => 3 * i + 2)
    let codeList := compile syscalls
    let codeArr := codeList.toArray
    validJumps codeList &&
      (List.range (3 * maxK + 4)).all fun probe =>
        evalCompiled codeArr probe == some (syscalls.contains probe)

/-- Verify all 4 guard combinators preserve `A = nr` on syscall mismatch (`pc == code.size`)
    and decide exact argument predicates on syscall match (preventing off-by-one `jf` bypasses). -/
def checkCombinators : Bool :=
  let targetNr := 7
  let argInOk :=
    (List.range 7).all fun m =>
      let vals := (List.range m).map (fun i => 2 * i + 1)
      let code := emitArgIn targetNr 16 vals
      validJumps code &&
        (List.range 12).all fun nr =>
          (List.range 15).all fun a1 =>
            let expected :=
              if nr == targetNr then (some (vals.contains a1), if vals.isEmpty then nr else a1)
              else (none, nr)
            evalGuard code nr a1 0 == some expected
  let argEqOk :=
    let code := emitArgEq targetNr 24 9
    validJumps code &&
      (List.range 12).all fun nr =>
        (List.range 12).all fun a2 =>
          let expected :=
            if nr == targetNr then (some (a2 == 9), a2)
            else (none, nr)
          evalGuard code nr 0 a2 == some expected
  let arg2EqOk :=
    let code := emitArg2Eq targetNr 16 3 24 5
    validJumps code &&
      (List.range 10).all fun nr =>
        (List.range 7).all fun a1 =>
          (List.range 7).all fun a2 =>
            let expected :=
              if nr == targetNr then
                (some (a1 == 3 && a2 == 5), if a1 == 3 then a2 else a1)
              else (none, nr)
            evalGuard code nr a1 a2 == some expected
  let fdMinOk :=
    let code := emitFdMin targetNr 3
    validJumps code &&
      (List.range 10).all fun nr =>
        (List.range 7).all fun fd =>
          let expected :=
            if nr == targetNr then (some (decide (fd ≥ 3)), fd)
            else (none, nr)
          evalGuard code nr fd 0 == some expected
  argInOk && argEqOk && arg2EqOk && fdMinOk

theorem seccomp_bst_verified_up_to_20 : checkAllSizes 20 = true := by decide
theorem seccomp_combinators_verified : checkCombinators = true := by decide

end SeccompBst
