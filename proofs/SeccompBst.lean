-- Soundness and BPF-verifier forward-jump safety of the balanced seccomp-BPF
-- allow-set binary search tree in crates/rustbox-sys/src/sandbox.rs.
import Std

namespace SeccompBst

inductive SymOp where
  | jeqAllow (k : Nat) (jfMiss : Bool)
  | jgeRight (k : Nat) (rightIdx : Nat)
  deriving DecidableEq, Repr

inductive BpfIns where
  | jeq (jt jf k : Nat)
  | jge (jt jf k : Nat)
  | ja  (k : Nat)
  | retAllow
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
    and lands at most one past the tree (`code.length`, the fallthrough miss PC). -/
def validJumps (code : List BpfIns) : Bool :=
  let n := code.length
  (withIdx code).all fun (pc, ins) =>
    match ins with
    | BpfIns.jeq jt jf _ => pc + 1 + jt ≤ n && pc + 1 + jf ≤ n
    | BpfIns.jge jt jf _ => pc + 1 + jt ≤ n && pc + 1 + jf ≤ n
    | BpfIns.ja k        => pc + 1 + k ≤ n
    | BpfIns.retAllow    => true

/-- Execute compiled BPF slice starting at `pc` with structural step bound `steps`.
    Returns `some true` on `SECCOMP_RET_ALLOW`, `some false` on clean miss
    reaching `pc == code.size` with accumulator `A` intact, and `none` on error. -/
def execAt (code : Array BpfIns) (a : Nat) : Nat → Nat → Option Bool
  | 0, pc => if pc == code.size then some false else none
  | steps + 1, pc =>
      if h : pc < code.size then
        match code[pc] with
        | BpfIns.jeq jt jf k =>
            execAt code a steps (pc + 1 + (if a == k then jt else jf))
        | BpfIns.jge jt jf k =>
            execAt code a steps (pc + 1 + (if a ≥ k then jt else jf))
        | BpfIns.ja k =>
            execAt code a steps (pc + 1 + k)
        | BpfIns.retAllow => some true
      else if pc == code.size then
        some false
      else
        none

def evalCompiled (code : Array BpfIns) (a : Nat) : Option Bool :=
  execAt code a (code.size + 1) 0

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

theorem seccomp_bst_verified_up_to_20 : checkAllSizes 20 = true := by decide

end SeccompBst
