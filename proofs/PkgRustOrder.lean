import PkgFragment

namespace PkgRustOrder
open PkgOrder

/-- The mutation block runs once per enumerated input. A continue skips the
remaining statements in this iteration. Both the interpreter and the Rust
source check below consume this same syntax tree. -/
inductive Guard | protectedFlag | publicHit | search | movable
inductive Stmt
  | branch (g : Guard) (body : List Stmt)
  | insert | remember | erase | next | key | predecessor
open Stmt in
private def block : List Stmt := [
  branch .protectedFlag [insert,next], key,
  branch .publicHit [branch .search [next],predecessor,branch .movable [erase]],
  insert, remember]

private def exec [DecidableEq K] (p : Nat) (e : Input K F) (old : Option Nat)
    (movable : Nat → Bool) (s : State K F) : (stmts : List Stmt) → State K F × Bool
  | [] => (s,false)
  | .next :: _ => (s,true)
  | .key :: xs | .predecessor :: xs => exec p e old movable s xs
  | .insert :: xs => exec p e old movable
      {s with ordered := put s.ordered p (some ⟨e.flag,e.key.isNone⟩)} xs
  | .remember :: xs => exec p e old movable
      {s with last := e.key.elim s.last (fun k => put s.last k (some p))} xs
  | .erase :: xs => exec p e old movable
      {s with ordered := old.elim s.ordered (fun j => put s.ordered j none)} xs
  | .branch g body :: xs =>
      let take := match g with
        | .protectedFlag => e.key.isNone
        | .publicHit => old.isSome && !e.privateFlag
        | .search => e.search
        | .movable => old.any movable
      let (t,stop) := if take then exec p e old movable s body else (s,false)
      if stop then (t,true) else exec p e old movable t xs
termination_by stmts => sizeOf stmts

def rustStep [DecidableEq K] (s : State K F) (p : Nat) (e : Input K F) (move : Nat → Bool) :=
  (exec p e (e.key.bind s.last) move s block).1

theorem step_refines [DecidableEq K] (s : State K F) (p : Nat) (e : Input K F)
    (move : Nat → Bool) : rustStep s p e move = step s p e move := by
  cases hk : e.key with
  | none => simp [rustStep,block,exec,step,hk]
  | some k =>
    cases hit : s.last k with
    | none => simp [rustStep,block,exec,step,hk,hit,append]
    | some j =>
      cases hp : e.privateFlag <;> cases hs : e.search <;> cases hm : move j <;>
        simp [rustStep,block,exec,step,hk,hit,hp,hs,hm,append]

private def iterations [DecidableEq K] (move : State K F → Input K F → Nat → Bool)
    (s : State K F) (p : Nat) : List (Input K F) → State K F
  | [] => s
  | e :: es => iterations move (rustStep s p e (move s e)) (p+1) es

private theorem iterations_eq [DecidableEq K] (move : State K F → Input K F → Nat → Bool)
    (s : State K F) (p : Nat) (es : List (Input K F)) :
    iterations move s p es = run move s p es := by
  induction es generalizing s p with
  | nil => rfl
  | cons e es ih => simp [iterations,run,step_refines,ih]

theorem protected_slot [DecidableEq K] (es : List (Input K F))
    (move : State K F → Input K F → Nat → Bool) (i : Nat) :
    pinned (iterations move empty 0 es) i = es[i]?.bind expected := by
  rw [iterations_eq, indexed_linker_order]

private def source : (xs : List Stmt) → List String
  | [] => []
  | .branch g body :: xs =>
    (match g with
      | .protectedFlag => ["if control.is_some() || (groups != 0 && !search) {"]
      | .publicHit => ["if let Some(&old) = last.get(&key)", "&& !private", "{"]
      | .search => ["if search {"]
      | .movable => ["if movable {"]) ++ source body ++ ["}"] ++ source xs
  | .insert :: xs => "ordered.insert(pos, (f, private));" :: source xs
  | .remember :: xs => "last.insert(key, pos);" :: source xs
  | .erase :: xs => "ordered.remove(&old);" :: source xs
  | .next :: xs => "continue;" :: source xs
  | .key :: xs => "let key = (if search { 0 } else { scope }, f.word, f.argument);" :: source xs
  | .predecessor :: xs => ["let movable = ordered", ".range(..old)", ".next_back()",
      ".is_none_or(|(_, (prev, _))| {",
      "ty == 0 || matches!(prev.kind(), b'l' | b'L' | b'I') || prev.kind() == ty", "});"] ++ source xs
termination_by xs => sizeOf xs

-- Pin the entry state, classification, map mutation block and traversal of
-- its result. Whitespace indentation and full-line comments do not matter.
private def rustLoop := ["let mut last = BTreeMap::new();",
  "let mut ordered = BTreeMap::<usize, (Flag, bool)>::new();",
  "let mut groups = 0usize;", "let mut scope = 0usize;",
  "for (pos, (f, private)) in self.list.into_iter().enumerate() {", "let ty = f.kind();",
  "let control = if f.word == \"-Xlinker\" {", "f.argument", "} else {",
  "f.word.strip_prefix(\"-Wl,\")", "};", "if let Some(control) = control {", "scope += 1;",
  "for opt in control.split(|c| c == ',' && f.word != \"-Xlinker\") {", "match opt {",
  "\"--end-group\" | \"-)\" => groups = groups.saturating_sub(1),",
  "\"--start-group\" | \"-(\" => groups += 1,", "_ => {}", "}", "}", "}",
  "let search = matches!(ty, b'I' | b'L' | b'F');"] ++ source block ++
  ["}", "let mut paths = BTreeSet::new();", "for (f, private) in ordered.into_values() {"]

#guard (((include_str "../applets/pkgconf/src/fragment.rs").splitOn "\n").map
  (fun s => s.trimAscii.toString) |>.filter (fun s => !s.startsWith "//") |>
  String.intercalate "\n").contains (String.intercalate "\n" rustLoop)

end PkgRustOrder
