#![no_std]
#![forbid(unsafe_code)]
//! A bison-compatible LALR(1) parser table generator.
//!
//! LilyPond's grammar relies on details of how bison builds and runs its
//! parsers: precedence-based conflict resolution, default reductions, and
//! the fact that a state whose only action is one reduction does not
//! fetch a lookahead token.  This crate reproduces those rules so that
//! the upstream grammar can be used unchanged.
//!
//! The input is the line-based grammar format written by
//! `scripts/extract-grammar.py`:
//!
//! ```text
//! %token NAME ["alias"]
//! %left|%right|%nonassoc SYMBOL...
//! %start SYMBOL
//! N LHS: SYMBOL... [%prec SYMBOL]
//! ```

extern crate alloc;
use alloc::{borrow::ToOwned, format, string::String, vec, vec::Vec};
use core::hash::{Hash, Hasher};

struct FxH(u64);
impl Hasher for FxH {
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline]
  fn write(&mut self, mut b: &[u8]) {
    while b.len() >= 8 {
      let w = u64::from_le_bytes(b[..8].try_into().unwrap());
      self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
      b = &b[8..];
    }
    for &x in b {
      self.0 = (self.0.rotate_left(5) ^ u64::from(x)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
  }
}

#[inline]
fn fx_hash<T: Hash + ?Sized>(v: &T) -> u64 {
  let mut h = FxH(0);
  v.hash(&mut h);
  h.0
}

pub struct FxMap<K, V> {
  slots: Vec<u32>,
  entries: Vec<(u64, K, V)>,
}

impl<K, V> Default for FxMap<K, V> {
  fn default() -> Self {
    Self::new()
  }
}

impl<K, V> FxMap<K, V> {
  pub const fn new() -> Self {
    Self {
      slots: Vec::new(),
      entries: Vec::new(),
    }
  }
  pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
    self.entries.iter().map(|(_, k, v)| (k, v))
  }
  pub fn values(&self) -> impl Iterator<Item = &V> {
    self.entries.iter().map(|(_, _, v)| v)
  }
  fn rehash(&mut self, cap: usize) {
    let tbl = cap.next_power_of_two().max(16);
    let mask = tbl - 1;
    self.slots.clear();
    self.slots.resize(tbl, u32::MAX);
    for (idx, &(h, _, _)) in self.entries.iter().enumerate() {
      let mut s = (h as usize) & mask;
      while self.slots[s] != u32::MAX {
        s = (s + 1) & mask;
      }
      self.slots[s] = idx as u32;
    }
  }
}

impl<K: Hash + Eq, V> FxMap<K, V> {
  pub fn get<Q>(&self, key: &Q) -> Option<&V>
  where
    K: core::borrow::Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    if self.slots.is_empty() {
      return None;
    }
    let h = fx_hash(key);
    let mask = self.slots.len() - 1;
    let mut s = (h as usize) & mask;
    loop {
      let cur = self.slots[s];
      if cur == u32::MAX {
        return None;
      }
      let (eh, ref ek, ref ev) = self.entries[cur as usize];
      if eh == h && ek.borrow() == key {
        return Some(ev);
      }
      s = (s + 1) & mask;
    }
  }
  pub fn contains_key<Q>(&self, key: &Q) -> bool
  where
    K: core::borrow::Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    self.get(key).is_some()
  }
  pub fn insert(&mut self, key: K, val: V) -> Option<V> {
    if self.slots.is_empty() {
      self.slots.resize(16, u32::MAX);
    } else if (self.entries.len() + 1) * 10 >= self.slots.len() * 7 {
      self.rehash(self.slots.len() * 2);
    }
    let h = fx_hash(&key);
    let mask = self.slots.len() - 1;
    let mut s = (h as usize) & mask;
    loop {
      let cur = self.slots[s];
      if cur == u32::MAX {
        self.slots[s] = self.entries.len() as u32;
        self.entries.push((h, key, val));
        return None;
      }
      let (eh, ref ek, _) = self.entries[cur as usize];
      if eh == h && *ek == key {
        return Some(core::mem::replace(&mut self.entries[cur as usize].2, val));
      }
      s = (s + 1) & mask;
    }
  }
}

impl<K: Hash + Eq, Q: Hash + Eq + ?Sized, V> core::ops::Index<&Q> for FxMap<K, V>
where
  K: core::borrow::Borrow<Q>,
{
  type Output = V;
  #[inline]
  fn index(&self, key: &Q) -> &V {
    self.get(key).expect("no entry found for key")
  }
}

impl<'a, K, V> IntoIterator for &'a FxMap<K, V> {
  type Item = (&'a K, &'a V);
  type IntoIter = core::iter::Map<core::slice::Iter<'a, (u64, K, V)>, fn(&'a (u64, K, V)) -> (&'a K, &'a V)>;
  #[inline]
  fn into_iter(self) -> Self::IntoIter {
    self.entries.iter().map(|(_, k, v)| (k, v))
  }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Sym {
  /// Terminal, by index into [`Grammar::terminals`].
  T(u16),
  /// Nonterminal, by index into [`Grammar::nonterminals`].
  N(u16),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Assoc {
  Left,
  Right,
  NonAssoc,
  /// `%precedence`: a level without associativity.
  Precedence,
}

#[derive(Clone, Debug)]
pub struct Rule {
  pub lhs: u16,
  pub rhs: Vec<Sym>,
  /// Terminal whose precedence the rule takes, if any.
  pub prec: Option<u16>,
}

pub const T_END: u16 = 0;
pub const T_ERROR: u16 = 1;
/// bison's `$undefined` (YYUNDEFTOK): what characters that are no
/// terminal of the grammar translate to.
pub const T_UNDEF: u16 = 2;

pub struct Grammar {
  /// `$end`, `error`, then declared tokens and character literals.
  pub terminals: Vec<String>,
  /// Human-readable names for error messages.
  pub display: Vec<String>,
  /// `$accept` first.
  pub nonterminals: Vec<String>,
  /// Rule 0 is `$accept: start $end`; the others keep their numbers
  /// from the grammar file.
  pub rules: Vec<Rule>,
  /// Precedence level (0 for none) and associativity of each terminal.
  pub prec: Vec<(u16, Assoc)>,
}

impl Grammar {
  pub fn from_spec(
    tokens: &[String],
    prec_decls: &[(Assoc, Vec<String>)],
    start: Option<&str>,
    raw_rules: &[(String, Vec<String>, Option<String>)],
  ) -> Result<Grammar, String> {
    let mut terminals = vec![
      "$end".to_owned(),
      "error".to_owned(),
      "$undefined".to_owned(),
    ];
    let mut display = vec![
      "end of input".to_owned(),
      "error".to_owned(),
      "invalid token".to_owned(),
    ];
    let mut term_index: FxMap<String, u16> = FxMap::new();
    term_index.insert("error".to_owned(), T_ERROR);
    for name in tokens {
      let idx = u16::try_from(terminals.len()).map_err(|_| "too many terminals")?;
      term_index.insert(name.clone(), idx);
      terminals.push(name.clone());
      display.push(name.clone());
    }

    let mut nonterminals = vec!["$accept".to_owned()];
    let mut nt_index: FxMap<String, u16> = FxMap::new();
    for (lhs, _, _) in raw_rules {
      if !nt_index.contains_key(lhs) {
        nt_index.insert(
          lhs.clone(),
          u16::try_from(nonterminals.len()).map_err(|_| "too many nonterminals")?,
        );
        nonterminals.push(lhs.clone());
      }
    }

    let mut terminal = |name: &str| -> Result<u16, String> {
      if let Some(&t) = term_index.get(name) {
        return Ok(t);
      }
      let t = u16::try_from(terminals.len()).map_err(|_| "too many terminals")?;
      term_index.insert(name.to_owned(), t);
      terminals.push(name.to_owned());
      display.push(name.to_owned());
      Ok(t)
    };

    let start = start
      .or_else(|| raw_rules.first().map(|r| r.0.as_str()))
      .ok_or("empty grammar")?;
    let start_nt = *nt_index
      .get(start)
      .ok_or_else(|| format!("start symbol `{start}' has no rules"))?;

    let mut rules = Vec::with_capacity(raw_rules.len() + 1);
    rules.push(Rule {
      lhs: 0,
      rhs: vec![Sym::N(start_nt), Sym::T(T_END)],
      prec: None,
    });
    for (lhs, rhs, prec) in raw_rules {
      let rhs: Vec<Sym> = rhs
        .iter()
        .map(|name| {
          Ok::<_, String>(match nt_index.get(name) {
            Some(&n) => Sym::N(n),
            None => Sym::T(terminal(name)?),
          })
        })
        .collect::<Result<_, _>>()?;
      let prec = match prec {
        Some(name) => Some(terminal(name)?),
        None => rhs.iter().rev().find_map(|s| match s {
          Sym::T(t) => Some(*t),
          Sym::N(_) => None,
        }),
      };
      rules.push(Rule {
        lhs: nt_index[lhs],
        rhs,
        prec,
      });
    }

    let mut prec_entries = Vec::new();
    for (level, (assoc, names)) in prec_decls.iter().enumerate() {
      let lvl = u16::try_from(level + 1).map_err(|_| "too many precedence levels")?;
      for name in names {
        let t = terminal(name)?;
        prec_entries.push((t, lvl, *assoc));
      }
    }
    let mut prec = vec![(0u16, Assoc::Precedence); terminals.len()];
    for (t, lvl, assoc) in prec_entries {
      prec[t as usize] = (lvl, assoc);
    }

    Ok(Grammar {
      terminals,
      display,
      nonterminals,
      rules,
      prec,
    })
  }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
  Shift(u32),
  Reduce(u32),
  /// Explicit error from a `%nonassoc` conflict.
  Error,
}

pub struct State {
  /// Explicit actions by terminal, sorted.
  pub actions: Vec<(u16, Action)>,
  /// Reduction to perform when the lookahead has no explicit action.
  pub default_reduction: Option<u32>,
  /// Gotos by nonterminal, sorted.
  pub gotos: Vec<(u16, u32)>,
}

pub struct Tables {
  pub states: Vec<State>,
  /// Descriptions of conflicts that precedence did not resolve.
  pub conflicts: Vec<String>,
}

type Bits = Vec<u64>;

fn set_bit(bits: &mut Bits, i: usize) -> bool {
  let (w, b) = (i / 64, 1u64 << (i % 64));
  let fresh = bits[w] & b == 0;
  bits[w] |= b;
  fresh
}

fn has_bit(bits: &Bits, i: usize) -> bool {
  bits[i / 64] & (1u64 << (i % 64)) != 0
}

struct FlatBitMatrix {
  data: Vec<u64>,
  words: usize,
}

impl FlatBitMatrix {
  fn new(rows: usize, words: usize) -> Self {
    Self {
      data: vec![0u64; rows * words],
      words,
    }
  }
  #[inline]
  fn set_bit(&mut self, row: usize, bit: usize) {
    self.data[row * self.words + bit / 64] |= 1u64 << (bit % 64);
  }
  #[inline]
  fn row(&self, row: usize) -> &[u64] {
    let base = row * self.words;
    &self.data[base..base + self.words]
  }
  #[inline]
  fn union_rows(&mut self, dst: usize, src: usize) {
    if dst == src {
      return;
    }
    let w = self.words;
    let d_off = dst * w;
    let s_off = src * w;
    for k in 0..w {
      self.data[d_off + k] |= self.data[s_off + k];
    }
  }
  #[inline]
  fn copy_row(&mut self, dst: usize, src: usize) {
    if dst == src {
      return;
    }
    let w = self.words;
    self.data.copy_within(src * w..(src + 1) * w, dst * w);
  }
}

fn union_slice(dst: &mut [u64], src: &[u64]) {
  for (d, &s) in dst.iter_mut().zip(src) {
    *d |= s;
  }
}

struct Builder<'g> {
  g: &'g Grammar,
  /// Index of the first item of each rule; item = rule start + dot.
  rule_start: Vec<u32>,
  item_rule: Vec<u32>,
  rules_of: Vec<Vec<u32>>,
  nullable: Vec<bool>,
  words: usize,
}

struct Lr0State {
  kernel: Vec<u32>,
  transitions: Vec<(Sym, u32)>,
}

impl Lr0State {
  #[inline]
  fn target(&self, sym: Sym) -> u32 {
    let idx = self
      .transitions
      .binary_search_by_key(&sym, |&(k, _)| k)
      .unwrap();
    self.transitions[idx].1
  }
}

impl<'g> Builder<'g> {
  fn new(g: &'g Grammar) -> Builder<'g> {
    let mut rule_start = Vec::with_capacity(g.rules.len());
    let mut item_rule = Vec::new();
    for (r, rule) in g.rules.iter().enumerate() {
      rule_start.push(item_rule.len() as u32);
      for _ in 0..=rule.rhs.len() {
        item_rule.push(r as u32);
      }
    }
    let mut rules_of = vec![Vec::new(); g.nonterminals.len()];
    for (r, rule) in g.rules.iter().enumerate() {
      rules_of[rule.lhs as usize].push(r as u32);
    }
    let words = g.terminals.len().max(1).div_ceil(64);
    let mut b = Builder {
      g,
      rule_start,
      item_rule,
      rules_of,
      nullable: vec![false; g.nonterminals.len()],
      words,
    };
    b.compute_nullable();
    b
  }

  fn compute_nullable(&mut self) {
    let mut changed = true;
    while changed {
      changed = false;
      for rule in &self.g.rules {
        let lhs = rule.lhs as usize;
        if self.nullable[lhs] {
          continue;
        }
        if rule.rhs.iter().all(|sym| matches!(*sym, Sym::N(n) if self.nullable[n as usize])) {
          self.nullable[lhs] = true;
          changed = true;
        }
      }
    }
  }

  fn item(&self, rule: u32, dot: usize) -> u32 {
    self.rule_start[rule as usize] + dot as u32
  }

  fn dot_of(&self, item: u32) -> usize {
    (item - self.rule_start[self.item_rule[item as usize] as usize]) as usize
  }

  /// The symbol after the dot, if any.
  fn next_sym(&self, item: u32) -> Option<Sym> {
    let rule = &self.g.rules[self.item_rule[item as usize] as usize];
    rule.rhs.get(self.dot_of(item)).copied()
  }

  /// All items of a state: its kernel plus the closure.
  fn lr0_closure(&self, kernel: &[u32]) -> Vec<u32> {
    let mut items = kernel.to_vec();
    let mut expanded = vec![false; self.g.nonterminals.len()];
    let mut i = 0;
    while i < items.len() {
      if let Some(Sym::N(n)) = self.next_sym(items[i])
        && !expanded[n as usize]
      {
        expanded[n as usize] = true;
        for &r in &self.rules_of[n as usize] {
          items.push(self.item(r, 0));
        }
      }
      i += 1;
    }
    items
  }

  fn build_lr0(&self) -> Vec<Lr0State> {
    let mut states: Vec<Lr0State> = Vec::new();
    let mut index: FxMap<Vec<u32>, u32> = FxMap::new();
    let initial = vec![self.item(0, 0)];
    index.insert(initial.clone(), 0);
    states.push(Lr0State {
      kernel: initial,
      transitions: Vec::new(),
    });
    let mut s = 0;
    while s < states.len() {
      let items = self.lr0_closure(&states[s].kernel);
      let mut pairs: Vec<(Sym, u32)> = items
        .iter()
        .filter_map(|&item| self.next_sym(item).map(|sym| (sym, item + 1)))
        .collect();
      pairs.sort_unstable();
      pairs.dedup();
      let mut trans = Vec::new();
      let mut i = 0;
      while i < pairs.len() {
        let sym = pairs[i].0;
        let start = i;
        while i < pairs.len() && pairs[i].0 == sym {
          i += 1;
        }
        let kernel: Vec<u32> = pairs[start..i].iter().map(|&(_, it)| it).collect();
        let target = match index.get(&kernel) {
          Some(&t) => t,
          None => {
            let t = states.len() as u32;
            index.insert(kernel.clone(), t);
            states.push(Lr0State {
              kernel,
              transitions: Vec::new(),
            });
            t
          }
        };
        trans.push((sym, target));
      }
      states[s].transitions = trans;
      s += 1;
    }
    states
  }

  /// Solve F(x) = init(x) U union_{x R y} F(y) via DeRemer-Pennello Tarjan SCC digraph.
  fn digraph(mut vals: FlatBitMatrix, edges: &[Vec<u32>]) -> FlatBitMatrix {
    struct Ctx<'a> {
      vals: &'a mut FlatBitMatrix,
      edges: &'a [Vec<u32>],
      n: &'a mut [u32],
      stack: Vec<u32>,
    }
    fn traverse(x: usize, ctx: &mut Ctx<'_>) {
      ctx.stack.push(x as u32);
      let d = ctx.stack.len() as u32;
      ctx.n[x] = d;
      for &y_u32 in &ctx.edges[x] {
        let y = y_u32 as usize;
        if ctx.n[y] == 0 {
          traverse(y, ctx);
        }
        if ctx.n[y] < ctx.n[x] {
          ctx.n[x] = ctx.n[y];
        }
        ctx.vals.union_rows(x, y);
      }
      if ctx.n[x] == d {
        loop {
          let z = ctx.stack.pop().unwrap() as usize;
          ctx.n[z] = u32::MAX;
          if z == x {
            break;
          }
          ctx.vals.copy_row(z, x);
        }
      }
    }
    let rows = edges.len();
    let mut n = vec![0u32; rows];
    let mut ctx = Ctx {
      vals: &mut vals,
      edges,
      n: &mut n,
      stack: Vec::new(),
    };
    for x in 0..rows {
      if ctx.n[x] == 0 {
        traverse(x, &mut ctx);
      }
    }
    vals
  }

  fn build(&self) -> Tables {
    let g = self.g;
    let lr0 = self.build_lr0();

    // DeRemer-Pennello (1982) LALR(1) lookahead computation over nonterminal transitions (p, A).
    // Because `p` increases 0..lr0.len() and `transitions` is a `BTreeMap<Sym, u32>`, `nt_trans`
    // is naturally sorted by `(p, a)` so `binary_search_by_key` needs zero extra map allocations.
    let mut nt_trans: Vec<(u32, u16, u32)> = Vec::new();
    for (p, st) in lr0.iter().enumerate() {
      for &(sym, q) in &st.transitions {
        if let Sym::N(a) = sym {
          nt_trans.push((p as u32, a, q));
        }
      }
    }

    let m = nt_trans.len();
    let mut dr = FlatBitMatrix::new(m, self.words);
    let mut reads = vec![Vec::new(); m];
    for (id, &(_p, _a, q)) in nt_trans.iter().enumerate() {
      for &(sym, _r) in &lr0[q as usize].transitions {
        match sym {
          Sym::T(t) => {
            dr.set_bit(id, t as usize);
          }
          Sym::N(b) if self.nullable[b as usize] => {
            if let Ok(target_id) = nt_trans.binary_search_by_key(&(q, b), |&(tp, ta, _)| (tp, ta)) {
              reads[id].push(target_id as u32);
            }
          }
          Sym::N(_) => {}
        }
      }
    }
    let read_sets = Self::digraph(dr, &reads);

    // 2. INCLUDES & LOOKBACK: trace every production A -> beta from p where (p, A) is an NT transition.
    let mut includes = vec![Vec::new(); m];
    let mut state_red_map: Vec<Vec<(u32, Vec<u32>)>> = vec![Vec::new(); lr0.len()];
    let mut path = Vec::new();

    for (id, &(p, a, _q)) in nt_trans.iter().enumerate() {
      for &rule_id in &self.rules_of[a as usize] {
        let rhs = &g.rules[rule_id as usize].rhs;
        path.clear();
        let mut cur = p;
        path.push(cur);
        for &sym in rhs {
          cur = lr0[cur as usize].target(sym);
          path.push(cur);
        }
        let reds = &mut state_red_map[cur as usize];
        match reds.binary_search_by_key(&rule_id, |&(r, _)| r) {
          Ok(pos) => reds[pos].1.push(id as u32),
          Err(pos) => reds.insert(pos, (rule_id, vec![id as u32])),
        }

        for j in (0..rhs.len()).rev() {
          match rhs[j] {
            Sym::T(_) => break,
            Sym::N(b) => {
              if let Ok(sub_id) = nt_trans.binary_search_by_key(&(path[j], b), |&(tp, ta, _)| (tp, ta)) {
                if sub_id != id {
                  includes[sub_id].push(id as u32);
                }
              }
              if !self.nullable[b as usize] {
                break;
              }
            }
          }
        }
      }
    }
    let follow_sets = Self::digraph(read_sets, &includes);

    // Also trace rule 0 ($accept -> start $end) from state 0 to mark its reduction on T_END.
    let mut r0_state = 0u32;
    for &sym in &g.rules[0].rhs {
      r0_state = lr0[r0_state as usize].target(sym);
    }

    // Actions.
    let mut conflicts = Vec::new();
    let mut states = Vec::with_capacity(lr0.len());
    for (s, state) in lr0.iter().enumerate() {
      let mut reductions: Vec<(u32, Bits)> = Vec::new();
      if s as u32 == r0_state {
        let mut la = vec![0u64; self.words];
        set_bit(&mut la, T_END as usize);
        reductions.push((0, la));
      }
      for &(rule_id, ref lb_list) in &state_red_map[s] {
        let mut la = vec![0u64; self.words];
        for &nt_id in lb_list {
          union_slice(&mut la, follow_sets.row(nt_id as usize));
        }
        reductions.push((rule_id, la));
      }

      let n_terms = g.terminals.len();
      let mut row: Vec<Option<Action>> = vec![None; n_terms];
      let mut gotos = Vec::new();
      for &(sym, target) in &state.transitions {
        match sym {
          Sym::T(t) => row[t as usize] = Some(Action::Shift(target)),
          Sym::N(n) => gotos.push((n, target)),
        }
      }
      // The accepting state reduces rule 0 unconditionally.
      let has_shift = row.iter().any(Option::is_some);
      // Resolve shift/reduce conflicts against the original shift set before clearing
      // defeated shifts so lower-precedence reductions sharing `t` are still suppressed
      // by `Shift(t)` instead of becoming false reduce/reduce conflicts.
      let mut drop_shift = vec![false; n_terms];
      let mut error_cell = vec![false; n_terms];
      for (rule, la) in reductions.iter_mut() {
        let rule_prec = g.rules[*rule as usize]
          .prec
          .map(|t| g.prec[t as usize])
          .filter(|(level, _)| *level > 0);
        for t in 0..n_terms {
          if !has_bit(la, t) || !matches!(row[t], Some(Action::Shift(_))) {
            continue;
          }
          let (token_level, token_assoc) = g.prec[t];
          let resolution = match rule_prec {
            Some((rule_level, _)) if token_level > 0 => {
              if token_level < rule_level {
                Some(true)
              } else if token_level > rule_level {
                Some(false)
              } else {
                match token_assoc {
                  Assoc::Left => Some(true),
                  Assoc::Right => Some(false),
                  Assoc::NonAssoc => {
                    error_cell[t] = true;
                    la[t / 64] &= !(1u64 << (t % 64));
                    continue;
                  }
                  Assoc::Precedence => None,
                }
              }
            }
            _ => None,
          };
          match resolution {
            // Reduce beats shift: mark shift for removal after testing all reductions.
            Some(true) => drop_shift[t] = true,
            // Shift beats reduce: drop the token from this rule's lookahead set.
            Some(false) => la[t / 64] &= !(1u64 << (t % 64)),
            None => {
              conflicts.push(format!(
                "state {s}: shift/reduce conflict on {} with rule {rule} ({})",
                g.terminals[t],
                self.describe_rule(*rule)
              ));
              la[t / 64] &= !(1u64 << (t % 64));
            }
          }
        }
      }
      for t in 0..n_terms {
        if error_cell[t] {
          row[t] = Some(Action::Error);
        } else if drop_shift[t] {
          row[t] = None;
        }
      }
      // Reduce/reduce: the lowest-numbered rule wins.
      for (rule, la) in &reductions {
        for t in 0..g.terminals.len() {
          if !has_bit(la, t) {
            continue;
          }
          match row[t] {
            None => row[t] = Some(Action::Reduce(*rule)),
            Some(Action::Reduce(other)) => {
              conflicts
                                .push(format!("state {s}: reduce/reduce conflict on {} between rules {other} and {rule}", g.terminals[t]));
            }
            Some(Action::Shift(_) | Action::Error) => {}
          }
        }
      }

      // Default reduction, as bison chooses it.
      let consistent = reductions.len() == 1
        && !has_shift
        && !row.contains(&Some(Action::Error));
      let no_default = matches!(row[T_ERROR as usize], Some(Action::Shift(_)));
      let mut default_reduction = None;
      if consistent {
        default_reduction = Some(reductions[0].0);
      } else if !reductions.is_empty() && !no_default {
        let mut best = (0usize, 0u32);
        for (rule, _) in &reductions {
          let count = row
            .iter()
            .filter(|a| **a == Some(Action::Reduce(*rule)))
            .count();
          if count > best.0 {
            best = (count, *rule);
          }
        }
        if best.0 > 0 {
          default_reduction = Some(best.1);
        }
      }
      let actions: Vec<(u16, Action)> = row
        .iter()
        .enumerate()
        .filter_map(|(t, a)| match a {
          Some(Action::Reduce(r)) if Some(*r) == default_reduction => None,
          Some(a) => Some((t as u16, *a)),
          None => None,
        })
        .collect();
      states.push(State {
        actions,
        default_reduction,
        gotos,
      });
    }
    Tables { states, conflicts }
  }

  fn describe_rule(&self, rule: u32) -> String {
    let g = self.g;
    let r = &g.rules[rule as usize];
    let mut out = format!("{}:", g.nonterminals[r.lhs as usize]);
    for sym in &r.rhs {
      out.push(' ');
      out.push_str(match *sym {
        Sym::T(t) => &g.terminals[t as usize],
        Sym::N(n) => &g.nonterminals[n as usize],
      });
    }
    out
  }
}

/// Builds the LALR(1) tables of a grammar.
pub fn build(grammar: &Grammar) -> Tables {
  Builder::new(grammar).build()
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Runs the tables over a token sequence; returns the reductions made.
  fn parse(
    g: &Grammar,
    t: &Tables,
    input: &[&str],
  ) -> Result<Vec<u32>, String> {
    let mut tokens: Vec<u16> = input
      .iter()
      .map(|name| {
        g.terminals
          .iter()
          .position(|t| t == name)
          .expect("terminal") as u16
      })
      .collect();
    tokens.push(T_END);
    let mut stack = vec![0u32];
    let mut pos = 0;
    let mut reductions = Vec::new();
    loop {
      let state = &t.states[*stack.last().unwrap() as usize];
      let action = if state.actions.is_empty() {
        state.default_reduction.map(Action::Reduce)
      } else {
        let token = tokens[pos];
        state
          .actions
          .iter()
          .find(|(t, _)| *t == token)
          .map(|(_, a)| *a)
          .or(state.default_reduction.map(Action::Reduce))
      };
      match action {
        Some(Action::Shift(s)) => {
          stack.push(s);
          pos += 1;
        }
        Some(Action::Reduce(0)) => return Ok(reductions),
        Some(Action::Reduce(r)) => {
          let rule = &g.rules[r as usize];
          stack.truncate(stack.len() - rule.rhs.len());
          let below = &t.states[*stack.last().unwrap() as usize];
          let target = below
            .gotos
            .iter()
            .find(|(n, _)| *n == rule.lhs)
            .expect("goto")
            .1;
          stack.push(target);
          reductions.push(r);
        }
        Some(Action::Error) | None => {
          return Err(format!("syntax error at token {pos}"));
        }
      }
    }
  }

  #[test]
  fn start_must_have_a_rule() {
    assert!(Grammar::from_spec(&[], &[], Some("absent"), &[]).is_err());
  }

  #[test]
  fn precedence_and_associativity() {
    let g = Grammar::from_spec(&["NUM".into()], &[(Assoc::Left, vec!["'+'".into(), "'-'".into()]), (Assoc::Left, vec!["'*'".into(), "'/'".into()]), (Assoc::Right, vec!["'^'".into()]), (Assoc::NonAssoc, vec!["'<'".into()]), (Assoc::Left, vec!["NEG".into()])], Some("expr"), &[
      ("expr".into(), vec!["NUM".into()], None),
      ("expr".into(), vec!["expr".into(), "'+'".into(), "expr".into()], None),
      ("expr".into(), vec!["expr".into(), "'-'".into(), "expr".into()], None),
      ("expr".into(), vec!["expr".into(), "'*'".into(), "expr".into()], None),
      ("expr".into(), vec!["expr".into(), "'/'".into(), "expr".into()], None),
      ("expr".into(), vec!["expr".into(), "'^'".into(), "expr".into()], None),
      ("expr".into(), vec!["'-'".into(), "expr".into()], Some("NEG".into())),
      ("expr".into(), vec!["'('".into(), "expr".into(), "')'".into()], None),
      ("expr".into(), vec!["expr".into(), "'<'".into(), "expr".into()], None),
    ]).unwrap();
    let t = build(&g);
    assert!(t.conflicts.is_empty(), "{:?}", t.conflicts);
    // 1 + 2 * 3: multiply first.
    assert_eq!(
      parse(&g, &t, &["NUM", "'+'", "NUM", "'*'", "NUM"]).unwrap(),
      vec![1, 1, 1, 4, 2]
    );
    // 1 - 2 - 3: left-associative.
    assert_eq!(
      parse(&g, &t, &["NUM", "'-'", "NUM", "'-'", "NUM"]).unwrap(),
      vec![1, 1, 3, 1, 3]
    );
    // 1 ^ 2 ^ 3: right-associative.
    assert_eq!(
      parse(&g, &t, &["NUM", "'^'", "NUM", "'^'", "NUM"]).unwrap(),
      vec![1, 1, 1, 6, 6]
    );
    // - 1 * 2: unary minus binds tighter.
    assert_eq!(
      parse(&g, &t, &["'-'", "NUM", "'*'", "NUM"]).unwrap(),
      vec![1, 7, 1, 4]
    );
    // Non-associative operators cannot be chained.
    assert!(parse(&g, &t, &["NUM", "'<'", "NUM", "'<'", "NUM"]).is_err());
    assert!(parse(&g, &t, &["NUM", "'+'"]).is_err());
    assert_eq!(parse(&g, &t, &["'('", "NUM", "')'"]).unwrap(), vec![1, 8]);
  }

  #[test]
  fn unresolved_conflicts_are_reported_and_default_to_shift() {
    let g = Grammar::from_spec(&["IF".into(), "ELSE".into(), "X".into()], &[], Some("stmt"), &[
      ("stmt".into(), vec!["IF".into(), "stmt".into()], None),
      ("stmt".into(), vec!["IF".into(), "stmt".into(), "ELSE".into(), "stmt".into()], None),
      ("stmt".into(), vec!["X".into()], None),
    ])
    .unwrap();
    let t = build(&g);
    assert_eq!(t.conflicts.len(), 1);
    // The else attaches to the nearest if.
    assert_eq!(
      parse(&g, &t, &["IF", "IF", "X", "ELSE", "X"]).unwrap(),
      vec![3, 3, 2, 1]
    );
  }

  #[test]
  fn lalr_lookaheads_with_empty_rules() {
    // Needs LALR(1) lookahead (not SLR) and nullable nonterminals.
    let g = Grammar::from_spec(&["A".into(), "B".into(), "C".into(), "D".into()], &[], Some("s"), &[
      ("s".into(), vec!["opt".into(), "A".into(), "x".into(), "C".into()], None),
      ("s".into(), vec!["opt".into(), "B".into(), "x".into(), "D".into()], None),
      ("opt".into(), vec![], None),
      ("opt".into(), vec!["D".into()], None),
      ("x".into(), vec!["y".into()], None),
      ("y".into(), vec![], None),
      ("y".into(), vec!["A".into()], None),
    ])
    .unwrap();
    let t = build(&g);
    assert!(t.conflicts.is_empty(), "{:?}", t.conflicts);
    assert_eq!(parse(&g, &t, &["A", "C"]).unwrap(), vec![3, 6, 5, 1]);
    assert_eq!(
      parse(&g, &t, &["D", "B", "A", "D"]).unwrap(),
      vec![4, 7, 5, 2]
    );
    assert!(parse(&g, &t, &["A", "D"]).is_err());
  }

  #[test]
  fn consistent_states_need_no_lookahead() {
    let g = Grammar::from_spec(&["A".into(), "B".into()], &[], Some("s"), &[
      ("s".into(), vec!["a".into(), "B".into()], None),
      ("a".into(), vec!["A".into()], None),
    ])
    .unwrap();
    let t = build(&g);
    // After shifting A the only action is reducing rule 2.
    let after_a = t
      .states
      .iter()
      .find(|s| s.default_reduction == Some(2))
      .expect("state");
    assert!(after_a.actions.is_empty());
  }

  #[test]
  fn multi_reduction_shift_precedence_does_not_false_rr_conflict() {
    // State after `A` can:
    //  - shift `MID` (prec 2) via `e -> A MID A`
    //  - reduce R1 `hi -> A` (%prec HI, prec 3 > MID) on lookahead `MID`
    //  - reduce R2 `lo -> A` (%prec LO, prec 1 < MID) on lookahead `MID`
    // `Shift(MID)` suppresses R2 while R1 suppresses `Shift(MID)`, leaving Reduce(R1) with 0 conflicts.
    let g = Grammar::from_spec(
      &["A".into(), "LO".into(), "MID".into(), "HI".into()],
      &[
        (Assoc::Left, vec!["LO".into()]),
        (Assoc::Left, vec!["MID".into()]),
        (Assoc::Left, vec!["HI".into()]),
      ],
      Some("s"),
      &[
        ("s".into(), vec!["e".into()], None),
        ("s".into(), vec!["hi".into(), "MID".into()], None),
        ("s".into(), vec!["lo".into(), "MID".into(), "HI".into()], None),
        ("e".into(), vec!["A".into(), "MID".into(), "A".into()], None),
        ("hi".into(), vec!["A".into()], Some("HI".into())),
        ("lo".into(), vec!["A".into()], Some("LO".into())),
      ],
    )
    .unwrap();
    let t = build(&g);
    assert!(t.conflicts.is_empty(), "unexpected conflicts: {:?}", t.conflicts);
    assert_eq!(parse(&g, &t, &["A", "MID"]).unwrap(), vec![5, 2]);
  }
}
