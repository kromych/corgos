//! DPLL SAT solver with unit propagation and a Tseitin bitvector bit-blaster.
//!
//! To prove `forall x. P(x)`, callers encode `!P(x)` into CNF and check for `SatResult::Unsat`.
//! Uses recursive DPLL without conflict-driven clause learning, so arithmetic proofs over
//! wide bitvectors should be decomposed or combined with induction.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SatResult {
    Sat,
    Unsat,
}

/// Signed `DIMACS`-style literal: +v is positive, -v is negated (1-indexed variables).
pub type Lit = i32;

pub struct CnfBuilder {
    num_vars: i32,
    clauses: Vec<Vec<Lit>>,
    /// For each gate variable `z`, the indices of clauses defining `z` (for cone-of-influence pruning).
    gate_def_clauses: Vec<Vec<usize>>,
    /// Assertion clauses explicitly added via `add_clause` (cone-of-influence roots).
    root_clauses: Vec<usize>,
    true_lit: Lit,
}

impl Default for CnfBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl CnfBuilder {
    pub fn new() -> Self {
        let mut b = Self {
            num_vars: 1,
            clauses: Vec::new(),
            gate_def_clauses: vec![Vec::new(); 2],
            root_clauses: Vec::new(),
            true_lit: 1,
        };
        b.add_clause(vec![1]); // var 1 is constant `true`
        b
    }

    pub fn fresh_var(&mut self) -> Lit {
        self.num_vars += 1;
        self.gate_def_clauses.push(Vec::new());
        self.num_vars
    }

    pub fn const_true(&self) -> Lit {
        self.true_lit
    }

    pub fn const_false(&self) -> Lit {
        -self.true_lit
    }

    pub fn add_clause(&mut self, c: Vec<Lit>) {
        let idx = self.clauses.len();
        self.clauses.push(c);
        self.root_clauses.push(idx);
    }

    fn add_gate_clause(&mut self, gate: Lit, c: Vec<Lit>) {
        let idx = self.clauses.len();
        self.clauses.push(c);
        self.gate_def_clauses[gate.unsigned_abs() as usize].push(idx);
    }

    pub fn mk_and(&mut self, a: Lit, b: Lit) -> Lit {
        if a == self.const_false() || b == self.const_false() {
            return self.const_false();
        }
        if a == self.const_true() {
            return b;
        }
        if b == self.const_true() {
            return a;
        }
        if a == b {
            return a;
        }
        if a == -b {
            return self.const_false();
        }
        let z = self.fresh_var();
        self.add_gate_clause(z, vec![-z, a]);
        self.add_gate_clause(z, vec![-z, b]);
        self.add_gate_clause(z, vec![z, -a, -b]);
        z
    }

    pub fn mk_or(&mut self, a: Lit, b: Lit) -> Lit {
        -self.mk_and(-a, -b)
    }

    pub fn mk_xor(&mut self, a: Lit, b: Lit) -> Lit {
        if a == self.const_false() {
            return b;
        }
        if b == self.const_false() {
            return a;
        }
        if a == self.const_true() {
            return -b;
        }
        if b == self.const_true() {
            return -a;
        }
        if a == b {
            return self.const_false();
        }
        if a == -b {
            return self.const_true();
        }
        let z = self.fresh_var();
        self.add_gate_clause(z, vec![-z, a, b]);
        self.add_gate_clause(z, vec![-z, -a, -b]);
        self.add_gate_clause(z, vec![z, -a, b]);
        self.add_gate_clause(z, vec![z, a, -b]);
        z
    }

    pub fn mk_iff(&mut self, a: Lit, b: Lit) -> Lit {
        -self.mk_xor(a, b)
    }

    pub fn mk_implies(&mut self, a: Lit, b: Lit) -> Lit {
        self.mk_or(-a, b)
    }

    pub fn mk_all(&mut self, lits: &[Lit]) -> Lit {
        let mut acc = self.const_true();
        for &l in lits {
            acc = self.mk_and(acc, l);
        }
        acc
    }

    pub fn mk_any(&mut self, lits: &[Lit]) -> Lit {
        let mut acc = self.const_false();
        for &l in lits {
            acc = self.mk_or(acc, l);
        }
        acc
    }

    /// Create an N-bit symbolic bitvector (LSB at index 0).
    pub fn bv_var(&mut self, width: usize) -> Vec<Lit> {
        (0..width).map(|_| self.fresh_var()).collect()
    }

    pub fn bv_const(&self, val: u64, width: usize) -> Vec<Lit> {
        (0..width)
            .map(|i| {
                if ((val >> i) & 1) != 0 {
                    self.const_true()
                } else {
                    self.const_false()
                }
            })
            .collect()
    }

    pub fn bv_not(&self, a: &[Lit]) -> Vec<Lit> {
        a.iter().map(|&l| -l).collect()
    }

    pub fn bv_and(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        assert_eq!(a.len(), b.len());
        a.iter().zip(b.iter()).map(|(&x, &y)| self.mk_and(x, y)).collect()
    }

    pub fn bv_or(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        assert_eq!(a.len(), b.len());
        a.iter().zip(b.iter()).map(|(&x, &y)| self.mk_or(x, y)).collect()
    }

    pub fn bv_add(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        assert_eq!(a.len(), b.len());
        let mut carry = self.const_false();
        let mut out = Vec::with_capacity(a.len());
        for (&x, &y) in a.iter().zip(b.iter()) {
            let x_xor_y = self.mk_xor(x, y);
            let sum = self.mk_xor(x_xor_y, carry);
            let ab = self.mk_and(x, y);
            let c_ab = self.mk_and(carry, x_xor_y);
            carry = self.mk_or(ab, c_ab);
            out.push(sum);
        }
        out
    }

    pub fn bv_sub(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let neg_b_minus1 = self.bv_not(b);
        let one = self.bv_const(1, a.len());
        let neg_b = self.bv_add(&neg_b_minus1, &one);
        self.bv_add(a, &neg_b)
    }

    pub fn bv_eq(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        assert_eq!(a.len(), b.len());
        let eqs: Vec<Lit> = a.iter().zip(b.iter()).map(|(&x, &y)| self.mk_iff(x, y)).collect();
        self.mk_all(&eqs)
    }

    /// Unsigned `a <= b` over bitvectors (LSB first).
    pub fn bv_ule(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        assert_eq!(a.len(), b.len());
        let mut le = self.const_true();
        for (&ai, &bi) in a.iter().zip(b.iter()) {
            // At bit i: a <= b iff (ai < bi) || (ai == bi && lower_le)
            let lt_i = self.mk_and(-ai, bi);
            let eq_i = self.mk_iff(ai, bi);
            let eq_and_le = self.mk_and(eq_i, le);
            le = self.mk_or(lt_i, eq_and_le);
        }
        le
    }

    pub fn bv_ult(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        let eq = self.bv_eq(a, b);
        let le = self.bv_ule(a, b);
        self.mk_and(le, -eq)
    }

    pub fn solve(&self) -> SatResult {
        // Directed cone-of-influence pruning: start at explicitly asserted root
        // clauses and pull in only the Tseitin gate definitions of referenced variables.
        let n = (self.num_vars as usize) + 1;
        let mut active_clause = vec![false; self.clauses.len()];
        let mut visited_var = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();

        for &ci in &self.root_clauses {
            let c = &self.clauses[ci];
            if c.is_empty() || (c.len() == 1 && c[0] == -1) {
                return SatResult::Unsat;
            }
            active_clause[ci] = true;
            for &lit in c {
                let v = lit.unsigned_abs() as usize;
                if v != 1 && !visited_var[v] {
                    visited_var[v] = true;
                    stack.push(v);
                }
            }
        }

        while let Some(v) = stack.pop() {
            for &ci in &self.gate_def_clauses[v] {
                if !active_clause[ci] {
                    active_clause[ci] = true;
                    for &lit in &self.clauses[ci] {
                        let u = lit.unsigned_abs() as usize;
                        if u != 1 && !visited_var[u] {
                            visited_var[u] = true;
                            stack.push(u);
                        }
                    }
                }
            }
        }

        let pruned: Vec<&[Lit]> = self
            .clauses
            .iter()
            .enumerate()
            .filter_map(|(i, c)| if active_clause[i] { Some(c.as_slice()) } else { None })
            .collect();

        let mut assign = vec![0i8; n]; // 0 = unassigned, 1 = true, -1 = false
        let mut trail = Vec::with_capacity(n);
        if Self::dpll(&pruned, &mut assign, &mut trail) {
            SatResult::Sat
        } else {
            SatResult::Unsat
        }
    }

    fn eval_lit(assign: &[i8], lit: Lit) -> i8 {
        let v = assign[lit.unsigned_abs() as usize];
        if lit > 0 { v } else { -v }
    }

    fn dpll(clauses: &[&[Lit]], assign: &mut [i8], trail: &mut Vec<usize>) -> bool {
        let mark = trail.len();

        // Exhaustive unit propagation.
        loop {
            let mut propagated = false;
            for clause in clauses {
                let mut sat = false;
                let mut unassigned_count = 0usize;
                let mut last_unassigned: Lit = 0;
                for &lit in *clause {
                    let v = Self::eval_lit(assign, lit);
                    if v == 1 {
                        sat = true;
                        break;
                    } else if v == 0 {
                        unassigned_count += 1;
                        last_unassigned = lit;
                    }
                }
                if sat {
                    continue;
                }
                if unassigned_count == 0 {
                    // Conflict: backtrack to mark.
                    while trail.len() > mark {
                        let var = trail.pop().unwrap();
                        assign[var] = 0;
                    }
                    return false;
                }
                if unassigned_count == 1 {
                    let var = last_unassigned.unsigned_abs() as usize;
                    assign[var] = if last_unassigned > 0 { 1 } else { -1 };
                    trail.push(var);
                    propagated = true;
                }
            }
            if !propagated {
                break;
            }
        }

        // Choose first unassigned variable from the shortest unsatisfied clause (`MOM` heuristic).
        let mut best_var = 0usize;
        let mut best_len = usize::MAX;
        for clause in clauses {
            let mut sat = false;
            let mut unassigned = 0usize;
            let mut candidate = 0usize;
            for &lit in *clause {
                let v = Self::eval_lit(assign, lit);
                if v == 1 {
                    sat = true;
                    break;
                } else if v == 0 {
                    unassigned += 1;
                    if candidate == 0 {
                        candidate = lit.unsigned_abs() as usize;
                    }
                }
            }
            if !sat && unassigned < best_len {
                best_len = unassigned;
                best_var = candidate;
                if best_len <= 2 {
                    break;
                }
            }
        }

        if best_var == 0 {
            return true; // All clauses satisfied.
        }

        for val in [1i8, -1i8] {
            let sub_mark = trail.len();
            assign[best_var] = val;
            trail.push(best_var);
            if Self::dpll(clauses, assign, trail) {
                return true;
            }
            while trail.len() > sub_mark {
                let var = trail.pop().unwrap();
                assign[var] = 0;
            }
        }

        while trail.len() > mark {
            let var = trail.pop().unwrap();
            assign[var] = 0;
        }
        false
    }
}
