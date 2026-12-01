use crate::sleigh::runtime::{
    ConstructorId, Field, Token,
    decoder::Decoder,
    expr::{EvalPatternValue, PatternExprOp, eval_pattern_expr},
};

pub type ConstraintOp = crate::sleigh::parse::ast::ConstraintOp;
pub type ConstraintCmp = crate::sleigh::parse::ast::ConstraintCmp;

// @fixme: Currently we only support matching instructions using a linear scan. It should be
// possible to implement this more efficiently (e.g., using a mask & match strategy), however due to
// the way the Sleigh specification is designed sometimes a linear search is necessary (e.g., for
// handling cases where there are multiple matching constructors) so we need this matcher anyway.
//
// For current use cases this linear search is "fast enough".
pub type Matcher = SequentialMatcher;

/// A matcher for finding the correct constructor using a linear scan.
///
/// Note: The matcher checks constructor constraints in the order they are defined, therefore if
/// there are multiple matching constructors the most specific one should be ordered first.
pub struct SequentialMatcher {
    /// The set of constructor constraints that can be matched at the current position.
    pub cases: Vec<MatchCase>,

    /// The size of the largest token checked by the matcher.
    pub token_size: usize,

    // univdreams: an index narrowing the scan (Hexagon's root table has
    // thousands of cases); the order, and so the first match, is kept.
    index: CaseIndex,
}

/// The cases that can match, by the value of a few token and context
/// bits most of them constrain.
#[derive(Default)]
struct CaseIndex {
    /// `(in context, bit)`: the key's bit `i` is this bit.
    bits: Vec<(bool, u8)>,
    /// For each key, the indices of the cases whose patterns allow it,
    /// in order.
    buckets: Vec<Vec<u32>>,
}

/// Most bits a [`CaseIndex`] key takes (1024 buckets).
const INDEX_BITS: usize = 10;

impl CaseIndex {
    fn new(cases: &[MatchCase], token_size: usize) -> Self {
        if cases.len() < 16 {
            return Self::default();
        }
        // How well each bit splits the cases: the smaller of how many
        // need it 0 and how many need it 1.
        let token_bits = (token_size * 8).min(64);
        let mut scored: Vec<(usize, (bool, u8))> = Vec::new();
        for (ctx, width) in [(false, token_bits), (true, 128)] {
            for bit in 0..width {
                let (mut zero, mut one) = (0usize, 0usize);
                for case in cases {
                    let p = if ctx { case.context } else { case.token };
                    if p.mask >> bit & 1 != 0 {
                        if p.bits >> bit & 1 != 0 {
                            one += 1;
                        } else {
                            zero += 1;
                        }
                    }
                }
                let score = zero.min(one);
                if score > 0 {
                    scored.push((score, (ctx, bit as u8)));
                }
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        let bits: Vec<(bool, u8)> = scored
            .into_iter()
            .take(INDEX_BITS)
            .map(|(_, b)| b)
            .collect();
        if bits.is_empty() {
            return Self::default();
        }
        let mut buckets = vec![Vec::new(); 1 << bits.len()];
        for (key, bucket) in buckets.iter_mut().enumerate() {
            for (n, case) in cases.iter().enumerate() {
                let allowed = bits.iter().enumerate().all(|(i, &(ctx, bit))| {
                    let p = if ctx { case.context } else { case.token };
                    p.mask >> bit & 1 == 0 || (p.bits >> bit & 1) as usize == key >> i & 1
                });
                if allowed {
                    bucket.push(n as u32);
                }
            }
        }
        Self { bits, buckets }
    }

    /// The bucket for `context` and `token`, if indexed.
    fn bucket(&self, context: u128, token: u64) -> Option<&[u32]> {
        if self.bits.is_empty() {
            return None;
        }
        let mut key = 0usize;
        for (i, &(ctx, bit)) in self.bits.iter().enumerate() {
            let v = if ctx {
                (context >> bit) as usize & 1
            } else {
                (token >> bit) as usize & 1
            };
            key |= v << i;
        }
        Some(&self.buckets[key])
    }
}

impl SequentialMatcher {
    /// A matcher over `cases`, in order.
    pub fn new(cases: Vec<MatchCase>, token_size: usize) -> Self {
        let index = CaseIndex::new(&cases, token_size);
        Self {
            cases,
            token_size,
            index,
        }
    }

    /// Find the first constructor starting at `offset` that matches the current context. On a
    /// match, the constructor ID and the offset of the _next_ cases is returned.
    pub fn match_constructor(
        &self,
        state: &Decoder,
        offset: usize,
    ) -> Option<(ConstructorId, usize)> {
        let context = state.context;
        let token = state.get_raw_token(0, self.token_size);
        if let Some(bucket) = self.index.bucket(context, token) {
            let from = bucket.partition_point(|&n| (n as usize) < offset);
            let position = bucket[from..]
                .iter()
                .map(|&n| n as usize)
                .find(|&n| self.cases[n].matches(state, context, token))?;
            return Some((self.cases[position].constructor, position + 1));
        }
        let (position, case) = self
            .cases
            .iter()
            .enumerate()
            .skip(offset)
            .find(|(_, case)| case.matches(state, context, token))?;
        Some((case.constructor, position + 1))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MatchCase {
    /// The constructor id of the matched constructor.
    pub constructor: ConstructorId,

    /// The rank assigned to this constructor, used to control the order the matching algorithm
    /// checks for a match.
    pub rank: usize,

    /// Constraints on the token bits at the current offset.
    pub token: Pattern,

    /// Constraints on the current value of the context register.
    pub context: Pattern,

    /// Additional constraints that cannot be represented as a pattern (uncommon).
    pub constraints: Vec<Constraint>,
}

impl MatchCase {
    fn matches(&self, state: &Decoder, context_reg: u128, token: u64) -> bool {
        self.context.matches(context_reg)
            && self.token.matches(token)
            && (self.constraints.is_empty() || self.matches_complex(state))
    }

    #[cold]
    fn matches_complex(&self, state: &Decoder) -> bool {
        self.constraints.iter().all(|x| x.matches(state))
    }
}

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Hash)]
pub struct Pattern {
    pub bits: u128,
    pub mask: u128,
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;

        for bit in 0..u64::BITS {
            match ((self.mask >> bit) & 1 != 0, (self.bits >> bit) & 1 != 0) {
                (true, true) => f.write_char('1')?,
                (true, false) => f.write_char('0')?,
                (false, true) => f.write_char('X')?,
                (false, false) => f.write_char('_')?,
            }
        }
        Ok(())
    }
}

impl Pattern {
    pub fn matches(&self, other: impl Into<u128>) -> bool {
        self.mask & self.bits == self.mask & other.into()
    }
}

/// Represents the RHS of a constraint expression.
///
/// Note: Since full expressions are almost never used by real-world SLEIGH specifications we have
/// special cases for constants, and field expressions to improve performance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConstraintOperand {
    Constant(i64),
    Field(Field),
    Expr(Vec<PatternExprOp<Field>>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Constraint {
    Token {
        token: Token,
        field: Field,
        cmp: ConstraintCmp,
        operand: ConstraintOperand,
    },
    Context {
        field: Field,
        cmp: ConstraintCmp,
        operand: ConstraintOperand,
    },
}

impl Constraint {
    pub fn matches(&self, state: &Decoder) -> bool {
        match self {
            Self::Token {
                token,
                field,
                cmp,
                operand,
            } => eval_constraint(*field, state.get_token(*token), operand, *cmp),
            Self::Context {
                field,
                cmp,
                operand,
            } => eval_constraint(*field, state.context, operand, *cmp),
        }
    }
}

struct ConstraintEvalCtx {
    src_val: u128,
}

impl EvalPatternValue for ConstraintEvalCtx {
    type Value = Field;

    fn eval(&self, value: &Self::Value) -> i64 {
        value.extract(self.src_val)
    }
}
fn eval_constraint(
    field: Field,
    src_val: impl Into<u128>,
    operand: &ConstraintOperand,
    cmp: ConstraintCmp,
) -> bool {
    let src_val: u128 = src_val.into();
    let lhs = field.extract(src_val);
    let rhs = match operand {
        ConstraintOperand::Constant(x) => *x,
        ConstraintOperand::Field(field) => field.extract(src_val),
        ConstraintOperand::Expr(expr) => {
            // @todo: consider reusing allocations here.
            let mut stack = vec![];
            eval_pattern_expr(&mut stack, ConstraintEvalCtx { src_val }, expr).unwrap_or(0)
        }
    };
    match cmp {
        ConstraintCmp::Equal => lhs == rhs,
        ConstraintCmp::NotEqual => lhs != rhs,
        ConstraintCmp::Less => lhs < rhs,
        ConstraintCmp::LessOrEqual => lhs <= rhs,
        ConstraintCmp::Greater => lhs > rhs,
        ConstraintCmp::GreaterOrEqual => lhs >= rhs,
    }
}
