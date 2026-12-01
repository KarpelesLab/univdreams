use std::collections::HashMap;

use crate::sleigh::parse::ast;
use crate::sleigh::runtime::{
    DecodeAction, EvalKind, Field, Token,
    matcher::{Constraint, ConstraintOperand},
};

use crate::sleigh::compile::{
    constructor::{ResolveIdent, Scope, resolve_pattern_expr},
    symbols::{SymbolKind, TableId, TokenFieldId},
};

/// univdreams: the length in bytes of a pattern, or of the part of one
/// before a constraint. It depends on the length of the subtables it names,
/// known only once every constructor is defined (see
/// `SymbolTable::place_constraints`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PatternLen {
    Const(u32),
    Table(TableId),
    Max(Box<PatternLen>, Box<PatternLen>),
    Sum(Box<PatternLen>, Box<PatternLen>),
}

impl PatternLen {
    fn max(a: PatternLen, b: PatternLen) -> PatternLen {
        match (a, b) {
            (Self::Const(a), Self::Const(b)) => Self::Const(a.max(b)),
            (Self::Const(0), x) | (x, Self::Const(0)) => x,
            (a, b) => Self::Max(Box::new(a), Box::new(b)),
        }
    }

    fn sum(a: PatternLen, b: PatternLen) -> PatternLen {
        match (a, b) {
            (Self::Const(a), Self::Const(b)) => Self::Const(a + b),
            (Self::Const(0), x) | (x, Self::Const(0)) => x,
            (a, b) => Self::Sum(Box::new(a), Box::new(b)),
        }
    }

    /// The length, given the length of each table (`None`: it varies).
    pub fn eval(&self, table: &mut impl FnMut(TableId) -> Option<u32>) -> Option<u32> {
        match self {
            Self::Const(x) => Some(*x),
            Self::Table(id) => table(*id),
            Self::Max(a, b) => Some(a.eval(table)?.max(b.eval(table)?)),
            Self::Sum(a, b) => Some(a.eval(table)? + b.eval(table)?),
        }
    }
}

/// univdreams: a token constraint that follows a subtable in a `;`
/// sequence. Its `offset` (in bytes, from the start of the constructor) is
/// set once the subtables' lengths are known.
#[derive(Clone, Debug)]
pub(crate) struct PendingOffset {
    pub list: usize,
    pub index: usize,
    pub offset: PatternLen,
}

/// The constraint lists of a constructor, with the length of the pattern
/// each one matches and the constraints whose offset is still to be placed.
pub(crate) struct Resolved {
    pub lists: Vec<Vec<Constraint>>,
    pub lengths: Vec<PatternLen>,
    pub pending: Vec<PendingOffset>,
    pub actions: Vec<DecodeAction>,
}

/// Resolves the constraint expression `expr` into one or more simplified constraint lists.
///
/// Any fields specified as part of the constraint expression will be added to `scope`
pub(crate) fn resolve(scope: &mut Scope, expr: &ast::ConstraintExpr) -> Result<Resolved, String> {
    ConstraintVisitor::new(scope, expr).resolve_root()
}

#[derive(Clone, Copy, Debug)]
enum Direction {
    Left,
    Right,
}

#[derive(Copy, Clone)]
enum OperandSource {
    Token,
    Context,
}

/// A visitor for resolving a constraint expression into one or more simplified constraint lists and
/// list of fields
struct ConstraintVisitor<'a, 'b> {
    scope: &'a mut Scope<'b>,
    root: &'a ast::ConstraintExpr,

    /// Each entry represents a finalized set of constraints that if satisfied means the
    /// constructor matches.
    lists: Vec<Vec<Constraint>>,

    /// univdreams: the length of the pattern each list matches.
    lengths: Vec<PatternLen>,

    /// univdreams: constraints placed after a subtable.
    pending: Vec<PendingOffset>,

    /// The set of actions to perform during the disassembly process.
    actions: Vec<DecodeAction>,

    /// Keeps track of which edges in the AST have been taken.
    fork_directions: HashMap<usize, Direction>,

    /// The partial constraint expression for the current fork.
    current_constraints: Vec<Constraint>,

    /// The current token offset (univdreams: in bytes, counting the
    /// subtables before it).
    offset: PatternLen,

    /// The number of bits in the largest token seen at the current offset.
    bits: u8,

    /// The ID of the current node in the constraint expression AST, used for keeping track of
    /// which parts of the tree have been evaluated.
    node: usize,
}

impl<'a, 'b> ConstraintVisitor<'a, 'b> {
    fn new(scope: &'a mut Scope<'b>, root: &'a ast::ConstraintExpr) -> Self {
        Self {
            scope,
            root,
            fork_directions: HashMap::new(),
            lists: vec![],
            lengths: vec![],
            pending: vec![],
            current_constraints: vec![],
            actions: vec![],
            offset: PatternLen::Const(0),
            bits: 0,
            node: 0,
        }
    }

    /// Resolve the constraint tree from the root node, returning a tuple consisting of: (all valid
    /// constraint lists, actions to perform during decoding)
    fn resolve_root(mut self) -> Result<Resolved, String> {
        let len = self.resolve(self.root)?;
        // The forks resolved so far come first; this list goes last.
        let list = self.lists.len();
        for entry in self.pending.iter_mut().filter(|x| x.list == usize::MAX) {
            entry.list = list;
        }
        self.lists.push(self.current_constraints);
        self.lengths.push(len);
        Ok(Resolved {
            lists: self.lists,
            lengths: self.lengths,
            pending: self.pending,
            actions: self.actions,
        })
    }

    fn resolve_root_with(&mut self, directions: HashMap<usize, Direction>) -> Result<(), String> {
        let mut fork = ConstraintVisitor::new(self.scope, self.root);
        fork.fork_directions = directions;

        // @fixme: check that each fork performs the same actions
        let resolved = fork.resolve_root()?;
        // univdreams: the fork's lists are numbered after those already
        // here (this visitor's own list, still being built, comes last).
        let base = self.lists.len();
        self.pending
            .extend(resolved.pending.into_iter().map(|mut x| {
                x.list += base;
                x
            }));
        self.lists.extend(resolved.lists);
        self.lengths.extend(resolved.lengths);
        Ok(())
    }

    /// univdreams: the token at the current offset. After a subtable, that
    /// counts only the tokens before it: a constraint is placed again later
    /// (see `PendingOffset`), a context change reading the field is not.
    fn place_token(&self, token: Token) -> Token {
        let offset = self.offset.eval(&mut |_| Some(0)).unwrap_or(0);
        token.offset(offset as u8)
    }

    fn operand_expr(
        &self,
        expr: &ast::PatternExpr,
        src: OperandSource,
    ) -> Result<ConstraintOperand, String> {
        match expr {
            ast::PatternExpr::Ident(ident) => {
                let field = match src {
                    OperandSource::Token => TokenResolver::resolve_ident(self.scope, *ident)?,
                    OperandSource::Context => ContextResolver::resolve_ident(self.scope, *ident)?,
                };
                Ok(ConstraintOperand::Field(field))
            }
            ast::PatternExpr::Integer(x) => Ok(ConstraintOperand::Constant(*x as i64)),

            _ => {
                let mut out = vec![];
                match src {
                    OperandSource::Token => {
                        resolve_pattern_expr::<TokenResolver>(self.scope, expr, &mut out)?
                    }
                    OperandSource::Context => {
                        resolve_pattern_expr::<ContextResolver>(self.scope, expr, &mut out)?
                    }
                };
                Ok(ConstraintOperand::Expr(out))
            }
        }
    }

    fn update_token_size(&mut self, field_id: TokenFieldId) {
        let token = self.scope.globals.token_fields[field_id as usize].token;
        let new = self.scope.globals.tokens[token as usize].num_bits;
        if self.bits == 0 {
            self.bits = new;
            self.actions.push(DecodeAction::NextToken(new / 8))
        } else if self.bits != new {
            panic!(
                "incompatible token expected size = {}, got size = {}",
                self.bits, new
            );
        }
    }

    fn add_action(&mut self, action: DecodeAction) {
        match (self.actions.last(), &action) {
            (Some(DecodeAction::GroupStart), DecodeAction::GroupEnd)
            | (Some(DecodeAction::ExpandStart), DecodeAction::ExpandEnd) => {
                self.actions.pop();
            }
            _ => self.actions.push(action),
        }
    }

    /// Resolves `expr`, returning the length of the pattern it matches
    /// (univdreams: a subtable counts, as in Ghidra).
    fn resolve(&mut self, expr: &ast::ConstraintExpr) -> Result<PatternLen, String> {
        self.node += 1;
        let mut len = PatternLen::Const(0);
        match expr {
            &ast::ConstraintExpr::Ident(ident) => {
                // A predefined symbol representing "no constraint"
                if ident == self.scope.globals.epsilon_ident {
                    return Ok(len);
                }

                let symbol = self.scope.globals.lookup(ident)?;
                match symbol.kind {
                    SymbolKind::ContextField => {
                        let field = self.scope.globals.context_fields[symbol.id as usize].field;
                        let index = self.scope.add_field(ident, field)?;
                        self.add_action(DecodeAction::Eval(index, EvalKind::ContextField(field)));
                    }

                    SymbolKind::TokenField => {
                        self.update_token_size(symbol.id);

                        let (token, field) = self.resolve_token_field(symbol);
                        len = PatternLen::Const(token.size.into());
                        let index = self.scope.add_field(ident, field)?;
                        let placed = self.place_token(token);
                        self.scope.tokens.insert(index, placed);
                        self.add_action(DecodeAction::Eval(
                            index,
                            EvalKind::TokenField(token, field),
                        ));
                    }

                    SymbolKind::Table => {
                        let index = self.scope.add_subtable(ident, symbol.id)?;
                        self.add_action(DecodeAction::Subtable(index, symbol.id));
                        len = PatternLen::Table(symbol.id);
                    }

                    // Registers can appear in a bare identifier in a constraint expression,
                    // allowing them to be referenced in the display section. However it is no
                    // different to them being used implicitly.
                    SymbolKind::Register => {}

                    _ => {
                        return Err(format!(
                            "invalid pattern field: {:?}<{}>",
                            symbol.kind,
                            self.scope.debug(&ident)
                        ));
                    }
                }
            }
            ast::ConstraintExpr::Cmp(ident, op, value) => {
                let symbol = self.scope.globals.lookup(*ident)?;
                match symbol.kind {
                    SymbolKind::TokenField => {
                        self.update_token_size(symbol.id);
                        let (token, field) = self.resolve_token_field(symbol);
                        len = PatternLen::Const(token.size.into());
                        let operand = self.operand_expr(value, OperandSource::Token)?;
                        if !matches!(self.offset, PatternLen::Const(_)) {
                            self.pending.push(PendingOffset {
                                list: usize::MAX,
                                index: self.current_constraints.len(),
                                offset: self.offset.clone(),
                            });
                        }
                        self.current_constraints.push(Constraint::Token {
                            token: self.place_token(token),
                            field,
                            cmp: *op,
                            operand,
                        })
                    }
                    SymbolKind::ContextField => {
                        let field = self.scope.globals.context_fields[symbol.id as usize].field;
                        let operand = self.operand_expr(value, OperandSource::Context)?;
                        self.current_constraints.push(Constraint::Context {
                            field,
                            cmp: *op,
                            operand,
                        });
                    }
                    _ => {
                        return Err(format!(
                            "expected valid constraint symbol: {}",
                            self.scope.debug(ident)
                        ));
                    }
                }
            }
            ast::ConstraintExpr::Op(lhs, ast::ConstraintOp::And, rhs) => {
                let lhs = self.resolve(lhs)?;
                let rhs = self.resolve(rhs)?;
                len = PatternLen::max(lhs, rhs);
            }
            ast::ConstraintExpr::Op(lhs, ast::ConstraintOp::Concat, rhs) => {
                let offset = self.offset.clone();
                let bits = self.bits;

                let lhs = self.resolve(lhs)?;

                // univdreams: what follows starts after the left-hand side,
                // subtables included (Ghidra's `TokenPattern::doCat`); was
                // after its token only.
                self.offset = PatternLen::sum(offset.clone(), lhs.clone());
                self.bits = 0;
                self.add_action(DecodeAction::GroupStart);

                let rhs = self.resolve(rhs)?;

                self.add_action(DecodeAction::GroupEnd);
                self.offset = offset;
                self.bits = bits;
                len = PatternLen::sum(lhs, rhs);
            }
            ast::ConstraintExpr::Op(lhs, ast::ConstraintOp::Or, rhs) => {
                let current_node = self.node;
                len = match self.fork_directions.get(&current_node) {
                    Some(Direction::Right) => self.resolve(rhs)?,
                    Some(Direction::Left) => self.resolve(lhs)?,
                    None => {
                        let mut rhs_directions = self.fork_directions.clone();

                        // Assume RHS is false and resolve LHS
                        self.fork_directions.insert(current_node, Direction::Left);
                        let len = self.resolve(lhs)?;

                        // Assume LHS is false and resolve RHS
                        rhs_directions.insert(current_node, Direction::Right);
                        self.resolve_root_with(rhs_directions)?;
                        len
                    }
                }
            }
            ast::ConstraintExpr::ExtendLeft(inner) => {
                self.add_action(DecodeAction::ExpandStart);
                len = self.resolve(inner)?;
                self.add_action(DecodeAction::ExpandEnd);
            }
            ast::ConstraintExpr::ExtendRight(inner) => {
                self.add_action(DecodeAction::ExpandStart);
                len = self.resolve(inner)?;
                self.add_action(DecodeAction::ExpandEnd);
            }
        }

        Ok(len)
    }

    fn resolve_token_field(
        &mut self,
        sym: crate::sleigh::compile::symbols::Symbol,
    ) -> (Token, Field) {
        let field = &self.scope.globals.token_fields[sym.id as usize];
        let token = &self.scope.globals.tokens[field.token as usize];
        let token = Token::new(
            token.num_bits / 8,
            token
                .big_endian
                .unwrap_or(self.scope.globals.endianness == ast::EndianKind::Big),
        );
        (token, field.field)
    }
}

struct TokenResolver;

impl ResolveIdent for TokenResolver {
    type Output = Field;

    fn resolve_ident(scope: &Scope, ident: ast::Ident) -> Result<Self::Output, String> {
        let id = scope.globals.lookup_kind(ident, SymbolKind::TokenField)?;
        Ok(scope.globals.token_fields[id as usize].field)
    }
}

struct ContextResolver;

impl ResolveIdent for ContextResolver {
    type Output = Field;

    fn resolve_ident(scope: &Scope, ident: ast::Ident) -> Result<Self::Output, String> {
        let id = scope.globals.lookup_kind(ident, SymbolKind::ContextField)?;
        Ok(scope.globals.context_fields[id as usize].field)
    }
}
