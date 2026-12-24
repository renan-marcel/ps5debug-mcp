//! Zero-allocation conditional breakpoint & tracepoint expression evaluator.
//!
//! Supported syntax (C-like precedence):
//! - Literals: `0x1234`, `42`
//! - Registers: `rax..r15`, `eax..r15d`, `rip`, `rsp`, `rbp`, `rflags`
//! - Context variables: `hit_count`, `tid`, `pid`, `addr`
//! - Memory deref: `*(u8*)(expr)`, `*(u16*)(expr)`, `*(u32*)(expr)`, `*(u64*)(expr)`, `*(i32*)(expr)`, `*(i64*)(expr)`
//! - Operators: `||`, `&&`, `|`, `^`, `&`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `<<`, `>>`, `+`, `-`, `*`, `/`, `%`, `!`, `~`, unary `-`, `(...)`

use crate::regs::Regs;

/// Trait for reading target process memory during expression evaluation.
pub trait MemReader {
    fn read_mem(&mut self, addr: u64, out: &mut [u8]) -> bool;
}

/// Dummy reader used for syntax validation or register-only tests.
pub struct NullMemReader;
impl MemReader for NullMemReader {
    fn read_mem(&mut self, _addr: u64, _out: &mut [u8]) -> bool {
        false
    }
}

/// Evaluation context passed when a breakpoint or watchpoint hits.
#[derive(Clone, Copy)]
pub struct EvalContext<'a> {
    pub regs: &'a Regs,
    pub hit_count: u64,
    pub tid: u32,
    pub pid: u32,
    pub addr: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExprError {
    Empty,
    UnexpectedToken,
    UnclosedParen,
    UnknownIdentifier,
    InvalidNumber,
    DivisionByZero,
    MemoryReadFailed,
    DepthExceeded,
}

const MAX_DEPTH: usize = 24;

struct Parser<'a, 'ctx, M: MemReader> {
    src: &'a [u8],
    pos: usize,
    ctx: Option<EvalContext<'ctx>>,
    mem: &'a mut M,
    depth: usize,
    validate_only: bool,
}

impl<'a, 'ctx, M: MemReader> Parser<'a, 'ctx, M> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn starts_with(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        self.src[self.pos..].starts_with(lit)
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Result<(), ExprError> {
        if self.depth >= MAX_DEPTH {
            return Err(ExprError::DepthExceeded);
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_or(&mut self) -> Result<u64, ExprError> {
        self.enter()?;
        let mut lhs = self.parse_and()?;
        while self.eat(b"||") {
            let rhs = self.parse_and()?;
            lhs = u64::from(lhs != 0 || rhs != 0);
        }
        self.leave();
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<u64, ExprError> {
        self.enter()?;
        let mut lhs = self.parse_bitor()?;
        while self.eat(b"&&") {
            let rhs = self.parse_bitor()?;
            lhs = u64::from(lhs != 0 && rhs != 0);
        }
        self.leave();
        Ok(lhs)
    }

    fn parse_bitor(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_bitxor()?;
        loop {
            self.skip_ws();
            if self.src[self.pos..].starts_with(b"|") && !self.src[self.pos..].starts_with(b"||") {
                self.pos += 1;
                let rhs = self.parse_bitxor()?;
                lhs |= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_bitand()?;
        while self.eat(b"^") {
            let rhs = self.parse_bitand()?;
            lhs ^= rhs;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_eq()?;
        loop {
            self.skip_ws();
            if self.src[self.pos..].starts_with(b"&") && !self.src[self.pos..].starts_with(b"&&") {
                self.pos += 1;
                let rhs = self.parse_eq()?;
                lhs &= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_rel()?;
        loop {
            if self.eat(b"==") {
                let rhs = self.parse_rel()?;
                lhs = u64::from(lhs == rhs);
            } else if self.eat(b"!=") {
                let rhs = self.parse_rel()?;
                lhs = u64::from(lhs != rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_rel(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_shift()?;
        loop {
            if self.eat(b"<=") {
                let rhs = self.parse_shift()?;
                lhs = u64::from(lhs <= rhs);
            } else if self.eat(b">=") {
                let rhs = self.parse_shift()?;
                lhs = u64::from(lhs >= rhs);
            } else if self.starts_with(b"<") && !self.starts_with(b"<<") {
                self.pos += 1;
                let rhs = self.parse_shift()?;
                lhs = u64::from(lhs < rhs);
            } else if self.starts_with(b">") && !self.starts_with(b">>") {
                self.pos += 1;
                let rhs = self.parse_shift()?;
                lhs = u64::from(lhs > rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat(b"<<") {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shl((rhs & 63) as u32);
            } else if self.eat(b">>") {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shr((rhs & 63) as u32);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat(b"+") {
                let rhs = self.parse_mul()?;
                lhs = lhs.wrapping_add(rhs);
            } else if self.eat(b"-") {
                let rhs = self.parse_mul()?;
                lhs = lhs.wrapping_sub(rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<u64, ExprError> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat(b"*") {
                let rhs = self.parse_unary()?;
                lhs = lhs.wrapping_mul(rhs);
            } else if self.eat(b"/") {
                let rhs = self.parse_unary()?;
                if !self.validate_only {
                    if rhs == 0 {
                        return Err(ExprError::DivisionByZero);
                    }
                    lhs /= rhs;
                }
            } else if self.eat(b"%") {
                let rhs = self.parse_unary()?;
                if !self.validate_only {
                    if rhs == 0 {
                        return Err(ExprError::DivisionByZero);
                    }
                    lhs %= rhs;
                }
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<u64, ExprError> {
        self.enter()?;
        let res = if self.eat(b"!") {
            let v = self.parse_unary()?;
            Ok(u64::from(v == 0))
        } else if self.eat(b"~") {
            let v = self.parse_unary()?;
            Ok(!v)
        } else if self.eat(b"-") {
            let v = self.parse_unary()?;
            Ok(0u64.wrapping_sub(v))
        } else if self.eat(b"*") {
            // Typed memory dereference: `*(u32*)(expr)` or untyped `*(expr)` (defaults to u64).
            self.parse_deref()
        } else {
            self.parse_primary()
        };
        self.leave();
        res
    }

    fn parse_deref(&mut self) -> Result<u64, ExprError> {
        self.skip_ws();
        let (width, signed) = if self.eat(b"(u8*)") {
            (1usize, false)
        } else if self.eat(b"(u16*)") {
            (2, false)
        } else if self.eat(b"(u32*)") {
            (4, false)
        } else if self.eat(b"(u64*)") {
            (8, false)
        } else if self.eat(b"(i32*)") {
            (4, true)
        } else if self.eat(b"(i64*)") {
            (8, true)
        } else {
            (8, false)
        };

        let addr = self.parse_unary()?;
        if self.validate_only {
            return Ok(0);
        }

        let mut buf = [0u8; 8];
        if !self.mem.read_mem(addr, &mut buf[..width]) {
            return Err(ExprError::MemoryReadFailed);
        }
        let val = match (width, signed) {
            (1, false) => buf[0] as u64,
            (2, false) => u16::from_le_bytes([buf[0], buf[1]]) as u64,
            (4, false) => u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64,
            (4, true) => i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as i64 as u64,
            (8, _) => u64::from_le_bytes(buf),
            _ => 0,
        };
        Ok(val)
    }

    fn parse_primary(&mut self) -> Result<u64, ExprError> {
        if self.eat(b"(") {
            let v = self.parse_or()?;
            if !self.eat(b")") {
                return Err(ExprError::UnclosedParen);
            }
            return Ok(v);
        }

        let Some(c) = self.peek() else {
            return Err(ExprError::UnexpectedToken);
        };

        if c.is_ascii_digit() {
            return self.parse_number();
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            return self.parse_ident();
        }
        Err(ExprError::UnexpectedToken)
    }

    fn parse_number(&mut self) -> Result<u64, ExprError> {
        self.skip_ws();
        let start = self.pos;
        if self.src[self.pos..].starts_with(b"0x") || self.src[self.pos..].starts_with(b"0X") {
            self.pos += 2;
            let hex_start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_hexdigit() {
                self.pos += 1;
            }
            if self.pos == hex_start {
                return Err(ExprError::InvalidNumber);
            }
            let s = core::str::from_utf8(&self.src[hex_start..self.pos])
                .map_err(|_| ExprError::InvalidNumber)?;
            return u64::from_str_radix(s, 16).map_err(|_| ExprError::InvalidNumber);
        }
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s =
            core::str::from_utf8(&self.src[start..self.pos]).map_err(|_| ExprError::InvalidNumber)?;
        s.parse::<u64>().map_err(|_| ExprError::InvalidNumber)
    }

    fn parse_ident(&mut self) -> Result<u64, ExprError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let ident = core::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| ExprError::UnknownIdentifier)?;

        if ident.eq_ignore_ascii_case("hit_count") || ident.eq_ignore_ascii_case("hits") {
            return Ok(self.ctx.map_or(0, |c| c.hit_count));
        }
        if ident.eq_ignore_ascii_case("tid") || ident.eq_ignore_ascii_case("lwpid") {
            return Ok(self.ctx.map_or(0, |c| c.tid as u64));
        }
        if ident.eq_ignore_ascii_case("pid") {
            return Ok(self.ctx.map_or(0, |c| c.pid as u64));
        }
        if ident.eq_ignore_ascii_case("addr") {
            return Ok(self.ctx.map_or(0, |c| c.addr));
        }
        if ident.eq_ignore_ascii_case("true") {
            return Ok(1);
        }
        if ident.eq_ignore_ascii_case("false") {
            return Ok(0);
        }

        if let Some(ctx) = self.ctx {
            if let Some(v) = ctx.regs.get_by_name(ident) {
                return Ok(v);
            }
        } else if Regs::zeroed().get_by_name(ident).is_some() {
            return Ok(0);
        }

        Err(ExprError::UnknownIdentifier)
    }
}

/// Validate a conditional expression's syntax and identifiers without accessing target memory.
pub fn validate_expr(expr: &str) -> Result<(), ExprError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(ExprError::Empty);
    }
    let mut mem = NullMemReader;
    let mut p = Parser {
        src: trimmed.as_bytes(),
        pos: 0,
        ctx: None,
        mem: &mut mem,
        depth: 0,
        validate_only: true,
    };
    let _ = p.parse_or()?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(ExprError::UnexpectedToken);
    }
    Ok(())
}

/// Evaluate an expression to a `u64` value against live registers and memory.
pub fn eval_expr_u64<M: MemReader>(
    expr: &str,
    ctx: EvalContext<'_>,
    mem: &mut M,
) -> Result<u64, ExprError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(ExprError::Empty);
    }
    let mut p = Parser {
        src: trimmed.as_bytes(),
        pos: 0,
        ctx: Some(ctx),
        mem,
        depth: 0,
        validate_only: false,
    };
    let val = p.parse_or()?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(ExprError::UnexpectedToken);
    }
    Ok(val)
}

/// Evaluate a boolean breakpoint condition (`!= 0` is true).
pub fn eval_condition<M: MemReader>(
    expr: &str,
    ctx: EvalContext<'_>,
    mem: &mut M,
) -> Result<bool, ExprError> {
    Ok(eval_expr_u64(expr, ctx, mem)? != 0)
}
